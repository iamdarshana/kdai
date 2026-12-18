// kdai is the local command-line entry point for signing and verifying bundles.
package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/iamdarshana/kdai/internal/bundle"
	"github.com/iamdarshana/kdai/internal/keystore"
	"github.com/iamdarshana/kdai/internal/pki"
	"github.com/iamdarshana/kdai/internal/sig"
)

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "kdai:", err)
		os.Exit(1)
	}
}
func run(args []string) error {
	if len(args) == 0 {
		return errors.New("usage: kdai demo-setup|pki-init|keygen|csr|issue|rotate|revoke|sign|verify [flags]")
	}
	switch args[0] {
	case "demo-setup":
		return demoSetup(args[1:])
	case "pki-init":
		return pkiInit(args[1:])
	case "keygen":
		return keygen(args[1:])
	case "csr":
		return csr(args[1:])
	case "issue":
		return issue(args[1:])
	case "rotate":
		return rotate(args[1:])
	case "revoke":
		return revoke(args[1:])
	case "sign":
		f := flag.NewFlagSet("sign", flag.ContinueOnError)
		in := f.String("manifest", "", "input YAML")
		certPath := f.String("cert", "", "signer certificate PEM")
		keyPath := f.String("key", "", "sealed signer key")
		passPath := f.String("passphrase-file", "", "key passphrase file")
		recipientPath := f.String("recipient-cert", "", "cluster certificate to encrypt Secret data for")
		nonce := f.String("nonce", "", "payload nonce for Secret encryption (generated when omitted)")
		out := f.String("out", "bundle.json", "output bundle")
		if err := f.Parse(args[1:]); err != nil {
			return err
		}
		if *in == "" || *certPath == "" || *keyPath == "" {
			return errors.New("sign requires --manifest, --cert and --key")
		}
		pass, err := readPassphraseFile(*passPath, "Key passphrase: ")
		if err != nil {
			return err
		}
		defer keystore.Zero(pass)
		key, err := keystore.Load(*keyPath, pass)
		if err != nil {
			return err
		}
		cert, err := readCertificate(*certPath)
		if err != nil {
			return err
		}
		yaml, err := os.ReadFile(*in)
		if err != nil {
			return err
		}
		var data []byte
		if *recipientPath != "" {
			recipient, e := readCertificate(*recipientPath)
			if e != nil {
				return e
			}
			payloadNonce := *nonce
			if payloadNonce == "" {
				random := make([]byte, 16)
				if _, e = rand.Read(random); e != nil {
					return e
				}
				payloadNonce = hex.EncodeToString(random)
				keystore.Zero(random)
			}
			data, err = bundle.SignEncryptedSecret(yaml, recipient, cert, key, payloadNonce, time.Now())
		} else {
			data, err = bundle.Sign(yaml, cert, key, time.Now())
		}
		if err != nil {
			return err
		}
		return writePrivate(*out, data)
	case "verify":
		f := flag.NewFlagSet("verify", flag.ContinueOnError)
		in := f.String("bundle", "", "signed bundle JSON")
		caDir := f.String("ca-dir", "", "PKI directory containing root/issuing certificates and CRLs")
		if err := f.Parse(args[1:]); err != nil {
			return err
		}
		if *in == "" || *caDir == "" {
			return errors.New("verify requires --bundle and --ca-dir")
		}
		data, err := os.ReadFile(*in)
		if err != nil {
			return err
		}
		trust, err := (pki.Files{Dir: *caDir}).LoadTrust(time.Now())
		if err != nil {
			return err
		}
		_, cert, err := bundle.Verify(data, trust, time.Now())
		if err != nil {
			return err
		}
		fmt.Printf("verified signer=%s serial=%s\n", cert.Subject.CommonName, pki.SerialHex(cert))
		return nil
	default:
		return errors.New("unknown command; use sign or verify")
	}
}

// rotate replaces a developer key while retaining the CA-approved identity
// and deployment policy. It writes the replacement key/certificate first and
// revokes the old certificate only after those files are safely persisted.
func rotate(args []string) error {
	f := flag.NewFlagSet("rotate", flag.ContinueOnError)
	dir := f.String("ca-dir", ".kdai/ca", "CA state directory")
	oldCertPath := f.String("cert", "", "current developer certificate PEM")
	keyOut := f.String("key-out", "developer.key.kdai", "replacement sealed private key output")
	csrOut := f.String("csr-out", "developer.csr", "replacement CSR output")
	certOut := f.String("cert-out", "developer.crt", "replacement certificate output")
	keyPassPath := f.String("key-passphrase-file", "", "new private-key passphrase file")
	rootPassPath := f.String("root-passphrase-file", "", "root CA passphrase file")
	issPassPath := f.String("issuing-passphrase-file", "", "issuing CA passphrase file")
	if err := f.Parse(args); err != nil {
		return err
	}
	if *oldCertPath == "" || *keyPassPath == "" || *rootPassPath == "" || *issPassPath == "" {
		return errors.New("rotate requires --cert and passphrase files for the replacement key, root CA, and issuing CA")
	}
	paths := []*string{keyOut, csrOut, certOut}
	seen := map[string]bool{}
	for _, path := range paths {
		abs, err := filepath.Abs(*path)
		if err != nil {
			return err
		}
		if seen[strings.ToLower(abs)] {
			return errors.New("rotation output paths must be distinct")
		}
		seen[strings.ToLower(abs)] = true
		if _, err := os.Stat(*path); err == nil {
			return fmt.Errorf("refusing to overwrite rotation output %s", *path)
		} else if !errors.Is(err, os.ErrNotExist) {
			return err
		}
		if _, err := os.Stat(filepath.Dir(abs)); err != nil {
			return fmt.Errorf("rotation output directory %s: %w", filepath.Dir(abs), err)
		}
	}
	oldCert, err := readCertificate(*oldCertPath)
	if err != nil {
		return err
	}
	policy, err := pki.ParsePolicy(oldCert)
	if err != nil {
		return err
	}
	if len(oldCert.EmailAddresses) != 1 {
		return errors.New("current certificate must contain exactly one email identity")
	}
	id := pki.Identity{CommonName: oldCert.Subject.CommonName, Email: oldCert.EmailAddresses[0], Namespaces: policy.Namespaces, Kinds: policy.Kinds}
	newPass, err := readPassphraseFile(*keyPassPath, "New key passphrase: ")
	if err != nil {
		return err
	}
	defer keystore.Zero(newPass)
	rootPass, err := readPassphraseFile(*rootPassPath, "Root CA passphrase: ")
	if err != nil {
		return err
	}
	defer keystore.Zero(rootPass)
	issPass, err := readPassphraseFile(*issPassPath, "Issuing CA passphrase: ")
	if err != nil {
		return err
	}
	defer keystore.Zero(issPass)
	newKey, err := sig.NewKey()
	if err != nil {
		return err
	}
	csrDER, err := pki.CreateCSR(id, newKey)
	if err != nil {
		return err
	}
	if err = keystore.Save(*keyOut, newKey, newPass, keystore.Interactive()); err != nil {
		return err
	}
	cleanup := func() {
		_ = os.Remove(*keyOut)
		_ = os.Remove(*csrOut)
		_ = os.Remove(*certOut)
	}
	if err = writePrivate(*csrOut, pki.EncodeCSRPEM(csrDER)); err != nil {
		cleanup()
		return err
	}
	ca := pki.Files{Dir: *dir}
	certDER, replacement, err := ca.PrepareDeveloperRotation(oldCert, csrDER, issPass, time.Now())
	if err != nil {
		cleanup()
		return err
	}
	if err = writePrivate(*certOut, pki.EncodeCertPEM(certDER)); err != nil {
		// The new certificate is already in CA state. Revoke it so a failed
		// local write does not leave an inaccessible active credential behind.
		revokeErr := ca.Revoke(replacement, 4, rootPass, issPass, time.Now())
		cleanup()
		if revokeErr != nil {
			return fmt.Errorf("write replacement certificate: %w; cleanup revocation also failed, so the replacement may remain active: %v", err, revokeErr)
		}
		return fmt.Errorf("write replacement certificate (replacement certificate revoked): %w", err)
	}
	if err = ca.Revoke(oldCert, 4, rootPass, issPass, time.Now()); err != nil {
		return fmt.Errorf("replacement key and certificate were saved, but old-certificate revocation failed; both certificates may remain valid: %w", err)
	}
	fmt.Printf("rotated signer=%s old-serial=%s new-serial=%s\n", replacement.Subject.CommonName, pki.SerialHex(oldCert), pki.SerialHex(replacement))
	return nil
}

func revoke(args []string) error {
	f := flag.NewFlagSet("revoke", flag.ContinueOnError)
	dir := f.String("ca-dir", ".kdai/ca", "CA state directory")
	certPath := f.String("cert", "", "revoked certificate PEM")
	rootPassPath := f.String("root-passphrase-file", "", "root CA key passphrase file")
	issPassPath := f.String("issuing-passphrase-file", "", "issuing CA key passphrase file")
	reason := f.Int("reason", 1, "X.509 CRL reason (default key compromise)")
	if err := f.Parse(args); err != nil {
		return err
	}
	if *certPath == "" || *rootPassPath == "" || *issPassPath == "" {
		return errors.New("revoke requires --cert, --root-passphrase-file and --issuing-passphrase-file")
	}
	read := func(path string) ([]byte, error) {
		b, e := os.ReadFile(path)
		if e != nil {
			return nil, e
		}
		return []byte(strings.TrimRight(string(b), "\r\n")), nil
	}
	root, err := read(*rootPassPath)
	if err != nil {
		return err
	}
	defer keystore.Zero(root)
	iss, err := read(*issPassPath)
	if err != nil {
		return err
	}
	defer keystore.Zero(iss)
	b, err := os.ReadFile(*certPath)
	if err != nil {
		return err
	}
	block, _ := pem.Decode(b)
	if block == nil || block.Type != "CERTIFICATE" {
		return errors.New("certificate must be PEM")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return err
	}
	return (pki.Files{Dir: *dir}).Revoke(cert, *reason, root, iss, time.Now())
}

func pkiInit(args []string) error {
	f := flag.NewFlagSet("pki-init", flag.ContinueOnError)
	dir := f.String("dir", ".kdai/ca", "CA directory")
	if err := f.Parse(args); err != nil {
		return err
	}
	fmt.Fprint(os.Stderr, "Root CA passphrase: ")
	root, err := readPassphrase()
	if err != nil {
		return err
	}
	defer keystore.Zero(root)
	fmt.Fprint(os.Stderr, "Issuing CA passphrase: ")
	iss, err := readPassphrase()
	if err != nil {
		return err
	}
	defer keystore.Zero(iss)
	return (pki.Files{Dir: *dir}).Init(root, iss, keystore.Interactive(), time.Now())
}

// demoSetup creates isolated assessment/demo credentials and example bundles.
// It must never be used as a production CA bootstrap.
func demoSetup(args []string) error {
	f := flag.NewFlagSet("demo-setup", flag.ContinueOnError)
	root := f.String("dir", "demo-workspace", "output directory (must not exist or be empty)")
	if err := f.Parse(args); err != nil {
		return err
	}
	if err := os.MkdirAll(*root, 0700); err != nil {
		return err
	}
	entries, err := os.ReadDir(*root)
	if err != nil {
		return err
	}
	if len(entries) > 0 {
		return errors.New("demo output directory must be empty")
	}
	secret := make([]byte, 32)
	if _, err = rand.Read(secret); err != nil {
		return err
	}
	pass := []byte(hex.EncodeToString(secret))
	sum := sha256.Sum256(secret)
	keystore.Zero(secret)
	if err = os.MkdirAll(*root+"/trust", 0700); err != nil {
		return err
	}
	if err = os.MkdirAll(*root+"/identities/alice", 0700); err != nil {
		return err
	}
	if err = writePrivate(*root+"/cluster-passphrase", pass); err != nil {
		return err
	}
	ca := pki.Files{Dir: *root + "/pki"}
	if err = ca.Init(pass, pass, keystore.Interactive(), time.Now()); err != nil {
		return err
	}
	for _, name := range []string{"root.crt", "issuing.crt", "root.crl", "issuing.crl"} {
		b, e := os.ReadFile(*root + "/pki/" + name)
		if e != nil {
			return e
		}
		if e = writePrivate(*root+"/trust/"+name, b); e != nil {
			return e
		}
	}
	clusterKey, err := sig.NewKey()
	if err != nil {
		return err
	}
	if err = keystore.Save(*root+"/cluster.key.kdai", clusterKey, pass, keystore.Interactive()); err != nil {
		return err
	}
	clusterDER, clusterCert, err := ca.IssueCluster("kdai-cluster", clusterKey, pass, time.Now())
	if err != nil {
		return err
	}
	if err = writePrivate(*root+"/cluster.crt", pki.EncodeCertPEM(clusterDER)); err != nil {
		return err
	}
	webhookKey, err := sig.NewKey()
	if err != nil {
		return err
	}
	if err = keystore.Save(*root+"/webhook.key.kdai", webhookKey, pass, keystore.Interactive()); err != nil {
		return err
	}
	webDER, _, err := ca.IssueServer("kdai-webhook", []string{"kdai-webhook", "kdai-webhook.kdai-system", "kdai-webhook.kdai-system.svc", "kdai-webhook.kdai-system.svc.cluster.local"}, nil, webhookKey, pass, time.Now())
	if err != nil {
		return err
	}
	tlsKeyDER, err := x509.MarshalPKCS8PrivateKey(webhookKey)
	if err != nil {
		return err
	}
	if err = writePrivate(*root+"/webhook-tls.key", pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: tlsKeyDER})); err != nil {
		return err
	}
	chain, err := os.ReadFile(*root + "/pki/issuing.crt")
	if err != nil {
		return err
	}
	if err = writePrivate(*root+"/webhook.crt", append(pki.EncodeCertPEM(webDER), chain...)); err != nil {
		return err
	}
	if err = writePrivate(*root+"/webhook-ca.crt", mustRead(*root+"/trust/root.crt")); err != nil {
		return err
	}
	devKey, err := sig.NewKey()
	if err != nil {
		return err
	}
	if err = keystore.Save(*root+"/identities/alice/alice.key.kdai", devKey, pass, keystore.Interactive()); err != nil {
		return err
	}
	id := pki.Identity{CommonName: "alice", Email: "alice@example.test", Namespaces: []string{"demo"}, Kinds: []string{"ConfigMap", "EncryptedSecret"}}
	csr, err := pki.CreateCSR(id, devKey)
	if err != nil {
		return err
	}
	certDER, devCert, err := ca.SignCSR(csr, pki.Identity{CommonName: id.CommonName, Email: id.Email, Namespaces: id.Namespaces, Kinds: id.Kinds, NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(365 * 24 * time.Hour)}, pass, time.Now())
	if err != nil {
		return err
	}
	if err = writePrivate(*root+"/identities/alice/alice.crt", pki.EncodeCertPEM(certDER)); err != nil {
		return err
	}
	if err = writePrivate(*root+"/identities/alice/alice.csr", pki.EncodeCSRPEM(csr)); err != nil {
		return err
	}
	config := []byte("apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: kdai-demo\n  namespace: demo\ndata:\n  owner: alice\n")
	configBundle, err := bundle.Sign(config, devCert, devKey, time.Now())
	if err != nil {
		return err
	}
	if err = writePrivate(*root+"/configmap.bundle.json", configBundle); err != nil {
		return err
	}
	secretManifest := []byte("apiVersion: v1\nkind: Secret\nmetadata:\n  name: kdai-demo-secret\n  namespace: demo\ndata:\n  password: c2VjcmV0\n")
	secretBundle, err := bundle.SignEncryptedSecret(secretManifest, clusterCert, devCert, devKey, hex.EncodeToString(sum[:16]), time.Now())
	if err != nil {
		return err
	}
	if err = writePrivate(*root+"/secret.bundle.json", secretBundle); err != nil {
		return err
	}
	return nil
}

func mustRead(path string) []byte {
	b, err := os.ReadFile(path)
	if err != nil {
		panic(err)
	}
	return b
}
func keygen(args []string) error {
	f := flag.NewFlagSet("keygen", flag.ContinueOnError)
	keyPath := f.String("key", "developer.key.kdai", "sealed key output")
	csrPath := f.String("csr", "developer.csr", "CSR output")
	cn := f.String("cn", "", "identity common name")
	email := f.String("email", "", "identity email")
	ns := f.String("namespaces", "default", "requested namespaces, comma-separated")
	kinds := f.String("kinds", "Deployment,ConfigMap,Service", "requested kinds, comma-separated")
	passPath := f.String("passphrase-file", "", "key passphrase file")
	if err := f.Parse(args); err != nil {
		return err
	}
	if *cn == "" || *email == "" {
		return errors.New("keygen requires --cn and --email")
	}
	pass, err := readPassphraseFile(*passPath, "New key passphrase: ")
	if err != nil {
		return err
	}
	defer keystore.Zero(pass)
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	if err = keystore.Save(*keyPath, key, pass, keystore.Interactive()); err != nil {
		return err
	}
	csrDER, err := pki.CreateCSR(pki.Identity{CommonName: *cn, Email: *email, Namespaces: split(*ns), Kinds: split(*kinds)}, key)
	if err != nil {
		return err
	}
	return os.WriteFile(*csrPath, pki.EncodeCSRPEM(csrDER), 0600)
}
func csr(args []string) error { return keygen(args) }
func issue(args []string) error {
	f := flag.NewFlagSet("issue", flag.ContinueOnError)
	dir := f.String("ca-dir", ".kdai/ca", "CA directory")
	csrPath := f.String("csr", "", "CSR PEM")
	out := f.String("out", "developer.crt", "certificate output")
	cn := f.String("cn", "", "approved identity common name")
	email := f.String("email", "", "approved identity email")
	ns := f.String("namespaces", "default", "approved namespaces")
	kinds := f.String("kinds", "Deployment,ConfigMap,Service", "approved Kubernetes kinds")
	passPath := f.String("passphrase-file", "", "issuing CA passphrase file")
	if err := f.Parse(args); err != nil {
		return err
	}
	if *csrPath == "" || *cn == "" || *email == "" {
		return errors.New("issue requires --csr, --cn and --email")
	}
	pass, err := readPassphraseFile(*passPath, "Issuing CA passphrase: ")
	if err != nil {
		return err
	}
	defer keystore.Zero(pass)
	pemBytes, err := os.ReadFile(*csrPath)
	if err != nil {
		return err
	}
	block, _ := pem.Decode(pemBytes)
	if block == nil || block.Type != "CERTIFICATE REQUEST" {
		return errors.New("CSR must be CERTIFICATE REQUEST PEM")
	}
	der, _, err := (pki.Files{Dir: *dir}).SignCSR(block.Bytes, pki.Identity{CommonName: *cn, Email: *email, Namespaces: split(*ns), Kinds: split(*kinds), NotBefore: time.Now().Add(-5 * time.Minute), NotAfter: time.Now().Add(365 * 24 * time.Hour)}, pass, time.Now())
	if err != nil {
		return err
	}
	return os.WriteFile(*out, pki.EncodeCertPEM(der), 0644)
}
func split(s string) []string {
	var out []string
	for _, v := range strings.Split(s, ",") {
		v = strings.TrimSpace(v)
		if v != "" {
			out = append(out, v)
		}
	}
	return out
}
func readPassphrase() ([]byte, error) {
	return io.ReadAll(os.Stdin)
}

func readPassphraseFile(path, prompt string) ([]byte, error) {
	if path == "" {
		fmt.Fprint(os.Stderr, prompt)
		return readPassphrase()
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return []byte(strings.TrimRight(string(b), "\r\n")), nil
}

func readCertificate(path string) (*x509.Certificate, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	block, _ := pem.Decode(b)
	if block == nil || block.Type != "CERTIFICATE" {
		return nil, errors.New("certificate file must contain a CERTIFICATE PEM block")
	}
	return x509.ParseCertificate(block.Bytes)
}
func writePrivate(path string, b []byte) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0600)
	if err != nil {
		return err
	}
	defer f.Close()
	_, err = f.Write(b)
	return err
}
