package main

import (
	"crypto/ecdsa"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/iamdarshana/kdai/internal/bundle"
	"github.com/iamdarshana/kdai/internal/keystore"
	"github.com/iamdarshana/kdai/internal/pki"
	"github.com/iamdarshana/kdai/internal/sig"
)

func TestRotateCommandPersistsNewCredentialBeforeRevokingOld(t *testing.T) {
	now := time.Now().UTC()
	root := t.TempDir()
	caDir := filepath.Join(root, "ca")
	rootPass, issuingPass, replacementPass := []byte("root-cli-test-passphrase"), []byte("issuing-cli-test-passphrase"), []byte("replacement-cli-test-passphrase")
	ca := pki.Files{Dir: caDir}
	if err := ca.Init(rootPass, issuingPass, keystore.Fast(), now); err != nil {
		t.Fatal(err)
	}
	identity := pki.Identity{CommonName: "alice", Email: "alice@example.test", Namespaces: []string{"demo"}, Kinds: []string{"ConfigMap"}}
	oldKey, err := sig.NewKey()
	if err != nil {
		t.Fatal(err)
	}
	csr, err := pki.CreateCSR(identity, oldKey)
	if err != nil {
		t.Fatal(err)
	}
	oldDER, oldCert, err := ca.SignCSR(csr, identity, issuingPass, now)
	if err != nil {
		t.Fatal(err)
	}
	oldCertPath := filepath.Join(root, "old.crt")
	if err := os.WriteFile(oldCertPath, pki.EncodeCertPEM(oldDER), 0600); err != nil {
		t.Fatal(err)
	}
	manifest := []byte("apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: cli-rotation\n  namespace: demo\n")
	oldBundle, err := bundle.Sign(manifest, oldCert, oldKey, now)
	if err != nil {
		t.Fatal(err)
	}
	passFiles := map[string][]byte{
		"root.pass":        rootPass,
		"issuing.pass":     issuingPass,
		"replacement.pass": replacementPass,
	}
	passPaths := map[string]string{}
	for name, pass := range passFiles {
		path := filepath.Join(root, name)
		if err := os.WriteFile(path, append(pass, '\n'), 0600); err != nil {
			t.Fatal(err)
		}
		passPaths[name] = path
	}
	keyOut, csrOut, certOut := filepath.Join(root, "rotated.key.kdai"), filepath.Join(root, "rotated.csr"), filepath.Join(root, "rotated.crt")
	if err := run([]string{
		"rotate", "--ca-dir", caDir, "--cert", oldCertPath,
		"--key-out", keyOut, "--csr-out", csrOut, "--cert-out", certOut,
		"--key-passphrase-file", passPaths["replacement.pass"],
		"--root-passphrase-file", passPaths["root.pass"],
		"--issuing-passphrase-file", passPaths["issuing.pass"],
	}); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{keyOut, csrOut, certOut} {
		if _, err := os.Stat(path); err != nil {
			t.Fatalf("rotation output missing at %s: %v", path, err)
		}
	}
	newKey, err := keystore.Load(keyOut, replacementPass)
	if err != nil {
		t.Fatal(err)
	}
	newCert, err := readCertificate(certOut)
	if err != nil {
		t.Fatal(err)
	}
	if newCert.Subject.CommonName != oldCert.Subject.CommonName {
		t.Fatalf("rotation changed signer identity: old=%s new=%s", oldCert.Subject.CommonName, newCert.Subject.CommonName)
	}
	if !newCert.PublicKey.(*ecdsa.PublicKey).Equal(&newKey.PublicKey) {
		t.Fatal("rotated certificate does not match the sealed replacement key")
	}
	newBundle, err := bundle.Sign(manifest, newCert, newKey, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	trust, err := ca.LoadTrust(time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := bundle.Verify(newBundle, trust, time.Now()); err != nil {
		t.Fatalf("replacement certificate did not verify: %v", err)
	}
	if _, _, err := bundle.Verify(oldBundle, trust, time.Now()); err == nil {
		t.Fatal("old signer certificate remained accepted after rotation")
	}
}
