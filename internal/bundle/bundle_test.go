package bundle

import (
	"bytes"
	"encoding/json"
	"path/filepath"
	"testing"
	"time"

	"github.com/iamdarshana/kdai/internal/keystore"
	"github.com/iamdarshana/kdai/internal/pki"
	"github.com/iamdarshana/kdai/internal/sig"
)

func TestSignedBundleAndTampering(t *testing.T) {
	now := time.Now().UTC()
	dir := t.TempDir()
	ca := pki.Files{Dir: filepath.Join(dir, "ca")}
	pass := []byte("assessment-passphrase")
	if err := ca.Init(pass, pass, keystore.Fast(), now); err != nil {
		t.Fatal(err)
	}
	key, err := sig.NewKey()
	if err != nil {
		t.Fatal(err)
	}
	csr, err := pki.CreateCSR(pki.Identity{CommonName: "alice", Email: "alice@example.test", Namespaces: []string{"demo"}, Kinds: []string{"ConfigMap", "EncryptedSecret"}}, key)
	if err != nil {
		t.Fatal(err)
	}
	_, cert, err := ca.SignCSR(csr, pki.Identity{CommonName: "alice", Email: "alice@example.test", Namespaces: []string{"demo"}, Kinds: []string{"ConfigMap", "EncryptedSecret"}, NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour)}, pass, now)
	if err != nil {
		t.Fatal(err)
	}
	manifest := []byte("apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: sample\n  namespace: demo\ndata:\n  key: value\n")
	raw, err := Sign(manifest, cert, key, now)
	if err != nil {
		t.Fatal(err)
	}
	attackerKey, err := sig.NewKey()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Sign(manifest, cert, attackerKey, now); err == nil {
		t.Fatal("attacker signed as another certificate identity")
	}
	trust, err := ca.LoadTrust(now)
	if err != nil {
		t.Fatal(err)
	}
	_, who, err := Verify(raw, trust, now)
	if err != nil {
		t.Fatal(err)
	}
	if who.Subject.CommonName != "alice" {
		t.Fatalf("claimed signer = %q", who.Subject.CommonName)
	}
	// A second authorized developer has a distinct key and namespace policy.
	bobKey, err := sig.NewKey()
	if err != nil {
		t.Fatal(err)
	}
	bobID := pki.Identity{CommonName: "bob", Email: "bob@example.test", Namespaces: []string{"staging"}, Kinds: []string{"ConfigMap"}}
	bobCSR, err := pki.CreateCSR(bobID, bobKey)
	if err != nil {
		t.Fatal(err)
	}
	_, bobCert, err := ca.SignCSR(bobCSR, pki.Identity{CommonName: bobID.CommonName, Email: bobID.Email, Namespaces: bobID.Namespaces, Kinds: bobID.Kinds, NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour)}, pass, now)
	if err != nil {
		t.Fatal(err)
	}
	bobBundle, err := Sign([]byte("apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: bob-config\n  namespace: staging\n"), bobCert, bobKey, now)
	if err != nil {
		t.Fatal(err)
	}
	if _, identity, err := Verify(bobBundle, trust, now); err != nil || identity.Subject.CommonName != "bob" {
		t.Fatalf("second legitimate user verification failed: signer=%v err=%v", identity, err)
	}
	if _, err := Sign(manifest, cert, bobKey, now); err == nil {
		t.Fatal("bob's key impersonated alice")
	}
	// A cluster recipient decrypts only after successful signer verification.
	clusterKey, err := sig.NewKey()
	if err != nil {
		t.Fatal(err)
	}
	clusterDER, clusterCert, err := ca.IssueCluster("cluster", clusterKey, pass, now)
	if err != nil {
		t.Fatal(err)
	}
	_ = clusterDER
	secret := []byte("apiVersion: v1\nkind: Secret\nmetadata:\n  name: credentials\n  namespace: demo\ndata:\n  password: c2VjcmV0\n")
	sealed, err := SignEncryptedSecret(secret, clusterCert, cert, key, "transaction-01", now)
	if err != nil {
		t.Fatal(err)
	}
	sealedBundle, verifiedSigner, err := Verify(sealed, trust, now)
	if err != nil {
		t.Fatal(err)
	}
	plain, err := DecryptSecret(sealedBundle.Manifest, verifiedSigner, clusterCert, clusterKey, "transaction-01")
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(plain, []byte("c2VjcmV0")) {
		t.Fatal("decrypted Secret does not contain original base64 value")
	}
	if bytes.Contains(sealed, []byte("c2VjcmV0")) {
		t.Fatal("bundle exposed plaintext secret")
	}
	var b Bundle
	if err := json.Unmarshal(raw, &b); err != nil {
		t.Fatal(err)
	}
	b.Manifest = json.RawMessage([]byte(`{"apiVersion":"v1","kind":"ConfigMap","metadata":{"name":"sample","namespace":"demo"},"data":{"key":"evil"}}`))
	tampered, _ := json.Marshal(b)
	if _, _, err := Verify(tampered, trust, now); err == nil {
		t.Fatal("modified manifest accepted")
	}
	b = Bundle{}
	if err := json.Unmarshal(raw, &b); err != nil {
		t.Fatal(err)
	}
	b.Signature = "AAAA"
	tampered, _ = json.Marshal(b)
	if _, _, err := Verify(tampered, trust, now); err == nil {
		t.Fatal("modified signature accepted")
	}
	otherManifest := []byte("apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: sample\n  namespace: production\ndata:\n  key: value\n")
	unauthorized, err := Sign(otherManifest, cert, key, now)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := Verify(unauthorized, trust, now); err == nil {
		t.Fatal("signer policy bypass accepted")
	}
	if err := ca.Revoke(cert, 1, pass, pass, now); err != nil {
		t.Fatal(err)
	}
	trust, err = ca.LoadTrust(now)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := Verify(raw, trust, now); err == nil {
		t.Fatal("revoked signer accepted")
	}
}

func TestUntrustedAuthorityRejected(t *testing.T) {
	now := time.Now().UTC()
	pass := []byte("assessment-passphrase")
	root := t.TempDir()
	trusted := pki.Files{Dir: filepath.Join(root, "trusted")}
	untrusted := pki.Files{Dir: filepath.Join(root, "untrusted")}
	if err := trusted.Init(pass, pass, keystore.Fast(), now); err != nil {
		t.Fatal(err)
	}
	if err := untrusted.Init(pass, pass, keystore.Fast(), now); err != nil {
		t.Fatal(err)
	}
	key, err := sig.NewKey()
	if err != nil {
		t.Fatal(err)
	}
	csr, err := pki.CreateCSR(pki.Identity{CommonName: "mallory", Email: "mallory@example.test", Namespaces: []string{"demo"}, Kinds: []string{"ConfigMap"}}, key)
	if err != nil {
		t.Fatal(err)
	}
	_, cert, err := untrusted.SignCSR(csr, pki.Identity{CommonName: "mallory", Email: "mallory@example.test", Namespaces: []string{"demo"}, Kinds: []string{"ConfigMap"}, NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour)}, pass, now)
	if err != nil {
		t.Fatal(err)
	}
	artifact, err := Sign([]byte("apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: demo\n  namespace: demo\n"), cert, key, now)
	if err != nil {
		t.Fatal(err)
	}
	trust, err := trusted.LoadTrust(now)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err = Verify(artifact, trust, now); err == nil {
		t.Fatal("certificate from untrusted CA accepted")
	}
}

func TestExpiredCertificateRejected(t *testing.T) {
	now := time.Now().UTC()
	pass := []byte("assessment-passphrase")
	ca := pki.Files{Dir: filepath.Join(t.TempDir(), "ca")}
	if err := ca.Init(pass, pass, keystore.Fast(), now); err != nil {
		t.Fatal(err)
	}
	key, err := sig.NewKey()
	if err != nil {
		t.Fatal(err)
	}
	id := pki.Identity{CommonName: "expired", Email: "expired@example.test", Namespaces: []string{"demo"}, Kinds: []string{"ConfigMap"}}
	csr, err := pki.CreateCSR(id, key)
	if err != nil {
		t.Fatal(err)
	}
	id.NotBefore = now.Add(-3 * time.Hour)
	id.NotAfter = now.Add(-time.Hour)
	_, cert, err := ca.SignCSR(csr, id, pass, now)
	if err != nil {
		t.Fatal(err)
	}
	artifact, err := Sign([]byte("apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: demo\n  namespace: demo\n"), cert, key, now)
	if err != nil {
		t.Fatal(err)
	}
	trust, err := ca.LoadTrust(now)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err = Verify(artifact, trust, now); err == nil {
		t.Fatal("expired signer certificate accepted")
	}
}
