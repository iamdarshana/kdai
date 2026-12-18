package pki_test

import (
	"crypto/ecdsa"
	"crypto/x509"
	"path/filepath"
	"testing"
	"time"

	"github.com/iamdarshana/kdai/internal/bundle"
	"github.com/iamdarshana/kdai/internal/keystore"
	"github.com/iamdarshana/kdai/internal/pki"
	"github.com/iamdarshana/kdai/internal/sig"
)

func TestDeveloperKeyRotationKeepsPolicyAndRevokesOldKey(t *testing.T) {
	now := time.Now().UTC()
	rootPass, issuingPass := []byte("root-rotation-passphrase"), []byte("issuing-rotation-passphrase")
	ca := pki.Files{Dir: filepath.Join(t.TempDir(), "ca")}
	if err := ca.Init(rootPass, issuingPass, keystore.Fast(), now); err != nil {
		t.Fatal(err)
	}
	identity := pki.Identity{CommonName: "alice", Email: "alice@example.test", Namespaces: []string{"demo", "staging"}, Kinds: []string{"ConfigMap", "Deployment"}}
	oldKey, err := sig.NewKey()
	if err != nil {
		t.Fatal(err)
	}
	oldCSR, err := pki.CreateCSR(identity, oldKey)
	if err != nil {
		t.Fatal(err)
	}
	oldDER, oldCert, err := ca.SignCSR(oldCSR, pki.Identity{CommonName: identity.CommonName, Email: identity.Email, Namespaces: identity.Namespaces, Kinds: identity.Kinds}, issuingPass, now)
	if err != nil {
		t.Fatal(err)
	}
	oldCert, err = x509.ParseCertificate(oldDER)
	if err != nil {
		t.Fatal(err)
	}
	oldBundle, err := bundle.Sign([]byte("apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: sample\n  namespace: demo\n"), oldCert, oldKey, now)
	if err != nil {
		t.Fatal(err)
	}

	newKey, err := sig.NewKey()
	if err != nil {
		t.Fatal(err)
	}
	newCSR, err := pki.CreateCSR(identity, newKey)
	if err != nil {
		t.Fatal(err)
	}
	newDER, newCert, err := ca.PrepareDeveloperRotation(oldCert, newCSR, issuingPass, now)
	if err != nil {
		t.Fatal(err)
	}
	parsedNew, err := x509.ParseCertificate(newDER)
	if err != nil {
		t.Fatal(err)
	}
	if !parsedNew.Equal(newCert) {
		t.Fatal("returned replacement certificate differs from issued DER")
	}
	oldPub := oldCert.PublicKey.(*ecdsa.PublicKey)
	newPub := newCert.PublicKey.(*ecdsa.PublicKey)
	if oldPub.Equal(newPub) {
		t.Fatal("rotation reused the old public key")
	}
	oldPolicy, err := pki.ParsePolicy(oldCert)
	if err != nil {
		t.Fatal(err)
	}
	newPolicy, err := pki.ParsePolicy(newCert)
	if err != nil {
		t.Fatal(err)
	}
	if len(oldPolicy.Namespaces) != len(newPolicy.Namespaces) || len(oldPolicy.Kinds) != len(newPolicy.Kinds) {
		t.Fatalf("rotation changed policy: old=%+v new=%+v", oldPolicy, newPolicy)
	}
	for i := range oldPolicy.Namespaces {
		if oldPolicy.Namespaces[i] != newPolicy.Namespaces[i] {
			t.Fatalf("rotation changed namespace policy: old=%+v new=%+v", oldPolicy, newPolicy)
		}
	}
	for i := range oldPolicy.Kinds {
		if oldPolicy.Kinds[i] != newPolicy.Kinds[i] {
			t.Fatalf("rotation changed kind policy: old=%+v new=%+v", oldPolicy, newPolicy)
		}
	}
	newBundle, err := bundle.Sign([]byte("apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: sample\n  namespace: demo\n"), newCert, newKey, now)
	if err != nil {
		t.Fatal(err)
	}
	trust, err := ca.LoadTrust(now)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err = bundle.Verify(oldBundle, trust, now); err != nil {
		t.Fatalf("old certificate should remain usable until the replacement is persisted: %v", err)
	}
	if _, _, err = bundle.Verify(newBundle, trust, now); err != nil {
		t.Fatalf("replacement certificate should be valid before cutover: %v", err)
	}

	if err := ca.Revoke(oldCert, 4, rootPass, issuingPass, now.Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	trust, err = ca.LoadTrust(now.Add(2 * time.Second))
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err = bundle.Verify(oldBundle, trust, now.Add(2*time.Second)); err == nil {
		t.Fatal("old credential remained valid after the rotation revocation step")
	}
	if _, _, err = bundle.Verify(newBundle, trust, now.Add(2*time.Second)); err != nil {
		t.Fatalf("replacement credential failed after old-key revocation: %v", err)
	}
}

func TestDeveloperRotationRejectsSameKeyAndChangedIdentity(t *testing.T) {
	now := time.Now().UTC()
	pass := []byte("rotation-test-passphrase")
	ca := pki.Files{Dir: filepath.Join(t.TempDir(), "ca")}
	if err := ca.Init(pass, pass, keystore.Fast(), now); err != nil {
		t.Fatal(err)
	}
	identity := pki.Identity{CommonName: "alice", Email: "alice@example.test", Namespaces: []string{"demo"}, Kinds: []string{"ConfigMap"}}
	oldKey, err := sig.NewKey()
	if err != nil {
		t.Fatal(err)
	}
	oldCSR, err := pki.CreateCSR(identity, oldKey)
	if err != nil {
		t.Fatal(err)
	}
	oldDER, _, err := ca.SignCSR(oldCSR, identity, pass, now)
	if err != nil {
		t.Fatal(err)
	}
	oldCert, err := x509.ParseCertificate(oldDER)
	if err != nil {
		t.Fatal(err)
	}
	sameKeyCSR, err := pki.CreateCSR(identity, oldKey)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err = ca.PrepareDeveloperRotation(oldCert, sameKeyCSR, pass, now); err == nil {
		t.Fatal("rotation accepted the old private key instead of replacing it")
	}
	otherIdentity := identity
	otherIdentity.Email = "mallory@example.test"
	otherKey, err := sig.NewKey()
	if err != nil {
		t.Fatal(err)
	}
	otherCSR, err := pki.CreateCSR(otherIdentity, otherKey)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err = ca.PrepareDeveloperRotation(oldCert, otherCSR, pass, now); err == nil {
		t.Fatal("rotation changed the identity bound to the old certificate")
	}
}
