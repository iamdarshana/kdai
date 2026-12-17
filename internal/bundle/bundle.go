// Package bundle defines the signed artifact exchanged by KDAI users.
package bundle

import (
	"crypto/ecdsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"slices"
	"time"

	"github.com/iamdarshana/kdai/internal/canon"
	"github.com/iamdarshana/kdai/internal/pki"
	"github.com/iamdarshana/kdai/internal/sig"
)

const Version = 1

// Bundle contains the canonical manifest, signer certificate and signature.
// The signature covers the canonical manifest bytes and bundle metadata.
type Bundle struct {
	Version     int             `json:"version"`
	Manifest    json.RawMessage `json:"manifest"`
	Certificate string          `json:"certificate"` // base64 DER
	Signature   string          `json:"signature"`   // base64 ASN.1 ECDSA
	Algorithm   string          `json:"algorithm"`
	Created     time.Time       `json:"created"`
}

type payload struct {
	Version  int             `json:"version"`
	Manifest json.RawMessage `json:"manifest"`
	Signer   string          `json:"signer"`
	Created  time.Time       `json:"created"`
}

// Sign canonicalizes one Kubernetes YAML document and signs it with the
// identity key. The certificate is embedded to make the claimed signer clear.
func Sign(yaml []byte, cert *x509.Certificate, key *ecdsa.PrivateKey, now time.Time) ([]byte, error) {
	if cert == nil || key == nil {
		return nil, errors.New("missing signer certificate or key")
	}
	pub, ok := cert.PublicKey.(*ecdsa.PublicKey)
	if !ok || pub.X.Cmp(key.PublicKey.X) != 0 || pub.Y.Cmp(key.PublicKey.Y) != 0 {
		return nil, errors.New("signing key does not match certificate")
	}
	manifest, err := canon.YAMLToCanonical(yaml)
	if err != nil {
		return nil, err
	}
	b := Bundle{Version: Version, Manifest: manifest, Certificate: base64.StdEncoding.EncodeToString(cert.Raw), Algorithm: sig.Algorithm, Created: now.UTC()}
	data, err := signedBytes(b, pki.Fingerprint(cert))
	if err != nil {
		return nil, err
	}
	s, err := sig.Sign(data, key)
	if err != nil {
		return nil, err
	}
	b.Signature = base64.StdEncoding.EncodeToString(s)
	return json.MarshalIndent(b, "", "  ")
}

// Verify checks cryptographic identity, validity, revocation and the
// certificate's namespace/kind authorization before accepting the artifact.
func Verify(raw []byte, trust *pki.Trust, now time.Time) (*Bundle, *x509.Certificate, error) {
	var b Bundle
	if err := json.Unmarshal(raw, &b); err != nil {
		return nil, nil, fmt.Errorf("bundle JSON: %w", err)
	}
	if b.Version != Version || b.Algorithm != sig.Algorithm {
		return nil, nil, errors.New("unsupported bundle version or algorithm")
	}
	canonical, err := canon.JSONCanonical(b.Manifest)
	if err != nil {
		return nil, nil, err
	}
	// Verify over the canonical representation, so JSON whitespace and object
	// ordering cannot create parser-dependent signature behavior.
	b.Manifest = canonical
	der, err := base64.StdEncoding.DecodeString(b.Certificate)
	if err != nil {
		return nil, nil, errors.New("invalid signer certificate encoding")
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, nil, err
	}
	if trust == nil {
		return nil, nil, errors.New("missing trust configuration")
	}
	if trust.RootPool == nil || trust.Root == nil || trust.Issuing == nil || trust.RootCRL == nil || trust.IssuingCRL == nil {
		return nil, nil, errors.New("incomplete PKI trust configuration")
	}
	if revoked(trust.RootCRL, trust.Issuing.SerialNumber) {
		return nil, nil, errors.New("issuing CA is revoked")
	}
	if _, err = cert.Verify(x509.VerifyOptions{Roots: trust.RootPool, Intermediates: intermediates(trust), CurrentTime: now, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageAny}}); err != nil {
		return nil, nil, fmt.Errorf("certificate chain/validity: %w", err)
	}
	purpose, err := pki.Purpose(cert)
	if err != nil || purpose != pki.PurposeDeveloper {
		return nil, nil, errors.New("certificate is not authorized for developer signing")
	}
	if revoked(trust.IssuingCRL, cert.SerialNumber) {
		return nil, nil, errors.New("signer certificate is revoked")
	}
	var obj map[string]any
	if err = json.Unmarshal(b.Manifest, &obj); err != nil {
		return nil, nil, err
	}
	meta, _ := obj["metadata"].(map[string]any)
	ns, _ := meta["namespace"].(string)
	kind, _ := obj["kind"].(string)
	policy, err := pki.ParsePolicy(cert)
	if err != nil {
		return nil, nil, err
	}
	if !slices.Contains(policy.Namespaces, ns) || !slices.Contains(policy.Kinds, kind) {
		return nil, nil, fmt.Errorf("signer %q is not authorized for %s in namespace %s", cert.Subject.CommonName, kind, ns)
	}
	sigBytes, err := base64.StdEncoding.DecodeString(b.Signature)
	if err != nil {
		return nil, nil, errors.New("invalid signature encoding")
	}
	data, err := signedBytes(b, pki.Fingerprint(cert))
	if err != nil {
		return nil, nil, err
	}
	if err = sig.Verify(data, sigBytes, cert.PublicKey.(*ecdsa.PublicKey)); err != nil {
		return nil, nil, err
	}
	return &b, cert, nil
}

func signedBytes(b Bundle, signer string) ([]byte, error) {
	return canon.Marshal(payload{b.Version, b.Manifest, signer, b.Created.UTC()})
}
func intermediates(t *pki.Trust) *x509.CertPool {
	p := x509.NewCertPool()
	p.AddCert(t.Issuing)
	return p
}
func revoked(crl *x509.RevocationList, serial *big.Int) bool {
	if crl == nil {
		return true
	}
	for _, e := range crl.RevokedCertificateEntries {
		if e.SerialNumber.Cmp(serial) == 0 {
			return true
		}
	}
	return false
}
