// Package sig signs and verifies the canonical deployment payload.
//
// The algorithm is ECDSA on NIST P-256 with SHA-256 (X.509 signature
// algorithm ECDSA-with-SHA-256). P-256 gives a 128-bit security level, which
// matches AES-256-GCM used for the key seal and for hybrid encryption, and it
// is the curve X.509 tooling handles most reliably. The hash is computed here
// and passed to SignASN1, which expects a digest rather than the raw message.
package sig

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"math/big"
)

const Algorithm = "ECDSA-P256-SHA256"

// NewKey generates a P-256 signing key from crypto/rand.
func NewKey() (*ecdsa.PrivateKey, error) {
	return ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
}

// Sign returns the ASN.1 DER ECDSA signature over SHA-256(payload).
func Sign(payload []byte, key *ecdsa.PrivateKey) ([]byte, error) {
	if err := checkKey(key); err != nil {
		return nil, err
	}
	sum := sha256.Sum256(payload)
	return ecdsa.SignASN1(rand.Reader, key, sum[:])
}

// Verify checks an ASN.1 DER signature. It returns a generic error so callers
// do not treat a malformed encoding differently from a wrong key.
func Verify(payload, signature []byte, pub *ecdsa.PublicKey) error {
	if pub == nil || pub.Curve == nil || pub.Curve.Params().Name != "P-256" {
		return errors.New("signature verification failed")
	}
	sum := sha256.Sum256(payload)
	if !ecdsa.VerifyASN1(pub, sum[:], signature) {
		return errors.New("signature verification failed")
	}
	return nil
}

func checkKey(key *ecdsa.PrivateKey) error {
	if key == nil || key.Curve == nil || key.Curve.Params().Name != "P-256" {
		return fmt.Errorf("signing key must be ECDSA P-256")
	}
	if key.D == nil || key.D.Sign() <= 0 || key.D.Cmp(key.Curve.Params().N) >= 0 {
		return errors.New("signing key scalar is out of range")
	}
	return nil
}

// Fingerprint is the SHA-256 of a public key in PKIX form, hex encoded.
func Fingerprint(pub *ecdsa.PublicKey) (string, error) {
	if pub == nil {
		return "", errors.New("missing public key")
	}
	// Use the uncompressed point so the fingerprint does not depend on a
	// PKIX encoding quirk. P-256 points are 65 bytes: 0x04 || X || Y.
	if pub.Curve == nil || pub.Curve.Params().Name != "P-256" || pub.X == nil || pub.Y == nil {
		return "", errors.New("fingerprint requires a P-256 key")
	}
	raw := make([]byte, 65)
	raw[0] = 0x04
	pub.X.FillBytes(raw[1:33])
	pub.Y.FillBytes(raw[33:])
	sum := sha256.Sum256(raw)
	return fmt.Sprintf("%x", sum), nil
}

// ScalarBytes returns the 32-byte big-endian private scalar. The caller wipes it.
func ScalarBytes(key *ecdsa.PrivateKey) ([]byte, error) {
	if err := checkKey(key); err != nil {
		return nil, err
	}
	out := make([]byte, 32)
	key.D.FillBytes(out)
	if new(big.Int).SetBytes(out).Cmp(key.D) != 0 {
		return nil, errors.New("scalar encoding failed")
	}
	return out, nil
}
