// Package hybrid encrypts deployment secrets for the cluster key.
//
// A pure asymmetric encryption of a large Secret is a poor fit: RSA-OAEP has a
// small plaintext limit, and ECDH does not encrypt bulk data at all. Each
// secret value therefore gets its own random AES-256 data key. That data key
// is not stored. It is derived for one recipient:
//
//  1. Generate an ephemeral P-256 key.
//  2. ECDH with the cluster public key (from its certificate).
//  3. HKDF-SHA-256 (RFC 5869) over the shared secret, a random salt, and a
//     fixed info string, producing a 32-byte AES key.
//  4. Encrypt the secret value with AES-256-GCM. The additional data binds the
//     ciphertext to the secret name, namespace, data key, signer, and payload
//     nonce, so it cannot be moved under another field and still decrypt.
//
// The ephemeral public key travels with the ciphertext. Only the holder of the
// cluster private key can recompute the shared secret. A fresh ephemeral key
// per value means two secrets never share a data key.
package hybrid

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"io"

	"golang.org/x/crypto/hkdf"
)

const (
	KEM = "ECDH-P256"
	KDF = "HKDF-SHA256"
	Enc = "AES-256-GCM"
	ver = 1
)

// Blob is the public ciphertext. Fields are JSON-encoded inside the signed payload.
type Blob struct {
	V         int    `json:"v"`
	KEM       string `json:"kem"`
	KDF       string `json:"kdf"`
	Enc       string `json:"enc"`
	Recipient string `json:"recipient"`
	EPK       string `json:"epk"`
	Salt      string `json:"salt"`
	Nonce     string `json:"nonce"`
	CT        string `json:"ct"`
}

// Encrypt seals plaintext for recipient. recipientFP is the SHA-256 hex of the
// recipient certificate and is stored so a controller refuses a blob addressed
// to a different key. aad is authenticated but not encrypted.
func Encrypt(recipient *ecdsa.PublicKey, recipientFP string, plaintext, aad []byte) (Blob, error) {
	if recipientFP == "" {
		return Blob{}, errors.New("missing recipient fingerprint")
	}
	pub, err := publicToECDH(recipient)
	if err != nil {
		return Blob{}, err
	}
	eph, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		return Blob{}, err
	}
	shared, err := eph.ECDH(pub)
	if err != nil {
		return Blob{}, err
	}
	defer zero(shared)

	salt := make([]byte, 16)
	nonce := make([]byte, 12)
	if _, err := rand.Read(salt); err != nil {
		return Blob{}, err
	}
	if _, err := rand.Read(nonce); err != nil {
		return Blob{}, err
	}
	key, err := derive(shared, salt)
	if err != nil {
		return Blob{}, err
	}
	defer zero(key)
	ct, err := seal(key, nonce, plaintext, aad)
	if err != nil {
		return Blob{}, err
	}
	return Blob{
		V:         ver,
		KEM:       KEM,
		KDF:       KDF,
		Enc:       Enc,
		Recipient: recipientFP,
		EPK:       base64.StdEncoding.EncodeToString(eph.PublicKey().Bytes()),
		Salt:      base64.StdEncoding.EncodeToString(salt),
		Nonce:     base64.StdEncoding.EncodeToString(nonce),
		CT:        base64.StdEncoding.EncodeToString(ct),
	}, nil
}

// Decrypt opens blob with the cluster private key.
func Decrypt(recipient *ecdsa.PrivateKey, recipientFP string, blob Blob, aad []byte) ([]byte, error) {
	if blob.V != ver || blob.KEM != KEM || blob.KDF != KDF || blob.Enc != Enc {
		return nil, errors.New("unsupported hybrid encryption parameters")
	}
	if blob.Recipient != recipientFP {
		return nil, errors.New("ciphertext is addressed to a different cluster certificate")
	}
	epk, err := base64.StdEncoding.DecodeString(blob.EPK)
	if err != nil {
		return nil, fmt.Errorf("ephemeral public key: %w", err)
	}
	salt, err := base64.StdEncoding.DecodeString(blob.Salt)
	if err != nil {
		return nil, fmt.Errorf("salt: %w", err)
	}
	nonce, err := base64.StdEncoding.DecodeString(blob.Nonce)
	if err != nil {
		return nil, fmt.Errorf("nonce: %w", err)
	}
	ct, err := base64.StdEncoding.DecodeString(blob.CT)
	if err != nil {
		return nil, fmt.Errorf("ciphertext: %w", err)
	}
	if len(salt) != 16 || len(nonce) != 12 {
		return nil, errors.New("hybrid blob has an invalid salt or nonce length")
	}
	ephPub, err := ecdh.P256().NewPublicKey(epk)
	if err != nil {
		return nil, errors.New("ephemeral public key is not a P-256 point")
	}
	priv, err := privateToECDH(recipient)
	if err != nil {
		return nil, err
	}
	shared, err := priv.ECDH(ephPub)
	if err != nil {
		return nil, errors.New("ecdh failed")
	}
	defer zero(shared)
	key, err := derive(shared, salt)
	if err != nil {
		return nil, err
	}
	defer zero(key)
	plain, err := open(key, nonce, ct, aad)
	if err != nil {
		return nil, errors.New("hybrid decryption failed")
	}
	return plain, nil
}

// CertFingerprint is SHA-256 over the certificate's DER encoding.
func CertFingerprint(der []byte) string {
	sum := sha256.Sum256(der)
	return fmt.Sprintf("%x", sum[:])
}

// SecretAAD binds a ciphertext to the deployment context.
func SecretAAD(namespace, name, dataKey, signer, payloadNonce string) []byte {
	return []byte("kdai-secret-v1\x00" + namespace + "\x00" + name + "\x00" + dataKey + "\x00" + signer + "\x00" + payloadNonce)
}

func derive(shared, salt []byte) ([]byte, error) {
	r := hkdf.New(sha256.New, shared, salt, []byte("kdai-hybrid-v1"))
	key := make([]byte, 32)
	if _, err := io.ReadFull(r, key); err != nil {
		return nil, err
	}
	return key, nil
}

func seal(key, nonce, plaintext, aad []byte) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	return gcm.Seal(nil, nonce, plaintext, aad), nil
}

func open(key, nonce, ciphertext, aad []byte) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	return gcm.Open(nil, nonce, ciphertext, aad)
}

func publicToECDH(pub *ecdsa.PublicKey) (*ecdh.PublicKey, error) {
	if pub == nil || pub.Curve == nil || pub.Curve.Params().Name != "P-256" || pub.X == nil || pub.Y == nil {
		return nil, errors.New("cluster key must be ECDSA P-256")
	}
	raw := make([]byte, 65)
	raw[0] = 0x04
	pub.X.FillBytes(raw[1:33])
	pub.Y.FillBytes(raw[33:])
	return ecdh.P256().NewPublicKey(raw)
}

func privateToECDH(key *ecdsa.PrivateKey) (*ecdh.PrivateKey, error) {
	pub, err := publicToECDH(&key.PublicKey)
	if err != nil {
		return nil, err
	}
	if key.D == nil {
		return nil, errors.New("missing cluster private key")
	}
	scalar := make([]byte, 32)
	key.D.FillBytes(scalar)
	defer zero(scalar)
	priv, err := ecdh.P256().NewPrivateKey(scalar)
	if err != nil {
		return nil, err
	}
	// Confirm the scalar matches the expected public key.
	if !priv.PublicKey().Equal(pub) {
		return nil, errors.New("cluster private key does not match the certificate")
	}
	return priv, nil
}

func zero(b []byte) {
	for i := range b {
		b[i] = 0
	}
}
