// Package keystore seals ECDSA private keys so they are never written as
// plaintext PEM or PKCS#8. The on-disk format is an authenticated envelope:
//
//	magic || version || kdf id || salt || argon2 parameters || nonce || AES-256-GCM(ciphertext)
//
// The key-encryption key is derived with Argon2id (RFC 9106). AES-256-GCM
// (NIST SP 800-38D) both hides the PKCS#8 encoding and detects tampering.
// The header is additional authenticated data, so a change to the KDF
// parameters fails authentication instead of silently deriving a new key.
// Parameters are range-checked before Argon2 runs, so a corrupted header
// cannot request an unbounded memory allocation.
package keystore

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"fmt"
	"os"

	"golang.org/x/crypto/argon2"
)

const (
	magic      = "KDAIKEY1"
	version    = 1
	kdfArgon2  = 1
	saltLen    = 16
	nonceLen   = 12
	headerLen  = 8 + 1 + 1 + saltLen + 4 + 4 + 1 + nonceLen
	minPassLen = 12
)

// Profile is the Argon2id cost stored beside the ciphertext.
// Memory is in kibibytes, matching golang.org/x/crypto/argon2.
type Profile struct {
	Time    uint32
	Memory  uint32
	Threads uint8
}

// Interactive is the default for operator machines: about 64 MiB and two
// iterations, in line with the OWASP Argon2id recommendation.
func Interactive() Profile { return Profile{Time: 2, Memory: 64 * 1024, Threads: 1} }

// Fast is a still-real Argon2id cost for tests and the classroom demo.
// It is not a substitute for Interactive on a machine that holds a root key.
func Fast() Profile { return Profile{Time: 1, Memory: 8 * 1024, Threads: 1} }

// Validate rejects costs that are too weak or large enough to be a
// denial-of-service against the process that opens the key.
func (p Profile) Validate() error {
	if p.Time < 1 || p.Time > 5 {
		return fmt.Errorf("argon2 time %d is outside the allowed range 1..5", p.Time)
	}
	if p.Memory < 8*1024 || p.Memory > 256*1024 {
		return fmt.Errorf("argon2 memory %d KiB is outside the allowed range", p.Memory)
	}
	if p.Threads < 1 || p.Threads > 4 {
		return fmt.Errorf("argon2 threads %d is outside the allowed range 1..4", p.Threads)
	}
	return nil
}

// Save seals key at path with mode 0600.
func Save(path string, key *ecdsa.PrivateKey, passphrase []byte, profile Profile) error {
	blob, err := Encrypt(key, passphrase, profile)
	if err != nil {
		return err
	}
	if err := os.WriteFile(path, blob, 0o600); err != nil {
		return fmt.Errorf("write sealed key: %w", err)
	}
	return nil
}

// Load opens a sealed key file.
func Load(path string, passphrase []byte) (*ecdsa.PrivateKey, error) {
	blob, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read sealed key: %w", err)
	}
	return Decrypt(blob, passphrase)
}

// Encrypt returns the sealed encoding of key.
func Encrypt(key *ecdsa.PrivateKey, passphrase []byte, profile Profile) ([]byte, error) {
	if key == nil || key.Curve == nil || key.Curve.Params().Name != "P-256" {
		return nil, errors.New("only ECDSA P-256 keys can be sealed")
	}
	if len(passphrase) < minPassLen {
		return nil, fmt.Errorf("passphrase must be at least %d characters", minPassLen)
	}
	if err := profile.Validate(); err != nil {
		return nil, err
	}
	pkcs8, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, fmt.Errorf("encode private key: %w", err)
	}
	defer Zero(pkcs8)

	salt := make([]byte, saltLen)
	nonce := make([]byte, nonceLen)
	if _, err := rand.Read(salt); err != nil {
		return nil, err
	}
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	header := encodeHeader(profile, salt, nonce)
	kek := argon2.IDKey(passphrase, salt, profile.Time, profile.Memory, profile.Threads, 32)
	defer Zero(kek)

	block, err := aes.NewCipher(kek)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	sealed := gcm.Seal(nil, nonce, pkcs8, header)
	out := make([]byte, 0, len(header)+len(sealed))
	out = append(out, header...)
	out = append(out, sealed...)
	return out, nil
}

// Decrypt recovers a P-256 private key. A wrong passphrase or a modified
// file produces an authentication error and no key material.
func Decrypt(blob, passphrase []byte) (*ecdsa.PrivateKey, error) {
	if len(passphrase) < minPassLen {
		return nil, fmt.Errorf("passphrase must be at least %d characters", minPassLen)
	}
	if len(blob) < headerLen+gcmTagLen() {
		return nil, errors.New("sealed key is truncated")
	}
	header := blob[:headerLen]
	profile, salt, nonce, err := decodeHeader(header)
	if err != nil {
		return nil, err
	}
	if err := profile.Validate(); err != nil {
		return nil, fmt.Errorf("sealed key parameters rejected: %w", err)
	}
	kek := argon2.IDKey(passphrase, salt, profile.Time, profile.Memory, profile.Threads, 32)
	defer Zero(kek)
	block, err := aes.NewCipher(kek)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	plain, err := gcm.Open(nil, nonce, blob[headerLen:], header)
	if err != nil {
		return nil, errors.New("sealed key authentication failed (wrong passphrase or tampered file)")
	}
	defer Zero(plain)
	parsed, err := x509.ParsePKCS8PrivateKey(plain)
	if err != nil {
		return nil, fmt.Errorf("parse private key: %w", err)
	}
	ec, ok := parsed.(*ecdsa.PrivateKey)
	if !ok || ec.Curve == nil || ec.Curve.Params().Name != "P-256" {
		return nil, errors.New("sealed key is not an ECDSA P-256 key")
	}
	return ec, nil
}

func gcmTagLen() int { return 16 }

func encodeHeader(p Profile, salt, nonce []byte) []byte {
	h := make([]byte, headerLen)
	copy(h[0:8], magic)
	h[8] = version
	h[9] = kdfArgon2
	copy(h[10:26], salt)
	binary.BigEndian.PutUint32(h[26:30], p.Memory)
	binary.BigEndian.PutUint32(h[30:34], p.Time)
	h[34] = p.Threads
	copy(h[35:47], nonce)
	return h
}

func decodeHeader(h []byte) (Profile, []byte, []byte, error) {
	if string(h[0:8]) != magic {
		return Profile{}, nil, nil, errors.New("unrecognised key file (expected a KDAI sealed key, not a PEM private key)")
	}
	if h[8] != version {
		return Profile{}, nil, nil, fmt.Errorf("unsupported key file version %d", h[8])
	}
	if h[9] != kdfArgon2 {
		return Profile{}, nil, nil, fmt.Errorf("unsupported kdf id %d", h[9])
	}
	salt := append([]byte(nil), h[10:26]...)
	nonce := append([]byte(nil), h[35:47]...)
	p := Profile{
		Memory:  binary.BigEndian.Uint32(h[26:30]),
		Time:    binary.BigEndian.Uint32(h[30:34]),
		Threads: h[34],
	}
	return p, salt, nonce, nil
}

// Zero overwrites b. It cannot promise the Go runtime has no other copies.
func Zero(b []byte) {
	for i := range b {
		b[i] = 0
	}
}
