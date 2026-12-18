package keystore

import (
	"bytes"
	"strings"
	"testing"

	"github.com/iamdarshana/kdai/internal/sig"
)

func TestSealedKeyRoundTripAndRejectsWrongPassphrase(t *testing.T) {
	key, err := sig.NewKey()
	if err != nil {
		t.Fatal(err)
	}
	pass := []byte("correct-test-passphrase")
	sealed, err := Encrypt(key, pass, Fast())
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(sealed, []byte("PRIVATE KEY")) || bytes.Contains(sealed, key.D.Bytes()) {
		t.Fatal("sealed key contains a plaintext private-key encoding")
	}
	opened, err := Decrypt(sealed, pass)
	if err != nil {
		t.Fatalf("sealed key should open with the correct passphrase: %v", err)
	}
	if opened.D.Cmp(key.D) != 0 {
		t.Fatal("sealed-key round trip changed the private key")
	}
	if _, err = Decrypt(sealed, []byte("wrong-test-passphrase")); err == nil {
		t.Fatal("wrong passphrase opened the sealed key")
	}
}

func TestSealedKeyRejectsCiphertextAndCostHeaderTampering(t *testing.T) {
	key, err := sig.NewKey()
	if err != nil {
		t.Fatal(err)
	}
	sealed, err := Encrypt(key, []byte("tamper-test-passphrase"), Fast())
	if err != nil {
		t.Fatal(err)
	}
	mutatedCiphertext := append([]byte(nil), sealed...)
	mutatedCiphertext[len(mutatedCiphertext)-1] ^= 0x01
	if _, err = Decrypt(mutatedCiphertext, []byte("tamper-test-passphrase")); err == nil {
		t.Fatal("modified ciphertext passed AES-GCM authentication")
	}
	mutatedCost := append([]byte(nil), sealed...)
	mutatedCost[26] = 0xff
	if _, err = Decrypt(mutatedCost, []byte("tamper-test-passphrase")); err == nil || !strings.Contains(err.Error(), "outside the allowed range") {
		t.Fatalf("corrupted Argon2 cost was not rejected before key derivation: %v", err)
	}
}
