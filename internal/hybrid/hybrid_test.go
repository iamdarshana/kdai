package hybrid

import (
	"encoding/base64"
	"testing"

	"github.com/iamdarshana/kdai/internal/sig"
)

func TestHybridEncryptionBindsRecipientAndContext(t *testing.T) {
	recipient, err := sig.NewKey()
	if err != nil {
		t.Fatal(err)
	}
	otherRecipient, err := sig.NewKey()
	if err != nil {
		t.Fatal(err)
	}
	plaintext := []byte("secret-value")
	aad := SecretAAD("demo", "credentials", "password", "alice-fingerprint", "nonce-1")
	blob, err := Encrypt(&recipient.PublicKey, "recipient-fingerprint", plaintext, aad)
	if err != nil {
		t.Fatal(err)
	}
	opened, err := Decrypt(recipient, "recipient-fingerprint", blob, aad)
	if err != nil || string(opened) != string(plaintext) {
		t.Fatalf("authorized recipient could not decrypt: plaintext=%q err=%v", opened, err)
	}
	if _, err = Decrypt(otherRecipient, "recipient-fingerprint", blob, aad); err == nil {
		t.Fatal("a different cluster private key decrypted the bundle")
	}
	if _, err = Decrypt(recipient, "different-fingerprint", blob, aad); err == nil {
		t.Fatal("a bundle addressed to another recipient certificate was accepted")
	}
	changedContext := SecretAAD("production", "credentials", "password", "alice-fingerprint", "nonce-1")
	if _, err = Decrypt(recipient, "recipient-fingerprint", blob, changedContext); err == nil {
		t.Fatal("ciphertext moved to a different namespace without detection")
	}

	mutated := blob
	mutated.CT = flipFirstBase64Byte(t, blob.CT)
	if _, err = Decrypt(recipient, "recipient-fingerprint", mutated, aad); err == nil {
		t.Fatal("modified ciphertext passed AES-GCM authentication")
	}
	mutated = blob
	mutated.Enc = "AES-128-GCM"
	if _, err = Decrypt(recipient, "recipient-fingerprint", mutated, aad); err == nil {
		t.Fatal("unsupported encryption parameters were accepted")
	}
}

func flipFirstBase64Byte(t *testing.T, encoded string) string {
	t.Helper()
	decoded, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil || len(decoded) == 0 {
		t.Fatalf("invalid test ciphertext: %v", err)
	}
	decoded[0] ^= 0x80
	return base64.StdEncoding.EncodeToString(decoded)
}
