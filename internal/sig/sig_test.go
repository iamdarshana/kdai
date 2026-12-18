package sig

import (
	"testing"
)

func TestECDSASignatureAuthenticatesExactPayload(t *testing.T) {
	key, err := NewKey()
	if err != nil {
		t.Fatal(err)
	}
	message := []byte("authorized deployment payload")
	signature, err := Sign(message, key)
	if err != nil {
		t.Fatal(err)
	}
	if err := Verify(message, signature, &key.PublicKey); err != nil {
		t.Fatalf("valid signer signature was rejected: %v", err)
	}
	if err := Verify([]byte("modified deployment payload"), signature, &key.PublicKey); err == nil {
		t.Fatal("signature verified after the signed payload changed")
	}
	attacker, err := NewKey()
	if err != nil {
		t.Fatal(err)
	}
	if err := Verify(message, signature, &attacker.PublicKey); err == nil {
		t.Fatal("signature verified under a different identity key")
	}
}

func TestSignatureRejectsMissingKeysAndMalformedSignatures(t *testing.T) {
	if _, err := Sign([]byte("payload"), nil); err == nil {
		t.Fatal("signing accepted a missing private key")
	}
	if err := Verify([]byte("payload"), []byte("not a DER ECDSA signature"), nil); err == nil {
		t.Fatal("verification accepted a missing public key")
	}
	key, err := NewKey()
	if err != nil {
		t.Fatal(err)
	}
	if err := Verify([]byte("payload"), []byte("not a DER ECDSA signature"), &key.PublicKey); err == nil {
		t.Fatal("verification accepted a malformed signature encoding")
	}
	fingerprint, err := Fingerprint(&key.PublicKey)
	if err != nil || fingerprint == "" {
		t.Fatalf("P-256 key fingerprint failed: fingerprint=%q err=%v", fingerprint, err)
	}
	if _, err = ScalarBytes(key); err != nil {
		t.Fatalf("private scalar encoding failed: %v", err)
	}
}
