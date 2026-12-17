package bundle

import (
	"crypto/ecdsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/iamdarshana/kdai/internal/canon"
	"github.com/iamdarshana/kdai/internal/hybrid"
	"github.com/iamdarshana/kdai/internal/pki"
)

// EncryptSecret converts a Kubernetes Secret manifest's data values to
// recipient-bound hybrid ciphertext. It returns canonical JSON accepted by
// Sign; its signature therefore covers every ciphertext and context field.
func EncryptSecret(yaml []byte, recipient *x509.Certificate, signer *x509.Certificate, nonce string) ([]byte, error) {
	if recipient == nil || signer == nil || nonce == "" {
		return nil, errors.New("recipient, signer and payload nonce are required")
	}
	manifest, err := canon.YAMLToCanonical(yaml)
	if err != nil {
		return nil, err
	}
	var obj map[string]any
	if err = json.Unmarshal(manifest, &obj); err != nil {
		return nil, err
	}
	if obj["kind"] != "Secret" {
		return nil, errors.New("encrypted secret input must have kind Secret")
	}
	meta, _ := obj["metadata"].(map[string]any)
	namespace, _ := meta["namespace"].(string)
	name, _ := meta["name"].(string)
	if namespace == "" || name == "" {
		return nil, errors.New("secret must name namespace and metadata.name")
	}
	annotations, _ := meta["annotations"].(map[string]any)
	if annotations == nil {
		annotations = map[string]any{}
		meta["annotations"] = annotations
	}
	if existing, _ := annotations["kdai.io/payload-nonce"].(string); existing != "" {
		return nil, errors.New("manifest already contains KDAI payload nonce")
	}
	annotations["kdai.io/payload-nonce"] = nonce
	data, ok := obj["data"].(map[string]any)
	if !ok || len(data) == 0 {
		return nil, errors.New("Secret data must contain values")
	}
	pub, ok := recipient.PublicKey.(*ecdsa.PublicKey)
	if !ok {
		return nil, errors.New("cluster recipient key must be ECDSA")
	}
	fp := pki.Fingerprint(recipient)
	signerFP := pki.Fingerprint(signer)
	for k, v := range data {
		encoded, ok := v.(string)
		if !ok {
			return nil, fmt.Errorf("Secret data %q must be base64 text", k)
		}
		plain, e := base64.StdEncoding.DecodeString(encoded)
		if e != nil {
			return nil, fmt.Errorf("Secret data %q: %w", k, e)
		}
		blob, e := hybrid.Encrypt(pub, fp, plain, hybrid.SecretAAD(namespace, name, k, signerFP, nonce))
		if e != nil {
			return nil, e
		}
		data[k] = blob
	}
	obj["type"] = "kdai.io/encrypted-v1"
	obj["apiVersion"] = "kdai.io/v1alpha1"
	obj["kind"] = "EncryptedSecret"
	return canon.Marshal(obj)
}

// DecryptSecret decrypts all data fields and returns an ordinary v1 Secret
// object encoded as JSON for a trusted in-cluster controller.
func DecryptSecret(manifest []byte, signer *x509.Certificate, recipient *x509.Certificate, key *ecdsa.PrivateKey, nonce string) ([]byte, error) {
	var obj map[string]any
	if err := json.Unmarshal(manifest, &obj); err != nil {
		return nil, err
	}
	if obj["kind"] != "EncryptedSecret" {
		return nil, errors.New("artifact is not an EncryptedSecret")
	}
	meta, _ := obj["metadata"].(map[string]any)
	ns, _ := meta["namespace"].(string)
	name, _ := meta["name"].(string)
	data, ok := obj["data"].(map[string]any)
	if !ok || len(data) == 0 {
		return nil, errors.New("encrypted Secret has no data")
	}
	fp := pki.Fingerprint(recipient)
	signerFP := pki.Fingerprint(signer)
	for field, v := range data {
		raw, e := json.Marshal(v)
		if e != nil {
			return nil, e
		}
		var blob hybrid.Blob
		if e = json.Unmarshal(raw, &blob); e != nil {
			return nil, e
		}
		plain, e := hybrid.Decrypt(key, fp, blob, hybrid.SecretAAD(ns, name, field, signerFP, nonce))
		if e != nil {
			return nil, fmt.Errorf("decrypt field %s: %w", field, e)
		}
		data[field] = base64.StdEncoding.EncodeToString(plain)
	}
	obj["apiVersion"] = "v1"
	obj["kind"] = "Secret"
	obj["type"] = "Opaque"
	return canon.Marshal(obj)
}

// SignEncryptedSecret encrypts then signs a Secret artifact. nonce should be
// a unique random transaction identifier and must remain bound in verification.
func SignEncryptedSecret(yaml []byte, recipient, signer *x509.Certificate, signingKey *ecdsa.PrivateKey, nonce string, now time.Time) ([]byte, error) {
	m, err := EncryptSecret(yaml, recipient, signer, nonce)
	if err != nil {
		return nil, err
	}
	return Sign(m, signer, signingKey, now)
}
