// Package controller contains the secret-processing core used by the in-cluster
// controller after admission has verified a signed deployment bundle.
package controller

import (
	"crypto/ecdsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/iamdarshana/kdai/internal/bundle"
	"github.com/iamdarshana/kdai/internal/pki"
)

// ProcessSecretBundle verifies the complete signer chain, policy, CRLs and
// bundle signature before decrypting the Secret for Kubernetes API creation.
// The returned object is ordinary v1/Secret JSON; callers should create it
// using a narrowly scoped Kubernetes service account.
func ProcessSecretBundle(raw []byte, trust *pki.Trust, recipientCert *x509.Certificate, recipientKey *ecdsa.PrivateKey, now time.Time) ([]byte, error) {
	verified, signer, err := bundle.Verify(raw, trust, now)
	if err != nil {
		return nil, err
	}
	if recipientCert == nil || recipientKey == nil {
		return nil, errors.New("cluster decryption identity is not configured")
	}
	purpose, err := pki.Purpose(recipientCert)
	if err != nil || purpose != pki.PurposeCluster {
		return nil, errors.New("recipient certificate is not a cluster encryption identity")
	}
	for _, entry := range trust.IssuingCRL.RevokedCertificateEntries {
		if entry.SerialNumber.Cmp(recipientCert.SerialNumber) == 0 {
			return nil, errors.New("cluster decryption certificate is revoked")
		}
	}
	if _, err = recipientCert.Verify(x509.VerifyOptions{Roots: trust.RootPool, Intermediates: func() *x509.CertPool { p := x509.NewCertPool(); p.AddCert(trust.Issuing); return p }(), CurrentTime: now, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageAny}}); err != nil {
		return nil, errors.New("cluster recipient certificate is not trusted or is expired")
	}
	var encrypted map[string]any
	if err = json.Unmarshal(verified.Manifest, &encrypted); err != nil {
		return nil, err
	}
	meta, _ := encrypted["metadata"].(map[string]any)
	annotations, _ := meta["annotations"].(map[string]any)
	nonce, _ := annotations["kdai.io/payload-nonce"].(string)
	if nonce == "" {
		return nil, errors.New("encrypted Secret is missing payload nonce")
	}
	return bundle.DecryptSecret(verified.Manifest, signer, recipientCert, recipientKey, nonce)
}

// Handler verifies and processes a signed encrypted Secret bundle, then posts
// the resulting Secret to the in-cluster Kubernetes API using the pod's
// service-account token and CA. It never accepts plaintext Secret objects.
func Handler(pkiDir string, cert *x509.Certificate, key *ecdsa.PrivateKey, client *http.Client, apiServer, tokenFile, caFile string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.Method != http.MethodPost {
			http.Error(w, "POST required", 405)
			return
		}
		body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 4<<20))
		if err != nil {
			http.Error(w, "request too large", 413)
			return
		}
		now := time.Now()
		trust, err := (pki.Files{Dir: pkiDir}).LoadTrust(now)
		if err != nil {
			http.Error(w, "trust state unavailable", 503)
			return
		}
		secret, err := ProcessSecretBundle(body, trust, cert, key, now)
		if err != nil {
			http.Error(w, "bundle rejected: "+err.Error(), 403)
			return
		}
		var obj map[string]any
		if err = json.Unmarshal(secret, &obj); err != nil {
			http.Error(w, "decrypted Secret JSON invalid", 500)
			return
		}
		meta, _ := obj["metadata"].(map[string]any)
		annotations, _ := meta["annotations"].(map[string]any)
		if annotations == nil {
			annotations = map[string]any{}
			meta["annotations"] = annotations
		}
		annotations["kdai.io/controller-verified"] = "true"
		secret, err = json.Marshal(obj)
		if err != nil {
			http.Error(w, "cannot encode decrypted Secret", 500)
			return
		}
		var check struct {
			Metadata struct {
				Name      string `json:"name"`
				Namespace string `json:"namespace"`
			} `json:"metadata"`
		}
		if err = json.Unmarshal(secret, &check); err != nil || check.Metadata.Name == "" || check.Metadata.Namespace == "" {
			http.Error(w, "decrypted Secret metadata invalid", 400)
			return
		}
		if strings.ContainsAny(check.Metadata.Namespace, "/\\") || strings.ContainsAny(check.Metadata.Name, "/\\") {
			http.Error(w, "invalid Secret name or namespace", 400)
			return
		}
		token, err := os.ReadFile(tokenFile)
		if err != nil {
			http.Error(w, "service account token unavailable", 500)
			return
		}
		url := strings.TrimRight(apiServer, "/") + "/api/v1/namespaces/" + check.Metadata.Namespace + "/secrets"
		req, err := http.NewRequestWithContext(r.Context(), http.MethodPost, url, strings.NewReader(string(secret)))
		if err != nil {
			http.Error(w, "cannot construct API request", 500)
			return
		}
		req.Header.Set("Authorization", "Bearer "+strings.TrimSpace(string(token)))
		req.Header.Set("Content-Type", "application/json")
		if client == nil {
			client = &http.Client{Timeout: 15 * time.Second}
		}
		resp, err := client.Do(req)
		if err != nil {
			http.Error(w, "Kubernetes API unavailable", 502)
			return
		}
		defer resp.Body.Close()
		response, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			http.Error(w, fmt.Sprintf("Kubernetes API rejected Secret (%d): %s", resp.StatusCode, string(response)), 502)
			return
		}
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte(`{"created":true}`))
	})
}

// InClusterClient returns an HTTP client trusting the Kubernetes service CA.
func InClusterClient(caPath string) (*http.Client, error) {
	ca, err := os.ReadFile(caPath)
	if err != nil {
		return nil, err
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(ca) {
		return nil, errors.New("invalid Kubernetes API CA")
	}
	return &http.Client{Timeout: 20 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}}}, nil
}

// DefaultServiceAccountPaths returns standard in-cluster credential paths.
func DefaultServiceAccountPaths() (token, ca string) {
	base := "/var/run/secrets/kubernetes.io/serviceaccount"
	return filepath.Join(base, "token"), filepath.Join(base, "ca.crt")
}

// RecipientFingerprint returns the cluster certificate fingerprint used by
// the encryption envelope and is exposed for provisioning checks.
func RecipientFingerprint(cert *x509.Certificate) string {
	if cert == nil {
		return ""
	}
	return base64.RawURLEncoding.EncodeToString([]byte(pki.Fingerprint(cert)))
}
