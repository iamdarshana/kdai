package controller

import (
	"bytes"
	"crypto/x509"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/iamdarshana/kdai/internal/bundle"
	"github.com/iamdarshana/kdai/internal/keystore"
	"github.com/iamdarshana/kdai/internal/pki"
	"github.com/iamdarshana/kdai/internal/sig"
)

func TestSecretHandlerPostsOnlyVerifiedDecryptedBundle(t *testing.T) {
	now := time.Now().UTC()
	pass := []byte("controller-test-passphrase")
	ca := pki.Files{Dir: filepath.Join(t.TempDir(), "pki")}
	if err := ca.Init(pass, pass, keystore.Fast(), now); err != nil {
		t.Fatal(err)
	}
	devKey, err := sig.NewKey()
	if err != nil {
		t.Fatal(err)
	}
	identity := pki.Identity{CommonName: "alice", Email: "alice@example.test", Namespaces: []string{"demo"}, Kinds: []string{"EncryptedSecret"}}
	csr, err := pki.CreateCSR(identity, devKey)
	if err != nil {
		t.Fatal(err)
	}
	devDER, _, err := ca.SignCSR(csr, identity, pass, now)
	if err != nil {
		t.Fatal(err)
	}
	devCert, err := x509.ParseCertificate(devDER)
	if err != nil {
		t.Fatal(err)
	}
	clusterKey, err := sig.NewKey()
	if err != nil {
		t.Fatal(err)
	}
	_, clusterCert, err := ca.IssueCluster("kdai-cluster", clusterKey, pass, now)
	if err != nil {
		t.Fatal(err)
	}
	manifest := []byte("apiVersion: v1\nkind: Secret\nmetadata:\n  name: credentials\n  namespace: demo\ndata:\n  password: c2VjcmV0\n")
	signed, err := bundle.SignEncryptedSecret(manifest, clusterCert, devCert, devKey, "controller-test-nonce", now)
	if err != nil {
		t.Fatal(err)
	}

	tokenPath := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(tokenPath, []byte("test-service-account-token\n"), 0600); err != nil {
		t.Fatal(err)
	}
	api := &fakeAPIServer{}
	client := &http.Client{Transport: api}
	handler := Handler(ca.Dir, clusterCert, clusterKey, client, "https://kubernetes.default.svc", tokenPath, "unused-in-test")
	response := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodPost, "/v1/secrets", strings.NewReader(string(signed)))
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusCreated || response.Body.String() != `{"created":true}` {
		t.Fatalf("valid encrypted bundle was not processed: status=%d body=%s", response.Code, response.Body.String())
	}
	if api.calls != 1 {
		t.Fatalf("controller made %d Kubernetes API calls; want one", api.calls)
	}
	if !api.verifiedBearer || !api.correctDestination || !api.controllerAnnotation {
		t.Fatalf("Kubernetes request missing expected controls: bearer=%v destination=%v annotation=%v", api.verifiedBearer, api.correctDestination, api.controllerAnnotation)
	}
	if api.secretData["password"] != "c2VjcmV0" {
		t.Fatalf("decrypted Secret data was not preserved: %#v", api.secretData)
	}
	if bytes.Contains(signed, []byte("c2VjcmV0")) {
		t.Fatal("submitted encrypted bundle contains the plaintext Secret value")
	}

	// Plain Kubernetes Secret JSON has no signer certificate or signature and
	// must be rejected before the controller calls the Kubernetes API.
	plain := `{"apiVersion":"v1","kind":"Secret","metadata":{"name":"plain","namespace":"demo"},"data":{"password":"c2VjcmV0"}}`
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, httptest.NewRequest(http.MethodPost, "/v1/secrets", strings.NewReader(plain)))
	if response.Code != http.StatusForbidden {
		t.Fatalf("plaintext Secret was not rejected: status=%d body=%s", response.Code, response.Body.String())
	}
	if api.calls != 1 {
		t.Fatal("controller forwarded an unsigned/plaintext Secret to Kubernetes")
	}
	var altered bundle.Bundle
	if err := json.Unmarshal(signed, &altered); err != nil {
		t.Fatal(err)
	}
	altered.Signature = "AAAA"
	modified, err := json.Marshal(altered)
	if err != nil {
		t.Fatal(err)
	}
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, httptest.NewRequest(http.MethodPost, "/v1/secrets", strings.NewReader(string(modified))))
	if response.Code != http.StatusForbidden {
		t.Fatalf("controller accepted a modified signature: status=%d body=%s", response.Code, response.Body.String())
	}
	if api.calls != 1 {
		t.Fatal("controller forwarded a bundle with an invalid signature")
	}
}

type fakeAPIServer struct {
	calls                int
	verifiedBearer       bool
	correctDestination   bool
	controllerAnnotation bool
	secretData           map[string]string
}

func (f *fakeAPIServer) RoundTrip(req *http.Request) (*http.Response, error) {
	f.calls++
	f.verifiedBearer = req.Header.Get("Authorization") == "Bearer test-service-account-token"
	f.correctDestination = req.Method == http.MethodPost && req.URL.Host == "kubernetes.default.svc" && req.URL.Path == "/api/v1/namespaces/demo/secrets"
	body, err := io.ReadAll(req.Body)
	if err != nil {
		return nil, err
	}
	var secret struct {
		Metadata struct {
			Annotations map[string]string `json:"annotations"`
		} `json:"metadata"`
		Data map[string]string `json:"data"`
	}
	if err = json.Unmarshal(body, &secret); err != nil {
		return nil, err
	}
	f.controllerAnnotation = secret.Metadata.Annotations["kdai.io/controller-verified"] == "true"
	f.secretData = secret.Data
	return &http.Response{StatusCode: http.StatusCreated, Body: io.NopCloser(strings.NewReader(`{"kind":"Secret"}`)), Header: make(http.Header), Request: req}, nil
}
