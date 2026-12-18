package admission

import (
	"bytes"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"github.com/iamdarshana/kdai/internal/bundle"
	"github.com/iamdarshana/kdai/internal/canon"
	"github.com/iamdarshana/kdai/internal/keystore"
	"github.com/iamdarshana/kdai/internal/pki"
	"github.com/iamdarshana/kdai/internal/sig"
)

func TestAdmissionAllowsOnlyExactSignedObject(t *testing.T) {
	now := time.Now().UTC()
	pass := []byte("admission-test-passphrase")
	ca := pki.Files{Dir: filepath.Join(t.TempDir(), "pki")}
	if err := ca.Init(pass, pass, keystore.Fast(), now); err != nil {
		t.Fatal(err)
	}
	key, err := sig.NewKey()
	if err != nil {
		t.Fatal(err)
	}
	identity := pki.Identity{CommonName: "alice", Email: "alice@example.test", Namespaces: []string{"demo"}, Kinds: []string{"ConfigMap"}}
	csr, err := pki.CreateCSR(identity, key)
	if err != nil {
		t.Fatal(err)
	}
	certDER, _, err := ca.SignCSR(csr, identity, pass, now)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(certDER)
	if err != nil {
		t.Fatal(err)
	}
	manifest := []byte("apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: signed-sample\n  namespace: demo\ndata:\n  key: trusted\n")
	signed, err := bundle.Sign(manifest, cert, key, now)
	if err != nil {
		t.Fatal(err)
	}
	var object map[string]any
	if err := json.Unmarshal(manifestJSON(t, manifest), &object); err != nil {
		t.Fatal(err)
	}
	meta := object["metadata"].(map[string]any)
	meta["annotations"] = map[string]any{"kdai.io/bundle": base64.StdEncoding.EncodeToString(signed)}
	server := Server{PKI: ca, Now: func() time.Time { return now }}

	if got := sendReview(t, server, object, "user:alice"); !got.Response.Allowed {
		t.Fatalf("exact signed Kubernetes object was denied: %+v", got.Response.Status)
	}
	data := object["data"].(map[string]any)
	data["key"] = "tampered"
	if got := sendReview(t, server, object, "user:alice"); got.Response.Allowed {
		t.Fatal("admission accepted an object changed after signing")
	}
}

func TestAdmissionDoesNotTrustControllerAnnotationFromOtherUsers(t *testing.T) {
	ca := pki.Files{Dir: filepath.Join(t.TempDir(), "empty-pki")}
	server := Server{PKI: ca}
	object := map[string]any{
		"apiVersion": "v1", "kind": "Secret",
		"metadata": map[string]any{"name": "forged", "namespace": "demo", "annotations": map[string]any{"kdai.io/controller-verified": "true"}},
	}
	got := sendReview(t, server, object, "user:attacker")
	if got.Response.Allowed {
		t.Fatal("untrusted user bypassed signature verification with controller annotation")
	}
}

func sendReview(t *testing.T, server Server, object map[string]any, username string) reviewResponse {
	t.Helper()
	obj, err := json.Marshal(object)
	if err != nil {
		t.Fatal(err)
	}
	input, err := json.Marshal(review{APIVersion: "admission.k8s.io/v1", Kind: "AdmissionReview", Request: &request{UID: "test-uid", Object: obj, UserInfo: userInfo{Username: username}}})
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest("POST", "/validate", bytes.NewReader(input))
	resp := httptest.NewRecorder()
	server.ServeHTTP(resp, req)
	if resp.Code != 200 {
		t.Fatalf("AdmissionReview returned HTTP %d: %s", resp.Code, resp.Body.String())
	}
	var output reviewResponse
	if err := json.Unmarshal(resp.Body.Bytes(), &output); err != nil {
		t.Fatal(err)
	}
	return output
}

func manifestJSON(t *testing.T, yaml []byte) []byte {
	t.Helper()
	canonical, err := canon.YAMLToCanonical(yaml)
	if err != nil {
		t.Fatal(err)
	}
	return canonical
}
