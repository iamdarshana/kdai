// Package admission implements a Kubernetes ValidatingAdmissionWebhook endpoint.
// The API server supplies a signed KDAI bundle in kdai.io/bundle annotation.
package admission

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"time"

	"github.com/iamdarshana/kdai/internal/bundle"
	"github.com/iamdarshana/kdai/internal/canon"
	"github.com/iamdarshana/kdai/internal/pki"
)

type Server struct {
	PKI pki.Files
	Now func() time.Time
}
type review struct {
	APIVersion string   `json:"apiVersion"`
	Kind       string   `json:"kind"`
	Request    *request `json:"request"`
}
type request struct {
	UID      string          `json:"uid"`
	Object   json.RawMessage `json:"object"`
	UserInfo userInfo        `json:"userInfo"`
}
type userInfo struct {
	Username string `json:"username"`
}
type response struct {
	UID     string  `json:"uid"`
	Allowed bool    `json:"allowed"`
	Status  *status `json:"status,omitempty"`
}
type status struct {
	Message string `json:"message"`
}
type reviewResponse struct {
	APIVersion string   `json:"apiVersion"`
	Kind       string   `json:"kind"`
	Response   response `json:"response"`
}

func (s Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	if r.Method != http.MethodPost {
		http.Error(w, "POST required", http.StatusMethodNotAllowed)
		return
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 2<<20))
	if err != nil {
		http.Error(w, "request too large or unreadable", http.StatusRequestEntityTooLarge)
		return
	}
	var in review
	if err = json.Unmarshal(body, &in); err != nil || in.Request == nil {
		http.Error(w, "invalid AdmissionReview", http.StatusBadRequest)
		return
	}
	result := response{UID: in.Request.UID}
	var obj map[string]any
	reason := ""
	if err = json.Unmarshal(in.Request.Object, &obj); err != nil {
		reason = "invalid admitted object"
	} else {
		// The controller has already verified the signed encrypted bundle and
		// decrypted it. Trust the Kubernetes-authenticated service-account
		// identity for that specific controller-created Secret only.
		if obj["kind"] == "Secret" && in.Request.UserInfo.Username == "system:serviceaccount:kdai-system:kdai-controller" {
			meta, _ := obj["metadata"].(map[string]any)
			annotations, _ := meta["annotations"].(map[string]any)
			if annotations != nil && annotations["kdai.io/controller-verified"] == "true" {
				result.Allowed = true
				w.WriteHeader(http.StatusOK)
				_ = json.NewEncoder(w).Encode(reviewResponse{APIVersion: in.APIVersion, Kind: "AdmissionReview", Response: result})
				return
			}
		}
		ann, _ := obj["metadata"].(map[string]any)
		annotations, _ := ann["annotations"].(map[string]any)
		encoded, _ := annotations["kdai.io/bundle"].(string)
		raw, e := base64.StdEncoding.DecodeString(encoded)
		if e != nil {
			reason = "missing or invalid kdai.io/bundle annotation"
		} else {
			now := time.Now()
			if s.Now != nil {
				now = s.Now()
			}
			trust, e := (s.PKI).LoadTrust(now)
			if e != nil {
				reason = e.Error()
			} else {
				b, _, e := bundle.Verify(raw, trust, now)
				if e != nil {
					reason = e.Error()
				} else {
					delete(annotations, "kdai.io/bundle")
					if len(annotations) == 0 {
						delete(ann, "annotations")
					}
					normalizeAdmissionObject(obj)
					actual, _ := json.Marshal(obj)
					canonActual, e := canonical(actual)
					if e != nil || string(canonActual) != string(b.Manifest) {
						reason = "admitted object differs from signed bundle at " + firstDiff(b.Manifest, canonActual)
					} else {
						result.Allowed = true
					}
				}
			}
		}
	}
	if !result.Allowed {
		result.Status = &status{Message: reason}
	}
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(reviewResponse{APIVersion: in.APIVersion, Kind: "AdmissionReview", Response: result})
}

func canonical(b []byte) ([]byte, error) { return canon.JSONCanonical(b) }

// Kubernetes may add server-managed metadata/status fields before a validating
// admission request. Those fields are outside the user's submitted artifact;
// all remaining object fields are still compared byte-for-byte canonically.
func normalizeAdmissionObject(obj map[string]any) {
	delete(obj, "status")
	meta, _ := obj["metadata"].(map[string]any)
	for _, key := range []string{"creationTimestamp", "generation", "managedFields", "resourceVersion", "selfLink", "uid"} {
		delete(meta, key)
	}
	annotations, _ := meta["annotations"].(map[string]any)
	delete(annotations, "kubectl.kubernetes.io/last-applied-configuration")
	if len(annotations) == 0 {
		delete(meta, "annotations")
	}
}

func firstDiff(expected, actual []byte) string {
	var a, b any
	da := json.NewDecoder(bytes.NewReader(expected))
	da.UseNumber()
	db := json.NewDecoder(bytes.NewReader(actual))
	db.UseNumber()
	if da.Decode(&a) != nil || db.Decode(&b) != nil {
		return "$"
	}
	return diffValue(a, b, "$")
}
func diffValue(a, b any, path string) string {
	am, aok := a.(map[string]any)
	bm, bok := b.(map[string]any)
	if aok && bok {
		for k, v := range am {
			other, ok := bm[k]
			if !ok {
				return path + "." + k
			}
			if p := diffValue(v, other, path+"."+k); p != "" {
				return p
			}
		}
		for k := range bm {
			if _, ok := am[k]; !ok {
				return path + "." + k
			}
		}
		return ""
	}
	aa, _ := json.Marshal(a)
	bb, _ := json.Marshal(b)
	if string(aa) != string(bb) {
		return path
	}
	return ""
}
