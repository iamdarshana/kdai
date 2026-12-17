package main

import (
	"crypto/x509"
	"encoding/pem"
	"log"
	"net/http"
	"os"
	"time"

	"github.com/iamdarshana/kdai/internal/controller"
	"github.com/iamdarshana/kdai/internal/keystore"
	"github.com/iamdarshana/kdai/internal/pki"
)

func main() {
	trustDir := env("KDAI_PKI_DIR", "/etc/kdai/trust")
	clusterCertPath := env("CLUSTER_CERT_FILE", "/etc/kdai/cluster/cluster.crt")
	clusterKeyPath := env("CLUSTER_KEY_FILE", "/etc/kdai/cluster/cluster.key.kdai")
	passPath := env("CLUSTER_KEY_PASSPHRASE_FILE", "/etc/kdai/cluster/passphrase")
	addr := env("LISTEN_ADDR", ":8080")
	_, err := (pki.Files{Dir: trustDir}).LoadTrust(time.Now())
	fatal(err)
	b, err := os.ReadFile(clusterCertPath)
	fatal(err)
	block, _ := pem.Decode(b)
	if block == nil {
		log.Fatal("invalid cluster certificate PEM")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	fatal(err)
	pass, err := os.ReadFile(passPath)
	fatal(err)
	defer keystore.Zero(pass)
	key, err := keystore.Load(clusterKeyPath, pass)
	fatal(err)
	tokenPath, caPath := controller.DefaultServiceAccountPaths()
	client, err := controller.InClusterClient(caPath)
	fatal(err)
	api := "https://" + env("KUBERNETES_SERVICE_HOST", "kubernetes.default.svc") + ":" + env("KUBERNETES_SERVICE_PORT", "443")
	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	})
	mux.Handle("/v1/secrets", controller.Handler(trustDir, cert, key, client, api, tokenPath, caPath))
	s := &http.Server{Addr: addr, Handler: mux, ReadHeaderTimeout: 5 * time.Second, WriteTimeout: 30 * time.Second}
	log.Fatal(s.ListenAndServe())
}
func fatal(err error) {
	if err != nil {
		log.Fatal(err)
	}
}
func env(k, d string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return d
}
