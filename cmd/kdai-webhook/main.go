package main

import (
	"crypto/tls"
	"log"
	"net/http"
	"os"
	"time"

	"github.com/iamdarshana/kdai/internal/admission"
	"github.com/iamdarshana/kdai/internal/pki"
)

func main() {
	dir := env("KDAI_PKI_DIR", "/etc/kdai/trust")
	cert := env("TLS_CERT_FILE", "/etc/kdai/tls/tls.crt")
	key := env("TLS_KEY_FILE", "/etc/kdai/tls/tls.key")
	addr := env("LISTEN_ADDR", ":8443")
	s := &http.Server{Addr: addr, Handler: admission.Server{PKI: pki.Files{Dir: dir}}, ReadHeaderTimeout: 5 * time.Second, TLSConfig: &tls.Config{MinVersion: tls.VersionTLS12}}
	log.Fatal(s.ListenAndServeTLS(cert, key))
}
func env(k, d string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return d
}
