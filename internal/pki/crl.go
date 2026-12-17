package pki

import (
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"os"
	"time"

	"github.com/iamdarshana/kdai/internal/keystore"
)

type issuedRec struct {
	Serial   string    `json:"serial"`
	Subject  string    `json:"subject"`
	Purpose  string    `json:"purpose"`
	NotAfter time.Time `json:"notAfter"`
	Policy   Policy    `json:"policy,omitempty"`
}

type revokedRec struct {
	Serial    string    `json:"serial"`
	Reason    int       `json:"reason"`
	RevokedAt time.Time `json:"revokedAt"`
}

type state struct {
	CRLNumber     int64        `json:"crlNumber"`
	RootCRLNumber int64        `json:"rootCRLNumber"`
	Issued        []issuedRec  `json:"issued"`
	Revoked       []revokedRec `json:"revoked"`
	RevokedCAs    []revokedRec `json:"revokedCAs"`
}

func (f Files) statePath() string { return f.path("state.json") }

func (f Files) readState() (*state, error) {
	b, err := os.ReadFile(f.statePath())
	if err != nil {
		return nil, err
	}
	var st state
	if err := json.Unmarshal(b, &st); err != nil {
		return nil, fmt.Errorf("PKI state: %w", err)
	}
	return &st, nil
}

func (f Files) writeState(st *state) error {
	b, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	b = append(b, '\n')
	return writeAtomic(f.statePath(), b, 0o644)
}

func (f Files) record(cert *x509.Certificate, purpose string, pol Policy) error {
	st, err := f.readState()
	if err != nil {
		return err
	}
	st.Issued = append(st.Issued, issuedRec{
		Serial:   SerialHex(cert),
		Subject:  cert.Subject.CommonName,
		Purpose:  purpose,
		NotAfter: cert.NotAfter,
		Policy:   pol,
	})
	return f.writeState(st)
}

func revoked(st *state, serial string) bool {
	for _, r := range st.Revoked {
		if r.Serial == serial {
			return true
		}
	}
	return false
}

// Revoke places the serial of cert on the issuing CA's CRL.
// reason uses the X.509 reason codes (1 keyCompromise, 4 superseded, 5 cessationOfOperation).
func (f Files) Revoke(cert *x509.Certificate, reason int, rootPass, issuingPass []byte, now time.Time) error {
	if reason == 0 {
		reason = 1
	}
	issuing, err := readCert(f.path("issuing.crt"))
	if err != nil {
		return err
	}
	if cert.Equal(issuing) {
		return errors.New("refusing to put the issuing CA on its own CRL; revoke it from the root")
	}
	if err := cert.CheckSignatureFrom(issuing); err != nil {
		return fmt.Errorf("certificate was not issued by this issuing CA: %w", err)
	}
	rootKey, err := keystore.Load(f.path("root.key.kdai"), rootPass)
	if err != nil {
		return fmt.Errorf("root key: %w", err)
	}
	issuingKey, err := keystore.Load(f.path("issuing.key.kdai"), issuingPass)
	if err != nil {
		return fmt.Errorf("issuing key: %w", err)
	}
	root, err := readCert(f.path("root.crt"))
	if err != nil {
		return err
	}
	st, err := f.readState()
	if err != nil {
		return err
	}
	serial := SerialHex(cert)
	for _, r := range st.Revoked {
		if r.Serial == serial {
			return fmt.Errorf("serial %s is already revoked", serial)
		}
	}
	st.Revoked = append(st.Revoked, revokedRec{Serial: serial, Reason: reason, RevokedAt: now})
	st.CRLNumber++
	if err := f.rebuildCRLs(rootKey, issuingKey, root, issuing, st, now); err != nil {
		return err
	}
	return f.writeState(st)
}

// RevokeIssuing places the issuing CA on the root CRL. After this, developer
// certificates that chain through it fail verification.
func (f Files) RevokeIssuing(reason int, rootPass, issuingPass []byte, now time.Time) error {
	if reason == 0 {
		reason = 1
	}
	rootKey, err := keystore.Load(f.path("root.key.kdai"), rootPass)
	if err != nil {
		return err
	}
	issuingKey, err := keystore.Load(f.path("issuing.key.kdai"), issuingPass)
	if err != nil {
		return err
	}
	root, err := readCert(f.path("root.crt"))
	if err != nil {
		return err
	}
	issuing, err := readCert(f.path("issuing.crt"))
	if err != nil {
		return err
	}
	st, err := f.readState()
	if err != nil {
		return err
	}
	serial := SerialHex(issuing)
	for _, r := range st.RevokedCAs {
		if r.Serial == serial {
			return errors.New("issuing CA is already revoked")
		}
	}
	st.RevokedCAs = append(st.RevokedCAs, revokedRec{Serial: serial, Reason: reason, RevokedAt: now})
	st.RootCRLNumber++
	if err := f.rebuildCRLs(rootKey, issuingKey, root, issuing, st, now); err != nil {
		return err
	}
	return f.writeState(st)
}

func (f Files) rebuildCRLs(rootKey, issuingKey *ecdsa.PrivateKey, root, issuing *x509.Certificate, st *state, now time.Time) error {
	if err := f.writeRootCRL(rootKey, root, st, now); err != nil {
		return err
	}
	entries, err := entriesFrom(st.Revoked)
	if err != nil {
		return err
	}
	der, err := signCRL(issuing, issuingKey, st.CRLNumber, entries, now)
	if err != nil {
		return err
	}
	return writePEM(f.path("issuing.crl"), "X509 CRL", der)
}

func (f Files) writeRootCRL(rootKey *ecdsa.PrivateKey, root *x509.Certificate, st *state, now time.Time) error {
	entries, err := entriesFrom(st.RevokedCAs)
	if err != nil {
		return err
	}
	der, err := signCRL(root, rootKey, st.RootCRLNumber, entries, now)
	if err != nil {
		return err
	}
	return writePEM(f.path("root.crl"), "X509 CRL", der)
}

func entriesFrom(recs []revokedRec) ([]x509.RevocationListEntry, error) {
	out := make([]x509.RevocationListEntry, 0, len(recs))
	for _, r := range recs {
		serial, err := parseSerial(r.Serial)
		if err != nil {
			return nil, err
		}
		out = append(out, x509.RevocationListEntry{
			SerialNumber:   serial,
			RevocationTime: r.RevokedAt,
			ReasonCode:     r.Reason,
		})
	}
	return out, nil
}

func signCRL(issuer *x509.Certificate, key *ecdsa.PrivateKey, number int64, entries []x509.RevocationListEntry, now time.Time) ([]byte, error) {
	tmpl := &x509.RevocationList{
		RevokedCertificateEntries: entries,
		Number:                    bigInt(number),
		ThisUpdate:                now,
		NextUpdate:                now.Add(7 * 24 * time.Hour),
	}
	return x509.CreateRevocationList(rand.Reader, tmpl, issuer, key)
}

func parseSerial(h string) (*big.Int, error) {
	b, err := hex.DecodeString(h)
	if err != nil {
		return nil, fmt.Errorf("serial %q: %w", h, err)
	}
	if len(b) == 0 {
		return nil, errors.New("empty certificate serial")
	}
	return new(big.Int).SetBytes(b), nil
}

func bigInt(n int64) *big.Int { return big.NewInt(n) }

func writeAtomic(path string, data []byte, mode os.FileMode) error {
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, mode); err != nil {
		return err
	}
	_ = os.Remove(path)
	if err := os.Rename(tmp, path); err != nil {
		return err
	}
	return nil
}

// RenewCRLs re-signs both CRLs without changing who is revoked.
// Operators do this before NextUpdate so verifiers do not fail closed on an expired list.
func (f Files) RenewCRLs(rootPass, issuingPass []byte, now time.Time) error {
	rootKey, err := keystore.Load(f.path("root.key.kdai"), rootPass)
	if err != nil {
		return err
	}
	issuingKey, err := keystore.Load(f.path("issuing.key.kdai"), issuingPass)
	if err != nil {
		return err
	}
	root, err := readCert(f.path("root.crt"))
	if err != nil {
		return err
	}
	issuing, err := readCert(f.path("issuing.crt"))
	if err != nil {
		return err
	}
	st, err := f.readState()
	if err != nil {
		return err
	}
	st.CRLNumber++
	st.RootCRLNumber++
	if err := f.rebuildCRLs(rootKey, issuingKey, root, issuing, st, now); err != nil {
		return err
	}
	return f.writeState(st)
}

// PEMCRL reads a CRL file for callers that mount it into a webhook.
func PEMCRL(der []byte) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "X509 CRL", Bytes: der})
}
