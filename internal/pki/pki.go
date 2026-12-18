// Package pki is a small two-level certificate authority.
//
// The root CA is the trust anchor. It only signs the issuing CA and the root
// CRL. The issuing CA signs developer certificates, the cluster encryption
// certificate, server certificates for the admission webhook, and the issuing
// CRL. Developer private keys are generated on the developer side. The CA
// receives a certificate signing request and sets the namespace policy itself;
// extensions in the CSR are not copied onto the certificate. That stops a
// requester from granting themselves extra namespaces or a CA bit.
//
// Certificates are X.509 v3. Signatures are ECDSA P-256 / SHA-256. Revocation
// is an X.509 v2 certificate revocation list signed by the CA that issued the
// revoked certificate. Private keys are stored only through the keystore package.
package pki

import (
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"slices"
	"time"

	"github.com/iamdarshana/kdai/internal/keystore"
	"github.com/iamdarshana/kdai/internal/sig"
)

const (
	PurposeDeveloper = "developer"
	PurposeCluster   = "cluster"
	PurposeServer    = "server"

	// Demonstration private-enterprise OID arc. This is not an IANA allocation.
	// 1.3.6.1.4.1.55555.1.1 is the deployment policy. .1.2 is the certificate purpose.
	policyOID  = "1.3.6.1.4.1.55555.1.1"
	purposeOID = "1.3.6.1.4.1.55555.1.2"
)

var (
	OIDPolicy  = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 55555, 1, 1}
	OIDPurpose = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 55555, 1, 2}
)

// DefaultKinds are the workload kinds a developer certificate may be allowed to ship.
func DefaultKinds() []string {
	return []string{"ConfigMap", "CronJob", "DaemonSet", "Deployment", "Job", "Service", "StatefulSet"}
}

// Policy is the authorization baked into a developer certificate.
type Policy struct {
	Namespaces []string `json:"namespaces"`
	Kinds      []string `json:"kinds"`
}

// Identity is the subject of a developer certificate.
type Identity struct {
	CommonName string
	Email      string
	Namespaces []string
	Kinds      []string
	NotBefore  time.Time
	NotAfter   time.Time
}

// Files is one PKI directory: root, issuing CA, CRLs, and the issued-certificate record.
type Files struct {
	Dir string
}

func (f Files) path(name string) string { return filepath.Join(f.Dir, name) }

// Init creates a root CA and an issuing CA. Both private keys are sealed.
func (f Files) Init(rootPass, issuingPass []byte, profile keystore.Profile, now time.Time) error {
	if err := os.MkdirAll(f.Dir, 0o700); err != nil {
		return err
	}
	entries, err := os.ReadDir(f.Dir)
	if err != nil {
		return err
	}
	if len(entries) != 0 {
		return fmt.Errorf("PKI directory %s is not empty", f.Dir)
	}
	rootKey, err := sig.NewKey()
	if err != nil {
		return err
	}
	issuingKey, err := sig.NewKey()
	if err != nil {
		return err
	}
	rootDER, rootCert, err := selfSignCA("KDAI Root CA", rootKey, 10*365*24*time.Hour, 1, false, now)
	if err != nil {
		return err
	}
	issuingDER, _, err := signCA("KDAI Issuing CA", issuingKey, rootCert, rootKey, 5*365*24*time.Hour, 0, true, now)
	if err != nil {
		return err
	}
	if err := keystore.Save(f.path("root.key.kdai"), rootKey, rootPass, profile); err != nil {
		return err
	}
	if err := keystore.Save(f.path("issuing.key.kdai"), issuingKey, issuingPass, profile); err != nil {
		return err
	}
	if err := writePEM(f.path("root.crt"), "CERTIFICATE", rootDER); err != nil {
		return err
	}
	if err := writePEM(f.path("issuing.crt"), "CERTIFICATE", issuingDER); err != nil {
		return err
	}
	st := &state{CRLNumber: 1, RootCRLNumber: 1}
	if err := f.writeState(st); err != nil {
		return err
	}
	if err := f.rebuildCRLs(rootKey, issuingKey, rootCert, mustParse(issuingDER), st, now); err != nil {
		return err
	}
	return nil
}

// Trust material loaded from disk. CRLs have already had their signatures checked.
type Trust struct {
	Root       *x509.Certificate
	Issuing    *x509.Certificate
	RootCRL    *x509.RevocationList
	IssuingCRL *x509.RevocationList
	RootPool   *x509.CertPool
}

// LoadTrust reads the trust anchor and checks that the issuing CA and both CRLs
// chain back to it. Verification fails closed if a file is missing or a CRL
// signature does not match.
func (f Files) LoadTrust(now time.Time) (*Trust, error) {
	root, err := readCert(f.path("root.crt"))
	if err != nil {
		return nil, fmt.Errorf("root CA: %w", err)
	}
	issuing, err := readCert(f.path("issuing.crt"))
	if err != nil {
		return nil, fmt.Errorf("issuing CA: %w", err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(root)
	if _, err := issuing.Verify(x509.VerifyOptions{
		Roots:       pool,
		CurrentTime: now,
		KeyUsages:   []x509.ExtKeyUsage{x509.ExtKeyUsageAny},
	}); err != nil {
		return nil, fmt.Errorf("issuing CA is not signed by the configured root: %w", err)
	}
	if issuing.KeyUsage&x509.KeyUsageCertSign == 0 || !issuing.IsCA {
		return nil, errors.New("issuing certificate is not a CA")
	}
	rootCRL, err := readCRL(f.path("root.crl"))
	if err != nil {
		return nil, err
	}
	if err := rootCRL.CheckSignatureFrom(root); err != nil {
		return nil, fmt.Errorf("root CRL signature: %w", err)
	}
	issuingCRL, err := readCRL(f.path("issuing.crl"))
	if err != nil {
		return nil, err
	}
	if err := issuingCRL.CheckSignatureFrom(issuing); err != nil {
		return nil, fmt.Errorf("issuing CRL signature: %w", err)
	}
	if err := checkCRLTime(rootCRL, now); err != nil {
		return nil, fmt.Errorf("root CRL: %w", err)
	}
	if err := checkCRLTime(issuingCRL, now); err != nil {
		return nil, fmt.Errorf("issuing CRL: %w", err)
	}
	return &Trust{Root: root, Issuing: issuing, RootCRL: rootCRL, IssuingCRL: issuingCRL, RootPool: pool}, nil
}

func checkCRLTime(crl *x509.RevocationList, now time.Time) error {
	if now.Before(crl.ThisUpdate.Add(-5 * time.Minute)) {
		return errors.New("thisUpdate is in the future")
	}
	if !now.Before(crl.NextUpdate) {
		return errors.New("revocation list has expired")
	}
	if crl.Number == nil {
		return errors.New("missing CRL number")
	}
	return nil
}

// CreateCSR builds a certificate request. The private key stays with the caller.
// Namespaces are recorded only so the developer can see what they asked for;
// SignCSR replaces them with the CA operator's decision.
func CreateCSR(id Identity, key *ecdsa.PrivateKey) ([]byte, error) {
	if err := validateIdentity(id, false); err != nil {
		return nil, err
	}
	pol, err := marshalPolicy(Policy{Namespaces: id.Namespaces, Kinds: kindsOrDefault(id.Kinds)})
	if err != nil {
		return nil, err
	}
	tmpl := &x509.CertificateRequest{
		Subject: pkix.Name{
			CommonName:         id.CommonName,
			Organization:       []string{"KDAI"},
			OrganizationalUnit: []string{"developers"},
		},
		EmailAddresses: []string{id.Email},
		ExtraExtensions: []pkix.Extension{
			{Id: OIDPolicy, Value: pol},
			{Id: OIDPurpose, Value: []byte(PurposeDeveloper)},
		},
	}
	der, err := x509.CreateCertificateRequest(rand.Reader, tmpl, key)
	if err != nil {
		return nil, err
	}
	return der, nil
}

// SignCSR issues a developer certificate. Authorization comes from approved,
// not from the CSR. The CSR common name must equal approved.CommonName.
func (f Files) SignCSR(csrDER []byte, approved Identity, issuingPass []byte, now time.Time) ([]byte, *x509.Certificate, error) {
	csr, err := x509.ParseCertificateRequest(csrDER)
	if err != nil {
		return nil, nil, fmt.Errorf("parse CSR: %w", err)
	}
	if err := csr.CheckSignature(); err != nil {
		return nil, nil, fmt.Errorf("CSR signature: %w", err)
	}
	if csr.Subject.CommonName != approved.CommonName {
		return nil, nil, fmt.Errorf("CSR common name %q does not match the identity the CA was asked to issue", csr.Subject.CommonName)
	}
	if len(csr.EmailAddresses) != 1 || csr.EmailAddresses[0] != approved.Email {
		return nil, nil, errors.New("CSR email does not match the identity the CA was asked to issue")
	}
	pub, ok := csr.PublicKey.(*ecdsa.PublicKey)
	if !ok || pub.Curve == nil || pub.Curve.Params().Name != "P-256" {
		return nil, nil, errors.New("CSR public key must be ECDSA P-256")
	}
	return f.issueLeaf(pub, approved, PurposeDeveloper, issuingPass, now)
}

// PrepareDeveloperRotation issues a replacement certificate for the identity
// and policy in oldCert, but leaves oldCert valid. The caller must persist the
// replacement key and certificate before revoking oldCert. This order avoids
// locking the identity out if key generation, issuance, or local file writes
// fail. During the short rotation window both certificates are valid.
func (f Files) PrepareDeveloperRotation(oldCert *x509.Certificate, csrDER, issuingPass []byte, now time.Time) ([]byte, *x509.Certificate, error) {
	if oldCert == nil {
		return nil, nil, errors.New("old developer certificate is required")
	}
	trust, err := f.LoadTrust(now)
	if err != nil {
		return nil, nil, err
	}
	if crlRevokes(trust.RootCRL, trust.Issuing.SerialNumber) {
		return nil, nil, errors.New("issuing CA is revoked")
	}
	if _, err := oldCert.Verify(x509.VerifyOptions{
		Roots: trust.RootPool, Intermediates: certPool(trust.Issuing), CurrentTime: now,
		KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning},
	}); err != nil {
		return nil, nil, fmt.Errorf("old developer certificate is not currently trusted: %w", err)
	}
	if err := oldCert.CheckSignatureFrom(trust.Issuing); err != nil {
		return nil, nil, errors.New("old certificate was not issued by this issuing CA")
	}
	if purpose, err := Purpose(oldCert); err != nil || purpose != PurposeDeveloper {
		return nil, nil, errors.New("old certificate is not a KDAI developer identity")
	}
	if oldCert.KeyUsage&x509.KeyUsageDigitalSignature == 0 || len(oldCert.EmailAddresses) != 1 {
		return nil, nil, errors.New("old certificate is missing developer signing identity fields")
	}
	if crlRevokes(trust.IssuingCRL, oldCert.SerialNumber) {
		return nil, nil, errors.New("old developer certificate is already revoked")
	}
	policy, err := ParsePolicy(oldCert)
	if err != nil {
		return nil, nil, err
	}
	st, err := f.readState()
	if err != nil {
		return nil, nil, err
	}
	oldSerial := SerialHex(oldCert)
	foundActive := false
	for _, rec := range st.Issued {
		if rec.Serial == oldSerial && rec.Purpose == PurposeDeveloper && rec.Subject == oldCert.Subject.CommonName && !revoked(st, oldSerial) {
			foundActive = true
			break
		}
	}
	if !foundActive {
		return nil, nil, errors.New("old certificate is not an active developer certificate in this CA state")
	}
	csr, err := x509.ParseCertificateRequest(csrDER)
	if err != nil {
		return nil, nil, fmt.Errorf("parse replacement CSR: %w", err)
	}
	if err := csr.CheckSignature(); err != nil {
		return nil, nil, fmt.Errorf("replacement CSR signature: %w", err)
	}
	if csr.Subject.CommonName != oldCert.Subject.CommonName || len(csr.EmailAddresses) != 1 || csr.EmailAddresses[0] != oldCert.EmailAddresses[0] {
		return nil, nil, errors.New("replacement CSR must retain the old certificate identity")
	}
	newPub, ok := csr.PublicKey.(*ecdsa.PublicKey)
	oldPub, oldOK := oldCert.PublicKey.(*ecdsa.PublicKey)
	if !ok || newPub.Curve == nil || newPub.Curve.Params().Name != "P-256" || !oldOK || newPub.Equal(oldPub) {
		return nil, nil, errors.New("replacement CSR must use a new ECDSA P-256 key")
	}
	id := Identity{
		CommonName: oldCert.Subject.CommonName,
		Email:      oldCert.EmailAddresses[0],
		Namespaces: append([]string(nil), policy.Namespaces...),
		Kinds:      append([]string(nil), policy.Kinds...),
		NotBefore:  now.Add(-5 * time.Minute),
		NotAfter:   now.Add(365 * 24 * time.Hour),
	}
	return f.issueLeafReplacing(newPub, id, PurposeDeveloper, issuingPass, now, oldSerial)
}

func certPool(cert *x509.Certificate) *x509.CertPool {
	p := x509.NewCertPool()
	p.AddCert(cert)
	return p
}

func crlRevokes(crl *x509.RevocationList, serial *big.Int) bool {
	if crl == nil || serial == nil {
		return true
	}
	for _, entry := range crl.RevokedCertificateEntries {
		if entry.SerialNumber.Cmp(serial) == 0 {
			return true
		}
	}
	return false
}

// IssueCluster issues the certificate whose public key receives hybrid-encrypted secrets.
func (f Files) IssueCluster(commonName string, key *ecdsa.PrivateKey, issuingPass []byte, now time.Time) ([]byte, *x509.Certificate, error) {
	id := Identity{
		CommonName: commonName,
		NotBefore:  now.Add(-5 * time.Minute),
		NotAfter:   now.Add(365 * 24 * time.Hour),
	}
	return f.issueLeaf(&key.PublicKey, id, PurposeCluster, issuingPass, now)
}

// IssueServer issues a TLS certificate for the admission webhook.
func (f Files) IssueServer(commonName string, dnsNames []string, ips []net.IP, key *ecdsa.PrivateKey, issuingPass []byte, now time.Time) ([]byte, *x509.Certificate, error) {
	issuingKey, err := keystore.Load(f.path("issuing.key.kdai"), issuingPass)
	if err != nil {
		return nil, nil, err
	}
	issuing, err := readCert(f.path("issuing.crt"))
	if err != nil {
		return nil, nil, err
	}
	serial, err := randomSerial()
	if err != nil {
		return nil, nil, err
	}
	ski, err := subjectKeyID(&key.PublicKey)
	if err != nil {
		return nil, nil, err
	}
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: commonName, Organization: []string{"KDAI"}},
		NotBefore:             now.Add(-5 * time.Minute),
		NotAfter:              now.Add(365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyAgreement,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:              dnsNames,
		IPAddresses:           ips,
		BasicConstraintsValid: true,
		IsCA:                  false,
		SubjectKeyId:          ski,
		AuthorityKeyId:        issuing.SubjectKeyId,
		ExtraExtensions: []pkix.Extension{{
			Id: OIDPurpose, Value: []byte(PurposeServer),
		}},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, issuing, &key.PublicKey, issuingKey)
	if err != nil {
		return nil, nil, err
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, nil, err
	}
	if err := f.record(cert, PurposeServer, Policy{}); err != nil {
		return nil, nil, err
	}
	return der, cert, nil
}

func (f Files) issueLeaf(pub *ecdsa.PublicKey, id Identity, purpose string, issuingPass []byte, now time.Time) ([]byte, *x509.Certificate, error) {
	return f.issueLeafReplacing(pub, id, purpose, issuingPass, now, "")
}

func (f Files) issueLeafReplacing(pub *ecdsa.PublicKey, id Identity, purpose string, issuingPass []byte, now time.Time, replaceSerial string) ([]byte, *x509.Certificate, error) {
	if purpose == PurposeDeveloper {
		if err := validateIdentity(id, true); err != nil {
			return nil, nil, err
		}
	} else if id.CommonName == "" {
		return nil, nil, errors.New("common name is required")
	}
	if id.NotBefore.IsZero() {
		id.NotBefore = now.Add(-5 * time.Minute)
	}
	if id.NotAfter.IsZero() {
		id.NotAfter = now.Add(90 * 24 * time.Hour)
	}
	if !id.NotBefore.Before(id.NotAfter) {
		return nil, nil, errors.New("certificate notBefore must be before notAfter")
	}
	issuingKey, err := keystore.Load(f.path("issuing.key.kdai"), issuingPass)
	if err != nil {
		return nil, nil, err
	}
	issuing, err := readCert(f.path("issuing.crt"))
	if err != nil {
		return nil, nil, err
	}
	st, err := f.readState()
	if err != nil {
		return nil, nil, err
	}
	if purpose == PurposeDeveloper {
		for _, rec := range st.Issued {
			if rec.Subject == id.CommonName && rec.Purpose == PurposeDeveloper && rec.Serial != replaceSerial && !revoked(st, rec.Serial) {
				return nil, nil, fmt.Errorf("an unrevoked developer certificate already exists for %q", id.CommonName)
			}
		}
	}
	serial, err := randomSerial()
	if err != nil {
		return nil, nil, err
	}
	ski, err := subjectKeyID(pub)
	if err != nil {
		return nil, nil, err
	}
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		NotBefore:             id.NotBefore,
		NotAfter:              id.NotAfter,
		BasicConstraintsValid: true,
		IsCA:                  false,
		SubjectKeyId:          ski,
		AuthorityKeyId:        issuing.SubjectKeyId,
	}
	var pol Policy
	switch purpose {
	case PurposeDeveloper:
		pol = Policy{Namespaces: append([]string(nil), id.Namespaces...), Kinds: kindsOrDefault(id.Kinds)}
		polBytes, err := marshalPolicy(pol)
		if err != nil {
			return nil, nil, err
		}
		tmpl.Subject = pkix.Name{
			CommonName:         id.CommonName,
			Organization:       []string{"KDAI"},
			OrganizationalUnit: []string{"developers"},
		}
		tmpl.EmailAddresses = []string{id.Email}
		tmpl.KeyUsage = x509.KeyUsageDigitalSignature
		tmpl.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning}
		tmpl.ExtraExtensions = []pkix.Extension{
			{Id: OIDPolicy, Value: polBytes},
			{Id: OIDPurpose, Value: []byte(PurposeDeveloper)},
		}
	case PurposeCluster:
		tmpl.Subject = pkix.Name{CommonName: id.CommonName, Organization: []string{"KDAI"}}
		tmpl.KeyUsage = x509.KeyUsageKeyAgreement
		tmpl.ExtraExtensions = []pkix.Extension{{Id: OIDPurpose, Value: []byte(PurposeCluster)}}
	default:
		return nil, nil, fmt.Errorf("unknown purpose %q", purpose)
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, issuing, pub, issuingKey)
	if err != nil {
		return nil, nil, err
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, nil, err
	}
	if err := f.record(cert, purpose, pol); err != nil {
		return nil, nil, err
	}
	return der, cert, nil
}

func kindsOrDefault(kinds []string) []string {
	if len(kinds) == 0 {
		return DefaultKinds()
	}
	out := append([]string(nil), kinds...)
	slices.Sort(out)
	return out
}

func validateIdentity(id Identity, requireNS bool) error {
	if !validName(id.CommonName) {
		return fmt.Errorf("common name %q must be a single DNS label", id.CommonName)
	}
	if id.Email == "" || !stringsContainsAt(id.Email) {
		return errors.New("email address is required")
	}
	if requireNS && len(id.Namespaces) == 0 {
		return errors.New("at least one namespace is required")
	}
	for _, ns := range id.Namespaces {
		if !validName(ns) {
			return fmt.Errorf("namespace %q is not a DNS label", ns)
		}
	}
	for _, k := range id.Kinds {
		if !validKind(k) {
			return fmt.Errorf("kind %q is not allowed", k)
		}
	}
	return nil
}

func validName(s string) bool {
	if len(s) < 1 || len(s) > 63 {
		return false
	}
	for i, c := range s {
		ok := (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-'
		if !ok {
			return false
		}
		if (i == 0 || i == len(s)-1) && c == '-' {
			return false
		}
	}
	return true
}

func validKind(s string) bool {
	if len(s) < 1 || len(s) > 63 {
		return false
	}
	for _, c := range s {
		if (c < 'A' || c > 'Z') && (c < 'a' || c > 'z') {
			return false
		}
	}
	return true
}

func stringsContainsAt(s string) bool {
	at := -1
	for i, c := range s {
		if c == '@' {
			if at >= 0 {
				return false
			}
			at = i
		}
	}
	return at > 0 && at < len(s)-1
}

func subjectKeyID(pub any) ([]byte, error) {
	b, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return nil, err
	}
	// SHA-1 is only a key identifier here, as in RFC 5280. It is not used as a
	// security hash. Signatures and fingerprints use SHA-256.
	sum := sha1.Sum(b)
	return sum[:], nil
}

func randomSerial() (*big.Int, error) {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return nil, err
	}
	b[0] &= 0x7f
	if new(big.Int).SetBytes(b).Sign() == 0 {
		b[15] = 1
	}
	return new(big.Int).SetBytes(b), nil
}

func selfSignCA(cn string, key *ecdsa.PrivateKey, life time.Duration, pathLen int, pathZero bool, now time.Time) ([]byte, *x509.Certificate, error) {
	serial, err := randomSerial()
	if err != nil {
		return nil, nil, err
	}
	ski, err := subjectKeyID(&key.PublicKey)
	if err != nil {
		return nil, nil, err
	}
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: cn, Organization: []string{"KDAI"}},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(life),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLen:            pathLen,
		MaxPathLenZero:        pathZero,
		SubjectKeyId:          ski,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return nil, nil, err
	}
	cert, err := x509.ParseCertificate(der)
	return der, cert, err
}

func signCA(cn string, key *ecdsa.PrivateKey, parent *x509.Certificate, parentKey *ecdsa.PrivateKey, life time.Duration, pathLen int, pathZero bool, now time.Time) ([]byte, *x509.Certificate, error) {
	serial, err := randomSerial()
	if err != nil {
		return nil, nil, err
	}
	ski, err := subjectKeyID(&key.PublicKey)
	if err != nil {
		return nil, nil, err
	}
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: cn, Organization: []string{"KDAI"}},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(life),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLen:            pathLen,
		MaxPathLenZero:        pathZero,
		SubjectKeyId:          ski,
		AuthorityKeyId:        parent.SubjectKeyId,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, &key.PublicKey, parentKey)
	if err != nil {
		return nil, nil, err
	}
	cert, err := x509.ParseCertificate(der)
	return der, cert, err
}

func mustParse(der []byte) *x509.Certificate {
	c, err := x509.ParseCertificate(der)
	if err != nil {
		panic(err)
	}
	return c
}

func marshalPolicy(p Policy) ([]byte, error) {
	ns := append([]string(nil), p.Namespaces...)
	kinds := append([]string(nil), p.Kinds...)
	slices.Sort(ns)
	slices.Sort(kinds)
	p.Namespaces = ns
	p.Kinds = kinds
	b, err := json.Marshal(p)
	if err != nil {
		return nil, err
	}
	return b, nil
}

// ParsePolicy reads the deployment policy extension. A missing extension is an error.
func ParsePolicy(cert *x509.Certificate) (Policy, error) {
	var raw []byte
	for _, ext := range cert.Extensions {
		if ext.Id.Equal(OIDPolicy) {
			if raw != nil {
				return Policy{}, errors.New("duplicate policy extension")
			}
			raw = ext.Value
		}
	}
	if raw == nil {
		return Policy{}, errors.New("certificate has no deployment policy")
	}
	var p Policy
	if err := json.Unmarshal(raw, &p); err != nil {
		return Policy{}, fmt.Errorf("policy extension: %w", err)
	}
	if len(p.Namespaces) == 0 || len(p.Kinds) == 0 {
		return Policy{}, errors.New("deployment policy is empty")
	}
	return p, nil
}

// Purpose reads the KDAI purpose extension.
func Purpose(cert *x509.Certificate) (string, error) {
	var raw []byte
	for _, ext := range cert.Extensions {
		if ext.Id.Equal(OIDPurpose) {
			if raw != nil {
				return "", errors.New("duplicate purpose extension")
			}
			raw = ext.Value
		}
	}
	if raw == nil {
		return "", errors.New("certificate has no KDAI purpose")
	}
	switch string(raw) {
	case PurposeDeveloper, PurposeCluster, PurposeServer:
		return string(raw), nil
	default:
		return "", fmt.Errorf("unknown certificate purpose %q", raw)
	}
}

// Fingerprint is SHA-256 of the certificate DER, hex encoded.
func Fingerprint(cert *x509.Certificate) string {
	sum := sha256.Sum256(cert.Raw)
	return hex.EncodeToString(sum[:])
}

// SerialHex encodes a certificate serial number.
func SerialHex(cert *x509.Certificate) string {
	return hex.EncodeToString(cert.SerialNumber.Bytes())
}

func writePEM(path, typ string, der []byte) error {
	b := pem.EncodeToMemory(&pem.Block{Type: typ, Bytes: der})
	return os.WriteFile(path, b, 0o644)
}

func readCert(path string) (*x509.Certificate, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	certs, err := ParseCertsPEM(b)
	if err != nil {
		return nil, err
	}
	if len(certs) != 1 {
		return nil, fmt.Errorf("%s: expected one certificate", path)
	}
	return certs[0], nil
}

// ParseCertsPEM decodes every CERTIFICATE block.
func ParseCertsPEM(b []byte) ([]*x509.Certificate, error) {
	var out []*x509.Certificate
	rest := b
	for {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		if block.Type != "CERTIFICATE" {
			continue
		}
		c, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	if len(out) == 0 {
		return nil, errors.New("no certificates in PEM")
	}
	return out, nil
}

func readCRL(path string) (*x509.RevocationList, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	block, _ := pem.Decode(b)
	if block == nil || block.Type != "X509 CRL" {
		return nil, fmt.Errorf("%s: expected an X509 CRL", path)
	}
	return x509.ParseRevocationList(block.Bytes)
}

// EncodeCertPEM returns a CERTIFICATE block.
func EncodeCertPEM(der []byte) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

// EncodeCSRPEM returns a CERTIFICATE REQUEST block.
func EncodeCSRPEM(der []byte) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der})
}
