package xcep

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"
)

// Test environment: an in-memory CA (Issuer and ResponseSigner) and an
// Authorizer with typical rules (issued by this CA, same device, not
// revoked, directory lookup, device block after revocation). The tests
// check the protocol, not a real CA.

type certInfo struct {
	Serial     string
	CommonName string
	IssuedAt   time.Time
	ExpiresAt  time.Time
}

type testCA struct {
	mu        sync.Mutex
	root      *x509.Certificate
	inter     *x509.Certificate
	interKey  *ecdsa.PrivateKey
	override  *x509.Certificate // current intermediate after a "rollover"
	issued    map[string]*x509.Certificate
	revoked   map[string]bool
	blocked   map[string]time.Time
	requestID int64
}

func newTestCA(t *testing.T) *testCA {
	t.Helper()
	rootKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	interKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	now := time.Now()
	rootT := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Test Root"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(3650 * 24 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	rootDER, err := x509.CreateCertificate(rand.Reader, rootT, rootT, &rootKey.PublicKey, rootKey)
	if err != nil {
		t.Fatal(err)
	}
	root, _ := x509.ParseCertificate(rootDER)
	interT := &x509.Certificate{
		SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "Test Intermediate"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(1825 * 24 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, MaxPathLenZero: true,
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	interDER, err := x509.CreateCertificate(rand.Reader, interT, root, &interKey.PublicKey, rootKey)
	if err != nil {
		t.Fatal(err)
	}
	inter, _ := x509.ParseCertificate(interDER)
	return &testCA{root: root, inter: inter, interKey: interKey,
		issued: map[string]*x509.Certificate{}, revoked: map[string]bool{}, blocked: map[string]time.Time{}}
}

func (c *testCA) IssuingChain() (*x509.Certificate, *x509.Certificate) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.override != nil {
		return c.override, c.root
	}
	return c.inter, c.root
}

func (c *testCA) SigningChain() ([]*x509.Certificate, crypto.Signer, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return []*x509.Certificate{c.inter, c.root}, c.interKey, nil
}

// setRolledOver makes the policy name another intermediate than the one
// that signed the existing certificates.
func (c *testCA) setRolledOver(inter *x509.Certificate) {
	c.mu.Lock()
	c.override = inter
	c.mu.Unlock()
}

func (c *testCA) Issue(_ context.Context, csr *x509.CertificateRequest, d Decision, ext []pkix.Extension) (*Issued, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	serial, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 120))
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber: serial, Subject: pkix.Name{CommonName: d.CommonName}, DNSNames: d.DNSNames,
		NotBefore: now.Add(-time.Minute), NotAfter: now.Add(90 * 24 * time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		ExtraExtensions: ext,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, c.inter, csr.PublicKey, c.interKey)
	if err != nil {
		return nil, err
	}
	cert, _ := x509.ParseCertificate(der)
	c.issued[serial.String()] = cert
	c.requestID++
	return &Issued{DER: der, Serial: serial, RequestID: c.requestID}, nil
}

// RevokeCert revokes the certificate and blocks the device.
func (c *testCA) RevokeCert(_ context.Context, serial string, _ int) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.revoked[serial] = true
	if cert := c.issued[serial]; cert != nil {
		c.blocked[strings.ToLower(cert.Subject.CommonName)] = time.Now()
	}
	return nil
}

func (c *testCA) ReleaseDevice(_ context.Context, cn string) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	delete(c.blocked, strings.ToLower(cn))
	return nil
}

func (c *testCA) ListCertificates(context.Context) ([]certInfo, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	var out []certInfo
	for s, cert := range c.issued {
		out = append(out, certInfo{Serial: s, CommonName: cert.Subject.CommonName, IssuedAt: cert.NotBefore, ExpiresAt: cert.NotAfter})
	}
	return out, nil
}

type computerInfo struct {
	Found       bool
	DNSHostName string
	Disabled    bool
}

type fakeDirectory struct {
	info computerInfo
	err  error
}

// testAuthorizer implements typical rules of a deployment.
type testAuthorizer struct {
	ca               *testCA
	dir              *fakeDirectory
	requireDirectory bool
}

func (a *testAuthorizer) VerifyRenewal(_ context.Context, id Identity, old *x509.Certificate) error {
	a.ca.mu.Lock()
	stored := a.ca.issued[old.SerialNumber.String()]
	revoked := a.ca.revoked[old.SerialNumber.String()]
	a.ca.mu.Unlock()
	switch {
	case stored == nil, !bytes.Equal(stored.Raw, old.Raw):
		return Deny("renewal_foreign", "renewal with foreign certificate denied", "Renewal certificate was not issued by this CA")
	case !strings.EqualFold(old.Subject.CommonName, id.Device):
		return Deny("renewal_other_device", "renewal for another device denied", "Renewal certificate belongs to another device")
	case revoked:
		return Deny("renewal_revoked", "renewal with revoked certificate denied", "Renewal certificate is revoked")
	}
	return nil
}

func (a *testAuthorizer) Authorize(_ context.Context, req *EnrollRequest) (Decision, error) {
	id := req.Identity
	dns := strings.ToLower(id.Device)
	if id.Realm != "" {
		dns += "." + strings.ToLower(id.Realm)
	}
	if a.dir != nil {
		switch {
		case a.dir.err != nil:
			if a.requireDirectory {
				return Decision{}, Internal("directory unreachable, issuance denied", "Directory lookup failed", a.dir.err)
			}
		case !a.dir.info.Found:
			if a.requireDirectory {
				return Decision{}, Deny("not_in_directory", "computer account not found in directory", "Computer account not found in directory")
			}
		case a.dir.info.Disabled:
			return Decision{}, Deny("account_disabled", "computer account is disabled", "Computer account is disabled")
		case a.dir.info.DNSHostName != "":
			dns = a.dir.info.DNSHostName
		}
	}
	a.ca.mu.Lock()
	_, blocked := a.ca.blocked[strings.ToLower(id.Device)]
	a.ca.mu.Unlock()
	if blocked {
		f := Deny("device_blocked", "device blocked after revocation", "Device is blocked after revocation")
		f.DNSNames = []string{dns}
		return Decision{}, f
	}
	return Decision{CommonName: id.Device, DNSNames: []string{dns}}, nil
}

// fakeKerberos behaves like spnego.Authenticator with a fixed ticket:
// without an Authorization header it answers 401 Negotiate.
type fakeKerberos struct {
	principal string
	realm     string
}

func (f fakeKerberos) Authenticate(w http.ResponseWriter, r *http.Request) (Identity, error) {
	if r.Header.Get("Authorization") == "" {
		w.Header().Set("WWW-Authenticate", "Negotiate")
		w.WriteHeader(http.StatusUnauthorized)
		return Identity{}, ErrChallenge
	}
	id := Identity{Principal: f.principal, Realm: f.realm, Device: f.principal}
	if strings.HasSuffix(f.principal, "$") {
		id.Computer = true
		id.Device = strings.TrimSuffix(f.principal, "$")
	}
	return id, nil
}
