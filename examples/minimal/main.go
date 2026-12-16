// Command minimal is a small, self-contained XCEP/WSTEP server for trying
// out go-xcep against a domain-joined Windows machine.
//
// It is NOT a CA for production: the CA key lives in memory and is created
// on every start, nothing is stored, nothing can be revoked. Use it to see
// the protocol work, then plug in your own Authorizer and Issuer.
//
//	minimal -url https://pki.example.com:8443 -keytab http.keytab \
//	        -cert tls.pem -key tls-key.pem
//
// Requirements on the Windows side: the SPN HTTP/<host of -url> belongs to
// the account whose keys are in the keytab, the TLS certificate is trusted,
// and Group Policy points certificate autoenrollment at the policy URL that
// the program prints on startup.
package main

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"flag"
	"log/slog"
	"math/big"
	"net/http"
	"os"
	"strings"
	"sync/atomic"
	"time"

	"github.com/crazmoe/go-xcep"
	"github.com/crazmoe/go-xcep/spnego"
)

func main() {
	publicURL := flag.String("url", "", "public base URL, e.g. https://pki.example.com:8443")
	keytab := flag.String("keytab", "", "keytab with the HTTP/<host> service key")
	certFile := flag.String("cert", "", "TLS certificate (PEM)")
	keyFile := flag.String("key", "", "TLS key (PEM)")
	listen := flag.String("listen", ":8443", "listen address")
	flag.Parse()

	logger := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelDebug}))

	ca, err := newMemoryCA()
	if err != nil {
		logger.Error("cannot create CA", "error", err)
		os.Exit(1)
	}
	krb, err := spnego.New(*keytab, "", logger)
	if err != nil {
		logger.Error("cannot load keytab", "error", err)
		os.Exit(1)
	}
	srv, err := xcep.NewServer(xcep.Config{
		PublicURL:    *publicURL,
		IDNamespace:  "example.com/minimal",
		ValidityDays: 30,
		AutoEnroll:   true,
	}, xcep.Options{
		Authenticator: krb,
		Authorizer:    allowComputers{ca: ca},
		Issuer:        ca,
		Signer:        ca,
		OnEvent: func(_ context.Context, e xcep.Event) {
			logger.Info("event", "kind", e.Kind, "device", e.Identity.Device, "code", e.Code)
		},
	}, logger.With("subsystem", "xcep"))
	if err != nil {
		logger.Error("invalid configuration", "error", err)
		os.Exit(1)
	}
	if w := srv.RenewalWarning(); w != "" {
		logger.Warn(w)
	}

	mux := http.NewServeMux()
	for path, h := range srv.Routes() {
		mux.HandleFunc(path, h)
	}
	logger.Info("listening", "addr", *listen, "policy_url", srv.PolicyURL())
	hs := &http.Server{Addr: *listen, Handler: mux, ReadHeaderTimeout: 10 * time.Second}
	if err := hs.ListenAndServeTLS(*certFile, *keyFile); err != nil {
		logger.Error("server stopped", "error", err)
		os.Exit(1)
	}
}

// allowComputers issues to every authenticated computer account, named
// after the device and the Kerberos realm. A real Authorizer would check a
// directory, a block list and, for renewals, its own certificate store.
type allowComputers struct{ ca *memoryCA }

// VerifyRenewal accepts an old certificate signed by this CA run for the
// same device. The memory CA forgets everything on restart, so a real
// implementation would look the serial up in its store and check
// revocation.
func (a allowComputers) VerifyRenewal(_ context.Context, id xcep.Identity, old *x509.Certificate) error {
	if err := old.CheckSignatureFrom(a.ca.cert); err != nil {
		return xcep.Deny("renewal_foreign", "renewal certificate not issued by this CA", "Renewal certificate was not issued by this CA")
	}
	if !strings.EqualFold(old.Subject.CommonName, id.Device) {
		return xcep.Deny("renewal_other_device", "renewal certificate belongs to another device", "Renewal certificate belongs to another device")
	}
	return nil
}

func (allowComputers) Authorize(_ context.Context, req *xcep.EnrollRequest) (xcep.Decision, error) {
	id := req.Identity
	dns := strings.ToLower(id.Device)
	if id.Realm != "" {
		dns += "." + strings.ToLower(id.Realm)
	}
	return xcep.Decision{CommonName: id.Device, DNSNames: []string{dns}}, nil
}

// memoryCA is a throwaway CA. It implements xcep.Issuer and
// xcep.ResponseSigner.
type memoryCA struct {
	cert   *x509.Certificate
	key    *ecdsa.PrivateKey
	nextID atomic.Int64
}

func newMemoryCA() (*memoryCA, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "go-xcep minimal example CA"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(365 * 24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return nil, err
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, err
	}
	return &memoryCA{cert: cert, key: key}, nil
}

func (c *memoryCA) SigningChain() ([]*x509.Certificate, crypto.Signer, error) {
	return []*x509.Certificate{c.cert}, c.key, nil
}

func (c *memoryCA) Issue(_ context.Context, csr *x509.CertificateRequest, d xcep.Decision, ext []pkix.Extension) (*xcep.Issued, error) {
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
	if err != nil {
		return nil, err
	}
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber:    serial,
		Subject:         pkix.Name{CommonName: d.CommonName},
		DNSNames:        d.DNSNames,
		NotBefore:       now.Add(-5 * time.Minute),
		NotAfter:        now.Add(30 * 24 * time.Hour),
		KeyUsage:        x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:     []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		ExtraExtensions: ext, // the template extension, unchanged
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, c.cert, csr.PublicKey, c.key)
	if err != nil {
		return nil, err
	}
	return &xcep.Issued{DER: der, Serial: serial, RequestID: c.nextID.Add(1)}, nil
}
