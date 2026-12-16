package xcep

import (
	"context"
	"crypto"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
	"net/http"
	"time"
)

// Identity is an authenticated caller.
type Identity struct {
	// Principal is the name from the ticket, e.g. "PC-01$".
	Principal string
	Realm     string
	// Computer reports that the identity is a computer account. Only
	// computers get certificates; any account may read the policy.
	Computer bool
	// Device is the device name, e.g. "PC-01". It is a suggestion for the
	// certificate's common name; the Authorizer decides.
	Device string
}

// Authenticator authenticates a request.
//
// On error Authenticate has already written the response (usually 401 with
// "WWW-Authenticate: Negotiate"), and the server writes nothing more.
// ErrChallenge means the request carried no credentials and the client was
// asked for them; it is not counted as a failure. Any other error is a
// failed authentication. If the error has a Hint() string method, the hint
// is logged.
type Authenticator interface {
	Authenticate(w http.ResponseWriter, r *http.Request) (Identity, error)
}

// ErrChallenge reports a request without credentials that was answered
// with an authentication challenge.
var ErrChallenge = errors.New("xcep: authentication challenge sent")

// EnrollRequest is a validated request: the PKCS#10 signature and, for a
// renewal, the signature with the old key have been verified, and the key
// meets the policy's minimum size.
type EnrollRequest struct {
	Identity Identity
	CSR      *x509.CertificateRequest
	// RenewalCert is the old certificate of a renewal. It has already
	// passed Authorizer.VerifyRenewal.
	RenewalCert *x509.Certificate
	// Diag holds what the client sent besides the CSR (template, key,
	// provider), as far as it could be read.
	Diag RequestDiag
	// Remote is the client address (http.Request.RemoteAddr).
	Remote string
}

// Decision sets the names in the certificate. Names from the CSR are never
// used.
type Decision struct {
	CommonName string
	DNSNames   []string
}

// Authorizer decides about a request.
//
// Errors from both methods are normally *Failure (see Deny and Internal);
// any other error is treated as an internal error.
type Authorizer interface {
	// VerifyRenewal checks the old certificate of a renewal: was it issued
	// by this CA, does it belong to this device, is it unrevoked? Proof of
	// possession of its key has already been checked.
	VerifyRenewal(ctx context.Context, id Identity, old *x509.Certificate) error

	// Authorize decides whether to issue and with which names.
	Authorize(ctx context.Context, req *EnrollRequest) (Decision, error)
}

// Issued is an issued certificate.
type Issued struct {
	DER    []byte
	Serial *big.Int
	// RequestID is returned to the client as the WSTEP request ID.
	RequestID int64
}

// Issuer issues and stores a certificate. extensions carries the
// certificate template extension by which Windows maps the certificate to
// its template; it must be copied into the certificate unchanged.
type Issuer interface {
	Issue(ctx context.Context, csr *x509.CertificateRequest, d Decision, extensions []pkix.Extension) (*Issued, error)
}

// ResponseSigner returns the issuing CA: chain[0] appears in the policy and
// signs the CMC response with key; the rest of the chain (up to the root)
// is attached to the response. Certificate and key must match, also during
// a CA rollover. The key is only used as a crypto.Signer and may live in an
// HSM.
type ResponseSigner interface {
	SigningChain() (chain []*x509.Certificate, key crypto.Signer, err error)
}

// Failure is a denial or an internal error with a message for the log and
// one for the client.
type Failure struct {
	// Denied: Windows reports "template denied" (a sender fault).
	// Otherwise the server reports an internal error.
	Denied bool
	// Code is a fixed, machine-readable reason for events and audit logs,
	// e.g. "device_blocked".
	Code string
	// Reason goes to the log, Fault into the SOAP fault sent to the client.
	Reason string
	Fault  string
	Err    error
	// Args are extra log attributes (key, value, ...).
	Args []any
	// DNSNames: the names that would have been issued, for the event.
	DNSNames []string
}

func (f *Failure) Error() string {
	if f.Err != nil {
		return f.Reason + ": " + f.Err.Error()
	}
	return f.Reason
}

func (f *Failure) Unwrap() error { return f.Err }

// Deny returns a denial ("template denied").
func Deny(code, reason, fault string, args ...any) *Failure {
	return &Failure{Denied: true, Code: code, Reason: reason, Fault: fault, Args: args}
}

// Internal returns an internal error.
func Internal(reason, fault string, err error, args ...any) *Failure {
	return &Failure{Reason: reason, Fault: fault, Err: err, Args: args}
}

// Codes of denials issued by the server itself.
const (
	CodeNotComputer = "not_computer"
)

// EventKind tells events apart.
type EventKind int

const (
	EventIssued EventKind = iota + 1
	EventDenied
)

// Event reports an issuance or a denial ("template denied") to an observer
// outside the package, such as an audit log.
type Event struct {
	Kind     EventKind
	Identity Identity
	DNSNames []string
	// Serial and NotAfter are set for EventIssued.
	Serial   string
	NotAfter time.Time
	Remote   string
	Renewal  bool
	// Code and Reason are set for EventDenied.
	Code   string
	Reason string
}

// Options connects the server to authentication, authorization and the CA.
type Options struct {
	Authenticator Authenticator
	Authorizer    Authorizer
	Issuer        Issuer
	Signer        ResponseSigner
	// OnEvent is optional. It runs inside the request, so it should be
	// fast and must not block.
	OnEvent func(ctx context.Context, e Event)
}
