// Package spnego authenticates Windows machines with Kerberos (SPNEGO over
// HTTP, RFC 4559) and returns the result as an xcep.Identity. It is
// optional: implement xcep.Authenticator yourself to authenticate in
// another way.
//
// NTLM is never accepted. Only computer accounts get Identity.Computer;
// the rules for that and for the device name can be replaced with
// WithNameRules.
package spnego

import (
	"bytes"
	"encoding/base64"
	"errors"
	"fmt"
	"log"
	"log/slog"
	"net/http"
	"strings"

	"github.com/jcmturner/goidentity/v6"
	"github.com/jcmturner/gokrb5/v8/keytab"
	"github.com/jcmturner/gokrb5/v8/service"
	gokrb5spnego "github.com/jcmturner/gokrb5/v8/spnego"

	"github.com/crazmoe/go-xcep"
)

// Authenticator checks Kerberos tickets against a keytab.
type Authenticator struct {
	kt  *keytab.Keytab
	spn string
	// bridge passes the Kerberos library's messages to the log (debug
	// level). Without it the reason for a rejected ticket stays invisible,
	// and when setting up a keytab that is the only useful clue.
	bridge     *log.Logger
	isComputer func(principal string) bool
	normalize  func(principal string) string
}

// Option changes a default of New.
type Option func(*Authenticator)

// WithNameRules replaces the rules that decide whether a principal is a
// computer account and how it becomes a device name. A nil function keeps
// the default (IsComputerAccount, DeviceName).
func WithNameRules(isComputer func(principal string) bool, normalize func(principal string) string) Option {
	return func(a *Authenticator) {
		if isComputer != nil {
			a.isComputer = isComputer
		}
		if normalize != nil {
			a.normalize = normalize
		}
	}
}

// New loads the keytab. servicePrincipal may be empty; then the matching
// keytab entry is used. logger may be nil.
func New(keytabFile, servicePrincipal string, logger *slog.Logger, opts ...Option) (*Authenticator, error) {
	keytabFile = strings.TrimSpace(keytabFile)
	if keytabFile == "" {
		return nil, errors.New("spnego: no keytab given")
	}
	kt, err := keytab.Load(keytabFile)
	if err != nil {
		return nil, fmt.Errorf("spnego: cannot load keytab %q: %w", keytabFile, err)
	}
	return newWithKeytab(kt, servicePrincipal, logger, opts...), nil
}

func newWithKeytab(kt *keytab.Keytab, servicePrincipal string, logger *slog.Logger, opts ...Option) *Authenticator {
	if logger == nil {
		logger = slog.New(slog.DiscardHandler)
	}
	a := &Authenticator{
		kt:         kt,
		spn:        strings.TrimSpace(servicePrincipal),
		bridge:     slog.NewLogLogger(logger.Handler(), slog.LevelDebug),
		isComputer: IsComputerAccount,
		normalize:  DeviceName,
	}
	for _, o := range opts {
		o(a)
	}
	return a
}

// authError is a failed authentication with a hint for the log.
type authError struct {
	msg, hint string
}

func (e *authError) Error() string { return e.msg }
func (e *authError) Hint() string  { return e.hint }

// ErrNTLM reports that the client sent NTLM instead of a Kerberos ticket.
var ErrNTLM error = &authError{
	msg:  "client sent NTLM, not a Kerberos ticket",
	hint: "check the SPN HTTP/<host of the policy URL> (setspn -Q) and that the policy URL in Group Policy uses exactly this host name",
}

// ErrInvalidTicket reports a ticket that was not accepted.
var ErrInvalidTicket error = &authError{
	msg:  "Kerberos ticket not accepted",
	hint: "see the preceding SPNEGO debug line; common cause: the keytab lacks the SPN HTTP/<host of the policy URL>",
}

// Authenticate implements xcep.Authenticator. On error the response has
// been written: 401 with "WWW-Authenticate: Negotiate".
func (a *Authenticator) Authenticate(w http.ResponseWriter, r *http.Request) (xcep.Identity, error) {
	if IsNTLMRequest(r) {
		w.Header().Set("WWW-Authenticate", "Negotiate")
		http.Error(w, "401 Unauthorized: Kerberos ticket required, NTLM is not accepted", http.StatusUnauthorized)
		return xcep.Identity{}, ErrNTLM
	}
	principal, realm, ok := a.check(w, r)
	if !ok {
		if r.Header.Get("Authorization") != "" {
			return xcep.Identity{}, ErrInvalidTicket
		}
		return xcep.Identity{}, xcep.ErrChallenge
	}
	id := xcep.Identity{Principal: principal, Realm: realm, Device: principal}
	if a.isComputer(principal) {
		id.Computer = true
		id.Device = a.normalize(principal)
	}
	return id, nil
}

// check validates the ticket and returns the principal as written in the
// ticket ("PC-01$"). On failure the Kerberos library has already written
// the response, including the intermediate SPNEGO steps.
func (a *Authenticator) check(w http.ResponseWriter, r *http.Request) (string, string, bool) {
	var name, realm string
	inner := http.HandlerFunc(func(_ http.ResponseWriter, ir *http.Request) {
		id := goidentity.FromHTTPRequestContext(ir)
		if id == nil {
			return
		}
		name = id.UserName()
		realm = id.Domain()
	})

	opts := []func(*service.Settings){service.Logger(a.bridge)}
	if a.spn != "" {
		opts = append(opts, service.KeytabPrincipal(a.spn))
	}
	gokrb5spnego.SPNEGOKRB5Authenticate(inner, a.kt, opts...).ServeHTTP(w, r)

	if strings.TrimSpace(name) == "" {
		return "", "", false
	}
	return name, realm, true
}

// IsComputerAccount is the default rule for computer accounts: "PC-01$"
// (Windows, SSSD) or "host/pc-01.example.com" (Linux keytab from adcli).
// A user account has neither a trailing "$" nor a "host/" prefix.
func IsComputerAccount(principal string) bool {
	principal = strings.TrimSpace(principal)
	if strings.HasSuffix(principal, "$") && len(principal) > 1 {
		return true
	}
	return len(principal) > 5 && strings.EqualFold(principal[:5], "host/")
}

// DeviceName is the default device name rule: a leading "host/" and a
// trailing "$" are removed, everything else stays ("PC-01$" becomes
// "PC-01").
func DeviceName(principal string) string {
	if len(principal) >= 5 && strings.EqualFold(principal[:5], "host/") {
		principal = principal[5:]
	}
	return strings.TrimSuffix(principal, "$")
}

// ntlmSignature starts every NTLM message (MS-NLMP 2.2.1), either at the
// very beginning or inside the mechToken of a SPNEGO NegTokenInit.
var ntlmSignature = []byte("NTLMSSP\x00")

// IsNTLMRequest reports whether the client sent NTLM instead of Kerberos
// under "Negotiate". Windows silently falls back to it when it gets no
// ticket for the service name; the Kerberos library then only reports
// "not a valid SPNEGO token", which looks like a broken keytab.
func IsNTLMRequest(r *http.Request) bool {
	for _, v := range r.Header.Values("Authorization") {
		if len(v) < 10 || !strings.EqualFold(v[:10], "negotiate ") {
			continue
		}
		raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(v[10:]))
		if err != nil {
			return false
		}
		return bytes.Contains(raw, ntlmSignature)
	}
	return false
}
