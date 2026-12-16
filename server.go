package xcep

import (
	"context"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
)

// Server serves XCEP policy and WSTEP enrollment requests.
type Server struct {
	cfg    Config
	ident  policyIdentity
	opts   Options
	logger *slog.Logger

	policyRequests uint64
	enrollRequests uint64
	renewals       uint64
	issued         uint64
	authFailures   uint64
	denied         uint64
	errorsTotal    uint64
}

// NewServer creates a server. Authenticator, Authorizer, Issuer and Signer
// are required. Config is defaulted and validated. logger may be nil; the
// server adds no attributes of its own, so add e.g. a "subsystem"
// attribute with logger.With before passing it in.
func NewServer(cfg Config, opts Options, logger *slog.Logger) (*Server, error) {
	cfg.ApplyDefaults()
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	if opts.Authenticator == nil || opts.Authorizer == nil || opts.Issuer == nil || opts.Signer == nil {
		return nil, errors.New("xcep: Authenticator, Authorizer, Issuer and Signer are required")
	}
	if logger == nil {
		logger = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	ident, err := derivePolicyIdentity(cfg)
	if err != nil {
		return nil, err
	}
	return &Server{
		cfg:    cfg,
		ident:  ident,
		opts:   opts,
		logger: logger,
	}, nil
}

// Routes returns the handlers for PolicyPath and EnrollPath. Serve them
// over HTTPS.
func (m *Server) Routes() map[string]http.HandlerFunc {
	return map[string]http.HandlerFunc{
		PolicyPath: m.handlePolicy,
		EnrollPath: m.handleEnroll,
	}
}

// RenewalWarning reports a renewal period with which Windows does not
// renew (see Config.RenewalWarning).
func (m *Server) RenewalWarning() string { return m.cfg.RenewalWarning() }

// PolicyURL is the address to enter in Group Policy.
func (m *Server) PolicyURL() string { return m.cfg.PolicyURL() }

// Stats returns the request counters, e.g. for metrics.
func (m *Server) Stats() (policy, enroll, renewals, issued, authFailures, denied, errs uint64) {
	return atomic.LoadUint64(&m.policyRequests), atomic.LoadUint64(&m.enrollRequests),
		atomic.LoadUint64(&m.renewals), atomic.LoadUint64(&m.issued),
		atomic.LoadUint64(&m.authFailures), atomic.LoadUint64(&m.denied),
		atomic.LoadUint64(&m.errorsTotal)
}

func (m *Server) emit(ctx context.Context, e Event) {
	if m.opts.OnEvent != nil {
		m.opts.OnEvent(ctx, e)
	}
}

// hinter is an error with a hint for the log (see Authenticator).
type hinter interface{ Hint() string }

// authenticate requires a valid authentication. With requireComputer it
// must belong to a computer account (enrollment); any account may read the
// policy, because "Validate" in Group Policy and certutil run in the
// administrator's user context. On false the response has been written.
func (m *Server) authenticate(w http.ResponseWriter, r *http.Request, msgID string, requireComputer bool) (Identity, bool) {
	id, err := m.opts.Authenticator.Authenticate(w, r)
	if err != nil {
		if errors.Is(err, ErrChallenge) {
			// The first request without a ticket regularly ends here with
			// 401 Negotiate; Windows then retries with a ticket.
			m.logger.Debug("xcep: request without credentials, challenge sent", "path", r.URL.Path, "remote_addr", r.RemoteAddr)
			return Identity{}, false
		}
		atomic.AddUint64(&m.authFailures, 1)
		args := []any{"path", r.URL.Path, "remote_addr", r.RemoteAddr, "user_agent", r.UserAgent()}
		var h hinter
		if errors.As(err, &h) && h.Hint() != "" {
			args = append(args, "hint", h.Hint())
		}
		m.logger.Warn("xcep: authentication failed: "+err.Error(), args...)
		return Identity{}, false
	}
	if !id.Computer && requireComputer {
		atomic.AddUint64(&m.denied, 1)
		m.logger.Warn("xcep: enrollment by a non-computer account denied, the template is for computers only",
			"principal", id.Principal, "realm", id.Realm, "remote_addr", r.RemoteAddr)
		m.emit(r.Context(), Event{Kind: EventDenied, Identity: id, Remote: r.RemoteAddr,
			Code: CodeNotComputer, Reason: "not a computer account"})
		writeFault(w, msgID, true, hrTemplateDenied,
			fmt.Sprintf("Principal %q is not a computer account; this template is for computers only", id.Principal))
		return Identity{}, false
	}
	return id, true
}

func (m *Server) readSOAP(w http.ResponseWriter, r *http.Request) (*soapRequest, bool) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return nil, false
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 256<<10))
	if err != nil {
		atomic.AddUint64(&m.errorsTotal, 1)
		http.Error(w, "Request too large or unreadable", http.StatusBadRequest)
		return nil, false
	}
	req, err := parseSOAP(body)
	if err != nil {
		atomic.AddUint64(&m.errorsTotal, 1)
		m.logger.Warn("xcep: malformed SOAP message", "remote_addr", r.RemoteAddr, "error", err)
		writeFault(w, "", true, hrBadData, "Malformed SOAP message")
		return nil, false
	}
	return req, true
}

// issuingCA returns the issuing CA from the signer's chain.
func (m *Server) issuingCA() *x509.Certificate {
	chain, _, err := m.opts.Signer.SigningChain()
	if err != nil || len(chain) == 0 {
		return nil
	}
	return chain[0]
}

func (m *Server) handlePolicy(w http.ResponseWriter, r *http.Request) {
	atomic.AddUint64(&m.policyRequests, 1)

	// Authenticate before reading the body: without a ticket the
	// authenticator answers 401, and Windows sends the message again.
	id, ok := m.authenticate(w, r, "", false)
	if !ok {
		return
	}
	req, ok := m.readSOAP(w, r)
	if !ok {
		return
	}
	if req.Action != actionGetPolicies {
		atomic.AddUint64(&m.errorsTotal, 1)
		writeFault(w, req.MessageID, true, hrBadData, "Unsupported action "+req.Action)
		return
	}

	inter := m.issuingCA()
	if inter == nil {
		atomic.AddUint64(&m.errorsTotal, 1)
		writeFault(w, req.MessageID, false, hrInternal, "CA not ready")
		return
	}
	body, err := m.policyResponseBody(inter)
	if err != nil {
		atomic.AddUint64(&m.errorsTotal, 1)
		m.logger.Error("xcep: cannot build policy response", "error", err)
		writeFault(w, req.MessageID, false, hrInternal, "Internal error")
		return
	}
	lastUpdate, lang := clientPolicyState(req.Body)
	if lastUpdate == "" {
		lastUpdate = "none"
	}
	m.logger.Info("xcep: policy served", "principal", id.Principal, "realm", id.Realm,
		"client_cache_last_update", lastUpdate, "remote_addr", r.RemoteAddr)
	m.logger.Debug("xcep: policy content",
		"device", id.Device,
		"policy_id", m.ident.policyID,
		"template", m.currentTemplateString(),
		"template_name", m.cfg.TemplateName,
		"validity_s", m.cfg.validitySeconds(),
		"renewal_s", m.cfg.renewalSeconds(),
		"next_update_h", m.cfg.NextUpdateHours,
		"ca", inter.Subject.CommonName,
		"ca_ski", skiHex(inter),
		"ca_not_after", inter.NotAfter.Format(time.RFC3339),
		"enroll_url", m.cfg.enrollURL(),
		"language", lang,
	)
	writeSOAP(w, http.StatusOK, actionGetPoliciesResponse, req.MessageID, body)
}

// asFailure turns an Authorizer error into a Failure.
func asFailure(err error) *Failure {
	var f *Failure
	if errors.As(err, &f) {
		return f
	}
	return Internal("authorization failed", "Internal error", err)
}

func (m *Server) handleEnroll(w http.ResponseWriter, r *http.Request) {
	start := time.Now()
	atomic.AddUint64(&m.enrollRequests, 1)

	id, ok := m.authenticate(w, r, "", true)
	if !ok {
		return
	}
	req, ok := m.readSOAP(w, r)
	if !ok {
		return
	}
	isRenewal := false
	fail := func(sender bool, code int32, logMsg, faultText string, args ...any) {
		if code == hrTemplateDenied {
			atomic.AddUint64(&m.denied, 1)
		} else {
			atomic.AddUint64(&m.errorsTotal, 1)
		}
		m.logger.Warn("wstep: "+logMsg, append([]any{"device", id.Device, "remote_addr", r.RemoteAddr}, args...)...)
		writeFault(w, req.MessageID, sender, code, faultText)
	}
	failWith := func(f *Failure) {
		args := f.Args
		if f.Err != nil {
			args = append([]any{"error", f.Err}, args...)
		}
		fault := f.Fault
		if f.Denied {
			if fault == "" {
				fault = "Request denied"
			}
			fail(true, hrTemplateDenied, f.Reason, fault, args...)
			m.emit(r.Context(), Event{Kind: EventDenied, Identity: id, DNSNames: f.DNSNames, Remote: r.RemoteAddr,
				Renewal: isRenewal, Code: f.Code, Reason: f.Reason})
			return
		}
		if fault == "" {
			fault = "Internal error"
		}
		fail(false, hrInternal, f.Reason, fault, args...)
	}

	if req.Action != actionRST {
		fail(true, hrBadData, "unsupported action", "Unsupported action "+req.Action, "action", req.Action)
		return
	}
	token, err := parseRST(req.Body)
	if err != nil {
		fail(true, hrBadData, "malformed RequestSecurityToken", "Malformed RequestSecurityToken", "error", err)
		return
	}
	if strings.TrimSpace(token.RequestType) != requestTypeIssue {
		fail(true, hrBadData, "unsupported RequestType", "Only the Issue request type is supported", "request_type", token.RequestType)
		return
	}
	der, err := token.decodeToken()
	if err != nil {
		fail(true, hrBadData, "malformed request token", "Missing or malformed BinarySecurityToken", "error", err)
		return
	}
	creq, err := parseCertRequest(der)
	if err != nil {
		fail(true, hrBadData, "malformed certificate request", "Malformed certificate request", "error", err, "value_type", token.Token.ValueType)
		return
	}
	if err := creq.CSR.CheckSignature(); err != nil {
		fail(true, hrBadData, "invalid PKCS#10 signature", "Invalid certificate request signature", "error", err)
		return
	}
	diag := diagnoseCSR(creq.CSR)
	if m.logger.Enabled(r.Context(), slog.LevelDebug) {
		args := []any{"device", id.Device, "principal", id.Principal, "remote_addr", r.RemoteAddr,
			"renewal", creq.RenewalCert != nil, "token_type", token.Token.ValueType,
			"current_template", m.currentTemplateString()}
		if creq.RenewalCert != nil {
			args = append(args, "old_serial", creq.RenewalCert.SerialNumber.String(),
				"old_not_after", creq.RenewalCert.NotAfter.Format(time.RFC3339))
		}
		args = append(args, diag.logArgs()...)
		args = append(args, token.contextArgs()...)
		m.logger.Debug("wstep: request received", args...)
	}
	// Always, not only at debug level: a client with a stale policy
	// otherwise re-enrolls on every run and nothing in the log says why.
	if why := m.templateMismatch(diag); why != "" {
		m.logger.Warn("wstep: request names a different template than the current policy - the client uses a "+
			"cached policy and will not map the new certificate to its template. "+
			"Remedy: delete the policy cache on the client (C:\\ProgramData\\Microsoft\\Windows\\X509Enrollment), "+
			"or wait until it fetches the policy again",
			"device", id.Device, "reason", why,
			"request_template", diag.templateString(), "current_template", m.currentTemplateString(),
			"next_update_h", m.cfg.NextUpdateHours)
	}
	if err := checkRSAKey(creq.CSR, m.cfg.MinRSABits); err != nil {
		fail(true, hrBadData, "key rejected", err.Error(), "error", err, "key", diag.Key)
		return
	}

	// Renewal: the signature with the old key has been verified
	// (parseCertRequest). Whether the old certificate comes from this CA,
	// belongs to the device and is unrevoked is for the Authorizer.
	isRenewal = creq.RenewalCert != nil
	if isRenewal {
		if err := m.opts.Authorizer.VerifyRenewal(r.Context(), id, creq.RenewalCert); err != nil {
			failWith(asFailure(err))
			return
		}
		atomic.AddUint64(&m.renewals, 1)
	}

	decision, err := m.opts.Authorizer.Authorize(r.Context(), &EnrollRequest{
		Identity:    id,
		CSR:         creq.CSR,
		RenewalCert: creq.RenewalCert,
		Diag:        diag,
		Remote:      r.RemoteAddr,
	})
	if err != nil {
		failWith(asFailure(err))
		return
	}
	if strings.TrimSpace(decision.CommonName) == "" {
		fail(false, hrInternal, "Authorizer returned no common name", "Internal error")
		return
	}

	tplExt, err := templateExtensionValue(m.ident.templateOIDDER, m.cfg.RevisionMajor, m.cfg.RevisionMinor)
	if err != nil {
		fail(false, hrInternal, "cannot encode template extension", "Internal error", "error", err)
		return
	}
	issued, err := m.opts.Issuer.Issue(r.Context(), creq.CSR, decision, []pkixExtension{{Id: oidTemplateInfoASN1, Value: tplExt}})
	if err != nil {
		fail(false, hrInternal, "issuance failed", "Certificate issuance failed", "error", err)
		return
	}
	cmc, err := m.buildCMCResponse(issued.DER, creq.BodyPartIDs)
	if err != nil {
		fail(false, hrInternal, "cannot build CMC response", "Internal error", "error", err)
		return
	}

	atomic.AddUint64(&m.issued, 1)
	serial := ""
	if issued.Serial != nil {
		serial = issued.Serial.String()
	}
	leaf, leafErr := x509.ParseCertificate(issued.DER)
	ev := Event{Kind: EventIssued, Identity: id, DNSNames: decision.DNSNames, Serial: serial,
		Remote: r.RemoteAddr, Renewal: isRenewal}
	if leafErr == nil {
		ev.NotAfter = leaf.NotAfter
	}
	m.emit(r.Context(), ev)
	m.logger.Info("wstep: certificate issued",
		"device", decision.CommonName,
		"dns", strings.Join(decision.DNSNames, " "),
		"serial", serial,
		"renewal", isRenewal,
		"remote_addr", r.RemoteAddr,
		"duration", time.Since(start).Round(time.Millisecond),
	)
	if leafErr == nil && m.logger.Enabled(r.Context(), slog.LevelDebug) {
		m.logger.Debug("wstep: issued",
			"device", decision.CommonName,
			"serial", serial,
			"request_id", issued.RequestID,
			"template", m.currentTemplateString(),
			"not_before", leaf.NotBefore.Format(time.RFC3339),
			"not_after", leaf.NotAfter.Format(time.RFC3339),
			"issuer_ski", hex.EncodeToString(leaf.AuthorityKeyId),
			"cdp", strings.Join(leaf.CRLDistributionPoints, " "),
			"san", strings.Join(leaf.DNSNames, " "),
		)
	}
	writeSOAP(w, http.StatusOK, actionRSTR, req.MessageID, rstrBody(cmc, issued.DER, issued.RequestID))
}

// buildCMCResponse signs the CMC response with the issuing CA and attaches
// the new certificate and the chain.
func (m *Server) buildCMCResponse(leafDER []byte, bodyPartIDs []int64) ([]byte, error) {
	chain, key, err := m.opts.Signer.SigningChain()
	if err != nil {
		return nil, err
	}
	if len(chain) == 0 || key == nil {
		return nil, errors.New("xcep: signing CA not available")
	}
	certs := make([][]byte, 0, len(chain)+1)
	certs = append(certs, leafDER)
	for _, c := range chain {
		certs = append(certs, c.Raw)
	}
	return buildSignedCMCResponse(chain[0], key, certs, bodyPartIDs)
}

func rstrBody(cmc, leaf []byte, requestID int64) string {
	b64 := base64.StdEncoding.EncodeToString
	return `<RequestSecurityTokenResponseCollection xmlns="` + nsWSTrust + `">` +
		`<RequestSecurityTokenResponse>` +
		`<TokenType>` + tokenTypeX509v3 + `</TokenType>` +
		`<DispositionMessage xml:lang="en-US" xmlns="` + nsEnrollment + `">Issued</DispositionMessage>` +
		`<BinarySecurityToken ValueType="` + valueTypePKCS7 + `" EncodingType="` + encodingBase64 + `" xmlns="` + nsWSSecurity + `">` + b64(cmc) + `</BinarySecurityToken>` +
		`<RequestedSecurityToken>` +
		`<BinarySecurityToken ValueType="` + valueTypeX509v3 + `" EncodingType="` + encodingBase64 + `" xmlns="` + nsWSSecurity + `">` + b64(leaf) + `</BinarySecurityToken>` +
		`</RequestedSecurityToken>` +
		`<RequestID xmlns="` + nsEnrollment + `">` + strconv.FormatInt(requestID, 10) + `</RequestID>` +
		`</RequestSecurityTokenResponse>` +
		`</RequestSecurityTokenResponseCollection>`
}
