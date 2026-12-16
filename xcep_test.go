package xcep

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/xml"
	"errors"
	"io"
	"log/slog"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// --- Test environment ----------------------------------------------------

func testConfig() Config {
	return Config{
		PublicURL:    "https://pki.example.com:8443",
		ValidityDays: 90,
		AutoEnroll:   true,
	}
}

type env struct {
	ca    *testCA
	mod   *Server
	authz *testAuthorizer
}

func newEnvLog(t *testing.T, cfg Config, krb Authenticator, dir *fakeDirectory, logger *slog.Logger) env {
	t.Helper()
	authority := newTestCA(t)
	authz := &testAuthorizer{ca: authority, dir: dir, requireDirectory: true}
	mod, err := NewServer(cfg, Options{Authenticator: krb, Authorizer: authz, Issuer: authority, Signer: authority}, logger)
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	return env{ca: authority, mod: mod, authz: authz}
}

func newEnv(t *testing.T, cfg Config, krb Authenticator, dir *fakeDirectory) env {
	return newEnvLog(t, cfg, krb, dir, slog.New(slog.NewTextHandler(io.Discard, nil)))
}

func defaultEnv(t *testing.T) env {
	return newEnv(t, testConfig(),
		fakeKerberos{principal: "PC-01$", realm: "EXAMPLE.COM"},
		&fakeDirectory{info: computerInfo{Found: true, DNSHostName: "pc-01.example.com"}})
}

func soapEnvelope(action, body string) string {
	return `<?xml version="1.0" encoding="utf-8"?>` +
		`<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" xmlns:a="http://www.w3.org/2005/08/addressing">` +
		`<s:Header><a:Action s:mustUnderstand="1">` + action + `</a:Action>` +
		`<a:MessageID>urn:uuid:11111111-2222-3333-4444-555555555555</a:MessageID>` +
		`<a:ReplyTo><a:Address>http://www.w3.org/2005/08/addressing/anonymous</a:Address></a:ReplyTo></s:Header>` +
		`<s:Body>` + body + `</s:Body></s:Envelope>`
}

func post(t *testing.T, h http.HandlerFunc, path, payload string, auth bool) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(payload))
	req.Header.Set("Content-Type", contentTypeSOAP)
	if auth {
		req.Header.Set("Authorization", "Negotiate dGVzdA==")
	}
	rec := httptest.NewRecorder()
	h(rec, req)
	return rec
}

const getPoliciesBody = `<GetPolicies xmlns="http://schemas.microsoft.com/windows/pki/2009/01/enrollmentpolicy">` +
	`<client><lastUpdate xsi:nil="true" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"/>` +
	`<preferredLanguage xsi:nil="true" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"/></client>` +
	`<requestFilter xsi:nil="true" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"/></GetPolicies>`

func rstBody(valueType string, token []byte) string {
	return `<RequestSecurityToken xmlns="http://docs.oasis-open.org/ws-sx/ws-trust/200512">` +
		`<TokenType>` + tokenTypeX509v3 + `</TokenType>` +
		`<RequestType>` + requestTypeIssue + `</RequestType>` +
		`<BinarySecurityToken ValueType="` + valueType + `" EncodingType="` + encodingBase64 + `" ` +
		`xmlns="http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-secext-1.0.xsd">` +
		// Windows bricht Base64 in Zeilen um
		wrap64(base64.StdEncoding.EncodeToString(token)) +
		`</BinarySecurityToken>` +
		`<AdditionalContext xmlns="http://schemas.xmlsoap.org/ws/2006/12/authorization">` +
		`<ContextItem Name="ccm"><Value>pc-01.example.com</Value></ContextItem></AdditionalContext>` +
		`<RequestID xsi:nil="true" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xmlns="http://schemas.microsoft.com/windows/pki/2009/01/enrollment"/>` +
		`</RequestSecurityToken>`
}

func wrap64(s string) string {
	var b strings.Builder
	for len(s) > 64 {
		b.WriteString(s[:64] + "\r\n")
		s = s[64:]
	}
	b.WriteString(s)
	return b.String()
}

func newRSACSR(t *testing.T, bits int) (*rsa.PrivateKey, []byte) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, bits)
	if err != nil {
		t.Fatal(err)
	}
	// Windows sends an empty subject for this template; the server sets
	// the name itself. A wrong CN must not change anything.
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject:  pkix.Name{CommonName: "FREMDER-NAME"},
		DNSNames: []string{"evil.example.com"},
	}, key)
	if err != nil {
		t.Fatal(err)
	}
	return key, der
}

// --- Reading responses ---------------------------------------------------

type rstrc struct {
	Responses []struct {
		TokenType   string `xml:"TokenType"`
		Disposition string `xml:"DispositionMessage"`
		CMC         struct {
			ValueType string `xml:"ValueType,attr"`
			Value     string `xml:",chardata"`
		} `xml:"BinarySecurityToken"`
		Requested struct {
			Token struct {
				ValueType string `xml:"ValueType,attr"`
				Value     string `xml:",chardata"`
			} `xml:"BinarySecurityToken"`
		} `xml:"RequestedSecurityToken"`
		RequestID string `xml:"RequestID"`
	} `xml:"RequestSecurityTokenResponse"`
}

type responseEnvelope struct {
	Header struct {
		Action    string `xml:"Action"`
		RelatesTo string `xml:"RelatesTo"`
	} `xml:"Header"`
	Body struct {
		Inner []byte `xml:",innerxml"`
	} `xml:"Body"`
}

func readEnvelope(t *testing.T, rec *httptest.ResponseRecorder) responseEnvelope {
	t.Helper()
	if ct := rec.Header().Get("Content-Type"); !strings.HasPrefix(ct, "application/soap+xml") {
		t.Fatalf("Content-Type = %q", ct)
	}
	var env responseEnvelope
	if err := xml.Unmarshal(rec.Body.Bytes(), &env); err != nil {
		t.Fatalf("response is not valid XML: %v\n%s", err, rec.Body.String())
	}
	return env
}

func issuedFrom(t *testing.T, rec *httptest.ResponseRecorder) (*x509.Certificate, []byte, string) {
	t.Helper()
	if rec.Code != http.StatusOK {
		t.Fatalf("status %d: %s", rec.Code, rec.Body.String())
	}
	env := readEnvelope(t, rec)
	if env.Header.Action != actionRSTR {
		t.Fatalf("Action = %q", env.Header.Action)
	}
	if env.Header.RelatesTo != "urn:uuid:11111111-2222-3333-4444-555555555555" {
		t.Fatalf("RelatesTo = %q", env.Header.RelatesTo)
	}
	var coll rstrc
	if err := xml.Unmarshal(env.Body.Inner, &coll); err != nil {
		t.Fatal(err)
	}
	if len(coll.Responses) != 1 {
		t.Fatalf("%d responses instead of 1", len(coll.Responses))
	}
	r := coll.Responses[0]
	if r.TokenType != tokenTypeX509v3 || r.Disposition != "Issued" {
		t.Fatalf("TokenType %q, Disposition %q", r.TokenType, r.Disposition)
	}
	if r.CMC.ValueType != valueTypePKCS7 || r.Requested.Token.ValueType != valueTypeX509v3 {
		t.Fatalf("ValueTypes %q / %q", r.CMC.ValueType, r.Requested.Token.ValueType)
	}
	leafDER, err := base64.StdEncoding.DecodeString(r.Requested.Token.Value)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(leafDER)
	if err != nil {
		t.Fatal(err)
	}
	cmc, err := base64.StdEncoding.DecodeString(r.CMC.Value)
	if err != nil {
		t.Fatal(err)
	}
	return leaf, cmc, r.RequestID
}

// --- Tests ---------------------------------------------------------------

func TestEncodeOID(t *testing.T) {
	for _, s := range []string{"1.3.6.1.4.1.311.21.7", "2.5.29.37", "2.16.840.1.101.3.4.2.1"} {
		got, err := encodeOID(s)
		if err != nil {
			t.Fatal(err)
		}
		oid, _ := parseDotted(s)
		want, _ := asn1.Marshal(oid)
		if !bytes.Equal(got, want) {
			t.Errorf("%s: %x, want %x", s, got, want)
		}
	}
	// X.667 Beispiel: UUID f81d4fae-7dec-11d0-a765-00a0c91e6bf6
	big := "2.25.329800735698586629295641978511506172918"
	der, err := encodeOID(big)
	if err != nil {
		t.Fatal(err)
	}
	if got := decodeOID(t, der); got != big {
		t.Errorf("round trip gives %s", got)
	}
	for _, bad := range []string{"", "1", "3.1", "1.40", "1.a.3"} {
		if _, err := encodeOID(bad); err == nil {
			t.Errorf("%q should be rejected", bad)
		}
	}
}

func parseDotted(s string) (asn1.ObjectIdentifier, error) {
	var oid asn1.ObjectIdentifier
	for _, p := range strings.Split(s, ".") {
		n, ok := new(big.Int).SetString(p, 10)
		if !ok {
			return nil, errors.New("bad")
		}
		oid = append(oid, int(n.Int64()))
	}
	return oid, nil
}

func decodeOID(t *testing.T, der []byte) string {
	t.Helper()
	var rv asn1.RawValue
	if _, err := asn1.Unmarshal(der, &rv); err != nil || rv.Tag != asn1.TagOID {
		t.Fatalf("no OID: %v", err)
	}
	var arcs []*big.Int
	cur := new(big.Int)
	for _, b := range rv.Bytes {
		cur.Lsh(cur, 7)
		cur.Or(cur, big.NewInt(int64(b&0x7f)))
		if b&0x80 == 0 {
			arcs = append(arcs, cur)
			cur = new(big.Int)
		}
	}
	first := arcs[0]
	var a0, a1 *big.Int
	switch {
	case first.Cmp(big.NewInt(80)) >= 0:
		a0, a1 = big.NewInt(2), new(big.Int).Sub(first, big.NewInt(80))
	default:
		a0, a1 = new(big.Int).Div(first, big.NewInt(40)), new(big.Int).Mod(first, big.NewInt(40))
	}
	parts := []string{a0.String(), a1.String()}
	for _, a := range arcs[1:] {
		parts = append(parts, a.String())
	}
	return strings.Join(parts, ".")
}

func TestPolicyIdentityStable(t *testing.T) {
	cfg := testConfig()
	cfg.ApplyDefaults()
	a, err := derivePolicyIdentity(cfg)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := derivePolicyIdentity(cfg)
	if a.policyID != b.policyID || a.templateOID != b.templateOID {
		t.Fatal("identifiers are not stable")
	}
	if !strings.HasPrefix(a.templateOID, templateOIDArc+".") || !strings.HasPrefix(a.policyID, "{") {
		t.Fatalf("unexpected identifiers %s %s", a.policyID, a.templateOID)
	}
	// A corrected address must not change the identifiers.
	cfg.PublicURL = "https://other-name.example.com:9443"
	d, _ := derivePolicyIdentity(cfg)
	if d.policyID != a.policyID || d.templateOID != a.templateOID {
		t.Fatal("identifiers depend on PublicURL")
	}
	cfg.TemplateName = "Andere"
	c, _ := derivePolicyIdentity(cfg)
	if c.templateOID == a.templateOID {
		t.Fatal("another template must get another OID")
	}
}

func TestPolicyNeedsKerberos(t *testing.T) {
	e := defaultEnv(t)
	rec := post(t, e.mod.handlePolicy, PolicyPath, soapEnvelope(actionGetPolicies, getPoliciesBody), false)
	if rec.Code != http.StatusUnauthorized || rec.Header().Get("WWW-Authenticate") != "Negotiate" {
		t.Fatalf("without ticket: status %d, header %q", rec.Code, rec.Header().Get("WWW-Authenticate"))
	}
}

func TestGetPoliciesResponse(t *testing.T) {
	for _, tc := range []struct {
		storage   string
		providers []string
	}{
		{KeyStorageTPMPreferred, []string{providerPlatform, providerSoftware}},
		{KeyStorageTPMRequired, []string{providerPlatform}},
		{KeyStorageSoftware, []string{providerSoftware}},
	} {
		t.Run(tc.storage, func(t *testing.T) {
			cfg := testConfig()
			cfg.KeyStorage = tc.storage
			e := newEnv(t, cfg, fakeKerberos{principal: "PC-01$", realm: "EXAMPLE.COM"},
				&fakeDirectory{info: computerInfo{Found: true}})

			rec := post(t, e.mod.handlePolicy, PolicyPath, soapEnvelope(actionGetPolicies, getPoliciesBody), true)
			if rec.Code != http.StatusOK {
				t.Fatalf("status %d: %s", rec.Code, rec.Body.String())
			}
			env := readEnvelope(t, rec)
			if env.Header.Action != actionGetPoliciesResponse {
				t.Fatalf("Action = %q", env.Header.Action)
			}

			var resp struct {
				XMLName  xml.Name `xml:"http://schemas.microsoft.com/windows/pki/2009/01/enrollmentpolicy GetPoliciesResponse"`
				PolicyID string   `xml:"response>policyID"`
				Policies []struct {
					OIDRef     int      `xml:"policyOIDReference"`
					CARef      int      `xml:"cAs>cAReference"`
					CommonName string   `xml:"attributes>commonName"`
					Schema     int      `xml:"attributes>policySchema"`
					Validity   int64    `xml:"attributes>certificateValidity>validityPeriodSeconds"`
					Renewal    int64    `xml:"attributes>certificateValidity>renewalPeriodSeconds"`
					AutoEnroll bool     `xml:"attributes>permission>autoEnroll"`
					MinKey     int      `xml:"attributes>privateKeyAttributes>minimalKeyLength"`
					Providers  []string `xml:"attributes>privateKeyAttributes>cryptoProviders>provider"`
					SubjFlags  uint32   `xml:"attributes>subjectNameFlags"`
					GenFlags   uint32   `xml:"attributes>generalFlags"`
					HashRef    int      `xml:"attributes>hashAlgorithmOIDReference"`
					Extensions []struct {
						Ref   int    `xml:"oIDReference"`
						Value string `xml:"value"`
					} `xml:"attributes>extensions>extension"`
				} `xml:"response>policies>policy"`
				CAs []struct {
					URI   string `xml:"uris>cAURI>uri"`
					Auth  int    `xml:"uris>cAURI>clientAuthentication"`
					Cert  string `xml:"certificate"`
					RefID int    `xml:"cAReferenceID"`
				} `xml:"cAs>cA"`
				OIDs []struct {
					Value string `xml:"value"`
					Group int    `xml:"group"`
					Ref   int    `xml:"oIDReferenceID"`
				} `xml:"oIDs>oID"`
			}
			if err := xml.Unmarshal(env.Body.Inner, &resp); err != nil {
				t.Fatalf("cannot parse GetPoliciesResponse: %v", err)
			}
			if resp.PolicyID != e.mod.ident.policyID || len(resp.Policies) != 1 || len(resp.CAs) != 1 {
				t.Fatalf("wrong structure: %+v", resp)
			}
			p := resp.Policies[0]
			if p.CommonName != "Computer" || p.Schema != 3 || !p.AutoEnroll || p.MinKey != 2048 {
				t.Errorf("wrong attributes: %+v", p)
			}
			if p.Validity != 90*86400 || p.Renewal != 9*86400 {
				t.Errorf("Laufzeiten %d/%d", p.Validity, p.Renewal)
			}
			if strings.Join(p.Providers, "|") != strings.Join(tc.providers, "|") {
				t.Errorf("providers %v, want %v", p.Providers, tc.providers)
			}
			if p.SubjFlags != subjectRequireCommonName|subjectAltRequireDNS || p.GenFlags != generalMachineType {
				t.Errorf("Flags %x/%x", p.SubjFlags, p.GenFlags)
			}

			oids := map[int]string{}
			for _, o := range resp.OIDs {
				oids[o.Ref] = o.Value
			}
			if oids[p.OIDRef] != e.mod.ident.templateOID {
				t.Errorf("policyOIDReference points to %q", oids[p.OIDRef])
			}
			if oids[p.HashRef] != oidSHA256 {
				t.Errorf("hash reference points to %q", oids[p.HashRef])
			}
			for _, ext := range p.Extensions {
				if _, ok := oids[ext.Ref]; !ok {
					t.Errorf("extension refers to unknown OID reference %d", ext.Ref)
				}
				if oids[ext.Ref] == oidExtTemplateInfo {
					val, _ := base64.StdEncoding.DecodeString(ext.Value)
					var info struct {
						ID           asn1.RawValue
						Major, Minor int
					}
					if _, err := asn1.Unmarshal(val, &info); err != nil {
						t.Fatal(err)
					}
					if decodeOID(t, info.ID.FullBytes) != e.mod.ident.templateOID || info.Major != 100 {
						t.Errorf("wrong template extension")
					}
				}
			}

			c := resp.CAs[0]
			if c.URI != "https://pki.example.com:8443/xcep/enroll" || c.Auth != clientAuthKerberos || c.RefID != p.CARef {
				t.Errorf("wrong CA entry: %+v", c)
			}
			inter, _ := e.ca.IssuingChain()
			if c.Cert != base64.StdEncoding.EncodeToString(inter.Raw) {
				t.Error("CA certificate is not the issuing CA")
			}
		})
	}
}

func TestEnrollPKCS10(t *testing.T) {
	e := defaultEnv(t)
	_, csr := newRSACSR(t, 2048)

	rec := post(t, e.mod.handleEnroll, EnrollPath, soapEnvelope(actionRST, rstBody(valueTypePKCS10, csr)), true)
	leaf, cmc, reqID := issuedFrom(t, rec)

	// The name comes from the ticket and the directory, not from the CSR.
	if leaf.Subject.CommonName != "PC-01" {
		t.Errorf("CN = %q", leaf.Subject.CommonName)
	}
	if len(leaf.DNSNames) != 1 || leaf.DNSNames[0] != "pc-01.example.com" {
		t.Errorf("DNS-Namen = %v", leaf.DNSNames)
	}
	if reqID == "" || reqID == "0" {
		t.Errorf("RequestID = %q", reqID)
	}

	var foundTemplate bool
	for _, ext := range leaf.Extensions {
		if ext.Id.Equal(oidTemplateInfoASN1) {
			foundTemplate = true
		}
	}
	if !foundTemplate {
		t.Error("template extension missing in certificate")
	}
	if len(leaf.ExtKeyUsage) != 1 || leaf.ExtKeyUsage[0] != x509.ExtKeyUsageClientAuth {
		t.Errorf("EKU = %v", leaf.ExtKeyUsage)
	}

	verifyCMCResponse(t, e, cmc, leaf, []int64{1})

	certs, err := e.ca.ListCertificates(context.Background())
	if err != nil || len(certs) != 1 || certs[0].CommonName != "PC-01" {
		t.Fatalf("certificate not stored: %v %+v", err, certs)
	}
}

// verifyCMCResponse checks the CMC response with the same routines that
// check renewals: signature of the issuing CA, content PKIResponse with
// status success, chain with the new certificate.
func verifyCMCResponse(t *testing.T, e env, cmc []byte, leaf *x509.Certificate, bodyParts []int64) {
	t.Helper()
	ct, sdBytes, err := parseContentInfo(cmc)
	if err != nil || !ct.Equal(oidSignedData) {
		t.Fatalf("CMC response is not SignedData: %v", err)
	}
	sd, err := parseSignedData(sdBytes)
	if err != nil {
		t.Fatal(err)
	}
	if !sd.eContentType.Equal(asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 12, 3}) {
		t.Fatalf("content type %v instead of id-cct-PKIResponse", sd.eContentType)
	}
	signer, err := sd.verifyWithIncludedCert()
	if err != nil || signer == nil {
		t.Fatalf("CMC response signature: %v", err)
	}
	inter, root := e.ca.IssuingChain()
	if !signer.Equal(inter) {
		t.Error("CMC response is not signed by the issuing CA")
	}
	var haveLeaf, haveRoot bool
	for _, c := range sd.certs {
		haveLeaf = haveLeaf || c.Equal(leaf)
		haveRoot = haveRoot || c.Equal(root)
	}
	if !haveLeaf || !haveRoot {
		t.Error("incomplete chain in CMC response")
	}

	var resp struct {
		Controls []struct {
			BodyPartID int64
			Type       asn1.ObjectIdentifier
			Values     []asn1.RawValue `asn1:"set"`
		}
		CMS   []asn1.RawValue
		Other []asn1.RawValue
	}
	if _, err := asn1.Unmarshal(sd.eContent, &resp); err != nil {
		t.Fatalf("cannot parse PKIResponse: %v", err)
	}
	if len(resp.Controls) != 1 {
		t.Fatalf("%d Controls", len(resp.Controls))
	}
	var status struct {
		Status   int
		BodyList []int64
	}
	if _, err := asn1.Unmarshal(resp.Controls[0].Values[0].FullBytes, &status); err != nil {
		t.Fatal(err)
	}
	if status.Status != 0 || len(status.BodyList) != len(bodyParts) || status.BodyList[0] != bodyParts[0] {
		t.Errorf("CMCStatusInfo = %+v", status)
	}
}

func TestEnrollCMCRequest(t *testing.T) {
	e := defaultEnv(t)
	key, csr := newRSACSR(t, 2048)

	// CMC as sent by Windows: PKIData with one TaggedCertificationRequest
	// (BodyPartID 7), signed with the new key (sid = SKI).
	pkiData := buildPKIData(t, 7, csr)
	cms := signedDataSKI(t, oidPKIData, pkiData, key)

	rec := post(t, e.mod.handleEnroll, EnrollPath, soapEnvelope(actionRST, rstBody(valueTypePKCS7, cms)), true)
	leaf, cmc, _ := issuedFrom(t, rec)
	if leaf.Subject.CommonName != "PC-01" {
		t.Errorf("CN = %q", leaf.Subject.CommonName)
	}
	verifyCMCResponse(t, e, cmc, leaf, []int64{7})
	if _, renewals, _ := statsRenewals(e.mod); renewals != 0 {
		t.Error("CMC with SKI signature must not count as renewal")
	}
}

func statsRenewals(m *Server) (uint64, uint64, uint64) {
	_, enroll, renewals, issued, _, _, _ := m.Stats()
	return enroll, renewals, issued
}

func TestEnrollRenewal(t *testing.T) {
	e := defaultEnv(t)

	// Get the first certificate
	oldKey, csr := newRSACSR(t, 2048)
	rec := post(t, e.mod.handleEnroll, EnrollPath, soapEnvelope(actionRST, rstBody(valueTypePKCS10, csr)), true)
	oldCert, _, _ := issuedFrom(t, rec)

	// Renewal: new PKCS#10, wrapped and signed with the old key
	_, newCSR := newRSACSR(t, 2048)
	renewal := signedDataWithCert(t, oidData, newCSR, oldCert, oldKey)

	rec = post(t, e.mod.handleEnroll, EnrollPath, soapEnvelope(actionRST, rstBody(valueTypePKCS7, renewal)), true)
	newCert, _, _ := issuedFrom(t, rec)
	if newCert.SerialNumber.Cmp(oldCert.SerialNumber) == 0 {
		t.Fatal("no new certificate")
	}
	if _, renewals, _ := statsRenewals(e.mod); renewals != 1 {
		t.Errorf("Erneuerungen = %d", renewals)
	}

}

// oldKeyFor returns an unrelated key for tests with a wrong signature.
func oldKeyFor(t *testing.T) crypto.Signer {
	k, _ := rsa.GenerateKey(rand.Reader, 2048)
	return k
}

func TestEnrollRenewalRevoked(t *testing.T) {
	e := defaultEnv(t)
	oldKey, csr := newRSACSR(t, 2048)
	oldCert, _, _ := issuedFrom(t, post(t, e.mod.handleEnroll, EnrollPath, soapEnvelope(actionRST, rstBody(valueTypePKCS10, csr)), true))

	if err := e.ca.RevokeCert(context.Background(), oldCert.SerialNumber.String(), 1); err != nil {
		t.Fatal(err)
	}
	// Lift the device block after revocation so that only the check of the
	// old certificate applies.
	if err := e.ca.ReleaseDevice(context.Background(), "PC-01"); err != nil {
		t.Fatal(err)
	}

	_, newCSR := newRSACSR(t, 2048)
	renewal := signedDataWithCert(t, oidData, newCSR, oldCert, oldKey)
	rec := post(t, e.mod.handleEnroll, EnrollPath, soapEnvelope(actionRST, rstBody(valueTypePKCS7, renewal)), true)
	expectFault(t, rec, hrTemplateDenied)
}

func TestEnrollRenewalBadSignature(t *testing.T) {
	e := defaultEnv(t)
	_, csr := newRSACSR(t, 2048)
	oldCert, _, _ := issuedFrom(t, post(t, e.mod.handleEnroll, EnrollPath, soapEnvelope(actionRST, rstBody(valueTypePKCS10, csr)), true))

	// Signed with an unrelated key, but with the real certificate
	_, newCSR := newRSACSR(t, 2048)
	renewal := signedDataWithCert(t, oidData, newCSR, oldCert, oldKeyFor(t))
	rec := post(t, e.mod.handleEnroll, EnrollPath, soapEnvelope(actionRST, rstBody(valueTypePKCS7, renewal)), true)
	expectFault(t, rec, hrBadData)
}

func TestEnrollRenewalOtherDevice(t *testing.T) {
	e := defaultEnv(t)
	oldKey, csr := newRSACSR(t, 2048)
	oldCert, _, _ := issuedFrom(t, post(t, e.mod.handleEnroll, EnrollPath, soapEnvelope(actionRST, rstBody(valueTypePKCS10, csr)), true))

	// Another machine presents the certificate of PC-01.
	e.mod.opts.Authenticator = fakeKerberos{principal: "PC-99$", realm: "EXAMPLE.COM"}
	_, newCSR := newRSACSR(t, 2048)
	renewal := signedDataWithCert(t, oidData, newCSR, oldCert, oldKey)
	rec := post(t, e.mod.handleEnroll, EnrollPath, soapEnvelope(actionRST, rstBody(valueTypePKCS7, renewal)), true)
	expectFault(t, rec, hrTemplateDenied)
}

func TestEnrollRenewalForeignCA(t *testing.T) {
	e := defaultEnv(t)
	other := newTestCA(t)
	oldKey, csrDER := newRSACSR(t, 2048)
	csr, _ := x509.ParseCertificateRequest(csrDER)
	foreign, err := other.Issue(context.Background(), csr, Decision{CommonName: "PC-01"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	foreignCert, _ := x509.ParseCertificate(foreign.DER)

	_, newCSR := newRSACSR(t, 2048)
	renewal := signedDataWithCert(t, oidData, newCSR, foreignCert, oldKey)
	rec := post(t, e.mod.handleEnroll, EnrollPath, soapEnvelope(actionRST, rstBody(valueTypePKCS7, renewal)), true)
	expectFault(t, rec, hrTemplateDenied)
}

func TestEnrollDenied(t *testing.T) {
	_, csr := newRSACSR(t, 2048)
	_, weakCSR := newRSACSR(t, 1024)
	cases := []struct {
		name  string
		krb   Authenticator
		dir   *fakeDirectory
		token []byte
		code  int32
	}{
		{"user account", fakeKerberos{principal: "jane.doe", realm: "EXAMPLE.COM"}, &fakeDirectory{info: computerInfo{Found: true}}, csr, hrTemplateDenied},
		{"not in directory", fakeKerberos{principal: "PC-01$", realm: "EXAMPLE.COM"}, &fakeDirectory{}, csr, hrTemplateDenied},
		{"deaktiviert", fakeKerberos{principal: "PC-01$", realm: "EXAMPLE.COM"}, &fakeDirectory{info: computerInfo{Found: true, Disabled: true}}, csr, hrTemplateDenied},
		{"directory unreachable", fakeKerberos{principal: "PC-01$", realm: "EXAMPLE.COM"}, &fakeDirectory{err: errors.New("timeout")}, csr, hrInternal},
		{"key too short", fakeKerberos{principal: "PC-01$", realm: "EXAMPLE.COM"}, &fakeDirectory{info: computerInfo{Found: true}}, weakCSR, hrBadData},
		{"garbage", fakeKerberos{principal: "PC-01$", realm: "EXAMPLE.COM"}, &fakeDirectory{info: computerInfo{Found: true}}, []byte("not asn1"), hrBadData},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			e := newEnv(t, testConfig(), tc.krb, tc.dir)
			rec := post(t, e.mod.handleEnroll, EnrollPath, soapEnvelope(actionRST, rstBody(valueTypePKCS10, tc.token)), true)
			expectFault(t, rec, tc.code)
			if certs, _ := e.ca.ListCertificates(context.Background()); len(certs) != 0 {
				t.Error("issued despite denial")
			}
		})
	}
}

func TestEnrollBlockedDevice(t *testing.T) {
	e := defaultEnv(t)
	_, csr := newRSACSR(t, 2048)
	first, _, _ := issuedFrom(t, post(t, e.mod.handleEnroll, EnrollPath, soapEnvelope(actionRST, rstBody(valueTypePKCS10, csr)), true))
	if err := e.ca.RevokeCert(context.Background(), first.SerialNumber.String(), 1); err != nil {
		t.Fatal(err)
	}
	// After revocation the device is blocked, also for a new enrollment.
	rec := post(t, e.mod.handleEnroll, EnrollPath, soapEnvelope(actionRST, rstBody(valueTypePKCS10, csr)), true)
	expectFault(t, rec, hrTemplateDenied)
}

func TestEnrollWithoutDirectoryFallsBackToRealm(t *testing.T) {
	e := newEnv(t, testConfig(), fakeKerberos{principal: "PC-02$", realm: "EXAMPLE.COM"}, nil)
	e.authz.requireDirectory = false
	_, csr := newRSACSR(t, 2048)
	leaf, _, _ := issuedFrom(t, post(t, e.mod.handleEnroll, EnrollPath, soapEnvelope(actionRST, rstBody(valueTypePKCS10, csr)), true))
	if leaf.DNSNames[0] != "pc-02.example.com" {
		t.Errorf("DNS = %v", leaf.DNSNames)
	}
}

func TestWrongActionAndMethod(t *testing.T) {
	e := defaultEnv(t)
	rec := post(t, e.mod.handlePolicy, PolicyPath, soapEnvelope(actionRST, getPoliciesBody), true)
	expectFault(t, rec, hrBadData)

	req := httptest.NewRequest(http.MethodGet, PolicyPath, nil)
	req.Header.Set("Authorization", "Negotiate dGVzdA==")
	w := httptest.NewRecorder()
	e.mod.handlePolicy(w, req)
	if w.Code != http.StatusMethodNotAllowed {
		t.Errorf("GET: status %d", w.Code)
	}

	rec = post(t, e.mod.handleEnroll, EnrollPath, "<not xml", true)
	expectFault(t, rec, hrBadData)
}

func TestConfigValidate(t *testing.T) {
	for _, tc := range []struct {
		name string
		mut  func(*Config)
		ok   bool
	}{
		{"gut", func(*Config) {}, true},
		{"http", func(c *Config) { c.PublicURL = "http://pki.example.com" }, false},
		{"with path", func(c *Config) { c.PublicURL = "https://pki.example.com/xcep" }, false},
		{"Speicher", func(c *Config) { c.KeyStorage = "hsm" }, false},
		{"renewal too long", func(c *Config) { c.RenewalDays = 90 }, false},
		{"renewal above 20 percent", func(c *Config) { c.RenewalDays = 30 }, false},
		{"OID", func(c *Config) { c.TemplateOID = "1.2.x" }, false},
		{"OID with UUID arc", func(c *Config) { c.TemplateOID = "2.25.329800735698586629295641978511506172918" }, false},
		{"OID eigener Bogen", func(c *Config) { c.TemplateOID = "1.3.6.1.4.1.99999.1.1" }, true},
	} {
		c := testConfig()
		tc.mut(&c)
		c.ApplyDefaults()
		if err := c.Validate(); (err == nil) != tc.ok {
			t.Errorf("%s: err = %v", tc.name, err)
		}
	}
}

func expectFault(t *testing.T, rec *httptest.ResponseRecorder, code int32) {
	t.Helper()
	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("status %d instead of 500: %s", rec.Code, rec.Body.String())
	}
	env := readEnvelope(t, rec)
	if env.Header.Action != actionFault {
		t.Fatalf("Action %q", env.Header.Action)
	}
	var fault struct {
		ErrorCode int32 `xml:"Detail>CertificateEnrollmentWSDetail>ErrorCode"`
	}
	if err := xml.Unmarshal(env.Body.Inner, &fault); err != nil {
		t.Fatal(err)
	}
	if fault.ErrorCode != code {
		t.Fatalf("ErrorCode %#x instead of %#x", uint32(fault.ErrorCode), uint32(code))
	}
}

// --- CMS helpers for the tests -------------------------------------------

type tAlg struct {
	Algorithm  asn1.ObjectIdentifier
	Parameters asn1.RawValue `asn1:"optional"`
}

type tAttr struct {
	Type   asn1.ObjectIdentifier
	Values []asn1.RawValue `asn1:"set"`
}

func buildPKIData(t *testing.T, bodyPartID int64, csr []byte) []byte {
	t.Helper()
	inner, err := asn1.Marshal(struct {
		ID  int64
		CSR asn1.RawValue
	}{bodyPartID, asn1.RawValue{FullBytes: csr}})
	if err != nil {
		t.Fatal(err)
	}
	var seq asn1.RawValue
	_, _ = asn1.Unmarshal(inner, &seq)
	tcr := asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0, IsCompound: true, Bytes: seq.Bytes}
	out, err := asn1.Marshal(struct {
		Controls []asn1.RawValue
		Reqs     []asn1.RawValue
		CMS      []asn1.RawValue
		Other    []asn1.RawValue
	}{[]asn1.RawValue{}, []asn1.RawValue{tcr}, []asn1.RawValue{}, []asn1.RawValue{}})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func signedAttrs(t *testing.T, contentType asn1.ObjectIdentifier, content []byte) []byte {
	t.Helper()
	digest := sha256.Sum256(content)
	ct, _ := asn1.Marshal(contentType)
	md, _ := asn1.Marshal(digest[:])
	a1, _ := asn1.Marshal(tAttr{oidAttrContentType, []asn1.RawValue{{FullBytes: ct}}})
	a2, _ := asn1.Marshal(tAttr{oidAttrMsgDigest, []asn1.RawValue{{FullBytes: md}}})
	parts := [][]byte{a1, a2}
	if bytes.Compare(a1, a2) > 0 {
		parts = [][]byte{a2, a1}
	}
	set, err := asn1.Marshal(asn1.RawValue{Class: asn1.ClassUniversal, Tag: asn1.TagSet, IsCompound: true, Bytes: bytes.Join(parts, nil)})
	if err != nil {
		t.Fatal(err)
	}
	return set
}

func sigAlgFor(key crypto.Signer) tAlg {
	switch key.(type) {
	case *ecdsa.PrivateKey:
		return tAlg{Algorithm: oidECDSASHA256}
	default:
		return tAlg{Algorithm: oidRSAEncryption, Parameters: asn1.NullRawValue}
	}
}

func assembleSignedData(t *testing.T, contentType asn1.ObjectIdentifier, content []byte, certs [][]byte, sid asn1.RawValue, key crypto.Signer) []byte {
	t.Helper()
	attrs := signedAttrs(t, contentType, content)
	h := sha256.Sum256(attrs)
	sig, err := key.Sign(rand.Reader, h[:], crypto.SHA256)
	if err != nil {
		t.Fatal(err)
	}
	var attrsRV asn1.RawValue
	_, _ = asn1.Unmarshal(attrs, &attrsRV)
	implicitAttrs := asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0, IsCompound: true, Bytes: attrsRV.Bytes}

	si, err := asn1.Marshal(struct {
		Version     int
		Sid         asn1.RawValue
		DigestAlg   tAlg
		SignedAttrs asn1.RawValue
		SigAlg      tAlg
		Signature   []byte
	}{1, sid, tAlg{Algorithm: oidDigestSHA256, Parameters: asn1.NullRawValue}, implicitAttrs, sigAlgFor(key), sig})
	if err != nil {
		t.Fatal(err)
	}
	octets, _ := asn1.Marshal(content)
	encap, _ := asn1.Marshal(struct {
		Type    asn1.ObjectIdentifier
		Content asn1.RawValue
	}{contentType, asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0, IsCompound: true, Bytes: octets}})
	digestAlgs, _ := asn1.Marshal(asn1.RawValue{Class: asn1.ClassUniversal, Tag: asn1.TagSet, IsCompound: true,
		Bytes: mustMarshal(t, tAlg{Algorithm: oidDigestSHA256, Parameters: asn1.NullRawValue})})
	version, _ := asn1.Marshal(3)
	signerInfos, _ := asn1.Marshal(asn1.RawValue{Class: asn1.ClassUniversal, Tag: asn1.TagSet, IsCompound: true, Bytes: si})

	body := append([]byte{}, version...)
	body = append(body, digestAlgs...)
	body = append(body, encap...)
	if len(certs) > 0 {
		c, _ := asn1.Marshal(asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0, IsCompound: true, Bytes: bytes.Join(certs, nil)})
		body = append(body, c...)
	}
	body = append(body, signerInfos...)
	sd, _ := asn1.Marshal(asn1.RawValue{Class: asn1.ClassUniversal, Tag: asn1.TagSequence, IsCompound: true, Bytes: body})
	ci, err := asn1.Marshal(struct {
		Type    asn1.ObjectIdentifier
		Content asn1.RawValue
	}{oidSignedData, asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0, IsCompound: true, Bytes: sd}})
	if err != nil {
		t.Fatal(err)
	}
	return ci
}

func mustMarshal(t *testing.T, v any) []byte {
	b, err := asn1.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// signedDataWithCert: renewal, signed with the old certificate.
func signedDataWithCert(t *testing.T, contentType asn1.ObjectIdentifier, content []byte, cert *x509.Certificate, key crypto.Signer) []byte {
	sid, _ := asn1.Marshal(struct {
		Issuer asn1.RawValue
		Serial *big.Int
	}{asn1.RawValue{FullBytes: cert.RawIssuer}, cert.SerialNumber})
	return assembleSignedData(t, contentType, content, [][]byte{cert.Raw}, asn1.RawValue{FullBytes: sid}, key)
}

// signedDataSKI: CMC, signed with the new key (sid = [0] SKI).
func signedDataSKI(t *testing.T, contentType asn1.ObjectIdentifier, content []byte, key crypto.Signer) []byte {
	ski := sha256.Sum256([]byte("ski"))
	sid := asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0, Bytes: ski[:20]}
	return assembleSignedData(t, contentType, content, nil, sid, key)
}

func TestEnrollRenewalAfterIntermediateRollover(t *testing.T) {
	e := defaultEnv(t)
	oldKey, csr := newRSACSR(t, 2048)
	oldCert, _, _ := issuedFrom(t, post(t, e.mod.handleEnroll, EnrollPath, soapEnvelope(actionRST, rstBody(valueTypePKCS10, csr)), true))

	// New intermediate: the old certificate is not signed by it.
	other, _ := newTestCA(t).IssuingChain()
	if oldCert.CheckSignatureFrom(other) == nil {
		t.Fatal("test setup: old certificate must not come from the new intermediate")
	}
	e.ca.setRolledOver(other)

	_, newCSR := newRSACSR(t, 2048)
	renewal := signedDataWithCert(t, oidData, newCSR, oldCert, oldKey)
	rec := post(t, e.mod.handleEnroll, EnrollPath, soapEnvelope(actionRST, rstBody(valueTypePKCS7, renewal)), true)
	newCert, _, _ := issuedFrom(t, rec)
	if newCert.SerialNumber.Cmp(oldCert.SerialNumber) == 0 {
		t.Fatal("no new certificate")
	}
	if _, renewals, _ := statsRenewals(e.mod); renewals != 1 {
		t.Errorf("Erneuerungen = %d", renewals)
	}
}

func TestEnrollAcceptsRSA2048WithDefaultMinimum(t *testing.T) {
	// Without MinRSABits the template asks for 2048 bits, which TPM 2.0
	// chips can do.
	e := defaultEnv(t)
	if e.mod.cfg.MinRSABits != 2048 {
		t.Fatalf("MinRSABits = %d", e.mod.cfg.MinRSABits)
	}
	_, csr := newRSACSR(t, 2048)
	issuedFrom(t, post(t, e.mod.handleEnroll, EnrollPath, soapEnvelope(actionRST, rstBody(valueTypePKCS10, csr)), true))
}

func TestRenewalPeriodWithinWindowsLimits(t *testing.T) {
	// Windows only renews if the period is above 8 hours and below 20 % of
	// the lifetime; otherwise it re-enrolls on every run.
	for _, days := range []int{3, 7, 30, 90, 365, 730} {
		cfg := testConfig()
		cfg.ValidityDays = days
		cfg.ApplyDefaults()
		if err := cfg.Validate(); err != nil {
			t.Fatalf("%d Tage: %v", days, err)
		}
		r, v := cfg.renewalSeconds(), cfg.validitySeconds()
		if r <= minRenewalSeconds || float64(r) >= float64(v)*maxRenewalFraction {
			t.Errorf("%d Tage: Frist %ds ausserhalb (8h, 20%%)", days, r)
		}
		if w := cfg.RenewalWarning(); w != "" {
			t.Errorf("%d days: unexpected warning %q", days, w)
		}
	}

	// One day lifetime: must start, but with a warning.
	cfg := testConfig()
	cfg.ValidityDays = 1
	cfg.ApplyDefaults()
	if err := cfg.Validate(); err != nil {
		t.Fatalf("one day lifetime must start: %v", err)
	}
	if cfg.RenewalWarning() == "" {
		t.Error("warning missing for one day lifetime")
	}

	// Set explicitly: 20 % or more is rejected.
	cfg = testConfig()
	cfg.ValidityDays = 90
	cfg.RenewalDays = 30
	cfg.ApplyDefaults()
	if err := cfg.Validate(); err == nil {
		t.Error("RenewalDays 30 with 90 days must be rejected")
	}
	cfg.RenewalDays = 14
	if err := cfg.Validate(); err != nil {
		t.Errorf("RenewalDays 14 with 90 days: %v", err)
	}
}

func TestMinRSABitsValidation(t *testing.T) {
	cfg := testConfig()
	cfg.MinRSABits = 1024
	cfg.ApplyDefaults()
	if err := cfg.Validate(); err == nil {
		t.Error("MinRSABits 1024 must be rejected")
	}
	cfg.MinRSABits = 3072
	if err := cfg.Validate(); err != nil {
		t.Error(err)
	}
}

func TestPolicyAllowsUserAccount(t *testing.T) {
	// "Validate" in Group Policy runs as the logged-on administrator, not
	// as the computer.
	e := newEnv(t, testConfig(), fakeKerberos{principal: "admin.muster", realm: "EXAMPLE.COM"},
		&fakeDirectory{info: computerInfo{Found: true}})
	rec := post(t, e.mod.handlePolicy, PolicyPath, soapEnvelope(actionGetPolicies, getPoliciesBody), true)
	if rec.Code != http.StatusOK {
		t.Fatalf("policy for user account: status %d: %s", rec.Code, rec.Body.String())
	}
	_, csr := newRSACSR(t, 2048)
	rec = post(t, e.mod.handleEnroll, EnrollPath, soapEnvelope(actionRST, rstBody(valueTypePKCS10, csr)), true)
	expectFault(t, rec, hrTemplateDenied)
}

// Windows only handles OID arcs up to 32 bits. The template OID is in the
// policy and, as an extension, in every certificate; if Windows cannot read
// it, autoenrollment re-enrolls on every run.
func TestTemplateOIDFitsWindows(t *testing.T) {
	for _, name := range []string{"Computer", "Other", "x"} {
		cfg := testConfig()
		cfg.TemplateName = name
		cfg.ApplyDefaults()
		id, err := derivePolicyIdentity(cfg)
		if err != nil {
			t.Fatal(err)
		}
		if err := checkWindowsOID(id.templateOID); err != nil {
			t.Errorf("%s: %v", name, err)
		}
		// Round trip through DER as in the certificate extension
		if got := decodeOID(t, id.templateOIDDER); got != id.templateOID {
			t.Errorf("%s: DER gives %s instead of %s", name, got, id.templateOID)
		}
	}

	// The issued certificate must carry the extension with a
	// Windows-compatible OID.
	e := defaultEnv(t)
	_, csr := newRSACSR(t, 2048)
	leaf, _, _ := issuedFrom(t, post(t, e.mod.handleEnroll, EnrollPath, soapEnvelope(actionRST, rstBody(valueTypePKCS10, csr)), true))
	for _, ext := range leaf.Extensions {
		if !ext.Id.Equal(oidTemplateInfoASN1) {
			continue
		}
		var info struct {
			ID           asn1.ObjectIdentifier
			Major, Minor int
		}
		// Like Windows, encoding/asn1 rejects arcs that are too large;
		// parsing into ObjectIdentifier is the actual check here.
		if _, err := asn1.Unmarshal(ext.Value, &info); err != nil {
			t.Fatalf("cannot parse template extension: %v", err)
		}
		if info.ID.String() != e.mod.ident.templateOID || info.Major != 100 {
			t.Fatalf("Vorlagen-Erweiterung: %v %d", info.ID, info.Major)
		}
		return
	}
	t.Fatal("template extension missing")
}

// OnEvent receives issuance and denial.
func TestOnEventIssuedAndDenied(t *testing.T) {
	e := defaultEnv(t)
	var events []Event
	e.mod.opts.OnEvent = func(ctx context.Context, ev Event) { events = append(events, ev) }
	_, csr := newRSACSR(t, 2048)
	first, _, _ := issuedFrom(t, post(t, e.mod.handleEnroll, EnrollPath, soapEnvelope(actionRST, rstBody(valueTypePKCS10, csr)), true))
	if err := e.ca.RevokeCert(context.Background(), first.SerialNumber.String(), 1); err != nil {
		t.Fatal(err)
	}
	expectFault(t, post(t, e.mod.handleEnroll, EnrollPath, soapEnvelope(actionRST, rstBody(valueTypePKCS10, csr)), true), hrTemplateDenied)

	if len(events) != 2 {
		t.Fatalf("%d events, want 2: %+v", len(events), events)
	}
	ok := events[0]
	if ok.Kind != EventIssued || ok.Identity.Device != "PC-01" || ok.Serial != first.SerialNumber.String() || ok.NotAfter.IsZero() ||
		strings.Join(ok.DNSNames, " ") != "pc-01.example.com" || ok.Identity.Principal != "PC-01$" {
		t.Errorf("issued: %+v", ok)
	}
	if d := events[1]; d.Kind != EventDenied || d.Code != "device_blocked" || d.Reason == "" || strings.Join(d.DNSNames, " ") != "pc-01.example.com" {
		t.Errorf("blocked: %+v", d)
	}
}

// A user account gets no certificate; that is an event too.
func TestOnEventUserAccount(t *testing.T) {
	e := newEnv(t, testConfig(), fakeKerberos{principal: "jane.doe", realm: "EXAMPLE.COM"}, &fakeDirectory{info: computerInfo{Found: true}})
	var events []Event
	e.mod.opts.OnEvent = func(ctx context.Context, ev Event) { events = append(events, ev) }
	_, csr := newRSACSR(t, 2048)
	expectFault(t, post(t, e.mod.handleEnroll, EnrollPath, soapEnvelope(actionRST, rstBody(valueTypePKCS10, csr)), true), hrTemplateDenied)
	if len(events) != 1 || events[0].Kind != EventDenied || events[0].Code != CodeNotComputer {
		t.Fatalf("%+v", events)
	}
}
