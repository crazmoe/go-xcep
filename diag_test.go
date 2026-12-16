package xcep

import (
	"bytes"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"log/slog"
	"strings"
	"testing"
	"unicode/utf16"
)

func bmp(t *testing.T, s string) []byte {
	t.Helper()
	var b []byte
	for _, u := range utf16.Encode([]rune(s)) {
		b = append(b, byte(u>>8), byte(u))
	}
	return mustMarshal(t, asn1.RawValue{Class: asn1.ClassUniversal, Tag: asn1.TagBMPString, Bytes: b})
}

func attr(t *testing.T, oid asn1.ObjectIdentifier, value []byte) asn1.RawValue {
	t.Helper()
	set := mustMarshal(t, asn1.RawValue{Class: asn1.ClassUniversal, Tag: asn1.TagSet, IsCompound: true, Bytes: value})
	return asn1.RawValue{FullBytes: mustMarshal(t, struct {
		Type asn1.ObjectIdentifier
		Val  asn1.RawValue
	}{oid, asn1.RawValue{FullBytes: set}})}
}

// windowsCSR builds a PKCS#10 the way Windows sends it during
// autoenrollment: template in the extension request, provider, Windows
// version and client information as attributes.
func windowsCSR(t *testing.T, tplOID string, major, minor int) []byte {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	spki, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	oid, err := parseDotted(tplOID)
	if err != nil {
		t.Fatal(err)
	}
	tplVal := mustMarshal(t, struct {
		ID           asn1.ObjectIdentifier
		Major, Minor int
	}{oid, major, minor})
	exts := mustMarshal(t, []pkix.Extension{
		{Id: oidTemplateInfoASN1, Value: tplVal},
		{Id: oidTemplateName, Value: bmp(t, "Computer")},
	})
	csp := mustMarshal(t, struct {
		KeySpec int
		Name    asn1.RawValue
		Sig     asn1.BitString
	}{0, asn1.RawValue{FullBytes: bmp(t, "Microsoft Platform Crypto Provider")}, asn1.BitString{}})
	osv := mustMarshal(t, asn1.RawValue{Class: asn1.ClassUniversal, Tag: asn1.TagIA5String, Bytes: []byte("10.0.26100.2")})
	ci := mustMarshal(t, struct {
		ID                     int
		Machine, User, Process string `asn1:"utf8"`
	}{5, "PC-01.example.com", "FIRMA\\PC-01$", "taskhostw.exe"})

	attrs := []asn1.RawValue{
		attr(t, asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 14}, exts),
		attr(t, oidAttrCSPInfo, csp),
		attr(t, oidAttrOSVersion, osv),
		attr(t, oidAttrClientInf, ci),
	}
	var attrBytes []byte
	for _, a := range attrs {
		attrBytes = append(attrBytes, a.FullBytes...)
	}
	tbs := mustMarshal(t, struct {
		Version int
		Subject asn1.RawValue
		SPKI    asn1.RawValue
		Attrs   asn1.RawValue
	}{
		0,
		asn1.RawValue{FullBytes: mustMarshal(t, pkix.RDNSequence{})},
		asn1.RawValue{FullBytes: spki},
		asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0, IsCompound: true, Bytes: attrBytes},
	})
	h := sha256.Sum256(tbs)
	sig, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, h[:])
	if err != nil {
		t.Fatal(err)
	}
	return mustMarshal(t, struct {
		TBS asn1.RawValue
		Alg pkix.AlgorithmIdentifier
		Sig asn1.BitString
	}{asn1.RawValue{FullBytes: tbs}, pkix.AlgorithmIdentifier{Algorithm: oidSHA256WithRSA, Parameters: asn1.NullRawValue},
		asn1.BitString{Bytes: sig, BitLength: len(sig) * 8}})
}

func TestDiagnoseCSRReadsWindowsAttributes(t *testing.T) {
	der := windowsCSR(t, "1.3.6.1.4.1.311.21.8.1.2.3", 101, 4)
	csr, err := x509.ParseCertificateRequest(der)
	if err != nil {
		t.Fatal(err)
	}
	if err := csr.CheckSignature(); err != nil {
		t.Fatal(err)
	}
	d := diagnoseCSR(csr)
	want := RequestDiag{
		TemplateOID: "1.3.6.1.4.1.311.21.8.1.2.3", TemplateMajor: 101, TemplateMinor: 4,
		TemplateName: "Computer", Provider: "Microsoft Platform Crypto Provider",
		OSVersion: "10.0.26100.2", ClientMachine: "PC-01.example.com", ClientUser: "FIRMA\\PC-01$",
		ClientProcess: "taskhostw.exe", Key: "RSA 2048",
	}
	if d != want {
		t.Fatalf("\n got %+v\nwant %+v", d, want)
	}
}

func TestDiagnoseCSRWithoutAttributes(t *testing.T) {
	_, der := newRSACSR(t, 2048)
	csr, _ := x509.ParseCertificateRequest(der)
	d := diagnoseCSR(csr)
	if d.hasTemplate() || d.Key != "RSA 2048" {
		t.Fatalf("%+v", d)
	}
}

func loggingEnv(t *testing.T, cfg Config) (env, *bytes.Buffer) {
	t.Helper()
	var buf bytes.Buffer
	e := newEnvLog(t, cfg, fakeKerberos{principal: "PC-01$", realm: "EXAMPLE.COM"},
		&fakeDirectory{info: computerInfo{Found: true, DNSHostName: "pc-01.example.com"}},
		slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelDebug})))
	return e, &buf
}

func enrollWith(t *testing.T, e env, csr []byte) {
	t.Helper()
	rec := post(t, e.mod.handleEnroll, EnrollPath, soapEnvelope(actionRST, rstBody(valueTypePKCS10, csr)), true)
	issuedFrom(t, rec)
}

// A client requests with a template from its policy cache; the server
// stamps the current one.
func TestEnrollWarnsAboutStaleTemplate(t *testing.T) {
	e, buf := loggingEnv(t, testConfig())
	cur := e.mod.ident.templateOID

	enrollWith(t, e, windowsCSR(t, cur, e.mod.cfg.RevisionMajor, 0))
	if strings.Contains(buf.String(), "different template") {
		t.Fatalf("warning for matching template:\n%s", buf)
	}

	buf.Reset()
	enrollWith(t, e, windowsCSR(t, cur, e.mod.cfg.RevisionMajor-1, 0))
	if !strings.Contains(buf.String(), "level=WARN") || !strings.Contains(buf.String(), "different template version") {
		t.Fatalf("no warning for old version:\n%s", buf)
	}

	buf.Reset()
	enrollWith(t, e, windowsCSR(t, "1.3.6.1.4.1.311.21.8.9.9.9", e.mod.cfg.RevisionMajor, 0))
	if !strings.Contains(buf.String(), "different template OID") || !strings.Contains(buf.String(), "X509Enrollment") {
		t.Fatalf("no warning for foreign OID:\n%s", buf)
	}
}

func TestEnrollDebugShowsRequestAndResult(t *testing.T) {
	e, buf := loggingEnv(t, testConfig())
	enrollWith(t, e, windowsCSR(t, e.mod.ident.templateOID, e.mod.cfg.RevisionMajor, 0))
	out := buf.String()
	for _, want := range []string{
		`msg="wstep: request received"`, `provider="Microsoft Platform Crypto Provider"`,
		`client_process=taskhostw.exe`, `context="ccm=pc-01.example.com"`,
		`msg="wstep: issued"`, `issuer_ski=`,
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing in debug log: %s", want)
		}
	}
	if t.Failed() {
		t.Log(out)
	}
}

func TestPolicyLogsClientCacheState(t *testing.T) {
	e, buf := loggingEnv(t, testConfig())
	body := strings.Replace(getPoliciesBody,
		`<lastUpdate xsi:nil="true" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"/>`,
		`<lastUpdate>2026-12-09T18:18:00Z</lastUpdate>`, 1)
	rec := post(t, e.mod.handlePolicy, PolicyPath, soapEnvelope(actionGetPolicies, body), true)
	if rec.Code != 200 {
		t.Fatalf("code %d", rec.Code)
	}
	out := buf.String()
	if !strings.Contains(out, "client_cache_last_update=2026-12-09T18:18:00Z") || !strings.Contains(out, `msg="xcep: policy content"`) {
		t.Fatalf("cache state or content missing:\n%s", out)
	}

	buf.Reset()
	post(t, e.mod.handlePolicy, PolicyPath, soapEnvelope(actionGetPolicies, getPoliciesBody), true)
	if !strings.Contains(buf.String(), "client_cache_last_update=none") {
		t.Fatalf("without cache:\n%s", buf)
	}
}
