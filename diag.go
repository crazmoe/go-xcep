package xcep

import (
	"crypto/ecdsa"
	"crypto/rsa"
	"crypto/x509"
	"encoding/asn1"
	"encoding/hex"
	"encoding/xml"
	"fmt"
	"strings"
	"unicode/utf16"
)

// Diagnostics: what the client sends and what stands out.
//
// Windows adds to every request which template and version it wants a
// certificate for, the key storage provider, the process and the Windows
// version. The template comes from the policy the client has cached (up to
// nextUpdateHours). If it differs from the current one, the server still
// stamps the current one; Windows then does not map the certificate to its
// old template and re-enrolls on every run. Only the server can tell.

var (
	oidTemplateName  = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 311, 20, 2}
	oidAttrCSPInfo   = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 311, 13, 2, 2}
	oidAttrOSVersion = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 311, 13, 2, 3}
	oidAttrClientInf = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 311, 21, 20}
)

// RequestDiag holds the extra information of a request, as far as it can
// be read. Everything is optional; missing fields stay empty.
type RequestDiag struct {
	TemplateOID   string
	TemplateMajor int
	TemplateMinor int
	TemplateName  string
	Provider      string
	OSVersion     string
	ClientMachine string
	ClientUser    string
	ClientProcess string
	Key           string
}

func (d RequestDiag) hasTemplate() bool { return d.TemplateOID != "" }

// Template returns the requested template as "OID vMajor.Minor", or ""
// if the request names none.
func (d RequestDiag) Template() string { return d.templateString() }

func (d RequestDiag) templateString() string {
	if !d.hasTemplate() {
		return ""
	}
	return fmt.Sprintf("%s v%d.%d", d.TemplateOID, d.TemplateMajor, d.TemplateMinor)
}

// logArgs returns the log attributes, only those that are set.
func (d RequestDiag) logArgs() []any {
	var out []any
	add := func(k, v string) {
		if v != "" {
			out = append(out, k, v)
		}
	}
	add("request_template", d.templateString())
	add("request_template_name", d.TemplateName)
	add("key", d.Key)
	add("provider", d.Provider)
	add("windows", d.OSVersion)
	add("client_machine", d.ClientMachine)
	add("client_user", d.ClientUser)
	add("client_process", d.ClientProcess)
	return out
}

// diagnoseCSR reads the extra information from a PKCS#10. Parse errors are
// ignored: diagnostics must never prevent issuance.
func diagnoseCSR(csr *x509.CertificateRequest) RequestDiag {
	var d RequestDiag
	if csr == nil {
		return d
	}
	switch pub := csr.PublicKey.(type) {
	case *rsa.PublicKey:
		d.Key = fmt.Sprintf("RSA %d", pub.N.BitLen())
	case *ecdsa.PublicKey:
		d.Key = "ECDSA " + pub.Curve.Params().Name
	}
	for _, ext := range csr.Extensions {
		switch {
		case ext.Id.Equal(oidTemplateInfoASN1):
			var t struct {
				ID    asn1.ObjectIdentifier
				Major int `asn1:"optional"`
				Minor int `asn1:"optional"`
			}
			if _, err := asn1.Unmarshal(ext.Value, &t); err == nil {
				d.TemplateOID, d.TemplateMajor, d.TemplateMinor = t.ID.String(), t.Major, t.Minor
			}
		case ext.Id.Equal(oidTemplateName):
			d.TemplateName = decodeDirectoryString(ext.Value)
		}
	}
	for _, a := range csrAttributes(csr.RawTBSCertificateRequest) {
		switch {
		case a.Type.Equal(oidAttrCSPInfo):
			var csp struct {
				KeySpec int
				Name    asn1.RawValue
			}
			if _, err := asn1.Unmarshal(a.Value.FullBytes, &csp); err == nil {
				d.Provider = decodeDirectoryString(csp.Name.FullBytes)
			}
		case a.Type.Equal(oidAttrOSVersion):
			d.OSVersion = decodeDirectoryString(a.Value.FullBytes)
		case a.Type.Equal(oidAttrClientInf):
			var ci struct {
				ClientID int
				Machine  asn1.RawValue
				User     asn1.RawValue
				Process  asn1.RawValue
			}
			if _, err := asn1.Unmarshal(a.Value.FullBytes, &ci); err == nil {
				d.ClientMachine = decodeDirectoryString(ci.Machine.FullBytes)
				d.ClientUser = decodeDirectoryString(ci.User.FullBytes)
				d.ClientProcess = decodeDirectoryString(ci.Process.FullBytes)
			}
		}
	}
	return d
}

type csrAttribute struct {
	Type  asn1.ObjectIdentifier
	Value asn1.RawValue // first value of the SET OF
}

// csrAttributes reads the attributes of a PKCS#10 (RFC 2986 §4.1:
// attributes [0] IMPLICIT SET OF Attribute). crypto/x509 only exposes the
// extension request.
func csrAttributes(tbs []byte) []csrAttribute {
	var outer asn1.RawValue
	if _, err := asn1.Unmarshal(tbs, &outer); err != nil {
		return nil
	}
	parts, err := splitElements(outer.Bytes)
	if err != nil || len(parts) < 4 {
		return nil
	}
	attrs := parts[3]
	if attrs.Class != asn1.ClassContextSpecific || attrs.Tag != 0 {
		return nil
	}
	elems, err := splitElements(attrs.Bytes)
	if err != nil {
		return nil
	}
	var out []csrAttribute
	for _, e := range elems {
		var a struct {
			Type   asn1.ObjectIdentifier
			Values asn1.RawValue
		}
		if _, err := asn1.Unmarshal(e.FullBytes, &a); err != nil {
			continue
		}
		vals, err := splitElements(a.Values.Bytes)
		if err != nil || len(vals) == 0 {
			continue
		}
		out = append(out, csrAttribute{Type: a.Type, Value: vals[0]})
	}
	return out
}

// decodeDirectoryString reads BMPString, UTF8String, IA5String and
// PrintableString. Control characters are removed so nothing can forge log
// lines.
func decodeDirectoryString(der []byte) string {
	var rv asn1.RawValue
	if _, err := asn1.Unmarshal(der, &rv); err != nil || rv.Class != asn1.ClassUniversal {
		return ""
	}
	var s string
	switch rv.Tag {
	case asn1.TagBMPString:
		if len(rv.Bytes)%2 != 0 {
			return ""
		}
		u := make([]uint16, len(rv.Bytes)/2)
		for i := range u {
			u[i] = uint16(rv.Bytes[2*i])<<8 | uint16(rv.Bytes[2*i+1])
		}
		s = string(utf16.Decode(u))
	case asn1.TagUTF8String, asn1.TagIA5String, asn1.TagPrintableString:
		s = string(rv.Bytes)
	default:
		return ""
	}
	s = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return -1
		}
		return r
	}, s)
	if len(s) > 200 {
		s = s[:200]
	}
	return strings.TrimSpace(s)
}

// templateMismatch describes a request that names another template or
// major version than the current policy. Empty: it matches, or the request
// names no template.
func (m *Server) templateMismatch(d RequestDiag) string {
	if !d.hasTemplate() {
		return ""
	}
	if d.TemplateOID != m.ident.templateOID {
		return "different template OID"
	}
	if d.TemplateMajor != m.cfg.RevisionMajor {
		return "different template version"
	}
	return ""
}

func (m *Server) currentTemplateString() string {
	return fmt.Sprintf("%s v%d.%d", m.ident.templateOID, m.cfg.RevisionMajor, m.cfg.RevisionMinor)
}

// contextArgs returns the request's AdditionalContext values for the debug log.
func (t *rst) contextArgs() []any {
	if len(t.Context) == 0 {
		return nil
	}
	parts := make([]string, 0, len(t.Context))
	for _, c := range t.Context {
		v := strings.TrimSpace(c.Value)
		if len(v) > 100 {
			v = v[:100] + "…"
		}
		parts = append(parts, c.Name+"="+v)
	}
	return []any{"context", strings.Join(parts, "; ")}
}

// getPoliciesRequest is the part of GetPolicies that matters for
// diagnostics (MS-XCEP 3.1.4.1.3.1).
type getPoliciesRequest struct {
	Client struct {
		LastUpdate        string `xml:"lastUpdate"`
		PreferredLanguage string `xml:"preferredLanguage"`
	} `xml:"client"`
}

// clientPolicyState reads when the client last fetched the policy. Empty:
// it had no cached policy.
func clientPolicyState(body []byte) (lastUpdate, language string) {
	var req getPoliciesRequest
	if err := xml.Unmarshal(body, &req); err != nil {
		return "", ""
	}
	return strings.TrimSpace(req.Client.LastUpdate), strings.TrimSpace(req.Client.PreferredLanguage)
}

func skiHex(c *x509.Certificate) string {
	if c == nil {
		return ""
	}
	return hex.EncodeToString(c.SubjectKeyId)
}
