package xcep

import (
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
	"encoding/base64"
	"fmt"
	"math/big"
	"strconv"
	"strings"
)

// Namespace and actions from MS-XCEP.
const (
	nsXCEP = "http://schemas.microsoft.com/windows/pki/2009/01/enrollmentpolicy"

	actionGetPolicies         = "http://schemas.microsoft.com/windows/pki/2009/01/enrollmentpolicy/IPolicy/GetPolicies"
	actionGetPoliciesResponse = "http://schemas.microsoft.com/windows/pki/2009/01/enrollmentpolicy/IPolicy/GetPoliciesResponse"
)

// Values from MS-XCEP 3.1.4.1.3.x.
const (
	// CAURI clientAuthentication: 2 = Kerberos at the transport level
	// (HTTP Negotiate).
	clientAuthKerberos = 2

	// OID groups (CRYPT_*_OID_GROUP_ID).
	oidGroupHashAlg  = 1
	oidGroupExtOrAtt = 6
	oidGroupEKU      = 7
	oidGroupTemplate = 9

	// subjectNameFlags: the CA builds the subject CN and the DNS name in
	// the SAN itself; the client supplies nothing.
	subjectRequireCommonName = 0x40000000
	subjectAltRequireDNS     = 0x08000000

	// enrollmentFlags: sign renewals with the old key (0x40), remove
	// expired, revoked and superseded certificates from the store (0x400).
	enrollPreviousApprovalReenroll = 0x00000040
	enrollRemoveInvalidCert        = 0x00000400

	// generalFlags: machine template.
	generalMachineType = 0x00000040

	// keySpec 1 = AT_KEYEXCHANGE, as usual for machine templates.
	keySpecKeyExchange = 1

	providerPlatform = "Microsoft Platform Crypto Provider"
	providerSoftware = "Microsoft Software Key Storage Provider"
)

const (
	oidSHA256          = "2.16.840.1.101.3.4.2.1"
	oidExtKeyUsage     = "2.5.29.15"
	oidExtExtKeyUsage  = "2.5.29.37"
	oidExtTemplateInfo = "1.3.6.1.4.1.311.21.7"
	oidEKUClientAuth   = "1.3.6.1.5.5.7.3.2"
)

// References into the OID list of the response. The policy refers to the
// entries of <oIDs> by these numbers.
const (
	refTemplate = iota
	refSHA256
	refExtEKU
	refExtKeyUsage
	refExtTemplateInfo
	refEKUClientAuth
)

// policyIdentity holds the stable identifiers of the policy. Windows
// remembers the policy ID, and a changed template OID counts as a new
// template that triggers re-enrollment. Unless configured, both are derived
// only from IDNamespace and TemplateName. Deliberately not from PublicURL:
// correcting the address must not change them, or the policy ID stored in
// Group Policy would no longer match.
type policyIdentity struct {
	policyID       string
	templateOID    string // dotted notation
	templateOIDDER []byte // DER-encoded OID (tag 0x06)
}

func derivePolicyIdentity(cfg Config) (policyIdentity, error) {
	seed := cfg.IDNamespace + "|" + cfg.TemplateName

	id := cfg.PolicyID
	if id == "" {
		sum := sha256.Sum256([]byte("policy|" + seed))
		id = "{" + formatGUID(sum[:16]) + "}"
	}

	oid := strings.TrimSpace(cfg.TemplateOID)
	if oid == "" {
		oid = derivedTemplateOID("template|" + seed)
	}
	der, err := encodeOID(oid)
	if err != nil {
		return policyIdentity{}, fmt.Errorf("template OID: %w", err)
	}
	return policyIdentity{policyID: id, templateOID: oid, templateOIDDER: der}, nil
}

// templateOIDArc is the arc under which AD Certificate Services generates
// random template OIDs per forest (msPKI-Cert-Template-OID). Same scheme
// here: eight pseudo-random arcs below 24 bits.
//
// Not 2.25.<UUID>: Windows only handles OID arcs up to 32 bits. A 128-bit
// UUID arc makes the template extension unreadable for Windows; the
// certificate then belongs to no template and autoenrollment re-enrolls on
// every run.
const templateOIDArc = "1.3.6.1.4.1.311.21.8"

func derivedTemplateOID(seed string) string {
	sum := sha256.Sum256([]byte(seed))
	parts := []string{templateOIDArc}
	for i := 0; i < 8; i++ {
		v := uint32(sum[3*i])<<16 | uint32(sum[3*i+1])<<8 | uint32(sum[3*i+2])
		if v == 0 {
			v = 1
		}
		parts = append(parts, strconv.FormatUint(uint64(v), 10))
	}
	return strings.Join(parts, ".")
}

// maxWindowsOIDArc is the largest arc Windows handles in an OID (32 bits).
const maxWindowsOIDArc = 1<<32 - 1

func formatGUID(b []byte) string {
	h := fmt.Sprintf("%x", b)
	return strings.ToUpper(h[0:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:32])
}

// encodeOID encodes a dotted OID as DER. Hand-made because
// asn1.ObjectIdentifier only holds arcs up to int, while arcs below 2.25
// are 128 bits long.
func encodeOID(dotted string) ([]byte, error) {
	parts := strings.Split(dotted, ".")
	if len(parts) < 2 {
		return nil, fmt.Errorf("invalid OID %q", dotted)
	}
	arcs := make([]*big.Int, len(parts))
	for i, p := range parts {
		n, ok := new(big.Int).SetString(p, 10)
		if !ok || n.Sign() < 0 {
			return nil, fmt.Errorf("invalid OID %q", dotted)
		}
		arcs[i] = n
	}
	if arcs[0].Cmp(big.NewInt(2)) > 0 || (arcs[0].Cmp(big.NewInt(2)) < 0 && arcs[1].Cmp(big.NewInt(39)) > 0) {
		return nil, fmt.Errorf("invalid OID %q", dotted)
	}
	first := new(big.Int).Mul(arcs[0], big.NewInt(40))
	first.Add(first, arcs[1])

	var body []byte
	body = appendBase128(body, first)
	for _, a := range arcs[2:] {
		body = appendBase128(body, a)
	}
	return asn1.Marshal(asn1.RawValue{Class: asn1.ClassUniversal, Tag: asn1.TagOID, Bytes: body})
}

// checkWindowsOID reports whether Windows can handle the OID.
func checkWindowsOID(dotted string) error {
	limit := new(big.Int).SetUint64(maxWindowsOIDArc)
	for _, p := range strings.Split(dotted, ".") {
		n, ok := new(big.Int).SetString(p, 10)
		if !ok {
			return fmt.Errorf("invalid OID %q", dotted)
		}
		if n.Cmp(limit) > 0 {
			return fmt.Errorf("OID %q has an arc above 32 bits, which Windows cannot handle (e.g. 2.25.<UUID>)", dotted)
		}
	}
	return nil
}

func appendBase128(dst []byte, n *big.Int) []byte {
	if n.Sign() == 0 {
		return append(dst, 0)
	}
	var tmp []byte
	v := new(big.Int).Set(n)
	mask := big.NewInt(0x7f)
	for v.Sign() > 0 {
		b := byte(new(big.Int).And(v, mask).Int64())
		tmp = append(tmp, b)
		v.Rsh(v, 7)
	}
	for i := len(tmp) - 1; i >= 0; i-- {
		b := tmp[i]
		if i > 0 {
			b |= 0x80
		}
		dst = append(dst, b)
	}
	return dst
}

// templateExtensionValue is the szOID_CERTIFICATE_TEMPLATE extension
// (1.3.6.1.4.1.311.21.7). Windows uses it to map a certificate to its
// template and decides about renewal and re-enrollment by it. Without it,
// autoenrollment would fetch a new certificate again and again.
func templateExtensionValue(templateOIDDER []byte, major, minor int) ([]byte, error) {
	return asn1.Marshal(struct {
		TemplateID asn1.RawValue
		Major      int
		Minor      int
	}{asn1.RawValue{FullBytes: templateOIDDER}, major, minor})
}

func ekuClientAuthValue() ([]byte, error) {
	return asn1.Marshal([]asn1.ObjectIdentifier{{1, 3, 6, 1, 5, 5, 7, 3, 2}})
}

func keyUsageValue() ([]byte, error) {
	// digitalSignature (bit 0) and keyEncipherment (bit 2), as usual for
	// RSA keys.
	return asn1.Marshal(asn1.BitString{Bytes: []byte{0xa0}, BitLength: 3})
}

// policyResponseBody builds the <s:Body> content of GetPoliciesResponse.
func (m *Server) policyResponseBody(issuer *x509.Certificate) (string, error) {
	cfg := m.cfg

	ekuVal, err := ekuClientAuthValue()
	if err != nil {
		return "", err
	}
	kuVal, err := keyUsageValue()
	if err != nil {
		return "", err
	}
	tplVal, err := templateExtensionValue(m.ident.templateOIDDER, cfg.RevisionMajor, cfg.RevisionMinor)
	if err != nil {
		return "", err
	}

	b64 := base64.StdEncoding.EncodeToString
	var sb strings.Builder
	w := func(parts ...string) {
		for _, p := range parts {
			sb.WriteString(p)
		}
	}
	num := func(n int64) string { return strconv.FormatInt(n, 10) }

	w(`<GetPoliciesResponse xmlns="`, nsXCEP, `" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance">`)
	w(`<response>`)
	w(`<policyID>`, esc(m.ident.policyID), `</policyID>`)
	w(`<policyFriendlyName>`, esc(cfg.FriendlyName), `</policyFriendlyName>`)
	w(`<nextUpdateHours>`, num(int64(cfg.NextUpdateHours)), `</nextUpdateHours>`)
	w(`<policiesNotChanged>false</policiesNotChanged>`)
	w(`<policies><policy>`)
	w(`<policyOIDReference>`, num(refTemplate), `</policyOIDReference>`)
	w(`<cAs><cAReference>0</cAReference></cAs>`)
	w(`<attributes>`)
	w(`<commonName>`, esc(cfg.TemplateName), `</commonName>`)
	w(`<policySchema>3</policySchema>`)
	w(`<certificateValidity>`,
		`<validityPeriodSeconds>`, num(cfg.validitySeconds()), `</validityPeriodSeconds>`,
		`<renewalPeriodSeconds>`, num(cfg.renewalSeconds()), `</renewalPeriodSeconds>`,
		`</certificateValidity>`)
	w(`<permission><enroll>true</enroll><autoEnroll>`, strconv.FormatBool(cfg.AutoEnroll), `</autoEnroll></permission>`)
	w(`<privateKeyAttributes>`)
	w(`<minimalKeyLength>`, num(int64(cfg.MinRSABits)), `</minimalKeyLength>`)
	w(`<keySpec>`, num(keySpecKeyExchange), `</keySpec>`)
	w(`<keyUsageProperty xsi:nil="true"/>`)
	w(`<permissions xsi:nil="true"/>`)
	w(`<algorithmOIDReference xsi:nil="true"/>`)
	w(`<cryptoProviders>`)
	for _, p := range cfg.cryptoProviders() {
		w(`<provider>`, esc(p), `</provider>`)
	}
	w(`</cryptoProviders>`)
	w(`</privateKeyAttributes>`)
	w(`<revision><majorRevision>`, num(int64(cfg.RevisionMajor)), `</majorRevision><minorRevision>`, num(int64(cfg.RevisionMinor)), `</minorRevision></revision>`)
	w(`<supersededPolicies xsi:nil="true"/>`)
	w(`<privateKeyFlags>0</privateKeyFlags>`)
	w(`<subjectNameFlags>`, num(subjectRequireCommonName|subjectAltRequireDNS), `</subjectNameFlags>`)
	w(`<enrollmentFlags>`, num(enrollPreviousApprovalReenroll|enrollRemoveInvalidCert), `</enrollmentFlags>`)
	w(`<generalFlags>`, num(generalMachineType), `</generalFlags>`)
	w(`<hashAlgorithmOIDReference>`, num(refSHA256), `</hashAlgorithmOIDReference>`)
	w(`<rARequirements xsi:nil="true"/>`)
	w(`<keyArchivalAttributes xsi:nil="true"/>`)
	w(`<extensions>`)
	w(`<extension><oIDReference>`, num(refExtEKU), `</oIDReference><critical>false</critical><value>`, b64(ekuVal), `</value></extension>`)
	w(`<extension><oIDReference>`, num(refExtKeyUsage), `</oIDReference><critical>true</critical><value>`, b64(kuVal), `</value></extension>`)
	w(`<extension><oIDReference>`, num(refExtTemplateInfo), `</oIDReference><critical>false</critical><value>`, b64(tplVal), `</value></extension>`)
	w(`</extensions>`)
	w(`</attributes>`)
	w(`</policy></policies>`)
	w(`</response>`)

	w(`<cAs><cA>`)
	w(`<uris><cAURI>`)
	w(`<clientAuthentication>`, num(clientAuthKerberos), `</clientAuthentication>`)
	w(`<uri>`, esc(cfg.enrollURL()), `</uri>`)
	w(`<priority>1</priority>`)
	w(`<renewalOnly>false</renewalOnly>`)
	w(`</cAURI></uris>`)
	w(`<certificate>`, b64(issuer.Raw), `</certificate>`)
	w(`<enrollPermission>true</enrollPermission>`)
	w(`<cAReferenceID>0</cAReferenceID>`)
	w(`</cA></cAs>`)

	w(`<oIDs>`)
	oid := func(value string, group, ref int, name string) {
		w(`<oID><value>`, esc(value), `</value><group>`, num(int64(group)), `</group><oIDReferenceID>`, num(int64(ref)), `</oIDReferenceID><defaultName>`, esc(name), `</defaultName></oID>`)
	}
	oid(m.ident.templateOID, oidGroupTemplate, refTemplate, cfg.TemplateName)
	oid(oidSHA256, oidGroupHashAlg, refSHA256, "sha256")
	oid(oidExtExtKeyUsage, oidGroupExtOrAtt, refExtEKU, "Enhanced Key Usage")
	oid(oidExtKeyUsage, oidGroupExtOrAtt, refExtKeyUsage, "Key Usage")
	oid(oidExtTemplateInfo, oidGroupExtOrAtt, refExtTemplateInfo, "Certificate Template Information")
	oid(oidEKUClientAuth, oidGroupEKU, refEKUClientAuth, "Client Authentication")
	w(`</oIDs>`)
	w(`</GetPoliciesResponse>`)
	return sb.String(), nil
}
