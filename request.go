package xcep

import (
	"bytes"
	"crypto"
	"crypto/x509"
	"encoding/asn1"
	"encoding/base64"
	"encoding/xml"
	"errors"
	"fmt"
	"math/big"
	"strings"
)

// Namespaces, actions and types from MS-WSTEP.
const (
	nsWSTrust    = "http://docs.oasis-open.org/ws-sx/ws-trust/200512"
	nsWSSecurity = "http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-secext-1.0.xsd"
	nsEnrollment = "http://schemas.microsoft.com/windows/pki/2009/01/enrollment"
	nsAuthz      = "http://schemas.xmlsoap.org/ws/2006/12/authorization"

	actionRST  = "http://schemas.microsoft.com/windows/pki/2009/01/enrollment/RST/wstep"
	actionRSTR = "http://schemas.microsoft.com/windows/pki/2009/01/enrollment/RSTRC/wstep"

	requestTypeIssue = "http://docs.oasis-open.org/ws-sx/ws-trust/200512/Issue"

	tokenTypeX509v3 = "http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-x509-token-profile-1.0#X509v3"
	valueTypePKCS7  = "http://schemas.microsoft.com/windows/pki/2009/01/enrollment#PKCS7"
	valueTypePKCS10 = "http://schemas.microsoft.com/windows/pki/2009/01/enrollment#PKCS10"
	valueTypeX509v3 = tokenTypeX509v3
	encodingBase64  = "http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-secext-1.0.xsd#base64binary"
)

// rst is a wst:RequestSecurityToken.
type rst struct {
	XMLName     xml.Name `xml:"http://docs.oasis-open.org/ws-sx/ws-trust/200512 RequestSecurityToken"`
	TokenType   string   `xml:"http://docs.oasis-open.org/ws-sx/ws-trust/200512 TokenType"`
	RequestType string   `xml:"http://docs.oasis-open.org/ws-sx/ws-trust/200512 RequestType"`
	Token       struct {
		ValueType string `xml:"ValueType,attr"`
		Value     string `xml:",chardata"`
	} `xml:"http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-secext-1.0.xsd BinarySecurityToken"`
	Context []struct {
		Name  string `xml:"Name,attr"`
		Value string `xml:"http://schemas.xmlsoap.org/ws/2006/12/authorization Value"`
	} `xml:"http://schemas.xmlsoap.org/ws/2006/12/authorization AdditionalContext>ContextItem"`
}

func parseRST(body []byte) (*rst, error) {
	var r rst
	if err := xml.Unmarshal(body, &r); err != nil {
		return nil, fmt.Errorf("malformed RequestSecurityToken: %w", err)
	}
	return &r, nil
}

func (r *rst) contextValue(name string) string {
	for _, c := range r.Context {
		if strings.EqualFold(c.Name, name) {
			return strings.TrimSpace(c.Value)
		}
	}
	return ""
}

// decodeToken decodes the base64 content of the BinarySecurityToken.
// Windows wraps it into lines.
func (r *rst) decodeToken() ([]byte, error) {
	clean := strings.Map(func(c rune) rune {
		switch c {
		case ' ', '\t', '\r', '\n':
			return -1
		}
		return c
	}, r.Token.Value)
	if clean == "" {
		return nil, errors.New("BinarySecurityToken is missing or empty")
	}
	der, err := base64.StdEncoding.DecodeString(clean)
	if err != nil {
		return nil, fmt.Errorf("BinarySecurityToken is not valid base64: %w", err)
	}
	return der, nil
}

// certRequest is the parsed request token.
type certRequest struct {
	CSR *x509.CertificateRequest

	// BodyPartIDs identify the request inside a CMC message; the CMC
	// response refers to them.
	BodyPartIDs []int64

	// RenewalCert is the certificate whose key signed the request
	// (renewal, MS-WCCE 3.2.2.6.2.1.4.5.6). Set only if the signature is
	// valid. Whether it was issued by this CA and is unrevoked is up to the
	// Authorizer.
	RenewalCert *x509.Certificate
}

var (
	oidData       = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 1}
	oidSignedData = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 2}
	oidPKIData    = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 12, 2}

	oidAttrContentType = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 3}
	oidAttrMsgDigest   = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 4}

	oidDigestSHA1   = asn1.ObjectIdentifier{1, 3, 14, 3, 2, 26}
	oidDigestSHA256 = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 1}
	oidDigestSHA384 = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 2}
	oidDigestSHA512 = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 3}

	oidRSAEncryption = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 1}
	oidSHA256WithRSA = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 11}
	oidSHA384WithRSA = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 12}
	oidSHA512WithRSA = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 13}
	oidECDSASHA256   = asn1.ObjectIdentifier{1, 2, 840, 10045, 4, 3, 2}
	oidECDSASHA384   = asn1.ObjectIdentifier{1, 2, 840, 10045, 4, 3, 3}
	oidECDSASHA512   = asn1.ObjectIdentifier{1, 2, 840, 10045, 4, 3, 4}
	oidECPublicKey   = asn1.ObjectIdentifier{1, 2, 840, 10045, 2, 1}
)

// maxNesting limits nested CMS wrappers. Windows sends at most one CMS
// wrapper around a CMC request; anything deeper is an attack.
const maxNesting = 3

// parseCertRequest parses the request token. Depending on the situation
// Windows sends (MS-WCCE 2.2.2.6):
//   - a bare PKCS#10,
//   - a CMC request (SignedData with PKIData containing the PKCS#10),
//   - for a renewal, a SignedData signed with the old certificate that
//     contains a PKCS#10 or a CMC request.
func parseCertRequest(der []byte) (*certRequest, error) {
	return parseCertRequestDepth(der, 0)
}

func parseCertRequestDepth(der []byte, depth int) (*certRequest, error) {
	if depth > maxNesting {
		return nil, errors.New("request nested too deeply")
	}
	if csr, err := x509.ParseCertificateRequest(der); err == nil {
		return &certRequest{CSR: csr, BodyPartIDs: nil}, nil
	}

	contentType, sd, err := parseContentInfo(der)
	if err != nil {
		return nil, fmt.Errorf("request is neither PKCS#10 nor CMS: %w", err)
	}
	if !contentType.Equal(oidSignedData) {
		return nil, fmt.Errorf("unsupported CMS content %v", contentType)
	}

	signed, err := parseSignedData(sd)
	if err != nil {
		return nil, err
	}

	var inner *certRequest
	switch {
	case signed.eContentType.Equal(oidPKIData):
		inner, err = parsePKIData(signed.eContent)
	case signed.eContentType.Equal(oidData):
		inner, err = parseCertRequestDepth(signed.eContent, depth+1)
	default:
		return nil, fmt.Errorf("unsupported SignedData content: %v", signed.eContentType)
	}
	if err != nil {
		return nil, err
	}

	// A signature by an included certificate means renewal. A CMC request
	// signed with the new key itself carries no certificate and is a new
	// enrollment.
	renewal, err := signed.verifyWithIncludedCert()
	if err != nil {
		return nil, fmt.Errorf("invalid renewal request signature: %w", err)
	}
	if renewal != nil && inner.RenewalCert == nil {
		inner.RenewalCert = renewal
	}
	return inner, nil
}

func parseContentInfo(der []byte) (asn1.ObjectIdentifier, []byte, error) {
	// The explicit [0] is unwrapped by hand; with RawValue encoding/asn1
	// would return the outer element.
	var ci struct {
		Type    asn1.ObjectIdentifier
		Content asn1.RawValue
	}
	rest, err := asn1.Unmarshal(der, &ci)
	if err != nil {
		return nil, nil, err
	}
	if len(rest) != 0 {
		return nil, nil, errors.New("trailing data after ContentInfo")
	}
	if ci.Content.Class != asn1.ClassContextSpecific || ci.Content.Tag != 0 || !ci.Content.IsCompound {
		return nil, nil, errors.New("ContentInfo without [0] content")
	}
	return ci.Type, ci.Content.Bytes, nil
}

type signedData struct {
	eContentType asn1.ObjectIdentifier
	eContent     []byte
	certs        []*x509.Certificate
	signerInfos  []asn1.RawValue
}

// parseSignedData parses SignedData (RFC 5652 §5.1) by hand, because
// encoding/asn1 cannot reliably match the optional, implicitly tagged
// fields with RawValue.
func parseSignedData(der []byte) (*signedData, error) {
	var seq asn1.RawValue
	if _, err := asn1.Unmarshal(der, &seq); err != nil {
		return nil, fmt.Errorf("malformed SignedData: %w", err)
	}
	elems, err := splitElements(seq.Bytes)
	if err != nil {
		return nil, err
	}
	if len(elems) < 4 {
		return nil, errors.New("incomplete SignedData")
	}

	out := &signedData{}

	encapParts, err := splitElements(elems[2].Bytes)
	if err != nil || len(encapParts) == 0 {
		return nil, errors.New("malformed EncapsulatedContentInfo")
	}
	if _, err := asn1.Unmarshal(encapParts[0].FullBytes, &out.eContentType); err != nil {
		return nil, fmt.Errorf("malformed content type: %w", err)
	}
	if len(encapParts) > 1 {
		c := encapParts[1]
		if c.Class != asn1.ClassContextSpecific || c.Tag != 0 {
			return nil, errors.New("SignedData content not encoded as [0]")
		}
		var octets []byte
		if _, err := asn1.Unmarshal(c.Bytes, &octets); err != nil {
			return nil, fmt.Errorf("malformed SignedData content: %w", err)
		}
		out.eContent = octets
	}

	for _, e := range elems[3:] {
		switch {
		case e.Class == asn1.ClassContextSpecific && e.Tag == 0:
			certElems, err := splitElements(e.Bytes)
			if err != nil {
				return nil, err
			}
			for _, ce := range certElems {
				if ce.Class != asn1.ClassUniversal || ce.Tag != asn1.TagSequence {
					continue // other CertificateChoices are not needed
				}
				c, err := x509.ParseCertificate(ce.FullBytes)
				if err != nil {
					return nil, fmt.Errorf("malformed certificate in SignedData: %w", err)
				}
				out.certs = append(out.certs, c)
			}
		case e.Class == asn1.ClassContextSpecific && e.Tag == 1:
			// CRLs: not needed
		case e.Class == asn1.ClassUniversal && e.Tag == asn1.TagSet:
			sis, err := splitElements(e.Bytes)
			if err != nil {
				return nil, err
			}
			out.signerInfos = sis
		}
	}
	return out, nil
}

func splitElements(b []byte) ([]asn1.RawValue, error) {
	var out []asn1.RawValue
	for len(b) > 0 {
		var rv asn1.RawValue
		rest, err := asn1.Unmarshal(b, &rv)
		if err != nil {
			return nil, fmt.Errorf("malformed ASN.1 structure: %w", err)
		}
		out = append(out, rv)
		b = rest
		if len(out) > 64 {
			return nil, errors.New("too many elements")
		}
	}
	return out, nil
}

// parsePKIData extracts the PKCS#10 request from a CMC request (RFC 5272
// §3.2). Exactly one TaggedCertificationRequest is supported.
func parsePKIData(der []byte) (*certRequest, error) {
	var seq asn1.RawValue
	if _, err := asn1.Unmarshal(der, &seq); err != nil {
		return nil, fmt.Errorf("malformed PKIData: %w", err)
	}
	parts, err := splitElements(seq.Bytes)
	if err != nil {
		return nil, err
	}
	if len(parts) < 2 {
		return nil, errors.New("incomplete PKIData")
	}
	reqs, err := splitElements(parts[1].Bytes)
	if err != nil {
		return nil, err
	}
	var found *certRequest
	for _, req := range reqs {
		// TaggedRequest: tcr [0] IMPLICIT TaggedCertificationRequest
		if req.Class != asn1.ClassContextSpecific || req.Tag != 0 {
			continue
		}
		inner, err := splitElements(req.Bytes)
		if err != nil || len(inner) != 2 {
			return nil, errors.New("malformed TaggedCertificationRequest")
		}
		var id *big.Int
		if _, err := asn1.Unmarshal(inner[0].FullBytes, &id); err != nil {
			return nil, fmt.Errorf("malformed BodyPartID: %w", err)
		}
		csr, err := x509.ParseCertificateRequest(inner[1].FullBytes)
		if err != nil {
			return nil, fmt.Errorf("malformed PKCS#10 in CMC request: %w", err)
		}
		if found != nil {
			return nil, errors.New("more than one certificate request in a CMC message")
		}
		if !id.IsInt64() {
			return nil, errors.New("BodyPartID too large")
		}
		found = &certRequest{CSR: csr, BodyPartIDs: []int64{id.Int64()}}
	}
	if found == nil {
		return nil, errors.New("no certificate request in CMC message")
	}
	return found, nil
}

type signerInfo struct {
	Version     int
	Sid         asn1.RawValue
	DigestAlg   struct{ Algorithm asn1.ObjectIdentifier }
	SignedAttrs asn1.RawValue `asn1:"optional,tag:0"`
	SigAlg      struct{ Algorithm asn1.ObjectIdentifier }
	Signature   []byte
}

type issuerAndSerial struct {
	Issuer asn1.RawValue
	Serial *big.Int
}

// verifyWithIncludedCert checks whether a signer is an included
// certificate and returns it if the signature is valid. No such signer:
// nil, nil. A signer with a certificate but a bad signature: error.
func (sd *signedData) verifyWithIncludedCert() (*x509.Certificate, error) {
	for _, raw := range sd.signerInfos {
		var si signerInfo
		if _, err := asn1.Unmarshal(raw.FullBytes, &si); err != nil {
			return nil, fmt.Errorf("malformed SignerInfo: %w", err)
		}
		// sid as subjectKeyIdentifier [0]: signed with the new key (CMC),
		// not proof of a renewal.
		if si.Sid.Class != asn1.ClassUniversal || si.Sid.Tag != asn1.TagSequence {
			continue
		}
		var ias issuerAndSerial
		if _, err := asn1.Unmarshal(si.Sid.FullBytes, &ias); err != nil {
			return nil, fmt.Errorf("malformed signer identifier: %w", err)
		}
		var cert *x509.Certificate
		for _, c := range sd.certs {
			if c.SerialNumber.Cmp(ias.Serial) == 0 && bytes.Equal(c.RawIssuer, ias.Issuer.FullBytes) {
				cert = c
				break
			}
		}
		if cert == nil {
			continue
		}
		if err := verifySignerInfo(&si, cert, sd.eContent); err != nil {
			return nil, err
		}
		return cert, nil
	}
	return nil, nil
}

func verifySignerInfo(si *signerInfo, cert *x509.Certificate, content []byte) error {
	hash, err := hashFor(si.DigestAlg.Algorithm)
	if err != nil {
		return err
	}
	if len(si.SignedAttrs.FullBytes) == 0 {
		return errors.New("signatures without signed attributes are not accepted")
	}

	attrs, err := splitElements(si.SignedAttrs.Bytes)
	if err != nil {
		return err
	}
	var digest []byte
	for _, a := range attrs {
		var attr struct {
			Type   asn1.ObjectIdentifier
			Values []asn1.RawValue `asn1:"set"`
		}
		if _, err := asn1.Unmarshal(a.FullBytes, &attr); err != nil {
			return fmt.Errorf("malformed signed attribute: %w", err)
		}
		if attr.Type.Equal(oidAttrMsgDigest) && len(attr.Values) == 1 {
			if _, err := asn1.Unmarshal(attr.Values[0].FullBytes, &digest); err != nil {
				return fmt.Errorf("malformed messageDigest: %w", err)
			}
		}
	}
	if digest == nil {
		return errors.New("messageDigest missing")
	}
	h := hash.New()
	h.Write(content)
	if !bytes.Equal(h.Sum(nil), digest) {
		return errors.New("messageDigest does not match content")
	}

	// The signature covers the DER encoding of the attributes as a SET
	// (0x31) instead of the implicit [0] (RFC 5652 §5.4).
	signedBytes := append([]byte{}, si.SignedAttrs.FullBytes...)
	signedBytes[0] = 0x31

	algo, err := x509Algorithm(si.SigAlg.Algorithm, si.DigestAlg.Algorithm)
	if err != nil {
		return err
	}
	return cert.CheckSignature(algo, signedBytes, si.Signature)
}

func hashFor(oid asn1.ObjectIdentifier) (crypto.Hash, error) {
	switch {
	case oid.Equal(oidDigestSHA256):
		return crypto.SHA256, nil
	case oid.Equal(oidDigestSHA384):
		return crypto.SHA384, nil
	case oid.Equal(oidDigestSHA512):
		return crypto.SHA512, nil
	case oid.Equal(oidDigestSHA1):
		return 0, errors.New("SHA-1 signatures are not accepted; the template requires SHA-256")
	}
	return 0, fmt.Errorf("unsupported hash %v", oid)
}

func x509Algorithm(sigAlg, digestAlg asn1.ObjectIdentifier) (x509.SignatureAlgorithm, error) {
	hash, err := hashFor(digestAlg)
	if err != nil {
		return 0, err
	}
	isRSA := sigAlg.Equal(oidRSAEncryption) || sigAlg.Equal(oidSHA256WithRSA) || sigAlg.Equal(oidSHA384WithRSA) || sigAlg.Equal(oidSHA512WithRSA)
	isECDSA := sigAlg.Equal(oidECDSASHA256) || sigAlg.Equal(oidECDSASHA384) || sigAlg.Equal(oidECDSASHA512) || sigAlg.Equal(oidECPublicKey)
	switch {
	case isRSA && hash == crypto.SHA256:
		return x509.SHA256WithRSA, nil
	case isRSA && hash == crypto.SHA384:
		return x509.SHA384WithRSA, nil
	case isRSA && hash == crypto.SHA512:
		return x509.SHA512WithRSA, nil
	case isECDSA && hash == crypto.SHA256:
		return x509.ECDSAWithSHA256, nil
	case isECDSA && hash == crypto.SHA384:
		return x509.ECDSAWithSHA384, nil
	case isECDSA && hash == crypto.SHA512:
		return x509.ECDSAWithSHA512, nil
	}
	return 0, fmt.Errorf("unsupported signature algorithm %v", sigAlg)
}
