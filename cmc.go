package xcep

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
	"fmt"
	"math/big"
	"sort"
)

// CMC response (RFC 5272) for WSTEP.
//
// Besides the certificate itself, MS-WSTEP requires a "CMC full PKI
// response": a CMS SignedData signed by the CA whose content is a
// PKIResponse with status "success" and which carries the chain with the
// new certificate. It is signed by the issuing CA (ResponseSigner). The key
// is only used as a crypto.Signer and may live in an HSM.

// Further OIDs (SignedData, attributes, SHA-256, RSA, ECDSA) are in
// request.go.
var (
	oidCMCPKIResponse = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 12, 3}
	oidCMCStatusInfo  = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 7, 1}
)

type cmsAlgorithm struct {
	Algorithm  asn1.ObjectIdentifier
	Parameters asn1.RawValue `asn1:"optional"`
}

type cmsAttribute struct {
	Type   asn1.ObjectIdentifier
	Values []asn1.RawValue `asn1:"set"`
}

type cmsIssuerAndSerial struct {
	Issuer asn1.RawValue
	Serial *big.Int
}

type cmsSignerInfo struct {
	Version     int
	Sid         cmsIssuerAndSerial
	DigestAlg   cmsAlgorithm
	SignedAttrs asn1.RawValue
	SigAlg      cmsAlgorithm
	Signature   []byte
}

type cmsEncapContent struct {
	Type asn1.ObjectIdentifier
	// The explicit [0] is set by hand: encoding/asn1 ignores struct tags
	// on RawValue.
	Content asn1.RawValue
}

type cmsSignedData struct {
	Version      int
	DigestAlgs   []cmsAlgorithm `asn1:"set"`
	Encap        cmsEncapContent
	Certificates []asn1.RawValue `asn1:"optional,tag:0"`
	SignerInfos  []cmsSignerInfo `asn1:"set"`
}

type cmsContentInfo struct {
	Type    asn1.ObjectIdentifier
	Content asn1.RawValue // explicit [0], set by hand
}

type cmcStatusInfo struct {
	Status   int
	BodyList []int64
}

type cmcTaggedAttribute struct {
	BodyPartID int64
	Type       asn1.ObjectIdentifier
	Values     []asn1.RawValue `asn1:"set"`
}

type cmcPKIResponse struct {
	Controls []cmcTaggedAttribute
	CMS      []asn1.RawValue
	Other    []asn1.RawValue
}

// buildSignedCMCResponse builds a CMC response (PKIResponse with status
// success) signed with signer and attaches certs (new certificate, then the
// chain). bodyPartIDs are the request's BodyPartIDs the status refers to;
// none means 1.
func buildSignedCMCResponse(signerCert *x509.Certificate, signer crypto.Signer, certs [][]byte, bodyPartIDs []int64) ([]byte, error) {
	if len(bodyPartIDs) == 0 {
		bodyPartIDs = []int64{1}
	}
	status, err := asn1.Marshal(cmcStatusInfo{Status: 0, BodyList: bodyPartIDs})
	if err != nil {
		return nil, err
	}
	resp, err := asn1.Marshal(cmcPKIResponse{
		Controls: []cmcTaggedAttribute{{
			BodyPartID: 1,
			Type:       oidCMCStatusInfo,
			Values:     []asn1.RawValue{{FullBytes: status}},
		}},
		CMS:   []asn1.RawValue{},
		Other: []asn1.RawValue{},
	})
	if err != nil {
		return nil, err
	}

	digest := sha256.Sum256(resp)
	ctValue, err := asn1.Marshal(oidCMCPKIResponse)
	if err != nil {
		return nil, err
	}
	mdValue, err := asn1.Marshal(digest[:])
	if err != nil {
		return nil, err
	}
	signedAttrs, err := marshalAttributeSet([]cmsAttribute{
		{Type: oidAttrContentType, Values: []asn1.RawValue{{FullBytes: ctValue}}},
		{Type: oidAttrMsgDigest, Values: []asn1.RawValue{{FullBytes: mdValue}}},
	})
	if err != nil {
		return nil, err
	}

	// RFC 5652 §5.4: the signature covers the DER encoding of the
	// attributes as a SET (tag 0x31); in SignerInfo they carry the
	// implicit tag [0].
	attrDigest := sha256.Sum256(signedAttrs)
	signature, err := signer.Sign(rand.Reader, attrDigest[:], crypto.SHA256)
	if err != nil {
		return nil, fmt.Errorf("signing the CMC response failed: %w", err)
	}

	var sigAlg cmsAlgorithm
	switch signer.Public().(type) {
	case *rsa.PublicKey:
		sigAlg = cmsAlgorithm{Algorithm: oidRSAEncryption, Parameters: asn1.NullRawValue}
	case *ecdsa.PublicKey:
		sigAlg = cmsAlgorithm{Algorithm: oidECDSASHA256}
	default:
		return nil, fmt.Errorf("unsupported CA key type: %T", signer.Public())
	}

	var implicitAttrs asn1.RawValue
	if _, err := asn1.Unmarshal(signedAttrs, &implicitAttrs); err != nil {
		return nil, err
	}
	implicitAttrs = asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0, IsCompound: true, Bytes: implicitAttrs.Bytes}

	respOctets, err := asn1.Marshal(resp)
	if err != nil {
		return nil, err
	}

	certValues := make([]asn1.RawValue, 0, len(certs))
	for _, c := range certs {
		certValues = append(certValues, asn1.RawValue{FullBytes: c})
	}

	sd := cmsSignedData{
		// RFC 5652 §5.1: version 3 because the content is not id-data.
		Version:    3,
		DigestAlgs: []cmsAlgorithm{{Algorithm: oidDigestSHA256, Parameters: asn1.NullRawValue}},
		Encap: cmsEncapContent{
			Type:    oidCMCPKIResponse,
			Content: asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0, IsCompound: true, Bytes: respOctets},
		},
		Certificates: certValues,
		SignerInfos: []cmsSignerInfo{{
			Version:     1,
			Sid:         cmsIssuerAndSerial{Issuer: asn1.RawValue{FullBytes: signerCert.RawIssuer}, Serial: signerCert.SerialNumber},
			DigestAlg:   cmsAlgorithm{Algorithm: oidDigestSHA256, Parameters: asn1.NullRawValue},
			SignedAttrs: implicitAttrs,
			SigAlg:      sigAlg,
			Signature:   signature,
		}},
	}
	sdBytes, err := asn1.Marshal(sd)
	if err != nil {
		return nil, err
	}
	return asn1.Marshal(cmsContentInfo{Type: oidSignedData, Content: asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0, IsCompound: true, Bytes: sdBytes}})
}

// marshalAttributeSet encodes attributes as a DER SET, with the elements in
// the order DER requires (ascending by encoding).
func marshalAttributeSet(attrs []cmsAttribute) ([]byte, error) {
	encoded := make([][]byte, 0, len(attrs))
	for _, a := range attrs {
		b, err := asn1.Marshal(a)
		if err != nil {
			return nil, err
		}
		encoded = append(encoded, b)
	}
	sort.Slice(encoded, func(i, j int) bool { return bytes.Compare(encoded[i], encoded[j]) < 0 })
	return asn1.Marshal(asn1.RawValue{Class: asn1.ClassUniversal, Tag: asn1.TagSet, IsCompound: true, Bytes: bytes.Join(encoded, nil)})
}
