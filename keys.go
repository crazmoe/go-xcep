package xcep

import (
	"crypto/ecdsa"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"fmt"
)

type pkixExtension = pkix.Extension

var oidTemplateInfoASN1 = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 311, 21, 7}

// checkRSAKey checks the key size against the policy's minimalKeyLength.
// ECDSA keys pass; which curves to accept is up to the Issuer.
func checkRSAKey(csr *x509.CertificateRequest, minBits int) error {
	switch k := csr.PublicKey.(type) {
	case *rsa.PublicKey:
		if k.N.BitLen() < minBits {
			return fmt.Errorf("RSA key too short: %d bits, at least %d required", k.N.BitLen(), minBits)
		}
	case *ecdsa.PublicKey:
	default:
		return fmt.Errorf("unsupported key type %T", csr.PublicKey)
	}
	return nil
}
