package xcep

import (
	"crypto/x509"
	"testing"
)

// The parsers below see data from authenticated but untrusted clients.
// They must never panic, whatever the input.

func FuzzParseSOAP(f *testing.F) {
	f.Add([]byte(soapEnvelope(actionGetPolicies, getPoliciesBody)))
	f.Add([]byte(soapEnvelope(actionRST, rstBody(valueTypePKCS10, []byte{0x30, 0x00}))))
	f.Add([]byte("<s:Envelope"))
	f.Fuzz(func(t *testing.T, data []byte) {
		req, err := parseSOAP(data)
		if err != nil {
			return
		}
		clientPolicyState(req.Body)
		if tok, err := parseRST(req.Body); err == nil {
			tok.contextArgs()
			_, _ = tok.decodeToken()
		}
	})
}

func FuzzParseCertRequest(f *testing.F) {
	f.Add([]byte{0x30, 0x00})
	f.Add([]byte{0x30, 0x80, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x02})
	f.Fuzz(func(t *testing.T, der []byte) {
		if _, err := parseCertRequest(der); err != nil {
			return
		}
	})
}

func FuzzDiagnoseCSR(f *testing.F) {
	f.Add([]byte{0x30, 0x00})
	f.Fuzz(func(t *testing.T, der []byte) {
		csr, err := x509.ParseCertificateRequest(der)
		if err != nil {
			return
		}
		d := diagnoseCSR(csr)
		d.logArgs()
		_ = d.Template()
	})
}
