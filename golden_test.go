package xcep

import (
	"bytes"
	"crypto"
	"crypto/x509"
	"flag"
	"os"
	"testing"
)

// Golden files: policy response, CMC response and RSTR, built with a fixed
// RSA test key (PKCS#1 v1.5 signatures are deterministic). A difference of
// one byte means Windows gets something other than before. An intended
// change needs new files (go test -run Golden -update) and a test against
// real Windows clients (enrollment and renewal).

var update = flag.Bool("update", false, "rewrite the golden policy files")

func readGolden(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile("testdata/" + name)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// goldenConfigs are the configurations of the policy files a, b and c.
func goldenConfigs() []Config {
	return []Config{
		{PublicURL: "https://pki.example.com:8443", ValidityDays: 90, AutoEnroll: true},
		{PublicURL: "https://pki.example.com:8443/", ValidityDays: 365, RenewalDays: 30, AutoEnroll: false,
			IDNamespace: "example.com/pki", FriendlyName: "Example PKI", TemplateName: "Example-Computer",
			RevisionMajor: 101, RevisionMinor: 3, KeyStorage: KeyStorageTPMRequired, MinRSABits: 3072, NextUpdateHours: 4},
		{PublicURL: "https://pki.example.com", ValidityDays: 1, KeyStorage: KeyStorageSoftware,
			TemplateOID: "1.3.6.1.4.1.99999.5.1", PolicyID: "{11111111-2222-3333-4444-555555555555}"},
	}
}

func TestGoldenPolicyResponse(t *testing.T) {
	caCert, err := x509.ParseCertificate(readGolden(t, "golden_ca.der"))
	if err != nil {
		t.Fatal(err)
	}
	for i, cfg := range goldenConfigs() {
		name := "golden_policy_" + string(rune('a'+i)) + ".xml"
		cfg.ApplyDefaults()
		ident, err := derivePolicyIdentity(cfg)
		if err != nil {
			t.Fatal(err)
		}
		m := &Server{cfg: cfg, ident: ident}
		body, err := m.policyResponseBody(caCert)
		if err != nil {
			t.Fatal(err)
		}
		if *update {
			if err := os.WriteFile("testdata/"+name, []byte(body), 0o644); err != nil {
				t.Fatal(err)
			}
			continue
		}
		if want := readGolden(t, name); !bytes.Equal([]byte(body), want) {
			t.Errorf("%s: policy response differs\n got %s\nwant %s", name, body, want)
		}
	}
}

func TestGoldenCMCResponse(t *testing.T) {
	key, err := x509.ParsePKCS1PrivateKey(readGolden(t, "golden_ca_key.der"))
	if err != nil {
		t.Fatal(err)
	}
	caDER := readGolden(t, "golden_ca.der")
	caCert, _ := x509.ParseCertificate(caDER)
	leaf := readGolden(t, "golden_leaf.der")
	for name, ids := range map[string][]int64{"a": nil, "b": {7}, "c": {3, 1, 9}} {
		got, err := buildSignedCMCResponse(caCert, key, [][]byte{leaf, caDER, caDER}, ids)
		if err != nil {
			t.Fatal(err)
		}
		if want := readGolden(t, "golden_cmc_"+name+".der"); !bytes.Equal(got, want) {
			t.Errorf("golden_cmc_%s.der: CMC response differs", name)
		}
	}

	// The same through the ResponseSigner, as in the server: chain [CA, CA].
	m := &Server{opts: Options{Signer: goldenSigner{caCert, key}}}
	got, err := m.buildCMCResponse(leaf, []int64{7})
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, readGolden(t, "golden_cmc_b.der")) {
		t.Error("buildCMCResponse differs from golden_cmc_b.der")
	}
}

func TestGoldenRSTR(t *testing.T) {
	leaf := readGolden(t, "golden_leaf.der")
	got := rstrBody([]byte("CMC-PLATZHALTER"), leaf, 1234)
	if want := readGolden(t, "golden_rstr.xml"); got != string(want) {
		t.Errorf("RSTR differs\n got %s\nwant %s", got, want)
	}
}

type goldenSigner struct {
	cert *x509.Certificate
	key  crypto.Signer
}

func (g goldenSigner) SigningChain() ([]*x509.Certificate, crypto.Signer, error) {
	return []*x509.Certificate{g.cert, g.cert}, g.key, nil
}
