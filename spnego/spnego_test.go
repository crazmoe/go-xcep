package spnego

import (
	"encoding/base64"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/jcmturner/gokrb5/v8/keytab"

	"github.com/crazmoe/go-xcep"
)

func testKeytab(t *testing.T) string {
	t.Helper()
	kt := keytab.New()
	if err := kt.AddEntry("HTTP/pki.example.com", "EXAMPLE.COM", "test-password", time.Now(), 1, 18); err != nil {
		t.Fatal(err)
	}
	b, err := kt.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(t.TempDir(), "xcep.keytab")
	if err := os.WriteFile(p, b, 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestNewRequiresKeytab(t *testing.T) {
	if _, err := New("", "", nil); err == nil {
		t.Error("empty path must fail")
	}
	if _, err := New(filepath.Join(t.TempDir(), "missing"), "", nil); err == nil {
		t.Error("missing file must fail")
	}
	if _, err := New(testKeytab(t), "HTTP/pki.example.com", nil); err != nil {
		t.Fatal(err)
	}
}

func TestNoTicketSendsChallenge(t *testing.T) {
	a, err := New(testKeytab(t), "HTTP/pki.example.com", nil)
	if err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	_, err = a.Authenticate(w, httptest.NewRequest(http.MethodPost, "/xcep/policy", nil))
	if !errors.Is(err, xcep.ErrChallenge) {
		t.Fatalf("err = %v, want ErrChallenge", err)
	}
	if w.Code != http.StatusUnauthorized || w.Header().Get("WWW-Authenticate") != "Negotiate" {
		t.Fatalf("status %d, WWW-Authenticate %q", w.Code, w.Header().Get("WWW-Authenticate"))
	}
}

func TestNTLMRejected(t *testing.T) {
	a, _ := New(testKeytab(t), "", nil)
	r := httptest.NewRequest(http.MethodPost, "/xcep/enroll", nil)
	r.Header.Set("Authorization", "Negotiate "+base64.StdEncoding.EncodeToString([]byte("NTLMSSP\x00\x01\x00\x00\x00")))
	w := httptest.NewRecorder()
	_, err := a.Authenticate(w, r)
	if !errors.Is(err, ErrNTLM) || w.Code != http.StatusUnauthorized {
		t.Fatalf("err = %v, status %d", err, w.Code)
	}
	var h interface{ Hint() string }
	if !errors.As(err, &h) || h.Hint() == "" {
		t.Error("NTLM error without hint")
	}
}

func TestBrokenTicketFails(t *testing.T) {
	a, _ := New(testKeytab(t), "", nil)
	r := httptest.NewRequest(http.MethodPost, "/xcep/enroll", nil)
	r.Header.Set("Authorization", "Negotiate "+base64.StdEncoding.EncodeToString([]byte("not spnego")))
	_, err := a.Authenticate(httptest.NewRecorder(), r)
	if !errors.Is(err, ErrInvalidTicket) {
		t.Fatalf("err = %v", err)
	}
}

func TestIsNTLMRequest(t *testing.T) {
	krb := []byte{0x60, 0x10, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x12, 0x01, 0x02, 0x02}
	for _, tc := range []struct {
		name   string
		header string
		want   bool
	}{
		{"none", "", false},
		{"NTLM raw", "Negotiate " + base64.StdEncoding.EncodeToString([]byte("NTLMSSP\x00rest")), true},
		{"NTLM in NegTokenInit", "Negotiate " + base64.StdEncoding.EncodeToString(append(append([]byte{}, krb...), []byte("..NTLMSSP\x00")...)), true},
		{"Kerberos", "Negotiate " + base64.StdEncoding.EncodeToString(krb), false},
		{"broken", "Negotiate %%%", false},
		{"Basic", "Basic dXNlcjpwYXNz", false},
	} {
		r := httptest.NewRequest(http.MethodPost, "/", nil)
		if tc.header != "" {
			r.Header.Set("Authorization", tc.header)
		}
		if got := IsNTLMRequest(r); got != tc.want {
			t.Errorf("%s: %v, want %v", tc.name, got, tc.want)
		}
	}
}

func TestNameRules(t *testing.T) {
	for p, want := range map[string]bool{"PC-01$": true, "host/pc-01.example.com": true, "HOST/x": true, "max.muster": false, "$": false, "host/": false} {
		if got := IsComputerAccount(p); got != want {
			t.Errorf("IsComputerAccount(%q) = %v", p, got)
		}
	}
	for p, want := range map[string]string{"PC-01$": "PC-01", "host/pc-01.example.com": "pc-01.example.com", "Host/PC-02$": "PC-02", "max": "max"} {
		if got := DeviceName(p); got != want {
			t.Errorf("DeviceName(%q) = %q", p, got)
		}
	}
	// Custom rules replace the defaults.
	a, _ := New(testKeytab(t), "", nil, WithNameRules(func(string) bool { return false }, nil))
	if a.isComputer("PC-01$") {
		t.Error("WithNameRules has no effect")
	}
	if a.normalize("PC-01$") != "PC-01" {
		t.Error("nil normalize must keep the default")
	}
}
