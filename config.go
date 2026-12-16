package xcep

import (
	"fmt"
	"net/url"
	"strings"
	"time"
)

// Paths served by Server.Routes.
const (
	PolicyPath = "/xcep/policy"
	EnrollPath = "/xcep/enroll"
)

// Values for Config.KeyStorage.
const (
	KeyStorageTPMRequired  = "tpm_required"
	KeyStorageTPMPreferred = "tpm_preferred"
	KeyStorageSoftware     = "software"
)

// Default values set by ApplyDefaults.
const (
	DefaultIDNamespace   = "xcep"
	DefaultFriendlyName  = "Certificate Enrollment Policy"
	DefaultTemplateName  = "Computer"
	DefaultRevisionMajor = 100
)

// Config describes the policy. ApplyDefaults fills empty values.
type Config struct {
	// PublicURL is the base address at which Windows machines reach the
	// server, e.g. "https://pki.example.com:8443". Its host name must be
	// in the TLS certificate and match the Kerberos service principal
	// (HTTP/<host>).
	PublicURL string

	FriendlyName string
	TemplateName string

	// IDNamespace seeds the derived policy ID and template OID together
	// with TemplateName. Choose it once; changing it, or TemplateName,
	// changes both identifiers and makes every machine re-enroll.
	IDNamespace string
	// TemplateOID and PolicyID are derived when empty.
	TemplateOID string
	PolicyID    string

	// RevisionMajor: raise it to make all machines re-enroll.
	RevisionMajor int
	RevisionMinor int

	// ValidityDays is reported to Windows as the certificate lifetime; it
	// should match what the Issuer issues. RenewalDays sets how many days
	// before expiry Windows renews; 0 means 10 % of the lifetime, to the
	// second (see renewalSeconds). It must stay below 20 % of the lifetime.
	ValidityDays int
	RenewalDays  int

	NextUpdateHours int
	AutoEnroll      bool
	KeyStorage      string

	// MinRSABits is the template's minimalKeyLength. Most TPM 2.0 chips
	// only do RSA 2048.
	MinRSABits int
}

// ApplyDefaults fills empty values.
func (c *Config) ApplyDefaults() {
	c.PublicURL = strings.TrimRight(strings.TrimSpace(c.PublicURL), "/")
	if c.IDNamespace == "" {
		c.IDNamespace = DefaultIDNamespace
	}
	if c.FriendlyName == "" {
		c.FriendlyName = DefaultFriendlyName
	}
	if c.TemplateName == "" {
		c.TemplateName = DefaultTemplateName
	}
	if c.RevisionMajor == 0 {
		c.RevisionMajor = DefaultRevisionMajor
	}
	if c.ValidityDays <= 0 {
		c.ValidityDays = 365
	}
	if c.NextUpdateHours <= 0 {
		c.NextUpdateHours = 8
	}
	if c.KeyStorage == "" {
		c.KeyStorage = KeyStorageTPMPreferred
	}
	if c.MinRSABits == 0 {
		c.MinRSABits = 2048
	}
}

// Validate checks the values that cannot be defaulted sensibly. Call it
// after ApplyDefaults; NewServer does both.
func (c *Config) Validate() error {
	u, err := url.Parse(c.PublicURL)
	if err != nil || u.Scheme != "https" || u.Host == "" || (u.Path != "" && u.Path != "/") {
		return fmt.Errorf("PublicURL must be an https address without a path, e.g. https://pki.example.com:8443 (is: %q)", c.PublicURL)
	}
	switch c.KeyStorage {
	case KeyStorageTPMRequired, KeyStorageTPMPreferred, KeyStorageSoftware:
	default:
		return fmt.Errorf("KeyStorage must be %q, %q or %q (is: %q)",
			KeyStorageTPMRequired, KeyStorageTPMPreferred, KeyStorageSoftware, c.KeyStorage)
	}
	if c.RenewalDays < 0 {
		return fmt.Errorf("RenewalDays must not be negative (is: %d)", c.RenewalDays)
	}
	if c.RenewalDays > 0 && float64(c.RenewalDays) >= float64(c.ValidityDays)*maxRenewalFraction {
		return fmt.Errorf("RenewalDays (%d) must be below 20 %% of ValidityDays (%d), otherwise Windows does not renew but re-enrolls on every run; 0 means 10 %% of the lifetime",
			c.RenewalDays, c.ValidityDays)
	}
	if c.MinRSABits < 2048 {
		return fmt.Errorf("MinRSABits must be at least 2048 (is: %d)", c.MinRSABits)
	}
	if c.TemplateOID != "" {
		if _, err := encodeOID(c.TemplateOID); err != nil {
			return fmt.Errorf("TemplateOID: %w", err)
		}
		if err := checkWindowsOID(c.TemplateOID); err != nil {
			return fmt.Errorf("TemplateOID: %w", err)
		}
	}
	return nil
}

func (c Config) validitySeconds() int64 { return int64(c.ValidityDays) * 86400 }

// Limits Windows expects for the renewal period: more than 8 hours (one
// autoenrollment cycle) and less than 20 % of the lifetime. Outside of that
// Windows skips renewal and sends a new enrollment request on every run
// (Microsoft: "Approval required for certificate renewals when certificate
// autoenrollment configured").
const (
	minRenewalSeconds  = 8 * 3600
	maxRenewalFraction = 0.20
	// defaultRenewalFraction follows the AD CS computer template (1 year
	// lifetime, 6 weeks renewal, about 11 %).
	defaultRenewalFraction = 0.10
)

// renewalSeconds is the template's renewalPeriodSeconds: RenewalDays if
// set, otherwise 10 % of the lifetime, but at least just over 8 hours as
// long as that stays below 20 % of the lifetime.
func (c Config) renewalSeconds() int64 {
	if c.RenewalDays > 0 {
		return int64(c.RenewalDays) * 86400
	}
	v := c.validitySeconds()
	r := int64(float64(v) * defaultRenewalFraction)
	floor := int64(minRenewalSeconds + 3600)
	if r < floor && float64(floor) < float64(v)*maxRenewalFraction {
		r = floor
	}
	return r
}

// RenewalWarning reports a renewal period outside of what Windows accepts
// for renewal. Empty means fine.
func (c Config) RenewalWarning() string {
	r, v := c.renewalSeconds(), c.validitySeconds()
	if r > minRenewalSeconds && float64(r) < float64(v)*maxRenewalFraction {
		return ""
	}
	return fmt.Sprintf("xcep: renewal period %s with a lifetime of %s. Windows expects more than 8 hours and less than 20 %% of the lifetime; "+
		"otherwise it does not renew but re-enrolls on every run. A lifetime under 2 days cannot satisfy this.",
		time.Duration(r)*time.Second, time.Duration(v)*time.Second)
}

func (c Config) enrollURL() string { return c.PublicURL + EnrollPath }

// PolicyURL is the address to enter in Group Policy.
func (c Config) PolicyURL() string { return c.PublicURL + PolicyPath }

// cryptoProviders decides where Windows creates the key. The list is an
// order: with the software KSP after the TPM, Windows only uses it when the
// TPM does not work.
func (c Config) cryptoProviders() []string {
	switch c.KeyStorage {
	case KeyStorageTPMRequired:
		return []string{providerPlatform}
	case KeyStorageSoftware:
		return []string{providerSoftware}
	default:
		return []string{providerPlatform, providerSoftware}
	}
}
