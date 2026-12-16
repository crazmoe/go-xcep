# go-xcep

Server side of Windows certificate autoenrollment over HTTPS, in Go:
**MS-XCEP** (certificate enrollment policy) and **MS-WSTEP** (enrollment and
renewal, including CMC requests and responses).

With it, domain-joined Windows machines get and renew certificates from
your own CA with the autoenrollment client built into Windows, configured
by Group Policy. No agent is installed on the client, and no AD CS is
needed.

go-xcep only speaks the protocol. Who gets a certificate, with which names,
and how it is issued and stored is decided by your code through four small
interfaces.

```
Windows (Group Policy, autoenrollment)
   │  HTTPS, Kerberos (SPNEGO)
   ▼
xcep.Server ── Authenticator ── e.g. spnego.Authenticator (keytab)
            ── Authorizer    ── your rules: directory, block list, names
            ── Issuer        ── your CA: issue and store
            ── ResponseSigner── your CA: chain and key for the CMC response
```

## Status

In production use for computer certificates (Windows 10/11, TPM and
software keys; enrollment, renewal, re-enrollment after revocation). The API
may still change before v1.0.

Supported:

- Policy (`GetPolicies`) with one computer template, policy schema 3
- Enrollment with PKCS#10 or CMC (`PKIData`), renewal signed with the old
  certificate (PKCS#7), CMC `PKIResponse` signed by the issuing CA
- RSA keys (minimum size configurable), TPM or software key
  storage provider
- Kerberos authentication via package `spnego` (NTLM is refused)

Not supported: user certificates, key archival, pending requests and
manual approval, more than one template per policy, username or
certificate authentication of the XCEP endpoints.

## Install

```
go get github.com/crazmoe/go-xcep
```

Requires Go 1.26 or newer.

## Usage

```go
krb, err := spnego.New("/etc/pki/http.keytab", "", logger)
if err != nil { ... }

srv, err := xcep.NewServer(xcep.Config{
    PublicURL:    "https://pki.example.com:8443",
    IDNamespace:  "example.com/pki", // choose once, never change
    ValidityDays: 90,
    AutoEnroll:   true,
}, xcep.Options{
    Authenticator: krb,
    Authorizer:    myRules,  // implements xcep.Authorizer
    Issuer:        myCA,     // implements xcep.Issuer
    Signer:        myCA,     // implements xcep.ResponseSigner
    OnEvent:       auditLog, // optional
}, logger.With("subsystem", "xcep"))
if err != nil { ... }

for path, h := range srv.Routes() {
    mux.HandleFunc(path, h)
}
log.Println("Group Policy URL:", srv.PolicyURL())
```

A complete, runnable example with a throwaway in-memory CA is in
[`examples/minimal`](examples/minimal/main.go).

### The interfaces

| Interface | You decide |
|---|---|
| `Authenticator` | Who is calling. `spnego.Authenticator` checks Kerberos tickets against a keytab. |
| `Authorizer.VerifyRenewal` | Whether the old certificate of a renewal is yours, belongs to this device and is not revoked. Proof of possession of its key has already been checked. |
| `Authorizer.Authorize` | Whether to issue, and the common name and DNS names. Names in the client's request are never used. |
| `Issuer.Issue` | Issue and store the certificate. Copy the template extension you are given into it unchanged. |
| `ResponseSigner.SigningChain` | The issuing CA certificate, its chain and its key (any `crypto.Signer`, so HSMs work). |

Return `xcep.Deny(...)` from the Authorizer to make Windows report "template
denied", and `xcep.Internal(...)` for an internal error.

## Windows side

1. A service principal `HTTP/<host of PublicURL>` on the account whose keys
   are in the keytab (`setspn -S`). If the host name does not match exactly,
   Windows silently falls back to NTLM, which is refused.
2. The TLS certificate of the server must be trusted by the machines, and
   your CA root must be in their trusted root store.
3. Group Policy: *Computer Configuration → Policies → Windows Settings →
   Security Settings → Public Key Policies → Certificate Services Client –
   Certificate Enrollment Policy*: add `srv.PolicyURL()` with Kerberos
   authentication, and enable *Certificate Services Client – Auto-Enrollment*.

## Stable identifiers

The policy ID and the template OID are derived from `Config.IDNamespace` and
`Config.TemplateName` unless set explicitly. Windows treats a changed
template OID as a new template and re-enrolls every machine, so choose these
values once and never change them on a running deployment. Raise
`RevisionMajor` if you do want all machines to re-enroll.

After changing the template OID, policy ID or revision, delete the policy
cache on the clients (`C:\ProgramData\Microsoft\Windows\X509Enrollment`) or
wait up to `NextUpdateHours`; until then clients ask for the old template and
re-enroll on every run. The server logs a warning when that happens.

Windows only renews when the renewal period is above 8 hours and below 20 %
of the lifetime; outside that window it re-enrolls on every run.
`Config.Validate` and `Server.RenewalWarning` check this.

## Logging

The server logs through the `*slog.Logger` you pass in, with English
messages and keys. Policy content, request details (template, key, provider,
Windows version, client process) and issued certificates are logged at
debug level.

## License

Apache License 2.0, see [LICENSE](LICENSE).

Microsoft, Windows and Active Directory are trademarks of Microsoft
Corporation. This project is not affiliated with Microsoft. The protocols
are implemented from Microsoft's published open specifications [MS-XCEP]
and [MS-WSTEP].

[MS-XCEP]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-xcep/
[MS-WSTEP]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-wstep/
