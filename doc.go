// Package xcep implements the server side of Windows certificate
// autoenrollment over HTTPS: MS-XCEP (certificate enrollment policy) and
// MS-WSTEP (enrollment and renewal, including CMC requests and responses).
//
// Domain-joined Windows machines use their built-in autoenrollment client,
// configured by Group Policy, to fetch a policy from PolicyPath and request
// or renew a certificate at EnrollPath. No agent is installed on the
// client.
//
// The package only speaks the protocol. It does not decide who gets a
// certificate, which names go into it, or how it is issued and stored.
// Those decisions are made by four interfaces supplied by the caller:
//
//   - Authenticator: who is asking (for Kerberos see package spnego)
//   - Authorizer: may this identity enroll or renew, and with which names
//   - Issuer: issue and store the certificate
//   - ResponseSigner: the issuing CA's chain and key for the CMC response
//
// The subject and SANs are always decided by the server; names in the
// client's request are never copied.
//
// A minimal server:
//
//	srv, err := xcep.NewServer(xcep.Config{
//		PublicURL:    "https://pki.example.com:8443",
//		ValidityDays: 90,
//		AutoEnroll:   true,
//	}, xcep.Options{
//		Authenticator: krb,   // e.g. spnego.New(...)
//		Authorizer:    authz, // your rules
//		Issuer:        ca,    // your CA
//		Signer:        ca,
//	}, logger)
//	for path, h := range srv.Routes() {
//		mux.HandleFunc(path, h)
//	}
//
// Stable identifiers: the policy ID and the template OID are derived from
// Config.IDNamespace and Config.TemplateName unless set explicitly. Windows
// treats a changed template OID as a new template and re-enrolls every
// machine, so never change these values on a running deployment.
package xcep
