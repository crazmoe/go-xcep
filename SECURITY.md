# Security policy

## Reporting a vulnerability

Please do not open a public issue for security problems. Use GitHub's
private vulnerability reporting ("Security" tab → "Report a
vulnerability") on this repository. You should get an answer within a
week.

Useful in a report: the version or commit, a description of the impact,
and a minimal request or test that shows the problem.

## Scope

In scope: the protocol code in this module, that is parsing of SOAP,
WS-Trust, PKCS#10, CMC and PKCS#7 data, the checks the server performs
before calling the Authorizer (CSR signature, proof of possession of the
old key on renewal, key size), the CMC response, and package `spnego`.

Out of scope: decisions made by your Authorizer and Issuer
implementations, your CA, your TLS configuration and your keytab.

## Design notes

- The server never copies names from the client's request into the
  certificate. Subject and SANs come from the Authorizer's Decision.
- A renewal is only passed to the Authorizer after the request has been
  verified as signed with the old certificate's key. Whether the old
  certificate is acceptable (issued by you, same device, not revoked) is the
  Authorizer's job and must be checked there.
- Package `spnego` never accepts NTLM.
- Request bodies are limited to 256 KiB; nested CMS structures are limited
  in depth.
