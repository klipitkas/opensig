# Security Policy

## Reporting a Vulnerability

If you discover a security vulnerability in `opensig` (such as signature validation bypasses, PDF shadow-attack bypasses, SSRF, cryptographic bugs, or memory exhaustion issues), **please do not open a public GitHub issue**.

Instead, please report it privately using **GitHub Security Advisories** ("Report a vulnerability" under the repository's **Security** tab).

Please include:
- A clear description of the vulnerability and its potential impact.
- Minimal reproduction steps or a proof-of-concept PDF/request.
- Any suggested fix or mitigation, if you have one.

We aim to acknowledge reports within 48 hours and provide a coordinated disclosure timeline once a fix is verified.

## Security Design Principles
- **Stdlib cryptography first:** All X.509, RSA (PKCS#1 v1.5 & RSA-PSS), ECDSA, SHA-2, and ASN.1 operations rely on Go's standard library (`crypto/*`, `encoding/asn1`), `golang.org/x/crypto/ocsp`, and `software.sslmate.com/src/go-pkcs12`.
- **No demo code in production binaries:** Demo endpoints, keys, and sample certificates are excluded at compile time unless explicitly built with `-tags demo`.
- **SSRF protection:** Outbound TSA, OCSP, CRL, and AIA requests block private, loopback, link-local, and cloud metadata IPs by default.
- **Formal verification:** Core signing lifecycle and concurrency invariants are model-checked with TLA+ (`everystate`) in `specs/`.
