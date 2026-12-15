# Security Policy

## Trust Boundaries

`aion-sandbox` operates as a Zone 1 local client and loopback Sovereign Ring UI communicating with a remote `boled` kernel over `/v2/*`. Its security posture is fail-closed across four boundaries:

### 1. Transport Security (Pinned TLS 1.3)
- Remote `https://` connections require an explicit PEM CA certificate (`--ca-cert` / `BOLE_CA_CERT`).
- TLS 1.3 (`tls.VersionTLS13`) is enforced as the minimum version.
- Trust is pinned exclusively to the supplied CA pool (`x509.NewCertPool()`); `x509.SystemCertPool` is never loaded and `InsecureSkipVerify` is never used.
- HTTP redirects are disabled (`CheckRedirect` returns an error) to prevent credential or host-pinning bypasses.
- Plaintext `http://` is permitted only for loopback addresses (`127.0.0.1`, `::1`, `localhost`).

### 2. Sovereign Ring Key Separation (`sk_Ring`)
- Ring Ed25519 signing keys (`sk_Ring`) are generated in browser WebCrypto with `extractable: false`, stored in IndexedDB, and gated by WebAuthn user presence.
- Neither the local Go BFF (`aion-sandbox ring`) nor remote `boled` ever receives, holds, or logs `sk_Ring`.

### 3. Local Ring UI BFF Hardening
- The `aion-sandbox ring` HTTP server binds strictly to loopback addresses (`127.0.0.1`, `::1`, `localhost`).
- All mutating `POST /api/*` routes enforce an exact same-origin `Origin` header check (`http://<Host>`).
- Responses set a strict `Content-Security-Policy` (`default-src 'self'`, `script-src 'self'`, `frame-ancestors 'none'`, `form-action 'none'`).
- The embedded frontend renders untrusted data exclusively via `textContent` and DOM APIs (zero `innerHTML`).

### 4. Fail-Closed Client-Side Digest Verification
- Before unlocking **Sign & Collapse** in the Ring UI, the client recomputes SHA-256 over the fetched unified diff and verifies `diff_digest` against the server-reported digest.
- Both `base` and `proposal_digest` must be present and verified before the collapse action is enabled. Any mismatch or truncation locks signing and surfaces an explicit error.

## Reporting a Vulnerability

If you discover a security issue in `aion-sandbox`, please report it privately via GitHub Security Advisories for this repository rather than opening a public issue. Include reproduction steps, affected version, and impact assessment.
