# Cookie Guard

**Cookie Guard** is a zero-dependency Cloudflare Worker utility that audits HTTP `Set-Cookie` headers for OWASP compliance, RFC 6265bis limits, `__Host-`/`__Secure-` prefix invariants, `SameSite` risks, and CHIPS `Partitioned` rules.

## Endpoints

- `GET /` — Responsive dark/light web UI with presets and live audit cards.
- `GET /health` — Returns `200 OK` with `{"ok":true}`.
- `POST /api/audit` — Accepts `{"raw": "Set-Cookie: ..."}` (multi-line supported, up to 50 headers) and returns parsed attributes, severity-scored findings, overall grade, and hardened `Set-Cookie` recommendations.

## Security Checks

- **`__Host-` & `__Secure-` Prefixes**: Enforces `Secure`, `Path=/`, and absence of `Domain`.
- **SameSite & CHIPS**: Flags `SameSite=None` or `Partitioned` without `Secure` (browser rejection).
- **XSS & JWT Exposure**: Detects missing `HttpOnly` on sensitive or JWT-like cookie values.
- **RFC 6265bis Limits**: Checks 4096-byte size limit and excessive `Max-Age` retention.