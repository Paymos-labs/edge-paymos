# Security Policy — Paymos Crypto Payments for Microsoft Edge (`edge-paymos`)

## Supported Versions

| Version | Supported |
|---|---|
| `1.x` | Yes |

## Reporting a Vulnerability

Please report suspected security vulnerabilities privately to **security@paymos.io**.

Include:
- Affected version and Microsoft Edge build number
- Clear reproduction steps or proof-of-concept
- Potential impact and any suggested remediation

Please do not open public GitHub issues for undisclosed security vulnerabilities. For general product or integration questions, contact **support@paymos.io** or review https://paymos.io/docs/overview.

## Extension Security Architecture

- **Plain, unobfuscated ES modules:** Zero bundlers, zero minification, zero remote scripts, and zero dynamic code evaluation (`eval` / `new Function`).
- **Least-privilege manifest permissions:** Requests only `storage`, `sidePanel`, and `https://api.paymos.io/*` (`minimum_chrome_version: "116"`). No `tabs`, `activeTab`, `cookies`, `scripting`, or content scripts.
- **Hardened MV3 CSP:** `default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src https://api.paymos.io; object-src 'none'; base-uri 'none'; form-action 'none';`
- **Local Web Crypto signing & verification:** API requests are signed locally via `crypto.subtle` HMAC-SHA256 (`Authorization: HMAC-SHA256 <api_key>:<base64>` and `X-Request-Timestamp`), and webhook signatures (`X-Webhook-Signature`) are verified 100% offline with constant-time comparison and replay-window enforcement.
- **Single-origin HTTPS transport:** Refuses custom API hosts, non-HTTPS URLs, and all HTTP redirects (`redirect: "manual"`, zero retries on 3xx / `opaqueredirect`), with `credentials: "omit"` and bounded response reading.
- **Session-first secret isolation & redaction:** Credentials stay in `chrome.storage.session` by default, use single-source-of-truth storage without read-path write-back, and are automatically redacted across all error messages, headers, and parsed RFC 9457 ProblemDetails objects.
- **Pure DOM rendering:** Dynamic UI content is mounted exclusively with `document.createElement` and `textContent`, and external checkout URLs are strictly validated to `https://*.paymos.io`.
