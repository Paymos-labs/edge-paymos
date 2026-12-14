# Privacy Policy — Paymos Crypto Payments for Microsoft Edge (`edge-paymos`)

**Effective Date:** December 14, 2026  
**Publisher:** Paymos Labs  
**Platform Privacy Policy:** https://paymos.io/privacy  
**Support Contact:** support@paymos.io

This privacy policy explains how the **Paymos Crypto Payments** Microsoft Edge Manifest V3 extension (`edge-paymos`) handles credentials, local settings, and network requests. It supplements the main Paymos Privacy Policy at https://paymos.io/privacy.

## 1. Local & Session Storage

The extension uses browser extension storage (`chrome.storage`) exclusively on your device:

- **Session-only by default (`chrome.storage.session`):** Your Paymos Payment API Key (`pk_live_*` / `pk_test_*`), Payment Signing Secret (`sk_live_*` / `sk_test_*`), optional Payout API Key & Secret (`rk_*` / `sk_*`), and optional Webhook Signing Secret (`whsec_*`) are kept in session memory only and cleared automatically when Microsoft Edge closes. If a runtime lacks `chrome.storage.session`, credentials remain strictly in memory for the current view lifetime only.
- **Explicit opt-in local persistence (`chrome.storage.local`):** Secrets are written to persistent local storage only if you explicitly enable the **Persist API secrets in local browser storage across restarts** checkbox in Settings. Unchecking this option immediately removes stored secrets from `chrome.storage.local`.
- **Non-secret preferences (`chrome.storage.local`):** Environment selection (`Sandbox` or `Live`), optional default Project ID (`prj_*`), and default pricing currency are stored locally for convenience.
- **One-click credential removal:** Clicking **Clear Credentials** in Settings immediately wipes all API keys and signing secrets from `chrome.storage.session`, in-memory fallback state, and `chrome.storage.local`.

## 2. Network Requests (Single Canonical API Origin)

The extension communicates **only** over HTTPS with the single canonical Paymos Merchant API v1 origin:

- `https://api.paymos.io` (shared by both Live `pk_live_*`/`rk_live_*` and Sandbox `pk_test_*`/`rk_test_*` keys)

All requests are initiated strictly by your explicit action in the popup or Edge Side Panel, sent with `redirect: "manual"` (all redirects are refused immediately with zero retries), `credentials: "omit"`, and `cache: "no-store"`, and signed locally via Web Crypto HMAC-SHA256 (`Authorization: HMAC-SHA256 <api_key>:<signature>` and `X-Request-Timestamp`). Your API signing secret (`sk_*`) is never transmitted over the network.

- **Create Invoice (`POST https://api.paymos.io/v1/invoices`):** Sends the invoice amount, currency, project ID, optional deposit network, optional product title/description, order reference, and optional integer fee pass-through percentage you enter.
- **Inspect / List / Cancel / Simulate Invoices (`GET /v1/invoices`, `GET /v1/invoices/{id}`, `POST /v1/invoices/{id}/cancel`, `POST /v1/sandbox/invoices/{id}/simulate-payment`):** Fetches or updates invoice records under your configured Payment API key (`pk_*`). Sandbox simulation is blocked locally for Live keys and Payout keys.
- **Read Balances (`GET https://api.paymos.io/v1/balances`):** Queries unified per-asset balances only when you click **Load Balances** and have configured an optional Payout API key (`rk_*`).
- **Test Connection (`GET https://api.paymos.io/v1/time`):** Unauthenticated server clock check to measure local clock skew.

## 3. Data Never Collected or Transmitted

- **No webpage reading or browsing history access:** The extension requests only `storage`, `sidePanel`, and a single narrow `host_permissions` entry (`https://api.paymos.io/*`). It does not request `tabs`, `activeTab`, `history`, `cookies`, `scripting`, or `<all_urls>`, and never injects content scripts into webpages.
- **100% offline webhook verification:** The **Webhook Verifier** tab validates `X-Webhook-Signature` headers locally using Web Crypto HMAC-SHA256 with zero network calls.
- **No analytics, ads, or third-party tracking:** Zero telemetry, zero third-party SDKs, and zero remote code loading.

## 4. Contact

For privacy or support inquiries, visit https://paymos.io/privacy or email **support@paymos.io**.
