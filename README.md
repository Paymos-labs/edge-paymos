# Paymos Crypto Payments for Microsoft Edge (`edge-paymos`)

Official plain, unobfuscated JavaScript **Microsoft Edge Manifest V3 extension** (`v1.0.0`, Edge 116+) by **Paymos Labs** with native **Edge Side Panel (`sidePanel`)** and **Toolbar Popup (`action`)** support. Create Paymos crypto payment invoices and hosted checkout links, inspect and manage invoices, view unified per-asset balances, and verify Paymos webhooks **100% offline** — with **zero bundler**, **zero minification**, **zero runtime dependencies**, and **minimal least-privilege permissions**.

- **Paymos Platform:** https://paymos.io
- **Developer Documentation:** https://paymos.io/docs/overview
- **Supported Currencies & Networks:** https://paymos.io/docs/supported-currencies
- **Webhook Verification Guide:** https://paymos.io/docs/webhooks/verify
- **Sandbox Testing Guide:** https://paymos.io/docs/testing
- **Pricing:** https://paymos.io/pricing
- **Privacy Policy:** https://paymos.io/privacy
- **Source Repository:** https://github.com/Paymos-labs/edge-paymos
- **Support:** support@paymos.io
- **Security Reports:** security@paymos.io
- **License:** MIT

## Supported Assets, Networks & Currencies

Paymos is a custodial crypto payment processor with a unified double-entry merchant balance per asset kept separately in the Paymos ledger, a standard **1.0%** incoming processing fee per settled transfer (high-volume merchants may qualify for a reduced rate of **0.3%** on request), and **no Paymos withdrawal commission** (only the route's disclosed subsidised network fee applies):

- **4 stablecoins:** `USDT`, `USDC`, `USD1`, `DAI` *(up to 2 invoice decimal places)*
- **1 gold-backed asset:** `XAUT` *(gold-backed real-world asset, tracked separately from stablecoins; up to 6 invoice decimal places)*
- **13 mainnet deposit networks (canonical API codes):**
  `TRC20` (Tron), `ERC20` (Ethereum), `BEP20` (BNB Smart Chain), `POLYGON`, `ARBITRUM`, `OPTIMISM`, `BASE`, `TON`, `AVAX`, `SOL`, `NEAR`, `SUI`, `PLASMA`
- **11 mainnet withdrawal networks:** `NEAR` and `SUI` are deposit-only.
- **45 ISO 4217 fiat invoicing currencies with exact minor-unit validation:**
  - **0 decimals:** `JPY`, `KRW`, `VND`, `CLP`
  - **3 decimals:** `BHD`, `KWD`
  - **2 decimals:** `USD`, `EUR`, `GBP`, `CHF`, `CAD`, `AUD`, `NZD`, `PLN`, `CZK`, `DKK`, `SEK`, `NOK`, `HUF`, `RUB`, `UAH`, `GEL`, `CNY`, `HKD`, `INR`, `IDR`, `MYR`, `PHP`, `THB`, `PKR`, `SGD`, `BRL`, `MXN`, `ARS`, `TRY`, `AED`, `ILS`, `NGN`, `ZAR`, `BDT`, `BMD`, `LKR`, `MMK`, `SAR`, `TWD`
- **Single canonical API origin:** `https://api.paymos.io` (shared by both Live `pk_live_*`/`rk_live_*` and Sandbox `pk_test_*`/`rk_test_*` keys)
- **Hosted checkout URL format:** `https://checkout.paymos.io/invoice/{id}` (plus `payment_url` links returned on `*.paymos.io`)

## Features

1. **Native Microsoft Edge Side Panel (`panel.html`) & Toolbar Popup (`popup.html`):**
   - Click the toolbar icon for quick invoice actions or click **Side Panel** in the popup header to dock Paymos persistently in the native Microsoft Edge Side Panel (`minimum_chrome_version: "116"`) alongside your merchant tabs. Both views stay synchronized in real time via `chrome.storage.onChanged`.
2. **Quick Invoice & Payment Link (`POST /v1/invoices`):**
   - Enter an amount (validated against ISO 4217 minor units for fiat currencies and Paymos invoice precision for crypto assets), select any of the 45 fiat currencies, 4 stablecoins (`USDT`, `USDC`, `USD1`, `DAI`), or gold-backed `XAUT`, optionally lock a supported deposit network (`TRC20` for Tron), attach optional line-item title/description, and copy the validated Paymos checkout URL in one click.
3. **Invoices & Balances (`GET /v1/invoices`, `GET /v1/invoices/{id}`, `POST /v1/invoices/{id}/cancel`, `POST /v1/sandbox/invoices/{id}/simulate-payment`, `GET /v1/balances`):**
   - Look up invoices by `inv_*`, browse cursor-paginated invoice history filtered by status, cancel `awaiting_client` invoices, run state-aware Sandbox simulations (`paid`, `overpaid`, `underpay`, `cancel`, `paid_late` — blocked locally for Live and Payout keys), and inspect unified per-asset balances using an optional Payout key (`rk_*`).
4. **100% Offline Webhook Verifier:**
   - Verify Paymos `X-Webhook-Signature` (`t={unix},v1={64-lower-hex}[,v1=...]`) locally using Web Crypto `crypto.subtle` HMAC-SHA256 with constant-time comparison, multi-`v1=` secret rotation, configurable replay-skew tolerance (default `300s`), and depth-bounded prototype-safe JSON envelope inspection across all 18 canonical Paymos event types — zero network calls.
5. **Security-First Settings & Storage:**
   - API secrets are stored in `chrome.storage.session` by default (cleared automatically when Microsoft Edge closes), with an explicit opt-in checkbox for persistent `chrome.storage.local` storage and a one-click **Clear Credentials** button.
   - Single-host HTTPS allowlist (`https://api.paymos.io` only), `redirect: "manual"` with immediate zero-retry redirect refusal, `credentials: "omit"`, strict MV3 CSP (`default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src https://api.paymos.io; object-src 'none'; base-uri 'none'; form-action 'none';`), pure DOM rendering (`document.createElement` / `textContent`), and automatic secret redaction across all errors.

## Permissions & Microsoft Edge Add-ons Justification

| Permission | Purpose |
|---|---|
| `storage` | Keep API credentials in session memory by default (`chrome.storage.session`) and save non-secret workspace preferences (`environment`, default currency, default project ID) locally (`chrome.storage.local`). |
| `sidePanel` | Display the persistent Paymos merchant workspace in the native Microsoft Edge Side Panel (`panel.html`) and launch it on demand from the popup. |
| `https://api.paymos.io/*` | Send merchant-initiated HMAC-SHA256 signed API requests exclusively to the canonical Paymos Merchant API v1 host (`https://api.paymos.io`). |

No `tabs`, no `activeTab`, no `cookies`, no `scripting`, no `<all_urls>`, no content scripts, no analytics, and no remote code. See [PRIVACY.md](PRIVACY.md), [SECURITY.md](SECURITY.md), and https://paymos.io/privacy.

## Development & Packaging

```bash
npm ci
npm test           # Run Vitest conformance (20/20 contract.json vectors), background, storage, UI XSS, and packaging tests
npm run build      # Audit manifest/sources/icons and build deterministic dist/edge-paymos-1.0.0.zip
```

### Loading Unpacked in Microsoft Edge

1. Open `edge://extensions` and enable **Developer mode**.
2. Click **Load unpacked** and select the `extension/` directory.
3. Click the Paymos toolbar icon to open the popup, or click **Side Panel** inside the popup to dock the extension in the Edge Side Panel.

### Store Packaging Assets

- Extension package for Microsoft Partner Center upload: `dist/edge-paymos-1.0.0.zip` (generated by `npm run build`, rooted at `manifest.json` with strictly `extension/` files).
- Partner Center 300x300 store logo: `store/store-logo-300.png`.
