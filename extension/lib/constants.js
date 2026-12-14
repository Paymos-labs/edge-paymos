/**
 * Canonical Paymos currencies, ISO 4217 fiat minor units, crypto assets & invoice precision,
 * mainnet networks, hosted checkout URL origin, invoice statuses, and webhook event types.
 *
 * Product facts:
 * - Single shared API origin for both Live and Sandbox: https://api.paymos.io
 * - Hosted checkout URL format: https://checkout.paymos.io/invoice/{id}
 * - 4 stablecoins: USDT, USDC, USD1, DAI (up to 2 invoice decimals)
 * - 1 gold-backed asset: XAUT (up to 6 invoice decimals; tracked separately from stablecoins)
 * - 13 mainnet deposit networks (11 withdrawal networks; NEAR and SUI are deposit-only)
 * - 45 ISO 4217 fiat invoicing currencies (0 decimals: JPY/KRW/VND/CLP; 3 decimals: BHD/KWD; 2 decimals: rest)
 */

export const EXTENSION_VERSION = "1.0.0";
export const PAYMOS_USER_AGENT = `paymos-edge/${EXTENSION_VERSION}`;

/** Single shared Paymos Merchant API v1 origin (used for both Live and Sandbox credentials). */
export const PAYMOS_API_ORIGIN = "https://api.paymos.io";
export const ALLOWED_API_ORIGINS = Object.freeze([PAYMOS_API_ORIGIN]);

/** Canonical Paymos hosted checkout origin (`https://checkout.paymos.io/invoice/{id}`). */
export const PAYMOS_CHECKOUT_ORIGIN = "https://checkout.paymos.io";

export const PAYMOS_TIMESTAMP_HEADER = "X-Request-Timestamp";
export const PAYMOS_WEBHOOK_SIGNATURE_HEADER = "X-Webhook-Signature";

/**
 * Exact 4 supported Paymos stablecoins.
 * Gold-backed `XAUT` is deliberately excluded and tracked in `PAYMOS_GOLD_BACKED_ASSETS`.
 */
export const PAYMOS_STABLECOINS = Object.freeze(["USDT", "USDC", "USD1", "DAI"]);

/** Exact 1 supported gold-backed real-world asset (never classified as a stablecoin). */
export const PAYMOS_GOLD_BACKED_ASSETS = Object.freeze(["XAUT"]);

/** All 5 accepted Paymos settlement crypto assets (4 stablecoins + 1 gold-backed asset). */
export const PAYMOS_CRYPTO_ASSETS = Object.freeze([
  ...PAYMOS_STABLECOINS,
  ...PAYMOS_GOLD_BACKED_ASSETS,
]);

/** Canonical invoice decimal precision for each supported crypto asset. */
export const CRYPTO_INVOICE_DECIMALS = Object.freeze({
  USDT: 2,
  USDC: 2,
  USD1: 2,
  DAI: 2,
  XAUT: 6,
});

/** Asset metadata distinguishing stablecoins from gold-backed XAUT. */
export const CRYPTO_ASSET_INFO = Object.freeze({
  USDT: Object.freeze({ code: "USDT", name: "Tether USD", category: "stablecoin", invoiceDecimals: 2 }),
  USDC: Object.freeze({ code: "USDC", name: "USD Coin", category: "stablecoin", invoiceDecimals: 2 }),
  USD1: Object.freeze({ code: "USD1", name: "World Liberty USD1", category: "stablecoin", invoiceDecimals: 2 }),
  DAI: Object.freeze({ code: "DAI", name: "Dai", category: "stablecoin", invoiceDecimals: 2 }),
  XAUT: Object.freeze({ code: "XAUT", name: "Tether Gold", category: "gold_backed", invoiceDecimals: 6 }),
});

/**
 * Exact 13 mainnet deposit networks using canonical Paymos API wire codes.
 * Tron uses canonical wire code `TRC20` (never `TRON`).
 */
export const PAYMOS_DEPOSIT_NETWORKS = Object.freeze([
  "TRC20",
  "ERC20",
  "BEP20",
  "POLYGON",
  "ARBITRUM",
  "OPTIMISM",
  "BASE",
  "TON",
  "AVAX",
  "SOL",
  "NEAR",
  "SUI",
  "PLASMA",
]);

/**
 * Exact 11 mainnet withdrawal networks.
 * `NEAR` and `SUI` are deposit-only and cannot be withdrawn to.
 */
export const PAYMOS_WITHDRAWAL_NETWORKS = Object.freeze([
  "TRC20",
  "ERC20",
  "BEP20",
  "POLYGON",
  "ARBITRUM",
  "OPTIMISM",
  "BASE",
  "TON",
  "AVAX",
  "SOL",
  "PLASMA",
]);

/** Networks accepted for deposits only (withdrawals not supported). */
export const PAYMOS_DEPOSIT_ONLY_NETWORKS = Object.freeze(["NEAR", "SUI"]);

/** Canonical network labels, withdrawal availability, and supported assets per network. */
export const NETWORK_METADATA = Object.freeze({
  TRC20: Object.freeze({
    code: "TRC20",
    label: "Tron (TRC20)",
    withdrawalsSupported: true,
    assets: Object.freeze(["USDT"]),
  }),
  ERC20: Object.freeze({
    code: "ERC20",
    label: "Ethereum (ERC20)",
    withdrawalsSupported: true,
    assets: Object.freeze(["USDT", "USDC", "USD1", "DAI", "XAUT"]),
  }),
  BEP20: Object.freeze({
    code: "BEP20",
    label: "BNB Smart Chain (BEP20)",
    withdrawalsSupported: true,
    assets: Object.freeze(["USDT", "USDC"]),
  }),
  POLYGON: Object.freeze({
    code: "POLYGON",
    label: "Polygon",
    withdrawalsSupported: true,
    assets: Object.freeze(["USDT", "USDC"]),
  }),
  ARBITRUM: Object.freeze({
    code: "ARBITRUM",
    label: "Arbitrum",
    withdrawalsSupported: true,
    assets: Object.freeze(["USDT", "USDC"]),
  }),
  OPTIMISM: Object.freeze({
    code: "OPTIMISM",
    label: "Optimism",
    withdrawalsSupported: true,
    assets: Object.freeze(["USDT", "USDC"]),
  }),
  BASE: Object.freeze({
    code: "BASE",
    label: "Base",
    withdrawalsSupported: true,
    assets: Object.freeze(["USDC"]),
  }),
  TON: Object.freeze({
    code: "TON",
    label: "TON",
    withdrawalsSupported: true,
    assets: Object.freeze(["USDT"]),
  }),
  AVAX: Object.freeze({
    code: "AVAX",
    label: "Avalanche",
    withdrawalsSupported: true,
    assets: Object.freeze(["USDT", "USDC"]),
  }),
  SOL: Object.freeze({
    code: "SOL",
    label: "Solana",
    withdrawalsSupported: true,
    assets: Object.freeze(["USDT", "USDC", "USD1"]),
  }),
  NEAR: Object.freeze({
    code: "NEAR",
    label: "NEAR (deposits only)",
    withdrawalsSupported: false,
    assets: Object.freeze(["USDT", "USDC"]),
  }),
  SUI: Object.freeze({
    code: "SUI",
    label: "Sui (deposits only)",
    withdrawalsSupported: false,
    assets: Object.freeze(["USDC"]),
  }),
  PLASMA: Object.freeze({
    code: "PLASMA",
    label: "Plasma",
    withdrawalsSupported: true,
    assets: Object.freeze(["USDT"]),
  }),
});

/**
 * Exact 45 Paymos ISO 4217 fiat currencies mapped to their canonical minor unit precision:
 * - 0 decimals: JPY, KRW, VND, CLP
 * - 3 decimals: BHD, KWD
 * - 2 decimals: all other 39 supported fiat currencies
 */
export const FIAT_MINOR_UNITS = Object.freeze({
  USD: 2,
  EUR: 2,
  GBP: 2,
  CHF: 2,
  CAD: 2,
  AUD: 2,
  NZD: 2,
  JPY: 0,
  PLN: 2,
  CZK: 2,
  DKK: 2,
  SEK: 2,
  NOK: 2,
  HUF: 2,
  RUB: 2,
  UAH: 2,
  GEL: 2,
  CNY: 2,
  HKD: 2,
  KRW: 0,
  INR: 2,
  IDR: 2,
  MYR: 2,
  PHP: 2,
  THB: 2,
  VND: 0,
  PKR: 2,
  SGD: 2,
  BRL: 2,
  MXN: 2,
  ARS: 2,
  CLP: 0,
  TRY: 2,
  AED: 2,
  ILS: 2,
  NGN: 2,
  ZAR: 2,
  BDT: 2,
  BHD: 3,
  BMD: 2,
  KWD: 3,
  LKR: 2,
  MMK: 2,
  SAR: 2,
  TWD: 2,
});

/** Exact 45 ISO 4217 fiat currency codes supported for Paymos invoice pricing. */
export const PAYMOS_FIAT_CURRENCIES = Object.freeze(Object.keys(FIAT_MINOR_UNITS));

/** All 50 supported Paymos invoice pricing currencies (45 fiat + 5 crypto assets). */
export const PAYMOS_CURRENCIES = Object.freeze([
  ...PAYMOS_FIAT_CURRENCIES,
  ...PAYMOS_CRYPTO_ASSETS,
]);

/** Canonical Paymos invoice lifecycle statuses (9). */
export const PAYMOS_INVOICE_STATUSES = Object.freeze([
  "awaiting_client",
  "awaiting_payment",
  "confirming",
  "underpaid_waiting",
  "paid",
  "paid_over",
  "underpaid",
  "expired",
  "cancelled",
]);

/** Canonical sandbox payment simulation stages (5). */
export const PAYMOS_SANDBOX_SIMULATION_STAGES = Object.freeze([
  "paid",
  "overpaid",
  "underpay",
  "cancel",
  "paid_late",
]);

/** Invoice webhook event types (9). */
export const PAYMOS_INVOICE_WEBHOOK_EVENTS = Object.freeze([
  "invoice.awaiting_payment",
  "invoice.confirming",
  "invoice.underpaid_waiting",
  "invoice.paid",
  "invoice.paid_over",
  "invoice.underpaid",
  "invoice.expired",
  "invoice.cancelled",
  "invoice.paid_late",
]);

/** Withdrawal webhook event types (6 — also covers refunds with `data.type === "refund"`). */
export const PAYMOS_WITHDRAWAL_WEBHOOK_EVENTS = Object.freeze([
  "withdrawal.created",
  "withdrawal.processing",
  "withdrawal.completed",
  "withdrawal.failed",
  "withdrawal.cancelled",
  "withdrawal.completion_rewound",
]);

/** Payment channel deposit webhook event types (3). */
export const PAYMOS_PAYMENT_CHANNEL_WEBHOOK_EVENTS = Object.freeze([
  "payment_channel.deposit.confirming",
  "payment_channel.deposit.reorged",
  "payment_channel.deposit.confirmed",
]);

/** All 18 canonical Paymos webhook event types. */
export const PAYMOS_WEBHOOK_EVENTS = Object.freeze([
  ...PAYMOS_INVOICE_WEBHOOK_EVENTS,
  ...PAYMOS_WITHDRAWAL_WEBHOOK_EVENTS,
  ...PAYMOS_PAYMENT_CHANNEL_WEBHOOK_EVENTS,
]);

/** Canonical Paymos resource and credential identifier prefixes. */
export const PAYMOS_ID_PREFIXES = Object.freeze({
  paymentKey: "pk_",
  payoutKey: "rk_",
  apiSecret: "sk_",
  webhookSecret: "whsec_",
  invoice: "inv_",
  withdrawal: "wdr_",
  paymentChannel: "pc_",
  paymentChannelDeposit: "pcd_",
  event: "evt_",
  project: "prj_",
  price: "price_",
});

const STABLECOIN_SET = new Set(PAYMOS_STABLECOINS);
const GOLD_BACKED_SET = new Set(PAYMOS_GOLD_BACKED_ASSETS);
const CRYPTO_ASSET_SET = new Set(PAYMOS_CRYPTO_ASSETS);
const FIAT_CURRENCY_SET = new Set(PAYMOS_FIAT_CURRENCIES);
const CURRENCY_SET = new Set(PAYMOS_CURRENCIES);
const DEPOSIT_NETWORK_SET = new Set(PAYMOS_DEPOSIT_NETWORKS);
const WITHDRAWAL_NETWORK_SET = new Set(PAYMOS_WITHDRAWAL_NETWORKS);
const DEPOSIT_ONLY_NETWORK_SET = new Set(PAYMOS_DEPOSIT_ONLY_NETWORKS);
const INVOICE_STATUS_SET = new Set(PAYMOS_INVOICE_STATUSES);
const SIMULATION_STAGE_SET = new Set(PAYMOS_SANDBOX_SIMULATION_STAGES);
const WEBHOOK_EVENT_SET = new Set(PAYMOS_WEBHOOK_EVENTS);

const DECIMAL_AMOUNT_RE = /^(?:0|[1-9][0-9]{0,19})(?:\.[0-9]{1,18})?$/;
const NON_ZERO_DIGIT_RE = /[1-9]/;
const INVOICE_ID_CHECKOUT_RE = /^inv_[A-Za-z0-9_-]{1,96}$/;

export function isPaymosStablecoin(value) {
  return typeof value === "string" && STABLECOIN_SET.has(value);
}

export function isPaymosGoldBackedAsset(value) {
  return typeof value === "string" && GOLD_BACKED_SET.has(value);
}

export function isPaymosCryptoAsset(value) {
  return typeof value === "string" && CRYPTO_ASSET_SET.has(value);
}

export function isPaymosFiatCurrency(value) {
  return typeof value === "string" && FIAT_CURRENCY_SET.has(value);
}

export function isPaymosSupportedCurrency(value) {
  return typeof value === "string" && CURRENCY_SET.has(value);
}

export function isPaymosDepositNetwork(value) {
  return typeof value === "string" && DEPOSIT_NETWORK_SET.has(value);
}

export function isPaymosWithdrawalNetwork(value) {
  return typeof value === "string" && WITHDRAWAL_NETWORK_SET.has(value);
}

export function isPaymosDepositOnlyNetwork(value) {
  return typeof value === "string" && DEPOSIT_ONLY_NETWORK_SET.has(value);
}

export function isPaymosInvoiceStatus(value) {
  return typeof value === "string" && INVOICE_STATUS_SET.has(value);
}

export function isPaymosSimulationStage(value) {
  return typeof value === "string" && SIMULATION_STAGE_SET.has(value);
}

export function isPaymosWebhookEvent(value) {
  return typeof value === "string" && WEBHOOK_EVENT_SET.has(value);
}

/**
 * Builds the canonical Paymos hosted checkout URL (`https://checkout.paymos.io/invoice/{id}`).
 */
export function buildHostedCheckoutUrl(invoiceId) {
  if (typeof invoiceId !== "string" || !INVOICE_ID_CHECKOUT_RE.test(invoiceId.trim())) {
    throw new TypeError(
      "invoiceId must start with 'inv_' followed by 1 to 96 URL-safe identifier characters.",
    );
  }
  return `${PAYMOS_CHECKOUT_ORIGIN}/invoice/${encodeURIComponent(invoiceId.trim())}`;
}

/**
 * Returns the ISO 4217 minor unit precision (0, 2, or 3) for a supported Paymos fiat currency,
 * or `null` if the currency is not one of the 45 supported fiat currencies.
 */
export function getFiatMinorUnits(code) {
  if (typeof code !== "string") return null;
  const upper = code.trim().toUpperCase();
  if (!FIAT_CURRENCY_SET.has(upper)) return null;
  return FIAT_MINOR_UNITS[upper];
}

/**
 * Returns the Paymos invoice decimal precision for a supported crypto asset
 * (2 for USDT/USDC/USD1/DAI; 6 for gold-backed XAUT), or `null` for non-crypto codes.
 */
export function getCryptoInvoiceDecimals(code) {
  if (typeof code !== "string") return null;
  const upper = code.trim().toUpperCase();
  if (!CRYPTO_ASSET_SET.has(upper)) return null;
  return CRYPTO_INVOICE_DECIMALS[upper];
}

/**
 * Returns the maximum allowed decimal places for any supported Paymos invoice currency
 * (fiat minor units or crypto invoice precision), or `null` if unsupported.
 */
export function getCurrencyMaxDecimals(code) {
  const fiat = getFiatMinorUnits(code);
  if (fiat !== null) return fiat;
  return getCryptoInvoiceDecimals(code);
}

/**
 * Returns the deposit networks that accept the given crypto asset (`USDT`, `USDC`, `USD1`, `DAI`, `XAUT`).
 */
export function getSupportedNetworksForAsset(asset) {
  if (typeof asset !== "string") return [];
  const upper = asset.trim().toUpperCase();
  if (!CRYPTO_ASSET_SET.has(upper)) return [];
  return PAYMOS_DEPOSIT_NETWORKS.filter((network) =>
    NETWORK_METADATA[network].assets.includes(upper),
  );
}

/**
 * Returns true if the given deposit network supports the given crypto asset.
 */
export function isAssetSupportedOnNetwork(asset, network) {
  if (typeof asset !== "string" || typeof network !== "string") return false;
  const upperAsset = asset.trim().toUpperCase();
  const upperNetwork = network.trim().toUpperCase();
  const meta = NETWORK_METADATA[upperNetwork];
  return Boolean(meta && meta.assets.includes(upperAsset));
}

/**
 * Validates a positive decimal string amount against Paymos formatting rules,
 * ISO 4217 minor-unit precision for fiat currencies (0 / 2 / 3), and Paymos crypto
 * invoice precision (`2` for USDT/USDC/USD1/DAI, `6` for gold-backed XAUT).
 *
 * Returns `{ valid: true, normalized }` or `{ valid: false, reason }`.
 */
export function validateAmountForCurrency(amount, currency) {
  if (typeof currency !== "string") {
    return { valid: false, reason: "Currency must be a valid Paymos currency code." };
  }
  const upperCurrency = currency.trim().toUpperCase();
  if (!CURRENCY_SET.has(upperCurrency)) {
    return {
      valid: false,
      reason: `Unsupported currency '${upperCurrency}'. Choose one of the 45 supported fiat currencies, 4 stablecoins (USDT, USDC, USD1, DAI), or gold-backed XAUT.`,
    };
  }

  if (typeof amount !== "string") {
    return { valid: false, reason: "Amount must be a positive decimal string." };
  }
  const trimmed = amount.trim();
  if (
    trimmed.length === 0 ||
    trimmed.length > 40 ||
    !DECIMAL_AMOUNT_RE.test(trimmed) ||
    !NON_ZERO_DIGIT_RE.test(trimmed)
  ) {
    return {
      valid: false,
      reason:
        "Amount must be a positive decimal string (e.g. '47.00') with up to 20 integer digits.",
    };
  }

  const maxDecimals = getCurrencyMaxDecimals(upperCurrency);
  const dotIndex = trimmed.indexOf(".");
  if (dotIndex !== -1) {
    const fractional = trimmed.slice(dotIndex + 1);
    if (fractional.length > maxDecimals) {
      const unitLabel = FIAT_CURRENCY_SET.has(upperCurrency)
        ? "ISO 4217 minor units"
        : "Paymos invoice precision";
      return {
        valid: false,
        reason: `${upperCurrency} supports at most ${maxDecimals} decimal ${maxDecimals === 1 ? "place" : "places"} (${unitLabel}).`,
      };
    }
  }

  return { valid: true, normalized: trimmed };
}
