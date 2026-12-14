/**
 * Strict HTTPS-only, host-allowlisted Paymos Merchant API v1 client for Microsoft Edge MV3.
 *
 * Security invariants:
 * - Strictly allowlists ONLY the canonical Paymos Merchant API origin (`https://api.paymos.io`).
 * - Rejects non-HTTPS schemes, custom origins, embedded credentials, custom ports,
 *   non-root base paths, path traversal, and redirects (`redirect: "manual"` + fail-closed zero-retry refusal).
 * - Enforces Paymos key-type isolation locally before any network call:
 *   Payment keys (`pk_*`) for invoice endpoints, Payout keys (`rk_*`) for `getBalances`,
 *   and Sandbox Payment keys (`pk_test_*`) only for `simulatePayment`.
 * - Signs every authenticated request locally with Web Crypto HMAC-SHA256 (`signPaymosRequest`).
 * - Redacts API keys, secrets, webhook secrets, and authorization headers from all errors,
 *   causes, headers, and parsed RFC 9457 ProblemDetails objects.
 */

import {
  ALLOWED_API_ORIGINS,
  PAYMOS_API_ORIGIN,
  PAYMOS_DEPOSIT_NETWORKS,
  PAYMOS_INVOICE_STATUSES,
  PAYMOS_SANDBOX_SIMULATION_STAGES,
  PAYMOS_TIMESTAMP_HEADER,
  PAYMOS_USER_AGENT,
  buildHostedCheckoutUrl,
  isAssetSupportedOnNetwork,
  isPaymosCryptoAsset,
  isPaymosDepositNetwork,
  isPaymosInvoiceStatus,
  isPaymosSimulationStage,
  isPaymosSupportedCurrency,
  validateAmountForCurrency,
} from "./constants.js";
import {
  JsonNestingDepthError,
  UnsafeJsonKeyError,
  buildCanonicalQuery,
  countUnicodeScalars,
  encodePathSegment,
  hasUnsafeOwnKeys,
  isWellFormedUtf8String,
  normalizeRawQueryString,
  redactSecrets,
  safeJsonParse,
  scrubControlChars,
  signPaymosRequest,
  toAsciiLowerCase,
} from "./crypto.js";

export { buildHostedCheckoutUrl };

export const DEFAULT_TIMEOUT_MS = 15_000;
export const MIN_TIMEOUT_MS = 1_000;
export const MAX_TIMEOUT_MS = 120_000;
export const DEFAULT_MAX_RESPONSE_BYTES = 10 * 1024 * 1024; // 10 MiB
export const DEFAULT_MAX_RETRIES = 2;
export const DEFAULT_BASE_DELAY_MS = 150;
export const MAX_RETRY_DELAY_MS = 30_000;
export const MAX_SAFE_UNIX_SECONDS = 8_640_000_000_000;
export const MAX_LIST_TIMESTAMP_SECONDS = 253_402_300_799; // 9999-12-31T23:59:59Z

const ALLOWED_ORIGIN_SET = new Set(ALLOWED_API_ORIGINS);
const RAW_ALLOWLIST_ORIGIN_RE = /^https:\/\/api\.paymos\.io\/?$/i;

const PAYMENT_API_KEY_RE = /^pk_(test|live)_[\x21-\x39\x3b-\x7e]+$/;
const PAYOUT_API_KEY_RE = /^rk_(test|live)_[\x21-\x39\x3b-\x7e]+$/;
const API_SECRET_RE = /^sk_(test|live)_[\x21-\x7e]+$/;
const FORBIDDEN_SECRET_PREFIX_RE = /^(?:rs|pk|rk|whsec)_/i;
const WEBHOOK_SECRET_RE = /^whsec_[\x21-\x7e]+$/;
const PROJECT_ID_RE = /^prj_[A-Za-z0-9_-]{1,64}$/;
const INVOICE_ID_RE = /^inv_[A-Za-z0-9_-]{1,96}$/;
const FEE_PERCENT_INT_RE = /^(?:0|[1-9]\d?|100)$/;
const CONTROL_OR_C1_RE = /[\u0000-\u001f\u007f-\u009f\u2028\u2029]/;
const NON_PRINTABLE_ASCII_RE = /[^\x21-\x7e]/;
const SENSITIVE_HEADER_RE =
  /^(?:authorization|proxy-authorization|cookie|set-cookie|x-webhook-signature|x-.*(?:secret|token|key))$/i;

const REDACTED = "[REDACTED]";
const fatalUtf8Decoder = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });

// ── Errors & RFC 9457 ProblemDetails ──

export function sanitizeHeaders(headers, secrets = []) {
  const safe = new Headers();
  if (headers && typeof headers.forEach === "function") {
    headers.forEach((value, key) => {
      if (SENSITIVE_HEADER_RE.test(key)) {
        safe.set(key, REDACTED);
      } else {
        safe.set(key, scrubControlChars(redactSecrets(String(value), secrets)));
      }
    });
  }
  return safe;
}

export function sanitizeErrorCause(cause, secrets = []) {
  if (cause === undefined || cause === null) return undefined;
  if (cause instanceof Error) {
    const safeCause = new Error(scrubControlChars(redactSecrets(cause.message, secrets)));
    safeCause.name = scrubControlChars(redactSecrets(cause.name || "Error", secrets));
    return safeCause;
  }
  let serialized;
  try {
    serialized = String(cause);
  } catch {
    serialized = "[Unserializable error cause]";
  }
  return new Error(scrubControlChars(redactSecrets(serialized, secrets)));
}

function normalizeProblemErrors(rawErrors, secrets = []) {
  if (!Array.isArray(rawErrors)) return [];
  const valid = [];
  for (const item of rawErrors) {
    if (item === null || typeof item !== "object" || Array.isArray(item)) continue;
    const code =
      typeof item.code === "string"
        ? scrubControlChars(redactSecrets(item.code, secrets))
        : "";
    const message =
      typeof item.message === "string"
        ? scrubControlChars(redactSecrets(item.message, secrets))
        : "";
    const field =
      typeof item.field === "string"
        ? scrubControlChars(redactSecrets(item.field, secrets))
        : item.field === null
          ? null
          : undefined;
    if (code !== "" || message !== "") {
      valid.push(field === undefined ? { code, message } : { code, field, message });
    }
  }
  return valid;
}

export function parseProblemDetails(rawBody, secrets = []) {
  if (typeof rawBody !== "string" || rawBody.trim() === "") return null;
  let parsed;
  try {
    parsed = safeJsonParse(rawBody);
  } catch {
    return null;
  }
  if (parsed === null || typeof parsed !== "object" || Array.isArray(parsed)) {
    return null;
  }
  if (hasUnsafeOwnKeys(parsed)) {
    return null;
  }

  const problem = {};
  if (typeof parsed.type === "string") {
    problem.type = scrubControlChars(redactSecrets(parsed.type, secrets));
  }
  if (typeof parsed.title === "string") {
    problem.title = scrubControlChars(redactSecrets(parsed.title, secrets));
  }
  if (typeof parsed.status === "number" && Number.isInteger(parsed.status)) {
    problem.status = parsed.status;
  }
  if (typeof parsed.detail === "string") {
    problem.detail = scrubControlChars(redactSecrets(parsed.detail, secrets));
  }
  if (typeof parsed.code === "string") {
    problem.code = scrubControlChars(redactSecrets(parsed.code, secrets));
  }
  if (typeof parsed.field === "string") {
    problem.field = scrubControlChars(redactSecrets(parsed.field, secrets));
  } else if (parsed.field === null) {
    problem.field = null;
  }
  if (typeof parsed.trace_id === "string") {
    problem.trace_id = scrubControlChars(redactSecrets(parsed.trace_id, secrets));
  } else if (parsed.trace_id === null) {
    problem.trace_id = null;
  }
  if (Array.isArray(parsed.errors)) {
    problem.errors = normalizeProblemErrors(parsed.errors, secrets);
  } else if (parsed.errors === null) {
    problem.errors = null;
  }

  return Object.keys(problem).length > 0 ? problem : null;
}

function mapStatusToCode(status) {
  switch (status) {
    case 400:
      return "validation";
    case 401:
      return "authentication";
    case 403:
      return "permission";
    case 404:
      return "not_found";
    case 409:
      return "conflict";
    case 410:
      return "gone";
    case 429:
      return "rate_limit";
    case 503:
      return "unavailable";
    default:
      return status >= 500 ? "server" : "api_error";
  }
}

export class PaymosError extends Error {
  constructor(message, options) {
    const secrets = options?.secrets ?? [];
    const safeMessage = scrubControlChars(redactSecrets(message, secrets));
    const safeCause = sanitizeErrorCause(options?.cause, secrets);
    super(safeMessage, safeCause ? { cause: safeCause } : undefined);
    this.name = new.target.name;
  }

  toJSON() {
    const base = {
      name: this.name,
      message: this.message,
    };
    if (this.cause instanceof Error) {
      base.cause = {
        name: this.cause.name,
        message: this.cause.message,
      };
    }
    return base;
  }
}

export class PaymosConfigurationError extends PaymosError {}

export class RedirectRefusedError extends PaymosError {}

export class PaymosApiError extends PaymosError {
  constructor(status, rawBody, headers, options) {
    const secrets = options?.secrets ?? [];
    const problem = parseProblemDetails(rawBody, secrets);
    const code = problem?.code || mapStatusToCode(status);
    const detail =
      problem?.detail ||
      problem?.title ||
      `Paymos API request failed with HTTP ${status}.`;
    super(`Paymos API error (HTTP ${status}, ${code}): ${detail}`, { secrets });
    this.status = status;
    this.code = code;
    this.problem = problem;
    this.headers = sanitizeHeaders(headers, secrets);
  }

  toJSON() {
    return {
      ...super.toJSON(),
      status: this.status,
      code: this.code,
      problem: this.problem,
    };
  }
}

class ResponseSizeLimitError extends PaymosError {}

// ── Strict URL & Host Allowlist Validation ──

/**
 * Returns true ONLY for the canonical Paymos Merchant API root origin:
 * `https://api.paymos.io` (optional trailing `/`).
 */
export function isAllowedApiOrigin(rawUrl) {
  if (typeof rawUrl !== "string" || rawUrl.length === 0 || rawUrl.length > 256) {
    return false;
  }
  if (!isWellFormedUtf8String(rawUrl) || NON_PRINTABLE_ASCII_RE.test(rawUrl)) {
    return false;
  }
  if (!RAW_ALLOWLIST_ORIGIN_RE.test(rawUrl)) {
    return false;
  }

  let parsed;
  try {
    parsed = new URL(rawUrl);
  } catch {
    return false;
  }

  if (parsed.protocol !== "https:") return false;
  if (parsed.username !== "" || parsed.password !== "") return false;
  if (parsed.port !== "") return false;
  if (parsed.search !== "" || parsed.hash !== "") return false;
  if (parsed.pathname !== "" && parsed.pathname !== "/") return false;

  const normalizedOrigin = `https://${toAsciiLowerCase(parsed.hostname)}`;
  return ALLOWED_ORIGIN_SET.has(normalizedOrigin);
}

/**
 * Normalizes and validates the Paymos API base origin against the strict single-host allowlist.
 */
export function normalizeApiBaseUrl(rawUrl) {
  if (rawUrl === undefined || rawUrl === null || String(rawUrl).trim() === "") {
    return PAYMOS_API_ORIGIN;
  }
  if (typeof rawUrl !== "string") {
    throw new PaymosConfigurationError(
      `baseUrl must be the canonical Paymos HTTPS origin (${PAYMOS_API_ORIGIN}).`,
    );
  }
  const candidate = rawUrl.trim();
  if (!isAllowedApiOrigin(candidate)) {
    throw new PaymosConfigurationError(
      `Rejected API origin. Only ${PAYMOS_API_ORIGIN} is allowed over HTTPS without credentials, custom ports, or paths.`,
    );
  }
  return PAYMOS_API_ORIGIN;
}

const RAW_HTTPS_AUTHORITY_RE = /^https:\/\/([^/?#]+)/i;

/**
 * Validates that an external link is strictly `https://` without embedded credentials or control chars.
 */
export function isSafeHttpsUrl(rawUrl) {
  if (typeof rawUrl !== "string" || rawUrl.length === 0 || rawUrl.length > 2_048) {
    return false;
  }
  if (CONTROL_OR_C1_RE.test(rawUrl) || !isWellFormedUtf8String(rawUrl)) {
    return false;
  }
  const trimmed = rawUrl.trim();
  const authMatch = RAW_HTTPS_AUTHORITY_RE.exec(trimmed);
  if (!authMatch || authMatch[1].includes("@")) {
    return false;
  }
  let parsed;
  try {
    parsed = new URL(trimmed);
  } catch {
    return false;
  }
  if (parsed.protocol !== "https:") return false;
  if (parsed.username !== "" || parsed.password !== "") return false;
  if (!parsed.hostname || parsed.hostname.length === 0) return false;
  return true;
}

const PAYMOS_HOST_RE = /^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)*paymos\.io$/;

/**
 * Validates that a Paymos hosted checkout link is strictly HTTPS on `paymos.io` or a valid `*.paymos.io` subdomain
 * without userinfo or custom ports (e.g., `https://checkout.paymos.io/invoice/{id}` or `https://pay.paymos.io/i/{id}`).
 */
export function isSafePaymosCheckoutUrl(rawUrl) {
  if (!isSafeHttpsUrl(rawUrl)) return false;
  const trimmed = rawUrl.trim();
  const authMatch = RAW_HTTPS_AUTHORITY_RE.exec(trimmed);
  if (!authMatch || authMatch[1].includes("@") || authMatch[1].includes(":")) {
    return false;
  }
  const parsed = new URL(trimmed);
  if (parsed.port !== "") return false;
  const host = toAsciiLowerCase(parsed.hostname);
  return PAYMOS_HOST_RE.test(host);
}

// ── Credential & Input Validation ──

export function validateApiKey(apiKey, options = {}) {
  const allowPayout = Boolean(options.allowPayout);
  if (typeof apiKey !== "string" || apiKey.trim() === "") {
    throw new PaymosConfigurationError(
      allowPayout
        ? "apiKey must be a Paymos Payment key (pk_live_* / pk_test_*) or Payout key (rk_live_* / rk_test_*)."
        : "apiKey must be a Paymos Payment key starting with 'pk_live_' or 'pk_test_'.",
    );
  }
  const trimmed = apiKey.trim();

  const paymentMatch = PAYMENT_API_KEY_RE.exec(trimmed);
  if (paymentMatch) {
    return {
      apiKey: trimmed,
      keyType: "payment",
      env: paymentMatch[1],
    };
  }

  const payoutMatch = PAYOUT_API_KEY_RE.exec(trimmed);
  if (payoutMatch) {
    if (!allowPayout) {
      throw new PaymosConfigurationError(
        "Payout API keys (rk_*) cannot be used where a Payment API key (pk_*) is required.",
        { secrets: [trimmed] },
      );
    }
    return {
      apiKey: trimmed,
      keyType: "payout",
      env: payoutMatch[1],
    };
  }

  throw new PaymosConfigurationError(
    allowPayout
      ? "apiKey must be a valid Paymos key (pk_live_*, pk_test_*, rk_live_*, or rk_test_*) using printable ASCII without whitespace or ':'."
      : "apiKey must be a valid Paymos Payment key (pk_live_* or pk_test_*) using printable ASCII without whitespace or ':'.",
    { secrets: [trimmed] },
  );
}

export function validateApiSecret(apiSecret, expectedEnv) {
  if (typeof apiSecret !== "string" || apiSecret.trim() === "") {
    throw new PaymosConfigurationError(
      `apiSecret must be a Paymos signing secret starting with 'sk_${expectedEnv}_'.`,
    );
  }
  const trimmed = apiSecret.trim();
  if (FORBIDDEN_SECRET_PREFIX_RE.test(trimmed)) {
    throw new PaymosConfigurationError(
      `apiSecret must start with 'sk_${expectedEnv}_' (do not use rs_*, pk_*, rk_*, or whsec_* values).`,
      { secrets: [trimmed] },
    );
  }
  const match = API_SECRET_RE.exec(trimmed);
  if (!match) {
    throw new PaymosConfigurationError(
      `apiSecret must be a valid Paymos signing secret ('sk_${expectedEnv}_*') using printable ASCII characters.`,
      { secrets: [trimmed] },
    );
  }
  if (match[1] !== expectedEnv) {
    throw new PaymosConfigurationError(
      `Credential environment mismatch: _${expectedEnv}_* apiKey cannot be paired with sk_${match[1]}_* apiSecret.`,
      { secrets: [trimmed] },
    );
  }
  return trimmed;
}

export function validateWebhookSecret(webhookSecret) {
  if (typeof webhookSecret !== "string" || webhookSecret.trim() === "") {
    return "";
  }
  const trimmed = webhookSecret.trim();
  if (!WEBHOOK_SECRET_RE.test(trimmed)) {
    throw new PaymosConfigurationError(
      "webhookSecret must start with 'whsec_' using printable ASCII characters without whitespace.",
      { secrets: [trimmed] },
    );
  }
  return trimmed;
}

export function validateProjectId(projectId) {
  if (typeof projectId !== "string" || !PROJECT_ID_RE.test(projectId.trim())) {
    throw new PaymosConfigurationError(
      "projectId must start with 'prj_' followed by 1 to 64 URL-safe identifier characters.",
    );
  }
  return projectId.trim();
}

export function validateInvoiceId(invoiceId) {
  if (typeof invoiceId !== "string" || !INVOICE_ID_RE.test(invoiceId.trim())) {
    throw new PaymosConfigurationError(
      "invoiceId must start with 'inv_' followed by 1 to 96 URL-safe identifier characters.",
    );
  }
  return invoiceId.trim();
}

export function normalizeCurrency(currency) {
  if (typeof currency !== "string") {
    throw new PaymosConfigurationError(
      "currency must be one of the 45 supported ISO 4217 fiat currencies, 4 stablecoins (USDT, USDC, USD1, DAI), or gold-backed XAUT.",
    );
  }
  const upper = currency.trim().toUpperCase();
  if (!isPaymosSupportedCurrency(upper)) {
    throw new PaymosConfigurationError(
      `Unsupported Paymos currency '${redactSecrets(upper)}'. Choose one of the 45 supported fiat currencies, 4 stablecoins (USDT, USDC, USD1, DAI), or gold-backed XAUT.`,
    );
  }
  return upper;
}

export function normalizeOptionalDepositNetwork(network) {
  if (network === undefined || network === null) return undefined;
  if (typeof network !== "string") {
    throw new PaymosConfigurationError("network must be a string when provided.");
  }
  const upper = network.trim().toUpperCase();
  if (upper === "") return undefined;
  if (!isPaymosDepositNetwork(upper)) {
    const hint = upper === "TRON" ? " Use canonical code 'TRC20' for Tron." : "";
    throw new PaymosConfigurationError(
      `Unsupported Paymos deposit network '${redactSecrets(upper)}'.${hint} Expected one of: ${PAYMOS_DEPOSIT_NETWORKS.join(", ")}.`,
    );
  }
  return upper;
}

function parseOptionalCustomerFeePercent(raw) {
  if (raw === undefined || raw === null) return undefined;
  if (typeof raw === "string") {
    const trimmed = raw.trim();
    if (trimmed === "") return undefined;
    if (!FEE_PERCENT_INT_RE.test(trimmed)) {
      throw new PaymosConfigurationError(
        "customerFeePercent must be a whole integer between 0 and 100.",
      );
    }
    return Number(trimmed);
  }
  if (typeof raw === "number") {
    if (!Number.isSafeInteger(raw) || raw < 0 || raw > 100) {
      throw new PaymosConfigurationError(
        "customerFeePercent must be a whole integer between 0 and 100.",
      );
    }
    return raw;
  }
  throw new PaymosConfigurationError(
    "customerFeePercent must be a whole integer between 0 and 100.",
  );
}

function parseOptionalListInteger(raw, { min, max, message }) {
  if (raw === undefined || raw === null || raw === "") {
    return undefined;
  }
  if (typeof raw === "number") {
    if (!Number.isSafeInteger(raw) || raw < min || raw > max) {
      throw new PaymosConfigurationError(message);
    }
    return raw;
  }
  if (typeof raw === "string") {
    if (!/^(?:0|[1-9]\d*)$/.test(raw)) {
      throw new PaymosConfigurationError(message);
    }
    const parsed = Number(raw);
    if (!Number.isSafeInteger(parsed) || parsed < min || parsed > max) {
      throw new PaymosConfigurationError(message);
    }
    return parsed;
  }
  throw new PaymosConfigurationError(message);
}

// ── Bounded HTTP Transport Helpers ──

function resolveFetchImpl(explicitFetch) {
  if (typeof explicitFetch === "function") {
    if (explicitFetch === globalThis.fetch) {
      return (input, init) => globalThis.fetch(input, init);
    }
    return (input, init) => explicitFetch(input, init);
  }
  if (typeof globalThis.fetch === "function") {
    return (input, init) => globalThis.fetch(input, init);
  }
  throw new PaymosConfigurationError("A Fetch API implementation is required.");
}

async function cancelBodySafely(body) {
  try {
    if (body && typeof body.cancel === "function") {
      await body.cancel();
    }
  } catch {
    // Ignore stream cancellation errors during cleanup
  }
}

async function readBoundedResponseBytes(response, maxBytes, secrets) {
  const contentLengthHeader = response.headers?.get?.("content-length") ?? null;
  if (contentLengthHeader !== null && /^\d+$/.test(contentLengthHeader.trim())) {
    const declared = Number(contentLengthHeader.trim());
    if (Number.isFinite(declared) && declared > maxBytes) {
      await cancelBodySafely(response.body);
      throw new ResponseSizeLimitError(
        `Paymos API response exceeds the maximum allowed size (${maxBytes} bytes).`,
        { secrets },
      );
    }
  }

  if (response.body && typeof response.body.getReader === "function") {
    const reader = response.body.getReader();
    const chunks = [];
    let total = 0;
    try {
      while (true) {
        const { done, value } = await reader.read();
        if (done) break;
        if (value) {
          total += value.byteLength;
          if (total > maxBytes) {
            await cancelBodySafely(reader);
            throw new ResponseSizeLimitError(
              `Paymos API response exceeds the maximum allowed size (${maxBytes} bytes).`,
              { secrets },
            );
          }
          chunks.push(value);
        }
      }
    } finally {
      reader.releaseLock();
    }
    const merged = new Uint8Array(total);
    let offset = 0;
    for (const chunk of chunks) {
      merged.set(chunk, offset);
      offset += chunk.byteLength;
    }
    return merged;
  }

  const buffer = new Uint8Array(await response.arrayBuffer());
  if (buffer.byteLength > maxBytes) {
    throw new ResponseSizeLimitError(
      `Paymos API response exceeds the maximum allowed size (${maxBytes} bytes).`,
      { secrets },
    );
  }
  return buffer;
}

function isIdempotentMethod(method) {
  const upper = method.toUpperCase();
  return upper === "GET" || upper === "HEAD" || upper === "OPTIONS";
}

function shouldRetryStatus(method, status) {
  const upper = method.toUpperCase();
  if (status === 429) {
    return upper === "GET" || upper === "HEAD" || upper === "OPTIONS" || upper === "POST";
  }
  return status >= 500 && isIdempotentMethod(upper);
}

function parseRetryAfterMs(headerValue, nowMs) {
  if (!headerValue) return null;
  const trimmed = headerValue.trim();
  if (/^\d+$/.test(trimmed)) {
    return Math.min(Number(trimmed) * 1000, MAX_RETRY_DELAY_MS);
  }
  const dateMs = Date.parse(trimmed);
  if (Number.isNaN(dateMs)) return null;
  return Math.min(Math.max(0, dateMs - nowMs), MAX_RETRY_DELAY_MS);
}

function computeBackoffMs(baseDelayMs, attempt) {
  return Math.min(baseDelayMs * 2 ** Math.max(0, attempt - 1), MAX_RETRY_DELAY_MS);
}

function defaultSleep(ms) {
  return ms <= 0 ? Promise.resolve() : new Promise((resolve) => setTimeout(resolve, ms));
}

function decodeAndParseJson(rawBytes, secrets, { allowArray = false } = {}) {
  let jsonText;
  try {
    jsonText = fatalUtf8Decoder.decode(rawBytes);
  } catch (err) {
    throw new PaymosError("Paymos API returned invalid UTF-8.", { cause: err, secrets });
  }

  let parsed;
  try {
    parsed = safeJsonParse(jsonText);
  } catch (err) {
    if (err instanceof UnsafeJsonKeyError) {
      throw new PaymosError("Paymos API response contained forbidden prototype-polluting keys.", {
        secrets,
      });
    }
    if (err instanceof JsonNestingDepthError) {
      throw new PaymosError("Paymos API response exceeded maximum JSON nesting depth.", {
        secrets,
      });
    }
    throw new PaymosError("Paymos API returned invalid JSON.", { cause: err, secrets });
  }

  if (parsed === null || typeof parsed !== "object") {
    throw new PaymosError("Paymos API returned a non-object JSON response.", { secrets });
  }
  if (!allowArray && Array.isArray(parsed)) {
    throw new PaymosError("Paymos API returned an unexpected JSON array response.", { secrets });
  }
  if (hasUnsafeOwnKeys(parsed)) {
    throw new PaymosError("Paymos API response contained forbidden prototype-polluting keys.", {
      secrets,
    });
  }
  return parsed;
}

function extractServerTimeSeconds(payload) {
  const candidates = [payload.server_time, payload.unix_time, payload.timestamp];
  for (const candidate of candidates) {
    if (
      typeof candidate === "number" &&
      Number.isSafeInteger(candidate) &&
      candidate >= 0 &&
      candidate <= MAX_SAFE_UNIX_SECONDS
    ) {
      return candidate;
    }
  }
  return null;
}

/**
 * Unauthenticated `GET /v1/time` connectivity and clock-skew check against `https://api.paymos.io`.
 */
export async function fetchServerTime(options = {}) {
  const baseUrl = normalizeApiBaseUrl(options.baseUrl);
  const timeoutMs = options.timeoutMs ?? DEFAULT_TIMEOUT_MS;
  if (!Number.isSafeInteger(timeoutMs) || timeoutMs < MIN_TIMEOUT_MS || timeoutMs > MAX_TIMEOUT_MS) {
    throw new PaymosConfigurationError(
      `timeoutMs must be an integer between ${MIN_TIMEOUT_MS} and ${MAX_TIMEOUT_MS}.`,
    );
  }
  const maxResponseBytes = options.maxResponseBytes ?? DEFAULT_MAX_RESPONSE_BYTES;
  if (!Number.isSafeInteger(maxResponseBytes) || maxResponseBytes < 1) {
    throw new PaymosConfigurationError("maxResponseBytes must be a positive safe integer.");
  }
  const fetchImpl = resolveFetchImpl(options.fetch);
  const clock = options.clock ?? Date.now;

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const response = await fetchImpl(`${baseUrl}/v1/time`, {
      method: "GET",
      headers: {
        Accept: "application/json",
        "User-Agent": PAYMOS_USER_AGENT,
      },
      redirect: "manual",
      credentials: "omit",
      cache: "no-store",
      signal: controller.signal,
    });

    if (
      response.type === "opaqueredirect" ||
      (response.status >= 300 && response.status < 400)
    ) {
      await cancelBodySafely(response.body);
      throw new RedirectRefusedError(
        `Paymos API returned an unexpected redirect (HTTP ${response.status}); redirects are disabled.`,
      );
    }

    const rawBytes = await readBoundedResponseBytes(response, maxResponseBytes, []);
    if (!response.ok) {
      const text = new TextDecoder("utf-8", { fatal: false }).decode(rawBytes);
      throw new PaymosApiError(response.status, text, response.headers);
    }

    const decoded = decodeAndParseJson(rawBytes, []);
    const serverTime = extractServerTimeSeconds(decoded);
    if (serverTime === null) {
      throw new PaymosError("Paymos /v1/time response did not contain a valid server_time.");
    }
    const localTime = Math.floor(clock() / 1000);
    return {
      origin: baseUrl,
      serverTime,
      localTime,
      skewSeconds: localTime - serverTime,
    };
  } catch (err) {
    if (err instanceof PaymosError) throw err;
    const msg = err instanceof Error ? err.message : String(err);
    throw new PaymosError(`Paymos /v1/time request failed: ${msg}`, { cause: err });
  } finally {
    clearTimeout(timer);
  }
}

export class PaymosClient {
  #apiKey;
  #apiSecret;
  #timeoutMs;
  #maxResponseBytes;
  #maxRetries;
  #baseDelayMs;
  #fetchImpl;
  #clock;
  #sleep;

  constructor(options) {
    if (!options || typeof options !== "object") {
      throw new PaymosConfigurationError("PaymosClient options are required.");
    }
    const { apiKey, keyType, env } = validateApiKey(options.apiKey, { allowPayout: true });
    const apiSecret = validateApiSecret(options.apiSecret, env);
    const baseUrl = normalizeApiBaseUrl(options.baseUrl);

    this.#apiKey = apiKey;
    this.#apiSecret = apiSecret;
    this.keyType = keyType;
    this.environment = env;
    this.isSandbox = env === "test";
    this.baseUrl = baseUrl;

    const timeoutMs = options.timeoutMs ?? DEFAULT_TIMEOUT_MS;
    if (!Number.isSafeInteger(timeoutMs) || timeoutMs < MIN_TIMEOUT_MS || timeoutMs > MAX_TIMEOUT_MS) {
      throw new PaymosConfigurationError(
        `timeoutMs must be an integer between ${MIN_TIMEOUT_MS} and ${MAX_TIMEOUT_MS}.`,
      );
    }
    this.#timeoutMs = timeoutMs;

    const maxResponseBytes = options.maxResponseBytes ?? DEFAULT_MAX_RESPONSE_BYTES;
    if (!Number.isSafeInteger(maxResponseBytes) || maxResponseBytes < 1) {
      throw new PaymosConfigurationError("maxResponseBytes must be a positive safe integer.");
    }
    this.#maxResponseBytes = maxResponseBytes;

    const maxRetries = options.maxRetries ?? DEFAULT_MAX_RETRIES;
    if (!Number.isSafeInteger(maxRetries) || maxRetries < 0 || maxRetries > 5) {
      throw new PaymosConfigurationError("maxRetries must be an integer between 0 and 5.");
    }
    this.#maxRetries = maxRetries;

    const baseDelayMs = options.baseDelayMs ?? DEFAULT_BASE_DELAY_MS;
    if (!Number.isSafeInteger(baseDelayMs) || baseDelayMs < 0) {
      throw new PaymosConfigurationError("baseDelayMs must be a non-negative safe integer.");
    }
    this.#baseDelayMs = baseDelayMs;

    this.#fetchImpl = resolveFetchImpl(options.fetch);
    this.#clock = options.clock ?? Date.now;
    this.#sleep = options.sleep ?? defaultSleep;
  }

  get #secrets() {
    return [this.#apiKey, this.#apiSecret];
  }

  #requireKeyType(requiredType, operation) {
    if (this.keyType !== requiredType) {
      const msg =
        requiredType === "payment"
          ? `${operation} requires a Payment API key (pk_live_* or pk_test_*); Payout keys (rk_*) cannot access invoice endpoints.`
          : `${operation} requires a Payout API key (rk_live_* or rk_test_*); Payment keys (pk_*) cannot read balances.`;
      throw new PaymosConfigurationError(msg, { secrets: this.#secrets });
    }
  }

  #assertMatchedInvoiceResponse(result, expectedId, operation) {
    if (typeof result.invoice_id !== "string" || typeof result.status !== "string") {
      throw new PaymosError(`Paymos ${operation} returned an unexpected invoice payload.`, {
        secrets: this.#secrets,
      });
    }
    let returnedId;
    try {
      returnedId = validateInvoiceId(result.invoice_id);
    } catch {
      throw new PaymosError(`Paymos ${operation} returned an invalid invoice_id.`, {
        secrets: this.#secrets,
      });
    }
    if (result.invoice_id !== returnedId || (expectedId && returnedId !== expectedId)) {
      throw new PaymosError(`Paymos ${operation} returned a mismatched invoice_id.`, {
        secrets: this.#secrets,
      });
    }
    return result;
  }

  async request(method, path, payload, query = "", { allowArrayResponse = false } = {}) {
    const upperMethod = method.toUpperCase();
    if (
      typeof path !== "string" ||
      !path.startsWith("/") ||
      NON_PRINTABLE_ASCII_RE.test(path) ||
      /[?#\\]/.test(path) ||
      /(?:^|\/)\.\.?(?:\/|$)/.test(path) ||
      /%(?:2e|2f|5c|00|0a|0d|3f|23)/i.test(path)
    ) {
      throw new PaymosConfigurationError("Invalid API request path.");
    }

    let normalizedQuery;
    try {
      normalizedQuery = normalizeRawQueryString(query);
    } catch (err) {
      throw new PaymosConfigurationError(
        err instanceof Error ? err.message : "Invalid API request query string.",
      );
    }

    const bodyText = payload === undefined ? "" : JSON.stringify(payload);
    const url = `${this.baseUrl}${path}${normalizedQuery}`;

    const parsedTarget = new URL(url);
    const parsedBase = new URL(this.baseUrl);
    if (parsedTarget.origin !== parsedBase.origin || !ALLOWED_ORIGIN_SET.has(parsedTarget.origin)) {
      throw new PaymosConfigurationError("Constructed request URL diverged from allowlisted origin.");
    }

    const canRetryTransport = isIdempotentMethod(upperMethod);

    for (let attempt = 0; attempt <= this.#maxRetries; attempt += 1) {
      const timestamp = Math.floor(this.#clock() / 1000);
      const signed = await signPaymosRequest({
        apiKey: this.#apiKey,
        apiSecret: this.#apiSecret,
        timestamp,
        method: upperMethod,
        path,
        query: normalizedQuery,
        body: bodyText,
      });

      const headers = new Headers({
        Authorization: signed.authorization,
        [PAYMOS_TIMESTAMP_HEADER]: signed.timestamp,
        Accept: "application/json",
        "User-Agent": PAYMOS_USER_AGENT,
      });
      if (bodyText !== "") {
        headers.set("Content-Type", "application/json");
      }

      const controller = new AbortController();
      const timer = setTimeout(() => controller.abort(), this.#timeoutMs);
      let retryDelayMs;

      try {
        const init = {
          method: upperMethod,
          headers,
          redirect: "manual",
          credentials: "omit",
          cache: "no-store",
          signal: controller.signal,
        };
        if (bodyText !== "") {
          init.body = bodyText;
        }

        const response = await this.#fetchImpl(url, init);

        if (
          response.type === "opaqueredirect" ||
          (response.status >= 300 && response.status < 400)
        ) {
          await cancelBodySafely(response.body);
          throw new RedirectRefusedError(
            `Paymos API returned an unexpected redirect (HTTP ${response.status}); redirects are disabled.`,
            { secrets: this.#secrets },
          );
        }

        if (shouldRetryStatus(upperMethod, response.status) && attempt < this.#maxRetries) {
          const retryAfter = parseRetryAfterMs(
            response.headers?.get?.("retry-after") ?? null,
            this.#clock(),
          );
          await cancelBodySafely(response.body);
          retryDelayMs = Math.max(
            computeBackoffMs(this.#baseDelayMs, attempt + 1),
            retryAfter ?? 0,
          );
        } else {
          const rawBytes = await readBoundedResponseBytes(
            response,
            this.#maxResponseBytes,
            this.#secrets,
          );
          if (!response.ok) {
            const text = new TextDecoder("utf-8", { fatal: false }).decode(rawBytes);
            throw new PaymosApiError(response.status, text, response.headers, {
              secrets: this.#secrets,
            });
          }
          if (rawBytes.byteLength === 0) {
            return allowArrayResponse ? [] : {};
          }
          return decodeAndParseJson(rawBytes, this.#secrets, {
            allowArray: allowArrayResponse,
          });
        }
      } catch (err) {
        if (err instanceof PaymosError) throw err;
        if (canRetryTransport && attempt < this.#maxRetries) {
          retryDelayMs = computeBackoffMs(this.#baseDelayMs, attempt + 1);
        } else {
          const msg = err instanceof Error ? err.message : String(err);
          throw new PaymosError(`Paymos request failed: ${msg}`, {
            cause: err,
            secrets: this.#secrets,
          });
        }
      } finally {
        clearTimeout(timer);
      }

      if (retryDelayMs !== undefined && retryDelayMs > 0) {
        await this.#sleep(retryDelayMs);
      }
    }

    throw new PaymosError("Paymos request exhausted retry attempts.", { secrets: this.#secrets });
  }

  /**
   * `GET /v1/time` — checks server connectivity and clock skew.
   */
  async getServerTime() {
    return fetchServerTime({
      baseUrl: this.baseUrl,
      timeoutMs: this.#timeoutMs,
      maxResponseBytes: this.#maxResponseBytes,
      fetch: this.#fetchImpl,
      clock: this.#clock,
    });
  }

  /**
   * `GET /v1/balances` — returns the merchant's unified available balance per asset.
   * Strictly requires a Payout key (`rk_live_*` or `rk_test_*`).
   */
  async getBalances() {
    this.#requireKeyType("payout", "getBalances");
    const result = await this.request("GET", "/v1/balances", undefined, "", {
      allowArrayResponse: true,
    });
    const list = Array.isArray(result)
      ? result
      : Array.isArray(result?.items)
        ? result.items
        : Array.isArray(result?.balances)
          ? result.balances
          : null;
    if (!list) {
      throw new PaymosError("Paymos getBalances returned an unexpected payload.", {
        secrets: this.#secrets,
      });
    }
    return list
      .filter((item) => item && typeof item === "object" && !Array.isArray(item))
      .map((item) => ({
        currency: typeof item.currency === "string" ? item.currency : "",
        available: typeof item.available === "string" ? item.available : "0",
      }))
      .filter((item) => item.currency !== "");
  }

  /**
   * `POST /v1/invoices` — creates a hosted or fixed-network Paymos payment invoice.
   * Strictly requires a Payment key (`pk_live_*` or `pk_test_*`).
   */
  async createInvoice(input) {
    this.#requireKeyType("payment", "createInvoice");

    const projectId = validateProjectId(input?.projectId);
    const currency = normalizeCurrency(input?.currency);
    const amountValidation = validateAmountForCurrency(input?.amount, currency);
    if (!amountValidation.valid) {
      throw new PaymosConfigurationError(amountValidation.reason);
    }
    const amount = amountValidation.normalized;
    const network = normalizeOptionalDepositNetwork(input?.network);

    if (network !== undefined) {
      if (!isPaymosCryptoAsset(currency)) {
        throw new PaymosConfigurationError(
          `Deposit network '${network}' can only be specified for crypto-priced invoices (USDT, USDC, USD1, DAI, or XAUT), not fiat currency '${currency}'.`,
        );
      }
      if (!isAssetSupportedOnNetwork(currency, network)) {
        throw new PaymosConfigurationError(
          `Asset '${currency}' is not accepted on deposit network '${network}'.`,
        );
      }
    }

    if (
      typeof input?.externalOrderId !== "string" ||
      input.externalOrderId.trim() === "" ||
      !isWellFormedUtf8String(input.externalOrderId) ||
      countUnicodeScalars(input.externalOrderId.trim()) > 128 ||
      CONTROL_OR_C1_RE.test(input.externalOrderId)
    ) {
      throw new PaymosConfigurationError(
        "externalOrderId must be 1 to 128 valid UTF-8 characters without control characters.",
      );
    }
    const externalOrderId = input.externalOrderId.trim();
    if (externalOrderId.startsWith("wgt_")) {
      throw new PaymosConfigurationError(
        "externalOrderId cannot start with reserved prefix 'wgt_'.",
      );
    }

    const body = {
      project_id: projectId,
      amount,
      currency,
      external_order_id: externalOrderId,
    };

    if (network !== undefined) {
      body.network = network;
    }

    const feePercent = parseOptionalCustomerFeePercent(input?.customerFeePercent);
    if (feePercent !== undefined) {
      body.customer_fee_percent = feePercent;
    }

    if (input?.clientId !== undefined && input?.clientId !== null && String(input.clientId).trim() !== "") {
      const cleanClientId = String(input.clientId).trim();
      if (
        !isWellFormedUtf8String(cleanClientId) ||
        countUnicodeScalars(cleanClientId) > 200 ||
        CONTROL_OR_C1_RE.test(cleanClientId)
      ) {
        throw new PaymosConfigurationError(
          "clientId must be at most 200 valid UTF-8 characters without control characters.",
        );
      }
      body.client_id = cleanClientId;
    }

    if (Array.isArray(input?.products)) {
      if (input.products.length < 1 || input.products.length > 50) {
        throw new PaymosConfigurationError("products must contain between 1 and 50 items.");
      }
      body.products = input.products.map((item) => {
        if (!item || typeof item !== "object") {
          throw new PaymosConfigurationError("Each product item must be an object.");
        }
        const cleanTitle = typeof item.title === "string" ? item.title.trim() : "";
        if (
          cleanTitle === "" ||
          !isWellFormedUtf8String(cleanTitle) ||
          countUnicodeScalars(cleanTitle) > 200 ||
          CONTROL_OR_C1_RE.test(cleanTitle)
        ) {
          throw new PaymosConfigurationError(
            "Product title must be 1 to 200 valid UTF-8 characters without control characters.",
          );
        }
        if (!Number.isSafeInteger(item.quantity) || item.quantity < 1) {
          throw new PaymosConfigurationError("Product quantity must be an integer >= 1.");
        }
        const unitAmount =
          typeof item.unit_amount === "string"
            ? item.unit_amount.trim()
            : typeof item.unitAmount === "string"
              ? item.unitAmount.trim()
              : "";
        if (!/^(?:0|[1-9][0-9]{0,19})(?:\.[0-9]{1,18})?$/.test(unitAmount)) {
          throw new PaymosConfigurationError("Product unit_amount must be a non-negative decimal string.");
        }
        const product = {
          title: cleanTitle,
          quantity: item.quantity,
          unit_amount: unitAmount,
        };
        if (typeof item.description === "string" && item.description.trim() !== "") {
          const cleanDesc = item.description.trim();
          if (
            !isWellFormedUtf8String(cleanDesc) ||
            countUnicodeScalars(cleanDesc) > 2_000 ||
            CONTROL_OR_C1_RE.test(cleanDesc)
          ) {
            throw new PaymosConfigurationError(
              "Product description must be at most 2,000 valid UTF-8 characters without control characters.",
            );
          }
          product.description = cleanDesc;
        }
        return product;
      });
    } else if (input?.products !== null) {
      const hasTitle =
        input?.title !== undefined && input?.title !== null && String(input.title).trim() !== "";
      const hasDesc =
        input?.description !== undefined &&
        input?.description !== null &&
        String(input.description).trim() !== "";

      if (hasDesc && !hasTitle) {
        throw new PaymosConfigurationError(
          "title is required when a line-item description is provided.",
        );
      }

      if (hasTitle) {
        const cleanTitle = String(input.title).trim();
        if (
          !isWellFormedUtf8String(cleanTitle) ||
          countUnicodeScalars(cleanTitle) > 200 ||
          CONTROL_OR_C1_RE.test(cleanTitle)
        ) {
          throw new PaymosConfigurationError(
            "title must be at most 200 valid UTF-8 characters without control characters.",
          );
        }
        const product = {
          title: cleanTitle,
          quantity: 1,
          unit_amount: amount,
        };
        if (hasDesc) {
          const cleanDesc = String(input.description).trim();
          if (
            !isWellFormedUtf8String(cleanDesc) ||
            countUnicodeScalars(cleanDesc) > 2_000 ||
            CONTROL_OR_C1_RE.test(cleanDesc)
          ) {
            throw new PaymosConfigurationError(
              "description must be at most 2,000 valid UTF-8 characters without control characters.",
            );
          }
          product.description = cleanDesc;
        }
        body.products = [product];
      }
    }

    const result = await this.request("POST", "/v1/invoices", body);
    return this.#assertMatchedInvoiceResponse(result, null, "createInvoice");
  }

  /**
   * `GET /v1/invoices/{id}` — retrieves current status and payment details for an invoice.
   * Strictly requires a Payment key (`pk_*`).
   */
  async getInvoice(invoiceId) {
    this.#requireKeyType("payment", "getInvoice");
    const validId = validateInvoiceId(invoiceId);
    const segment = encodePathSegment(validId, "invoice_id");
    const result = await this.request("GET", `/v1/invoices/${segment}`);
    return this.#assertMatchedInvoiceResponse(result, validId, "getInvoice");
  }

  /**
   * `GET /v1/invoices` — lists invoices with cursor pagination and canonical Paymos filters.
   * Strictly requires a Payment key (`pk_*`).
   */
  async listInvoices(params = {}) {
    this.#requireKeyType("payment", "listInvoices");
    if (params !== null && params !== undefined && typeof params !== "object") {
      throw new PaymosConfigurationError("listInvoices params must be an object.");
    }
    const wireParams = {};

    const projectId = params?.projectId ?? params?.project_id;
    if (projectId !== undefined && projectId !== null && String(projectId).trim() !== "") {
      wireParams.project_id = validateProjectId(projectId);
    }

    const rawStatus = params?.status;
    if (rawStatus !== undefined && rawStatus !== null && rawStatus !== "") {
      const statusList = Array.isArray(rawStatus) ? rawStatus : [rawStatus];
      const uniqueStatuses = [];
      const seen = new Set();
      for (const s of statusList) {
        if (typeof s !== "string" || !isPaymosInvoiceStatus(s.trim())) {
          throw new PaymosConfigurationError(
            `Invalid invoice status filter. Expected one of: ${PAYMOS_INVOICE_STATUSES.join(", ")}.`,
          );
        }
        const clean = s.trim();
        if (!seen.has(clean)) {
          seen.add(clean);
          uniqueStatuses.push(clean);
        }
      }
      if (uniqueStatuses.length > 0) {
        wireParams.status = uniqueStatuses;
      }
    }

    const externalOrderId = params?.externalOrderId ?? params?.external_order_id;
    if (
      externalOrderId !== undefined &&
      externalOrderId !== null &&
      String(externalOrderId).trim() !== ""
    ) {
      const cleanExt = String(externalOrderId).trim();
      if (CONTROL_OR_C1_RE.test(cleanExt) || countUnicodeScalars(cleanExt) > 128) {
        throw new PaymosConfigurationError("Invalid external_order_id filter.");
      }
      wireParams.external_order_id = cleanExt;
    }

    const createdFrom = parseOptionalListInteger(params?.createdFrom ?? params?.created_from, {
      min: 0,
      max: MAX_LIST_TIMESTAMP_SECONDS,
      message: `createdFrom must be a Unix timestamp between 0 and ${MAX_LIST_TIMESTAMP_SECONDS}.`,
    });
    if (createdFrom !== undefined) {
      wireParams.created_from = createdFrom;
    }

    const createdTo = parseOptionalListInteger(params?.createdTo ?? params?.created_to, {
      min: 0,
      max: MAX_LIST_TIMESTAMP_SECONDS,
      message: `createdTo must be a Unix timestamp between 0 and ${MAX_LIST_TIMESTAMP_SECONDS}.`,
    });
    if (createdTo !== undefined) {
      wireParams.created_to = createdTo;
    }

    if (
      wireParams.created_from !== undefined &&
      wireParams.created_to !== undefined &&
      wireParams.created_from >= wireParams.created_to
    ) {
      throw new PaymosConfigurationError("createdFrom must be strictly earlier than createdTo.");
    }

    if (
      params?.cursor !== undefined &&
      params.cursor !== null &&
      String(params.cursor).trim() !== ""
    ) {
      const cleanCursor = String(params.cursor).trim();
      if (CONTROL_OR_C1_RE.test(cleanCursor)) {
        throw new PaymosConfigurationError("Invalid pagination cursor.");
      }
      wireParams.cursor = cleanCursor;
    }

    const limit = parseOptionalListInteger(params?.limit, {
      min: 1,
      max: 100,
      message: "limit must be an integer between 1 and 100.",
    });
    if (limit !== undefined) {
      wireParams.limit = limit;
    }

    const query = buildCanonicalQuery(wireParams);
    const result = await this.request("GET", "/v1/invoices", undefined, query);
    if (!Array.isArray(result.items)) {
      throw new PaymosError("Paymos listInvoices returned an unexpected payload.", {
        secrets: this.#secrets,
      });
    }
    return {
      items: result.items,
      next_cursor: typeof result.next_cursor === "string" ? result.next_cursor : null,
    };
  }

  /**
   * `POST /v1/invoices/{id}/cancel` — cancels an invoice still in `awaiting_client`.
   * Strictly requires a Payment key (`pk_*`).
   */
  async cancelInvoice(invoiceId, reason = "Cancelled by merchant") {
    this.#requireKeyType("payment", "cancelInvoice");
    const validId = validateInvoiceId(invoiceId);
    if (
      typeof reason !== "string" ||
      reason.trim() === "" ||
      !isWellFormedUtf8String(reason) ||
      countUnicodeScalars(reason.trim()) > 500 ||
      CONTROL_OR_C1_RE.test(reason)
    ) {
      throw new PaymosConfigurationError(
        "Cancellation reason must be 1 to 500 valid UTF-8 characters without control characters.",
      );
    }
    const segment = encodePathSegment(validId, "invoice_id");
    const result = await this.request("POST", `/v1/invoices/${segment}/cancel`, {
      reason: reason.trim(),
    });
    return this.#assertMatchedInvoiceResponse(result, validId, "cancelInvoice");
  }

  /**
   * `POST /v1/sandbox/invoices/{id}/simulate-payment` — Sandbox Payment key (`pk_test_*`) ONLY.
   * Strictly refuses execution for Live keys or Payout keys before any network call.
   */
  async simulatePayment(invoiceId, stage = "paid") {
    this.#requireKeyType("payment", "simulatePayment");
    if (!this.isSandbox) {
      throw new PaymosConfigurationError(
        "simulatePayment is only available in Sandbox mode (pk_test_* credentials).",
        { secrets: this.#secrets },
      );
    }
    const validId = validateInvoiceId(invoiceId);
    if (typeof stage !== "string" || !isPaymosSimulationStage(stage.trim())) {
      throw new PaymosConfigurationError(
        `Invalid sandbox simulation stage. Expected one of: ${PAYMOS_SANDBOX_SIMULATION_STAGES.join(", ")}.`,
      );
    }
    const segment = encodePathSegment(validId, "invoice_id");
    const result = await this.request(
      "POST",
      `/v1/sandbox/invoices/${segment}/simulate-payment`,
      { stage: stage.trim() },
    );
    return this.#assertMatchedInvoiceResponse(result, validId, "simulatePayment");
  }
}
