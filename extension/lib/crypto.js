/**
 * Web Crypto HMAC-SHA256, SHA-256, constant-time byte comparison, canonical Paymos
 * request signing, RFC 3986 query serialization, linear O(N) secret redaction,
 * and prototype-pollution-safe JSON parsing.
 */

import { PAYMOS_TIMESTAMP_HEADER } from "./constants.js";

const textEncoder = new TextEncoder();
const BASE64_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
const CONTROL_CHARS_RE = /[\u0000-\u001f\u007f]/;
const CONTROL_AND_LINE_SEP_RE = /[\u0000-\u001f\u007f-\u009f\u2028\u2029]+/g;
const NON_PRINTABLE_OR_NON_ASCII_RE = /[^\x21-\x7e]/;
const LEADING_ZERO_DIGITS_RE = /^0\d+/;
const ENCODED_TRAVERSAL_RE = /%(?:2e|2f|5c|00|0a|0d|3f|23)/i;

const REDACTED = "[REDACTED]";
const MAX_DECODE_PASSES = 6;
const SECRET_TOKEN_RE =
  /(?:(?:pk|rk|sk)_(?:live|test)_[A-Za-z0-9_+/=-]{3,}|whsec_[A-Za-z0-9_+/=-]{3,})/gi;
const AUTH_HEADER_TOKEN_RE = /(HMAC-SHA256\s+)([^\s,"'}\\;]+)/gi;
const FORBIDDEN_OBJECT_KEYS = new Set(["__proto__", "constructor", "prototype"]);

export const DEFAULT_MAX_JSON_DEPTH = 64;

export class UnsafeJsonKeyError extends Error {
  constructor(key) {
    super(`Forbidden prototype-polluting key '${key}' is not allowed in JSON payloads.`);
    this.name = "UnsafeJsonKeyError";
    this.forbiddenKey = key;
  }
}

export class JsonNestingDepthError extends Error {
  constructor(maxDepth) {
    super(`JSON nesting depth exceeds maximum allowed depth (${maxDepth}).`);
    this.name = "JsonNestingDepthError";
    this.maxDepth = maxDepth;
  }
}

/**
 * Verifies a JS string contains no unpaired UTF-16 surrogates so UTF-8 encoding is lossless.
 */
export function isWellFormedUtf8String(value) {
  if (typeof value !== "string") return false;
  for (let i = 0; i < value.length; i += 1) {
    const code = value.charCodeAt(i);
    if (code >= 0xd800 && code <= 0xdbff) {
      const next = value.charCodeAt(i + 1);
      if (next >= 0xdc00 && next <= 0xdfff) {
        i += 1;
      } else {
        return false;
      }
    } else if (code >= 0xdc00 && code <= 0xdfff) {
      return false;
    }
  }
  return true;
}

/**
 * Counts Unicode scalar values (code points) safely.
 */
export function countUnicodeScalars(value) {
  let count = 0;
  for (let i = 0; i < value.length; i += 1) {
    const code = value.charCodeAt(i);
    if (code >= 0xd800 && code <= 0xdbff) {
      const next = value.charCodeAt(i + 1);
      if (next >= 0xdc00 && next <= 0xdfff) {
        i += 1;
      }
    }
    count += 1;
  }
  return count;
}

/**
 * Computes exact UTF-8 byte length of a JS string without allocating a copy.
 */
export function utf8ByteLength(value) {
  let bytes = 0;
  for (let i = 0; i < value.length; i += 1) {
    const code = value.charCodeAt(i);
    if (code <= 0x7f) {
      bytes += 1;
    } else if (code <= 0x7ff) {
      bytes += 2;
    } else if (code >= 0xd800 && code <= 0xdbff) {
      const next = value.charCodeAt(i + 1);
      if (next >= 0xdc00 && next <= 0xdfff) {
        bytes += 4;
        i += 1;
      } else {
        bytes += 3;
      }
    } else {
      bytes += 3;
    }
  }
  return bytes;
}

export function getSubtleCrypto() {
  const subtle = globalThis.crypto?.subtle;
  if (!subtle) {
    throw new Error("Web Crypto API (globalThis.crypto.subtle) is required.");
  }
  return subtle;
}

export function isStringOrBytes(input) {
  return typeof input === "string" || input instanceof Uint8Array;
}

export function toBytes(input) {
  if (typeof input === "string") {
    const encoded = textEncoder.encode(input);
    const out = new Uint8Array(encoded.byteLength);
    out.set(encoded);
    return out;
  }
  if (input instanceof Uint8Array) {
    const out = new Uint8Array(input.byteLength);
    out.set(input);
    return out;
  }
  throw new TypeError("Input must be a string or Uint8Array.");
}

export function concatBytes(a, b) {
  const out = new Uint8Array(a.byteLength + b.byteLength);
  out.set(a, 0);
  out.set(b, a.byteLength);
  return out;
}

export function bytesToHex(bytes) {
  let out = "";
  for (let i = 0; i < bytes.length; i += 1) {
    out += bytes[i].toString(16).padStart(2, "0");
  }
  return out;
}

export function hexToBytes(hex) {
  if (
    typeof hex !== "string" ||
    hex.length === 0 ||
    hex.length % 2 !== 0 ||
    !/^[0-9a-fA-F]+$/.test(hex)
  ) {
    return null;
  }
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i += 1) {
    out[i] = Number.parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

export function bytesToBase64(bytes) {
  let out = "";
  let i = 0;
  for (; i + 2 < bytes.length; i += 3) {
    const chunk = (bytes[i] << 16) | (bytes[i + 1] << 8) | bytes[i + 2];
    out +=
      BASE64_ALPHABET[(chunk >>> 18) & 63] +
      BASE64_ALPHABET[(chunk >>> 12) & 63] +
      BASE64_ALPHABET[(chunk >>> 6) & 63] +
      BASE64_ALPHABET[chunk & 63];
  }
  const remaining = bytes.length - i;
  if (remaining === 1) {
    const chunk = bytes[i] << 16;
    out += BASE64_ALPHABET[(chunk >>> 18) & 63] + BASE64_ALPHABET[(chunk >>> 12) & 63] + "==";
  } else if (remaining === 2) {
    const chunk = (bytes[i] << 16) | (bytes[i + 1] << 8);
    out +=
      BASE64_ALPHABET[(chunk >>> 18) & 63] +
      BASE64_ALPHABET[(chunk >>> 12) & 63] +
      BASE64_ALPHABET[(chunk >>> 6) & 63] +
      "=";
  }
  return out;
}

/**
 * Constant-time comparison for byte arrays or strings via full XOR accumulation.
 */
export function timingSafeEqual(a, b) {
  const bytesA = typeof a === "string" ? toBytes(a) : a;
  const bytesB = typeof b === "string" ? toBytes(b) : b;
  if (
    !(bytesA instanceof Uint8Array) ||
    !(bytesB instanceof Uint8Array) ||
    bytesA.length !== bytesB.length
  ) {
    return false;
  }
  let diff = 0;
  for (let i = 0; i < bytesA.length; i += 1) {
    diff |= bytesA[i] ^ bytesB[i];
  }
  return diff === 0;
}

/**
 * RFC 3986 percent-encoding (encodes `!`, `'`, `(`, `)`, `*` in addition to `encodeURIComponent`).
 */
export function rfc3986Encode(value) {
  if (typeof value !== "string" || !isWellFormedUtf8String(value)) {
    throw new TypeError("Input contains invalid UTF-8 (unpaired surrogate code units).");
  }
  return encodeURIComponent(value).replace(
    /[!'()*]/g,
    (ch) => `%${ch.charCodeAt(0).toString(16).toUpperCase()}`,
  );
}

/**
 * Validates and encodes a single URL path segment, rejecting path traversal and control characters.
 */
export function encodePathSegment(value, label = "identifier") {
  if (
    typeof value !== "string" ||
    value.length === 0 ||
    value === "." ||
    value === ".." ||
    CONTROL_CHARS_RE.test(value) ||
    /[/?#\\]/.test(value) ||
    ENCODED_TRAVERSAL_RE.test(value)
  ) {
    throw new TypeError(
      `${label} must be a non-empty path segment without '/', '\\', '?', '#', traversal, or control characters.`,
    );
  }
  return rfc3986Encode(value);
}

function normalizeQueryScalar(key, value) {
  if (typeof value === "number") {
    if (!Number.isFinite(value)) {
      throw new TypeError(`Paymos query filter value for '${key}' must be a finite number.`);
    }
    return String(value);
  }
  if (typeof value !== "string") {
    throw new TypeError(`Paymos query filter value for '${key}' must be a string or finite number.`);
  }
  if (value === "") {
    throw new TypeError(`Invalid empty Paymos query filter value for: ${key}`);
  }
  return value;
}

/**
 * Builds a canonical Paymos query string: RFC 3986 encoding, sorted keys,
 * sorted repeated values, and a leading `?` when non-empty.
 */
export function buildCanonicalQuery(params) {
  const parts = [];

  if (params instanceof URLSearchParams) {
    const grouped = new Map();
    for (const [key, value] of params.entries()) {
      if (key === "") {
        throw new TypeError("Paymos query parameter key cannot be empty.");
      }
      const list = grouped.get(key);
      if (list) {
        list.push(value);
      } else {
        grouped.set(key, [value]);
      }
    }
    for (const key of [...grouped.keys()].sort()) {
      const values = [...grouped.get(key)].sort();
      for (const value of values) {
        if (value === "") {
          throw new TypeError(`Invalid empty Paymos query filter value for: ${key}`);
        }
        parts.push(`${rfc3986Encode(key)}=${rfc3986Encode(value)}`);
      }
    }
    return parts.length === 0 ? "" : `?${parts.join("&")}`;
  }

  if (!params || typeof params !== "object") {
    return "";
  }

  for (const key of Object.keys(params).sort()) {
    const raw = params[key];
    if (raw === undefined || raw === null) continue;
    if (key === "") {
      throw new TypeError("Paymos query parameter key cannot be empty.");
    }
    const values = Array.isArray(raw)
      ? raw.map((item) => normalizeQueryScalar(key, item)).sort()
      : [normalizeQueryScalar(key, raw)];
    if (values.length === 0) {
      throw new TypeError(`Paymos query filter cannot be empty: ${key}`);
    }
    for (const value of values) {
      parts.push(`${rfc3986Encode(key)}=${rfc3986Encode(value)}`);
    }
  }

  return parts.length === 0 ? "" : `?${parts.join("&")}`;
}

export function normalizeRawQueryString(query) {
  if (query === undefined || query === "" || query === "?") return "";
  if (typeof query !== "string") {
    throw new TypeError("Request query must be a string.");
  }
  if (NON_PRINTABLE_OR_NON_ASCII_RE.test(query) || query.includes("#") || query.startsWith("??")) {
    throw new TypeError(
      "Request query must contain only printable ASCII characters without whitespace, '#', or leading '??'.",
    );
  }
  const body = query.startsWith("?") ? query.slice(1) : query;
  if (body.length === 0 || body.includes("?")) {
    throw new TypeError("Request query must not contain extra '?' characters.");
  }
  return `?${body}`;
}

export async function importHmacKey(secret, usages) {
  const keyBytes = toBytes(secret);
  if (keyBytes.byteLength === 0) {
    throw new TypeError("HMAC secret must be non-empty.");
  }
  return getSubtleCrypto().importKey(
    "raw",
    keyBytes,
    { name: "HMAC", hash: "SHA-256" },
    false,
    usages,
  );
}

export async function hmacSha256Bytes(secret, data) {
  const key = await importHmacKey(secret, ["sign"]);
  const signatureBuffer = await getSubtleCrypto().sign("HMAC", key, toBytes(data));
  return new Uint8Array(signatureBuffer);
}

export async function verifyHmacSha256WithKey(key, signatureBytes, data) {
  return getSubtleCrypto().verify("HMAC", key, signatureBytes, data);
}

export async function sha256Hex(input) {
  const digest = await getSubtleCrypto().digest("SHA-256", toBytes(input));
  return bytesToHex(new Uint8Array(digest));
}

/**
 * Computes the Paymos canonical request body hash:
 * lowercase hex SHA-256 of the exact body bytes, or `""` when the body is empty
 * (never `sha256("") = e3b0c442...`).
 */
export async function computeBodyHash(body) {
  if (body === undefined || body === null) return "";
  if (typeof body === "string") {
    if (!isWellFormedUtf8String(body)) {
      throw new TypeError("Request body contains invalid UTF-8 (unpaired surrogate code units).");
    }
    return body.length === 0 ? "" : sha256Hex(body);
  }
  if (body instanceof Uint8Array) {
    return body.byteLength === 0 ? "" : sha256Hex(body);
  }
  throw new TypeError("Request body must be a string, Uint8Array, or undefined.");
}

function normalizeTimestamp(timestamp) {
  if (typeof timestamp === "number") {
    if (!Number.isSafeInteger(timestamp) || timestamp < 0) {
      throw new TypeError("Request timestamp must be a non-negative integer Unix timestamp.");
    }
    return String(timestamp);
  }
  if (
    typeof timestamp !== "string" ||
    !/^\d+$/.test(timestamp) ||
    LEADING_ZERO_DIGITS_RE.test(timestamp)
  ) {
    throw new TypeError(
      "Request timestamp must be a canonical non-negative integer Unix timestamp string without leading zeros.",
    );
  }
  const parsed = Number(timestamp);
  if (!Number.isSafeInteger(parsed)) {
    throw new TypeError("Request timestamp must be a safe integer Unix timestamp.");
  }
  return timestamp;
}

function normalizeQueryForSigning(query) {
  if (query === undefined || query === "" || query === "?") return "";
  if (typeof query === "string") {
    return normalizeRawQueryString(query);
  }
  return buildCanonicalQuery(query);
}

/**
 * Signs a Paymos Merchant API v1 request using canonical HMAC-SHA256:
 * Canonical string: `{timestamp}\n{UPPER_METHOD}\n{path}\n{query}\n{body_hash}`
 * Authorization header: `HMAC-SHA256 {api_key}:{base64(hmac_sha256(api_secret, canonical))}`
 */
export async function signPaymosRequest(input) {
  if (
    !input ||
    typeof input.apiKey !== "string" ||
    input.apiKey.length === 0 ||
    NON_PRINTABLE_OR_NON_ASCII_RE.test(input.apiKey) ||
    input.apiKey.includes(":")
  ) {
    throw new TypeError(
      "apiKey must be a non-empty printable ASCII string without whitespace, control characters, or ':'.",
    );
  }
  if (
    typeof input.apiSecret !== "string" ||
    input.apiSecret.trim() === "" ||
    CONTROL_CHARS_RE.test(input.apiSecret)
  ) {
    throw new TypeError("apiSecret must be a non-empty string without control characters.");
  }
  if (
    typeof input.method !== "string" ||
    input.method.length === 0 ||
    CONTROL_CHARS_RE.test(input.method) ||
    !/^[A-Za-z]+$/.test(input.method)
  ) {
    throw new TypeError(
      "HTTP method must be a non-empty ASCII token without whitespace or control characters.",
    );
  }
  if (
    typeof input.path !== "string" ||
    !input.path.startsWith("/") ||
    NON_PRINTABLE_OR_NON_ASCII_RE.test(input.path) ||
    /[?#\\]/.test(input.path) ||
    /(?:^|\/)\.\.?(?:\/|$)/.test(input.path) ||
    ENCODED_TRAVERSAL_RE.test(input.path)
  ) {
    throw new TypeError(
      "Request path must start with '/' and contain only printable ASCII characters without traversal segments, backslashes, '?', '#', whitespace, or control characters.",
    );
  }

  const timestamp = normalizeTimestamp(input.timestamp);
  const upperMethod = input.method.toUpperCase();
  const query = normalizeQueryForSigning(input.query);
  const bodyHash = await computeBodyHash(input.body);
  const stringToSign = `${timestamp}\n${upperMethod}\n${input.path}\n${query}\n${bodyHash}`;
  const digest = await hmacSha256Bytes(input.apiSecret, toBytes(stringToSign));
  const signature = bytesToBase64(digest);
  const authorization = `HMAC-SHA256 ${input.apiKey}:${signature}`;

  return {
    timestamp,
    bodyHash,
    stringToSign,
    signature,
    authorization,
    headers: {
      Authorization: authorization,
      [PAYMOS_TIMESTAMP_HEADER]: timestamp,
    },
  };
}

// ── Linear O(N) secret redaction & control-character scrubbing ──

function isHexDigit(code) {
  return (
    (code >= 0x30 && code <= 0x39) ||
    (code >= 0x41 && code <= 0x46) ||
    (code >= 0x61 && code <= 0x66)
  );
}

function isAsciiWordChar(code) {
  return (
    (code >= 0x30 && code <= 0x39) ||
    (code >= 0x41 && code <= 0x5a) ||
    (code >= 0x61 && code <= 0x7a) ||
    code === 0x5f
  );
}

function isPrintableAsciiCodePoint(cp) {
  return cp >= 0x20 && cp <= 0x7e;
}

function isControlCodePoint(cp) {
  return (cp >= 0x00 && cp <= 0x1f) || (cp >= 0x7f && cp <= 0x9f);
}

function parseHexSlice(str, start, len) {
  if (start < 0 || start + len > str.length) return -1;
  for (let i = 0; i < len; i += 1) {
    if (!isHexDigit(str.charCodeAt(start + i))) return -1;
  }
  return Number.parseInt(str.slice(start, start + len), 16);
}

function isSecretStartBoundary(str, idx) {
  if (idx <= 0) return true;
  const prevCode = str.charCodeAt(idx - 1);
  if (!isAsciiWordChar(prevCode)) return true;

  if (
    idx >= 2 &&
    str.charCodeAt(idx - 2) === 0x5c &&
    (prevCode === 0x6e ||
      prevCode === 0x72 ||
      prevCode === 0x74 ||
      prevCode === 0x62 ||
      prevCode === 0x66)
  ) {
    return true;
  }
  if (idx >= 3 && str.charCodeAt(idx - 3) === 0x25) {
    const cp = parseHexSlice(str, idx - 2, 2);
    if (cp >= 0 && isControlCodePoint(cp)) return true;
  }
  if (idx >= 4 && str.charCodeAt(idx - 4) === 0x5c && str.charCodeAt(idx - 3) === 0x78) {
    const cp = parseHexSlice(str, idx - 2, 2);
    if (cp >= 0 && isControlCodePoint(cp)) return true;
  }
  if (idx >= 6 && str.charCodeAt(idx - 6) === 0x5c && str.charCodeAt(idx - 5) === 0x75) {
    const cp = parseHexSlice(str, idx - 4, 4);
    if (cp >= 0 && isControlCodePoint(cp)) return true;
  }
  return false;
}

function isSecretEndBoundary(str, endIdx) {
  if (endIdx >= str.length) return true;
  const ch = str.charCodeAt(endIdx);
  return !(
    isAsciiWordChar(ch) ||
    ch === 0x2b ||
    ch === 0x2f ||
    ch === 0x3d ||
    ch === 0x2d
  );
}

function decodeOnePass(state) {
  const { text, starts, ends } = state;
  const len = text.length;
  const outChars = [];
  const outStarts = [];
  const outEnds = [];
  let changed = false;
  let i = 0;

  while (i < len) {
    const ch = text.charCodeAt(i);

    if (ch === 0x5c) {
      let j = i;
      while (j < len && text.charCodeAt(j) === 0x5c) {
        j += 1;
      }

      if (j < len) {
        const nextCh = text.charCodeAt(j);

        if (nextCh === 0x2f) {
          outChars.push("/");
          outStarts.push(starts[i]);
          outEnds.push(ends[j]);
          changed = true;
          i = j + 1;
          continue;
        }
        if (nextCh === 0x78 && j + 2 < len) {
          const cp = parseHexSlice(text, j + 1, 2);
          if (cp >= 0 && isPrintableAsciiCodePoint(cp)) {
            outChars.push(String.fromCharCode(cp));
            outStarts.push(starts[i]);
            outEnds.push(ends[j + 2]);
            changed = true;
            i = j + 3;
            continue;
          }
        }
        if (nextCh === 0x75 && j + 2 < len && text.charCodeAt(j + 1) === 0x7b) {
          let closeIdx = -1;
          const maxClose = Math.min(len - 1, j + 8);
          for (let k = j + 2; k <= maxClose; k += 1) {
            if (text.charCodeAt(k) === 0x7d) {
              closeIdx = k;
              break;
            }
          }
          const hexLen = closeIdx - (j + 2);
          if (closeIdx !== -1 && hexLen >= 1 && hexLen <= 6) {
            const cp = parseHexSlice(text, j + 2, hexLen);
            if (cp >= 0 && isPrintableAsciiCodePoint(cp)) {
              outChars.push(String.fromCharCode(cp));
              outStarts.push(starts[i]);
              outEnds.push(ends[closeIdx]);
              changed = true;
              i = closeIdx + 1;
              continue;
            }
          }
        }
        if (nextCh === 0x75 && j + 4 < len) {
          const cp = parseHexSlice(text, j + 1, 4);
          if (cp >= 0 && isPrintableAsciiCodePoint(cp)) {
            outChars.push(String.fromCharCode(cp));
            outStarts.push(starts[i]);
            outEnds.push(ends[j + 4]);
            changed = true;
            i = j + 5;
            continue;
          }
        }
      }

      for (let k = i; k < j; k += 1) {
        outChars.push("\\");
        outStarts.push(starts[k]);
        outEnds.push(ends[k]);
      }
      i = j;
      continue;
    }

    if (ch === 0x25 && i + 2 < len) {
      const cp = parseHexSlice(text, i + 1, 2);
      if (cp >= 0 && isPrintableAsciiCodePoint(cp)) {
        outChars.push(String.fromCharCode(cp));
        outStarts.push(starts[i]);
        outEnds.push(ends[i + 2]);
        changed = true;
        i += 3;
        continue;
      }
    }

    outChars.push(text[i]);
    outStarts.push(starts[i]);
    outEnds.push(ends[i]);
    i += 1;
  }

  return {
    state: {
      text: outChars.join(""),
      starts: outStarts,
      ends: outEnds,
    },
    changed,
  };
}

function buildDecodedStates(input) {
  const len = input.length;
  const starts = new Array(len);
  const ends = new Array(len);
  for (let i = 0; i < len; i += 1) {
    starts[i] = i;
    ends[i] = i + 1;
  }
  const initial = { text: input, starts, ends };
  const states = [initial];

  if (!input.includes("\\") && !input.includes("%")) {
    return states;
  }
  let current = initial;
  for (let pass = 0; pass < MAX_DECODE_PASSES; pass += 1) {
    const result = decodeOnePass(current);
    if (!result.changed) break;
    current = result.state;
    states.push(current);
  }
  return states;
}

function sortUniqueSecrets(secrets) {
  const unique = new Set();
  for (const secret of secrets) {
    if (typeof secret === "string" && secret.length > 0) {
      unique.add(secret);
    }
  }
  return [...unique].sort((a, b) => b.length - a.length);
}

/**
 * ASCII-only lowercasing preserving exact UTF-16 length and indices.
 */
export function toAsciiLowerCase(input) {
  let out = "";
  let last = 0;
  for (let i = 0; i < input.length; i += 1) {
    const code = input.charCodeAt(i);
    if (code >= 0x41 && code <= 0x5a) {
      if (i > last) out += input.slice(last, i);
      out += String.fromCharCode(code + 0x20);
      last = i + 1;
    }
  }
  if (last === 0) return input;
  if (last < input.length) out += input.slice(last);
  return out;
}

function safeEncodeURIComponent(value) {
  if (!isWellFormedUtf8String(value)) return null;
  try {
    return encodeURIComponent(value);
  } catch {
    return null;
  }
}

function safeRfc3986EncodeSecret(value) {
  const encoded = safeEncodeURIComponent(value);
  if (encoded === null) return null;
  return encoded.replace(
    /[!'()*]/g,
    (ch) => `%${ch.charCodeAt(0).toString(16).toUpperCase()}`,
  );
}

function collectSubstringSpans(haystack, needle, caseInsensitive, starts, ends, spans) {
  if (needle.length === 0 || needle.length > haystack.length) return;
  const searchHaystack = caseInsensitive ? toAsciiLowerCase(haystack) : haystack;
  const searchNeedle = caseInsensitive ? toAsciiLowerCase(needle) : needle;
  let pos = 0;
  while (pos <= searchHaystack.length - searchNeedle.length) {
    const idx = searchHaystack.indexOf(searchNeedle, pos);
    if (idx === -1) break;
    const endIdx = idx + searchNeedle.length - 1;
    if (idx >= 0 && endIdx >= idx && endIdx < starts.length && endIdx < ends.length) {
      const start = starts[idx];
      const end = ends[endIdx];
      if (Number.isFinite(start) && Number.isFinite(end) && end > start) {
        spans.push({ start, end });
      }
    }
    pos = idx + searchNeedle.length;
  }
}

function collectMatchSpansOnState(state, sortedSecrets, spans) {
  const { text, starts, ends } = state;

  for (const secret of sortedSecrets) {
    collectSubstringSpans(text, secret, false, starts, ends, spans);
    const jsonEscaped = JSON.stringify(secret).slice(1, -1);
    if (jsonEscaped !== secret) {
      collectSubstringSpans(text, jsonEscaped, false, starts, ends, spans);
      if (jsonEscaped.includes("/")) {
        collectSubstringSpans(text, jsonEscaped.split("/").join("\\/"), false, starts, ends, spans);
      }
    }
    if (secret.includes("/")) {
      collectSubstringSpans(text, secret.split("/").join("\\/"), false, starts, ends, spans);
    }
    const urlEncoded = safeEncodeURIComponent(secret);
    if (urlEncoded !== null && urlEncoded !== secret) {
      collectSubstringSpans(text, urlEncoded, true, starts, ends, spans);
    }
    const rfc3986 = safeRfc3986EncodeSecret(secret);
    if (rfc3986 !== null && rfc3986 !== urlEncoded && rfc3986 !== secret) {
      collectSubstringSpans(text, rfc3986, true, starts, ends, spans);
    }
  }

  AUTH_HEADER_TOKEN_RE.lastIndex = 0;
  for (
    let match = AUTH_HEADER_TOKEN_RE.exec(text);
    match !== null;
    match = AUTH_HEADER_TOKEN_RE.exec(text)
  ) {
    const prefixLen = match[1].length;
    const tokenLen = match[2].length;
    if (tokenLen > 0) {
      const tokenStart = match.index + prefixLen;
      const tokenEnd = tokenStart + tokenLen - 1;
      spans.push({ start: starts[tokenStart], end: ends[tokenEnd] });
    }
  }

  SECRET_TOKEN_RE.lastIndex = 0;
  for (
    let match = SECRET_TOKEN_RE.exec(text);
    match !== null;
    match = SECRET_TOKEN_RE.exec(text)
  ) {
    const matchStart = match.index;
    const matchEndExclusive = matchStart + match[0].length;
    if (isSecretStartBoundary(text, matchStart) && isSecretEndBoundary(text, matchEndExclusive)) {
      spans.push({ start: starts[matchStart], end: ends[matchEndExclusive - 1] });
    }
  }
}

function mergeSpans(spans) {
  const valid = spans.filter(
    (s) => Number.isFinite(s.start) && Number.isFinite(s.end) && s.start >= 0 && s.end > s.start,
  );
  if (valid.length <= 1) return valid;
  valid.sort((a, b) => (a.start !== b.start ? a.start - b.start : b.end - a.end));
  const merged = [{ start: valid[0].start, end: valid[0].end }];
  for (let i = 1; i < valid.length; i += 1) {
    const current = valid[i];
    const last = merged[merged.length - 1];
    if (current.start <= last.end) {
      if (current.end > last.end) last.end = current.end;
    } else {
      merged.push({ start: current.start, end: current.end });
    }
  }
  return merged;
}

/**
 * Scrubs C0, DEL, C1, and Unicode line/paragraph separators from user/error strings.
 */
export function scrubControlChars(input) {
  if (typeof input !== "string" || input.length === 0) return input;
  return input.replace(CONTROL_AND_LINE_SEP_RE, " ").trim();
}

/**
 * Redacts explicit secret values and recognizable Paymos credential patterns (`pk_*`, `rk_*`,
 * `sk_*`, `whsec_*`, `HMAC-SHA256 ...`) across raw, JSON-escaped, `\uXXXX`, `\xXX`, and
 * URL-encoded forms in linear O(N) time.
 */
export function redactSecrets(input, secrets = []) {
  if (typeof input !== "string" || input.length === 0) return input;
  const sortedSecrets = sortUniqueSecrets(secrets);
  const states = buildDecodedStates(input);
  const spans = [];

  for (const state of states) {
    collectMatchSpansOnState(state, sortedSecrets, spans);
  }
  if (spans.length === 0) return input;

  const merged = mergeSpans(spans);
  if (merged.length === 0) return input;

  let out = "";
  let cursor = 0;
  for (const span of merged) {
    if (span.start > cursor) out += input.slice(cursor, span.start);
    out += REDACTED;
    cursor = span.end;
  }
  if (cursor < input.length) out += input.slice(cursor);
  return out;
}

// ── Depth-bounded, prototype-pollution-safe JSON parsing ──

export function assertSafeJsonNestingDepth(jsonText, maxDepth = DEFAULT_MAX_JSON_DEPTH) {
  let depth = 0;
  let inString = false;
  let escaped = false;

  for (let i = 0; i < jsonText.length; i += 1) {
    const code = jsonText.charCodeAt(i);
    if (inString) {
      if (escaped) {
        escaped = false;
      } else if (code === 0x5c) {
        escaped = true;
      } else if (code === 0x22) {
        inString = false;
      }
      continue;
    }
    if (code === 0x22) {
      inString = true;
      continue;
    }
    if (code === 0x7b || code === 0x5b) {
      depth += 1;
      if (depth > maxDepth) {
        throw new JsonNestingDepthError(maxDepth);
      }
    } else if (code === 0x7d || code === 0x5d) {
      if (depth > 0) depth -= 1;
    }
  }
}

export function safeJsonParse(jsonText, maxDepth = DEFAULT_MAX_JSON_DEPTH) {
  assertSafeJsonNestingDepth(jsonText, maxDepth);
  return JSON.parse(jsonText, (key, value) => {
    if (key !== "" && FORBIDDEN_OBJECT_KEYS.has(key)) {
      throw new UnsafeJsonKeyError(key);
    }
    return value;
  });
}

export function hasUnsafeOwnKeys(value, maxDepth = DEFAULT_MAX_JSON_DEPTH) {
  const seen = new WeakSet();

  function walk(node, depth) {
    if (node === null || typeof node !== "object") return false;
    if (depth > maxDepth) return true;
    if (seen.has(node)) return false;
    seen.add(node);

    const keys = Object.getOwnPropertyNames(node);
    for (let i = 0; i < keys.length; i += 1) {
      const key = keys[i];
      if (FORBIDDEN_OBJECT_KEYS.has(key)) return true;
      if (Array.isArray(node) && key === "length") continue;
      if (walk(node[key], depth + 1)) return true;
    }
    return false;
  }

  return walk(value, 0);
}
