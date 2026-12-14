/**
 * Secure MV3 credential & preference storage for `edge-paymos` (Microsoft Edge).
 *
 * Security model (Single Source of Truth, zero write-back side-effects):
 * - `loadSettings()` is a strictly pure read with zero storage writes.
 * - When `persistSecrets === false` (default):
 *   - If `chrome.storage.session` is available, secrets live ONLY in `chrome.storage.session`
 *     (cleared automatically when Microsoft Edge closes) and are scrubbed from `chrome.storage.local`.
 *   - If `chrome.storage.session` is unavailable, secrets live ONLY in the module-scoped
 *     `inMemorySecretsFallback` for the current view lifetime (never written to disk).
 * - When `persistSecrets === true` (explicit user opt-in):
 *   - Secrets live authoritatively ONLY in `chrome.storage.local`; `inMemorySecretsFallback` is
 *     always cleared (`null`) and `chrome.storage.session` secrets are removed so stale copies
 *     can never shadow or resurrect rotated/cleared credentials.
 * - `clearCredentials()` wipes credentials from `local`, `session`, and `inMemorySecretsFallback`.
 */

import {
  PaymosConfigurationError,
  validateApiKey,
  validateApiSecret,
  validateProjectId,
  validateWebhookSecret,
} from "./api.js";
import {
  PAYMOS_API_ORIGIN,
  isPaymosSupportedCurrency,
} from "./constants.js";

export const PREFS_STORAGE_KEY = "paymos_prefs_v1";
export const SECRETS_STORAGE_KEY = "paymos_secrets_v1";

export const DEFAULT_PREFS = Object.freeze({
  environment: "sandbox", // "sandbox" | "live"
  apiOrigin: PAYMOS_API_ORIGIN,
  projectId: "",
  defaultCurrency: "USD",
  persistSecrets: false,
});

export const EMPTY_SECRETS = Object.freeze({
  apiKey: "",
  apiSecret: "",
  payoutApiKey: "",
  payoutApiSecret: "",
  webhookSecret: "",
});

export const DEFAULT_SETTINGS = Object.freeze({
  ...DEFAULT_PREFS,
  ...EMPTY_SECRETS,
});

const NO_DEFAULT = Symbol("NO_DEFAULT");

/**
 * Module-scoped in-memory fallback store used ONLY when `!storage.session && !persistSecrets`.
 * Scoped to the current view lifetime; never populated when `persistSecrets === true`.
 */
let inMemorySecretsFallback = null;

/** Resets the module-scoped in-memory fallback (primarily for isolated unit tests). */
export function resetInMemorySecretsFallback() {
  inMemorySecretsFallback = null;
}

function asTrimmedString(value) {
  return typeof value === "string" ? value.trim() : "";
}

function hasAnySecret(secrets) {
  return Object.values(secrets).some((v) => typeof v === "string" && v !== "");
}

/**
 * Returns the active WebExtension API namespace (`chrome` in Microsoft Edge/Chromium, `browser` fallback).
 */
export function getExtensionApi() {
  if (typeof globalThis.chrome !== "undefined" && globalThis.chrome !== null) {
    return globalThis.chrome;
  }
  if (typeof globalThis.browser !== "undefined" && globalThis.browser !== null) {
    return globalThis.browser;
  }
  return null;
}

/**
 * Resolves `{ local, session }` storage areas from a WebExtension API or custom mock object.
 */
export function resolveStorageAreas(extApiOrAreas) {
  if (!extApiOrAreas || typeof extApiOrAreas !== "object") {
    return { local: null, session: null };
  }
  if ("storage" in extApiOrAreas && extApiOrAreas.storage) {
    return {
      local: extApiOrAreas.storage.local ?? null,
      session: extApiOrAreas.storage.session ?? null,
    };
  }
  return {
    local: extApiOrAreas.local ?? null,
    session: extApiOrAreas.session ?? null,
  };
}

/**
 * Invokes a `StorageArea` method (`get` / `set` / `remove`) ONCE, supporting both
 * Promise-returning MV3 implementations and callback-only `StorageArea` implementations.
 */
function invokeStorageAreaMethod(area, methodName, arg, defaultOnMissing = NO_DEFAULT) {
  if (!area || typeof area[methodName] !== "function") {
    if (defaultOnMissing !== NO_DEFAULT) {
      return Promise.resolve(defaultOnMissing);
    }
    return Promise.reject(new PaymosConfigurationError("Extension storage area is unavailable."));
  }

  return new Promise((resolve, reject) => {
    let settled = false;
    const finishResolve = (value) => {
      if (settled) return;
      settled = true;
      resolve(value);
    };
    const finishReject = (err) => {
      if (settled) return;
      settled = true;
      reject(err);
    };

    const callback = (result) => {
      const runtimeErr = globalThis.chrome?.runtime?.lastError;
      if (runtimeErr) {
        finishReject(new Error(runtimeErr.message || String(runtimeErr)));
      } else {
        finishResolve(result);
      }
    };

    const settleAsync = async (maybePromise) => {
      try {
        const value = await maybePromise;
        finishResolve(value);
      } catch (err) {
        finishReject(err);
      }
    };

    try {
      const maybePromise = area[methodName](arg, callback);
      if (maybePromise && typeof maybePromise.then === "function") {
        void settleAsync(maybePromise);
      }
    } catch {
      // Fallback for strict 1-arg Promise-only browser polyfills that throw on an extra callback argument
      try {
        const retryPromise = area[methodName](arg);
        if (retryPromise && typeof retryPromise.then === "function") {
          void settleAsync(retryPromise);
          return;
        }
        finishResolve(retryPromise);
      } catch (retryErr) {
        finishReject(retryErr);
      }
    }
  });
}

async function storageGet(area, key) {
  try {
    const items = await invokeStorageAreaMethod(area, "get", key, {});
    return items && typeof items === "object" ? items : {};
  } catch {
    return {};
  }
}

async function storageSet(area, obj) {
  return invokeStorageAreaMethod(area, "set", obj);
}

async function storageRemove(area, key) {
  return invokeStorageAreaMethod(area, "remove", key, undefined);
}

export function normalizePrefsRecord(raw) {
  const obj = raw && typeof raw === "object" && !Array.isArray(raw) ? raw : {};
  const environment = obj.environment === "live" ? "live" : "sandbox";
  const candidateCurrency = asTrimmedString(obj.defaultCurrency).toUpperCase();
  const defaultCurrency = isPaymosSupportedCurrency(candidateCurrency)
    ? candidateCurrency
    : DEFAULT_PREFS.defaultCurrency;

  return {
    environment,
    apiOrigin: PAYMOS_API_ORIGIN,
    projectId: asTrimmedString(obj.projectId),
    defaultCurrency,
    persistSecrets: Boolean(obj.persistSecrets),
  };
}

export function normalizeSecretsRecord(raw) {
  const obj = raw && typeof raw === "object" && !Array.isArray(raw) ? raw : {};
  return {
    apiKey: asTrimmedString(obj.apiKey),
    apiSecret: asTrimmedString(obj.apiSecret),
    payoutApiKey: asTrimmedString(obj.payoutApiKey),
    payoutApiSecret: asTrimmedString(obj.payoutApiSecret),
    webhookSecret: asTrimmedString(obj.webhookSecret),
  };
}

/**
 * Purely reads combined preferences and credentials with ZERO storage write side-effects:
 * - `persistSecrets === true` -> reads authoritatively from `storage.local` (clears in-memory fallback).
 * - `persistSecrets === false && storage.session` -> reads strictly from `storage.session`.
 * - `persistSecrets === false && !storage.session` -> reads from `inMemorySecretsFallback`.
 */
export async function loadSettings(extApiOrAreas) {
  const { local, session } = resolveStorageAreas(extApiOrAreas);

  const localPrefsWrapped = await storageGet(local, PREFS_STORAGE_KEY);
  const prefs = normalizePrefsRecord(localPrefsWrapped?.[PREFS_STORAGE_KEY]);

  if (prefs.persistSecrets) {
    inMemorySecretsFallback = null;
    let secrets = { ...EMPTY_SECRETS };
    if (local) {
      const localSecretsWrapped = await storageGet(local, SECRETS_STORAGE_KEY);
      if (
        localSecretsWrapped &&
        Object.prototype.hasOwnProperty.call(localSecretsWrapped, SECRETS_STORAGE_KEY)
      ) {
        secrets = normalizeSecretsRecord(localSecretsWrapped[SECRETS_STORAGE_KEY]);
      }
    }
    return {
      ...prefs,
      ...secrets,
      storageBackend: "local",
    };
  }

  if (session) {
    let secrets = { ...EMPTY_SECRETS };
    const sessionWrapped = await storageGet(session, SECRETS_STORAGE_KEY);
    if (
      sessionWrapped &&
      Object.prototype.hasOwnProperty.call(sessionWrapped, SECRETS_STORAGE_KEY)
    ) {
      secrets = normalizeSecretsRecord(sessionWrapped[SECRETS_STORAGE_KEY]);
    }
    return {
      ...prefs,
      ...secrets,
      storageBackend: "session",
    };
  }

  const secrets =
    inMemorySecretsFallback !== null
      ? normalizeSecretsRecord(inMemorySecretsFallback)
      : { ...EMPTY_SECRETS };
  return {
    ...prefs,
    ...secrets,
    storageBackend: "memory",
  };
}

/**
 * Validates and saves preferences and credentials.
 * - When `persistSecrets === true`: writes `SECRETS_STORAGE_KEY` to `local`, updates `PREFS_STORAGE_KEY`
 *   in `local`, clears `inMemorySecretsFallback = null`, and removes any stale `session` secrets.
 * - When `persistSecrets === false`: removes `SECRETS_STORAGE_KEY` from `local` FIRST, then writes/clears
 *   `session` (or `inMemorySecretsFallback` if `!session`), then updates `PREFS_STORAGE_KEY` in `local`.
 */
export async function saveSettings(extApiOrAreas, input) {
  const { local, session } = resolveStorageAreas(extApiOrAreas);
  if (!local && !session) {
    throw new PaymosConfigurationError("Extension storage is unavailable.");
  }

  const environment = input?.environment === "live" ? "live" : "sandbox";
  const expectedKeyEnv = environment === "live" ? "live" : "test";

  const rawApiKey = asTrimmedString(input?.apiKey);
  const rawApiSecret = asTrimmedString(input?.apiSecret);
  let apiKey = "";
  let apiSecret = "";
  if (rawApiKey !== "" || rawApiSecret !== "") {
    if (rawApiKey === "" || rawApiSecret === "") {
      throw new PaymosConfigurationError(
        `Provide both Payment API Key (pk_${expectedKeyEnv}_*) and Signing Secret (sk_${expectedKeyEnv}_*), or leave both blank.`,
        { secrets: [rawApiKey, rawApiSecret] },
      );
    }
    const validatedKey = validateApiKey(rawApiKey, { allowPayout: false });
    if (validatedKey.env !== expectedKeyEnv) {
      throw new PaymosConfigurationError(
        `Selected environment is ${environment}, but Payment API key is for '${validatedKey.env}'. Switch environment or enter a pk_${expectedKeyEnv}_* key.`,
        { secrets: [rawApiKey, rawApiSecret] },
      );
    }
    apiKey = validatedKey.apiKey;
    apiSecret = validateApiSecret(rawApiSecret, validatedKey.env);
  }

  const rawPayoutKey = asTrimmedString(input?.payoutApiKey);
  const rawPayoutSecret = asTrimmedString(input?.payoutApiSecret);
  let payoutApiKey = "";
  let payoutApiSecret = "";
  if (rawPayoutKey !== "" || rawPayoutSecret !== "") {
    if (rawPayoutKey === "" || rawPayoutSecret === "") {
      throw new PaymosConfigurationError(
        `Provide both Payout API Key (rk_${expectedKeyEnv}_*) and Signing Secret (sk_${expectedKeyEnv}_*) for balance reads, or leave both blank.`,
        { secrets: [rawPayoutKey, rawPayoutSecret] },
      );
    }
    const validatedPayout = validateApiKey(rawPayoutKey, { allowPayout: true });
    if (validatedPayout.keyType !== "payout") {
      throw new PaymosConfigurationError(
        "Payout API Key field requires an rk_live_* or rk_test_* key (used exclusively for GET /v1/balances).",
        { secrets: [rawPayoutKey, rawPayoutSecret] },
      );
    }
    if (validatedPayout.env !== expectedKeyEnv) {
      throw new PaymosConfigurationError(
        `Selected environment is ${environment}, but Payout API key is for '${validatedPayout.env}'.`,
        { secrets: [rawPayoutKey, rawPayoutSecret] },
      );
    }
    payoutApiKey = validatedPayout.apiKey;
    payoutApiSecret = validateApiSecret(rawPayoutSecret, validatedPayout.env);
  }

  const rawProjectId = asTrimmedString(input?.projectId);
  const projectId = rawProjectId !== "" ? validateProjectId(rawProjectId) : "";

  const rawWebhookSecret = asTrimmedString(input?.webhookSecret);
  const webhookSecret = rawWebhookSecret !== "" ? validateWebhookSecret(rawWebhookSecret) : "";

  const candidateCurrency =
    asTrimmedString(input?.defaultCurrency).toUpperCase() || DEFAULT_PREFS.defaultCurrency;
  if (!isPaymosSupportedCurrency(candidateCurrency)) {
    throw new PaymosConfigurationError(`Unsupported default currency '${candidateCurrency}'.`);
  }

  const persistSecrets = Boolean(input?.persistSecrets);

  const prefs = {
    environment,
    apiOrigin: PAYMOS_API_ORIGIN,
    projectId,
    defaultCurrency: candidateCurrency,
    persistSecrets,
  };

  const secrets = {
    apiKey,
    apiSecret,
    payoutApiKey,
    payoutApiSecret,
    webhookSecret,
  };

  let storageBackend = "session";
  if (persistSecrets) {
    if (!local) {
      throw new PaymosConfigurationError(
        "Persistent local storage is unavailable in this browser context.",
      );
    }
    // Never cache local-persisted secrets in inMemorySecretsFallback
    inMemorySecretsFallback = null;
    if (hasAnySecret(secrets)) {
      await storageSet(local, { [SECRETS_STORAGE_KEY]: secrets });
    } else {
      await storageRemove(local, SECRETS_STORAGE_KEY);
    }
    await storageSet(local, { [PREFS_STORAGE_KEY]: prefs });
    if (session) {
      await storageRemove(session, SECRETS_STORAGE_KEY);
    }
    storageBackend = "local";
  } else {
    // Scrub local persisted secrets FIRST before touching session / memory / prefs
    if (local) {
      await storageRemove(local, SECRETS_STORAGE_KEY);
    }
    if (session) {
      inMemorySecretsFallback = null;
      if (hasAnySecret(secrets)) {
        await storageSet(session, { [SECRETS_STORAGE_KEY]: secrets });
      } else {
        await storageRemove(session, SECRETS_STORAGE_KEY);
      }
      storageBackend = "session";
    } else {
      inMemorySecretsFallback = hasAnySecret(secrets) ? { ...secrets } : null;
      storageBackend = "memory";
    }
    if (local) {
      await storageSet(local, { [PREFS_STORAGE_KEY]: prefs });
    }
  }

  return {
    ...prefs,
    ...secrets,
    storageBackend,
  };
}

/**
 * Clears all stored credentials from `storage.local`, `storage.session`, and
 * `inMemorySecretsFallback` while preserving non-secret preferences.
 */
export async function clearCredentials(extApiOrAreas) {
  const { local, session } = resolveStorageAreas(extApiOrAreas);
  const current = await loadSettings(extApiOrAreas);

  inMemorySecretsFallback = null;

  if (local) {
    await storageRemove(local, SECRETS_STORAGE_KEY);
  }
  if (session) {
    await storageRemove(session, SECRETS_STORAGE_KEY);
  }
  if (local) {
    const updatedPrefs = {
      environment: current.environment,
      apiOrigin: PAYMOS_API_ORIGIN,
      projectId: current.projectId,
      defaultCurrency: current.defaultCurrency,
      persistSecrets: false,
    };
    await storageSet(local, { [PREFS_STORAGE_KEY]: updatedPrefs });
  }
  inMemorySecretsFallback = null;

  return {
    environment: current.environment,
    apiOrigin: PAYMOS_API_ORIGIN,
    projectId: current.projectId,
    defaultCurrency: current.defaultCurrency,
    persistSecrets: false,
    ...EMPTY_SECRETS,
    storageBackend: session ? "session" : "memory",
  };
}

/**
 * Collects all non-empty stored secrets for passing into `redactSecrets(...)`.
 */
export function collectStoredSecrets(settings) {
  const list = [];
  if (!settings || typeof settings !== "object") return list;
  for (const field of [
    "apiKey",
    "apiSecret",
    "payoutApiKey",
    "payoutApiSecret",
    "webhookSecret",
  ]) {
    if (typeof settings[field] === "string" && settings[field] !== "") {
      list.push(settings[field]);
    }
  }
  return list;
}

/**
 * Subscribes to `storage.onChanged` across both `session` and `local` areas so the
 * Microsoft Edge Side Panel (`panel.html`) and Toolbar Popup (`popup.html`) stay synchronized
 * in real time. Allocates any external version token BEFORE `await loadSettings(...)` starts so
 * out-of-order async resolutions can never resurrect cleared or rotated secrets.
 */
export function subscribeStorageChanges(extApi, onChange, options = {}) {
  const onChanged = extApi?.storage?.onChanged;
  if (
    !onChanged ||
    typeof onChanged.addListener !== "function" ||
    typeof onChange !== "function"
  ) {
    return () => undefined;
  }

  const getVersion = typeof options?.getVersion === "function" ? options.getVersion : null;
  let seq = 0;

  const listener = async (changes, areaName) => {
    if (areaName !== "session" && areaName !== "local") return;
    if (!changes || typeof changes !== "object") return;
    const hasPrefsChange = Object.prototype.hasOwnProperty.call(changes, PREFS_STORAGE_KEY);
    const hasSecretsChange = Object.prototype.hasOwnProperty.call(changes, SECRETS_STORAGE_KEY);
    if (!hasPrefsChange && !hasSecretsChange) return;

    if (
      areaName === "local" &&
      hasSecretsChange &&
      changes[SECRETS_STORAGE_KEY]?.newValue === undefined
    ) {
      inMemorySecretsFallback = null;
    }

    const currentSeq = ++seq;
    const version = getVersion ? getVersion() : currentSeq;
    const refreshed = await loadSettings(extApi);
    if (currentSeq !== seq) return;
    onChange(refreshed, version);
  };

  onChanged.addListener(listener);
  return () => {
    seq += 1;
    if (typeof onChanged.removeListener === "function") {
      onChanged.removeListener(listener);
    }
  };
}
