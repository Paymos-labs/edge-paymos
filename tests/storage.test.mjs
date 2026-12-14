import { beforeEach, describe, expect, it, vi } from "vitest";
import { PaymosConfigurationError } from "../extension/lib/api.js";
import {
  PREFS_STORAGE_KEY,
  SECRETS_STORAGE_KEY,
  clearCredentials,
  loadSettings,
  resetInMemorySecretsFallback,
  saveSettings,
  subscribeStorageChanges,
} from "../extension/lib/storage.js";

function createMockExtensionApi({ withSession = true } = {}) {
  const localStore = new Map();
  const sessionStore = new Map();
  const listeners = new Set();
  const opLog = [];

  function makeArea(store, areaName) {
    return {
      async get(key) {
        opLog.push(`${areaName}.get:${String(key)}`);
        if (typeof key === "string") {
          return store.has(key) ? { [key]: structuredClone(store.get(key)) } : {};
        }
        const out = {};
        for (const [k, v] of store.entries()) {
          out[k] = structuredClone(v);
        }
        return out;
      },
      async set(items) {
        const changes = {};
        for (const [k, v] of Object.entries(items)) {
          opLog.push(`${areaName}.set:${k}`);
          const oldValue = store.get(k);
          store.set(k, structuredClone(v));
          changes[k] = { oldValue, newValue: structuredClone(v) };
        }
        for (const fn of listeners) {
          await fn(changes, areaName);
        }
      },
      async remove(key) {
        const keys = Array.isArray(key) ? key : [key];
        const changes = {};
        for (const k of keys) {
          opLog.push(`${areaName}.remove:${k}`);
          if (store.has(k)) {
            const oldValue = store.get(k);
            store.delete(k);
            changes[k] = { oldValue, newValue: undefined };
          }
        }
        if (Object.keys(changes).length > 0) {
          for (const fn of listeners) {
            await fn(changes, areaName);
          }
        }
      },
    };
  }

  return {
    localStore,
    sessionStore,
    opLog,
    api: {
      storage: {
        local: makeArea(localStore, "local"),
        session: withSession ? makeArea(sessionStore, "session") : undefined,
        onChanged: {
          addListener(fn) {
            listeners.add(fn);
          },
          removeListener(fn) {
            listeners.delete(fn);
          },
        },
      },
    },
  };
}

describe("MV3 session-first credential storage, pure reads, and cross-view sync", () => {
  beforeEach(() => {
    resetInMemorySecretsFallback();
  });

  it("stores credentials in chrome.storage.session by default, scrubs local FIRST, and keeps loadSettings() strictly read-only", async () => {
    const { api, localStore, sessionStore, opLog } = createMockExtensionApi();

    const saved = await saveSettings(api, {
      environment: "sandbox",
      apiKey: "pk_test_abc",
      apiSecret: "sk_test_xyz",
      payoutApiKey: "rk_test_pay",
      payoutApiSecret: "sk_test_paysec",
      projectId: "prj_demo",
      webhookSecret: "whsec_demo",
      defaultCurrency: "EUR",
      persistSecrets: false,
    });

    expect(saved.storageBackend).toBe("session");
    expect(saved.apiOrigin).toBe("https://api.paymos.io");
    expect(sessionStore.has(SECRETS_STORAGE_KEY)).toBe(true);
    expect(localStore.has(SECRETS_STORAGE_KEY)).toBe(false);
    expect(localStore.has(PREFS_STORAGE_KEY)).toBe(true);
    expect(JSON.stringify([...localStore.entries()])).not.toContain("sk_test_xyz");
    expect(JSON.stringify([...localStore.entries()])).not.toContain("whsec_demo");

    // Ordering: local secrets scrubbed BEFORE session.set BEFORE local prefs
    const localRemoveIdx = opLog.indexOf(`local.remove:${SECRETS_STORAGE_KEY}`);
    const sessionSetIdx = opLog.indexOf(`session.set:${SECRETS_STORAGE_KEY}`);
    const prefsSetIdx = opLog.indexOf(`local.set:${PREFS_STORAGE_KEY}`);
    expect(localRemoveIdx).toBeGreaterThanOrEqual(0);
    expect(sessionSetIdx).toBeGreaterThan(localRemoveIdx);
    expect(prefsSetIdx).toBeGreaterThan(sessionSetIdx);

    // Pure read check: loadSettings() performs ZERO writes
    const opCountBeforeRead = opLog.length;
    const readBack = await loadSettings(api);
    expect(readBack.apiKey).toBe("pk_test_abc");
    const opsDuringRead = opLog.slice(opCountBeforeRead);
    expect(opsDuringRead.some((op) => op.includes(".set:") || op.includes(".remove:"))).toBe(false);
  });

  it("clears session secrets automatically on browser restart while preserving non-secret preferences", async () => {
    const { api, sessionStore } = createMockExtensionApi();

    await saveSettings(api, {
      environment: "sandbox",
      apiKey: "pk_test_ephemeral",
      apiSecret: "sk_test_ephemeral",
      projectId: "prj_restart",
      webhookSecret: "whsec_ephemeral",
      defaultCurrency: "EUR",
      persistSecrets: false,
    });

    // Simulate Edge browser restart wiping storage.session
    sessionStore.clear();
    const afterRestart = await loadSettings(api);
    expect(afterRestart.apiKey).toBe("");
    expect(afterRestart.apiSecret).toBe("");
    expect(afterRestart.webhookSecret).toBe("");
    expect(afterRestart.projectId).toBe("prj_restart");
    expect(afterRestart.defaultCurrency).toBe("EUR");
  });

  it("eliminates zombie secrets on clearCredentials() and saveSettings(persistSecrets: false, empty) with active onChanged", async () => {
    const { api, localStore, sessionStore, opLog } = createMockExtensionApi({ withSession: true });
    const observed = [];
    const unsub = subscribeStorageChanges(api, (next) => observed.push(next));

    await saveSettings(api, {
      environment: "live",
      apiKey: "pk_live_zombie1",
      apiSecret: "sk_live_zombie1",
      webhookSecret: "whsec_zombie1",
      projectId: "prj_z",
      defaultCurrency: "USD",
      persistSecrets: true,
    });
    expect(localStore.has(SECRETS_STORAGE_KEY)).toBe(true);
    expect(sessionStore.has(SECRETS_STORAGE_KEY)).toBe(false);

    // loadSettings() MUST NOT write anything back to session
    const beforeLoad = opLog.length;
    const loaded = await loadSettings(api);
    expect(loaded.apiKey).toBe("pk_live_zombie1");
    expect(loaded.storageBackend).toBe("local");
    expect(sessionStore.has(SECRETS_STORAGE_KEY)).toBe(false);
    expect(opLog.slice(beforeLoad).some((op) => op.includes(".set:"))).toBe(false);

    const opStart = opLog.length;
    const cleared = await clearCredentials(api);
    const clearOps = opLog.slice(opStart);
    const localRemoveIdx = clearOps.indexOf(`local.remove:${SECRETS_STORAGE_KEY}`);
    const sessionRemoveIdx = clearOps.indexOf(`session.remove:${SECRETS_STORAGE_KEY}`);
    const prefsSetIdx = clearOps.indexOf(`local.set:${PREFS_STORAGE_KEY}`);
    expect(localRemoveIdx).toBeGreaterThanOrEqual(0);
    expect(sessionRemoveIdx).toBeGreaterThanOrEqual(0);
    expect(prefsSetIdx).toBeGreaterThan(localRemoveIdx);
    expect(prefsSetIdx).toBeGreaterThan(sessionRemoveIdx);

    expect(cleared.apiKey).toBe("");
    expect(cleared.apiSecret).toBe("");
    expect(cleared.webhookSecret).toBe("");
    expect(localStore.has(SECRETS_STORAGE_KEY)).toBe(false);
    expect(sessionStore.has(SECRETS_STORAGE_KEY)).toBe(false);
    expect(observed.at(-1).apiKey).toBe("");
    expect(observed.at(-1).apiSecret).toBe("");
    const afterClearLoad = await loadSettings(api);
    expect(afterClearLoad.apiKey).toBe("");
    expect(afterClearLoad.apiSecret).toBe("");

    await saveSettings(api, {
      environment: "live",
      apiKey: "pk_live_zombie2",
      apiSecret: "sk_live_zombie2",
      projectId: "prj_z",
      defaultCurrency: "USD",
      persistSecrets: true,
    });
    expect(localStore.has(SECRETS_STORAGE_KEY)).toBe(true);

    const savedEmpty = await saveSettings(api, {
      environment: "live",
      apiKey: "",
      apiSecret: "",
      projectId: "prj_z",
      defaultCurrency: "USD",
      persistSecrets: false,
    });
    expect(savedEmpty.apiKey).toBe("");
    expect(savedEmpty.apiSecret).toBe("");
    expect(localStore.has(SECRETS_STORAGE_KEY)).toBe(false);
    expect(sessionStore.has(SECRETS_STORAGE_KEY)).toBe(false);
    expect(observed.at(-1).apiKey).toBe("");
    expect(observed.at(-1).apiSecret).toBe("");
    const afterSaveEmptyLoad = await loadSettings(api);
    expect(afterSaveEmptyLoad.apiKey).toBe("");
    expect(afterSaveEmptyLoad.apiSecret).toBe("");

    unsub();
  });

  it("propagates key rotation and clearCredentials cleanly across popup and side panel when storage.session is undefined and persistSecrets is true", async () => {
    const { api, localStore } = createMockExtensionApi({ withSession: false });
    const panelBObserved = [];
    const unsubPanelB = subscribeStorageChanges(api, (next) => panelBObserved.push(next));

    await saveSettings(api, {
      environment: "live",
      apiKey: "pk_live_v1",
      apiSecret: "sk_live_v1",
      projectId: "prj_cross",
      defaultCurrency: "USD",
      persistSecrets: true,
    });
    expect(localStore.has(SECRETS_STORAGE_KEY)).toBe(true);
    expect(panelBObserved.at(-1).apiKey).toBe("pk_live_v1");
    expect(panelBObserved.at(-1).storageBackend).toBe("local");

    await saveSettings(api, {
      environment: "live",
      apiKey: "pk_live_v2",
      apiSecret: "sk_live_v2",
      projectId: "prj_cross",
      defaultCurrency: "USD",
      persistSecrets: true,
    });
    expect(panelBObserved.at(-1).apiKey).toBe("pk_live_v2");
    expect(panelBObserved.at(-1).apiSecret).toBe("sk_live_v2");
    const loadedV2 = await loadSettings(api);
    expect(loadedV2.apiKey).toBe("pk_live_v2");
    expect(loadedV2.storageBackend).toBe("local");

    await clearCredentials(api);
    expect(localStore.has(SECRETS_STORAGE_KEY)).toBe(false);
    expect(panelBObserved.at(-1).apiKey).toBe("");
    expect(panelBObserved.at(-1).apiSecret).toBe("");
    const loadedCleared = await loadSettings(api);
    expect(loadedCleared.apiKey).toBe("");
    expect(loadedCleared.apiSecret).toBe("");

    unsubPanelB();
  });

  it("uses module-scoped in-memory fallback when chrome.storage.session is undefined and persistSecrets is false", async () => {
    const { api, localStore } = createMockExtensionApi({ withSession: false });
    const observed = [];
    const unsub = subscribeStorageChanges(api, (next) => observed.push(next));

    const saved = await saveSettings(api, {
      environment: "sandbox",
      apiKey: "pk_test_mem1",
      apiSecret: "sk_test_memsec1",
      projectId: "prj_mem",
      defaultCurrency: "USD",
      persistSecrets: false,
    });

    expect(saved.storageBackend).toBe("memory");
    expect(localStore.has(SECRETS_STORAGE_KEY)).toBe(false);
    expect(observed.at(-1).apiKey).toBe("pk_test_mem1");
    expect(observed.at(-1).storageBackend).toBe("memory");

    const loaded = await loadSettings(api);
    expect(loaded.apiKey).toBe("pk_test_mem1");
    expect(loaded.storageBackend).toBe("memory");

    await clearCredentials(api);
    const afterClear = await loadSettings(api);
    expect(afterClear.apiKey).toBe("");
    expect(afterClear.apiSecret).toBe("");

    unsub();
  });

  it("supports callback-only and strict 1-arg Promise-only storage APIs cleanly", async () => {
    const backing = new Map();
    const getSpy = vi.fn((key, cb) => {
      cb(backing.has(key) ? { [key]: structuredClone(backing.get(key)) } : {});
    });
    const setSpy = vi.fn((obj, cb) => {
      for (const [k, v] of Object.entries(obj)) backing.set(k, structuredClone(v));
      cb();
    });
    const removeSpy = vi.fn((key, cb) => {
      backing.delete(key);
      cb();
    });

    const callbackOnlyExtApi = {
      storage: {
        local: { get: getSpy, set: setSpy, remove: removeSpy },
        session: undefined,
      },
    };

    await saveSettings(callbackOnlyExtApi, {
      environment: "live",
      apiKey: "pk_live_cb1",
      apiSecret: "sk_live_cbsec1",
      projectId: "prj_cb",
      defaultCurrency: "USD",
      persistSecrets: true,
    });
    expect(setSpy).toHaveBeenCalledTimes(2);

    const loaded = await loadSettings(callbackOnlyExtApi);
    expect(loaded.apiKey).toBe("pk_live_cb1");

    await clearCredentials(callbackOnlyExtApi);
    expect(removeSpy).toHaveBeenCalledTimes(1);
    expect(backing.has(SECRETS_STORAGE_KEY)).toBe(false);

    const strictMap = new Map();
    const strictOneArgArea = {
      get(...args) {
        if (args.length > 1) throw new Error("Expected exactly 1 argument");
        const key = args[0];
        return Promise.resolve(
          strictMap.has(key) ? { [key]: structuredClone(strictMap.get(key)) } : {},
        );
      },
      set(...args) {
        if (args.length > 1) throw new Error("Expected exactly 1 argument");
        for (const [k, v] of Object.entries(args[0])) strictMap.set(k, structuredClone(v));
        return Promise.resolve();
      },
      remove(...args) {
        if (args.length > 1) throw new Error("Expected exactly 1 argument");
        strictMap.delete(args[0]);
        return Promise.resolve();
      },
    };
    const strictExtApi = { storage: { local: strictOneArgArea, session: undefined } };
    await saveSettings(strictExtApi, {
      environment: "sandbox",
      apiKey: "pk_test_strict1",
      apiSecret: "sk_test_strict1",
      persistSecrets: true,
    });
    const strictLoaded = await loadSettings(strictExtApi);
    expect(strictLoaded.apiKey).toBe("pk_test_strict1");

    const sessionOnlyApi = { storage: { local: undefined, session: strictOneArgArea } };
    const clearedSessionOnly = await clearCredentials(sessionOnlyApi);
    expect(clearedSessionOnly.apiKey).toBe("");
  });

  it("validates environment/key mismatches and allocates version token BEFORE loadSettings on onChanged", async () => {
    const { api } = createMockExtensionApi();

    await expect(
      saveSettings(api, {
        environment: "sandbox",
        apiKey: "pk_live_abc",
        apiSecret: "sk_live_def",
      }),
    ).rejects.toThrow(PaymosConfigurationError);

    let ticket = 0;
    const seen = [];
    const unsub = subscribeStorageChanges(
      api,
      (refreshed, version) => seen.push({ apiKey: refreshed.apiKey, version }),
      { getVersion: () => ++ticket },
    );

    await saveSettings(api, {
      environment: "sandbox",
      apiKey: "pk_test_sync",
      apiSecret: "sk_test_sync",
      defaultCurrency: "USD",
    });

    expect(seen.length).toBeGreaterThan(0);
    expect(seen.at(-1).apiKey).toBe("pk_test_sync");
    expect(seen.at(-1).version).toBeGreaterThan(0);
    unsub();
  });
});
