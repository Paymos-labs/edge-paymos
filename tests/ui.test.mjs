// @vitest-environment jsdom
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { beforeEach, describe, expect, it, vi } from "vitest";
import {
  PREFS_STORAGE_KEY,
  SECRETS_STORAGE_KEY,
  resetInMemorySecretsFallback,
} from "../extension/lib/storage.js";
import {
  createSafeExternalLink,
  getAvailableSimulationStages,
  initPanel,
  renderInvoiceCard,
  renderInvoiceList,
} from "../extension/lib/ui.js";
import { signWebhook } from "../extension/lib/webhook.js";

const popupHtml = readFileSync(resolve("extension/popup.html"), "utf8");
const panelHtml = readFileSync(resolve("extension/panel.html"), "utf8");

function mountHtml(html) {
  const parser = new DOMParser();
  const parsed = parser.parseFromString(html, "text/html");
  document.head.replaceChildren(...Array.from(parsed.head.childNodes));
  document.body.className = parsed.body.className;
  document.body.replaceChildren(...Array.from(parsed.body.childNodes));
}

function makeMemoryExtApi({ withSession = true, delayMs = 0, windowId = 101 } = {}) {
  const stores = { local: new Map(), session: new Map() };
  const listeners = new Set();
  const wait = () => (delayMs > 0 ? new Promise((r) => setTimeout(r, delayMs)) : Promise.resolve());
  const makeArea = (map, areaName) => ({
    async get(key) {
      await wait();
      return map.has(key) ? { [key]: structuredClone(map.get(key)) } : {};
    },
    async set(obj) {
      await wait();
      const changes = {};
      for (const [k, v] of Object.entries(obj)) {
        const oldValue = map.get(k);
        map.set(k, structuredClone(v));
        changes[k] = { oldValue, newValue: structuredClone(v) };
      }
      for (const fn of listeners) await fn(changes, areaName);
    },
    async remove(key) {
      await wait();
      if (map.has(key)) {
        const oldValue = map.get(key);
        map.delete(key);
        for (const fn of listeners) {
          await fn({ [key]: { oldValue, newValue: undefined } }, areaName);
        }
      }
    },
  });

  const sidePanelOpen = vi.fn(async () => undefined);
  const getCurrentWindow = vi.fn(async () => ({ id: windowId }));

  return {
    stores,
    listeners,
    sidePanelOpen,
    getCurrentWindow,
    extApi: {
      windows: {
        getCurrent: getCurrentWindow,
      },
      sidePanel: {
        open: sidePanelOpen,
      },
      storage: {
        local: makeArea(stores.local, "local"),
        session: withSession ? makeArea(stores.session, "session") : undefined,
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

describe("Microsoft Edge Popup & Side Panel UI — DOM, XSS, Side Panel launch, and storage-race safety", () => {
  beforeEach(() => {
    resetInMemorySecretsFallback();
    globalThis.__PAYMOS_DISABLE_AUTOBOOT__ = true;
    mountHtml(popupHtml);
  });

  it("prevents XSS when API returns <img onerror=alert(1)> in description/title and rejects javascript: checkout URLs", () => {
    const container = document.getElementById("create-result");

    const hostileInvoice = {
      invoice_id: "inv_xss_1",
      status: "awaiting_client",
      is_test: true,
      payment_url: "javascript:alert(1)",
      order: {
        amount: "47.00",
        currency: "USD",
        external_id: "<script>window.__xss=1</script>",
        products: [
          {
            title: '<img src=x onerror="alert(1)">',
            description: "<svg/onload=alert(2)>malicious",
            quantity: 1,
            unit_amount: "47.00",
          },
        ],
      },
    };

    renderInvoiceCard(document, container, hostileInvoice, { isSandbox: true });

    expect(container.querySelectorAll("img")).toHaveLength(0);
    expect(container.querySelectorAll("script")).toHaveLength(0);
    expect(container.querySelectorAll("svg")).toHaveLength(0);
    expect(container.querySelectorAll("[onerror]")).toHaveLength(0);
    expect(container.querySelectorAll("[onload]")).toHaveLength(0);
    expect(container.querySelectorAll("a")).toHaveLength(0);
    expect(container.textContent).toContain(
      "Blocked unsafe checkout URL (must be https://*.paymos.io)",
    );
    expect(container.textContent).toContain('<img src=x onerror="alert(1)">');
    expect(container.textContent).toContain("<svg/onload=alert(2)>malicious");
  });

  it("accepts canonical https://checkout.paymos.io/invoice/{id} and https://pay.paymos.io/i/{id} links with noopener noreferrer while rejecting unsafe hosts", () => {
    const container = document.getElementById("create-result");

    expect(createSafeExternalLink(document, "javascript:alert(1)", "x")).toBeNull();
    expect(createSafeExternalLink(document, "data:text/html,hi", "x")).toBeNull();
    expect(createSafeExternalLink(document, "http://checkout.paymos.io/invoice/inv_1", "x")).toBeNull();
    expect(
      createSafeExternalLink(document, "https://.paymos.io/invoice/inv_1", "x", {
        requirePaymosHost: true,
      }),
    ).toBeNull();
    expect(
      createSafeExternalLink(document, "https://evil.example/invoice/inv_1", "x", {
        requirePaymosHost: true,
      }),
    ).toBeNull();

    renderInvoiceCard(document, container, {
      invoice_id: "inv_safe_1",
      status: "awaiting_client",
      is_test: true,
      payment_url: "https://checkout.paymos.io/invoice/inv_safe_1",
      order: { amount: "25.00", currency: "USD" },
    });

    const link = container.querySelector("a");
    expect(link).not.toBeNull();
    expect(link.href).toBe("https://checkout.paymos.io/invoice/inv_safe_1");
    expect(link.target).toBe("_blank");
    expect(link.rel).toBe("noopener noreferrer");

    renderInvoiceCard(document, container, {
      invoice_id: "inv_safe_2",
      status: "awaiting_client",
      is_test: true,
      payment_url: "https://pay.paymos.io/i/inv_safe_2",
      order: { amount: "25.00", currency: "USD" },
    });
    expect(container.querySelector("a")?.href).toBe("https://pay.paymos.io/i/inv_safe_2");
  });

  it("aligns Sandbox simulation stages with Paymos invoice state machine and uses zero inline styles", () => {
    expect(getAvailableSimulationStages({ status: "awaiting_client" })).toEqual(["cancel"]);
    expect(getAvailableSimulationStages({ status: "awaiting_payment" })).toEqual([
      "paid",
      "overpaid",
      "underpay",
      "paid_late",
    ]);
    expect(getAvailableSimulationStages({ status: "underpaid_waiting" })).toEqual([
      "paid",
      "overpaid",
      "underpay",
      "paid_late",
    ]);
    expect(getAvailableSimulationStages({ status: "expired", network: "TRC20" })).toEqual([]);
    expect(
      getAvailableSimulationStages({ status: "expired", payment: { expected: "10.00" } }),
    ).toEqual(["paid_late"]);
    expect(
      getAvailableSimulationStages({ status: "expired", payment: { network: "TRC20" } }),
    ).toEqual(["paid_late"]);
    expect(
      getAvailableSimulationStages({
        status: "expired",
        payment: { network: "TRC20" },
        paid_late_at: 1700001000,
      }),
    ).toEqual([]);
    expect(getAvailableSimulationStages({ status: "paid" })).toEqual([]);

    const cardContainer = document.getElementById("create-result");
    renderInvoiceCard(
      document,
      cardContainer,
      { invoice_id: "inv_c1", status: "awaiting_client", is_test: true },
      { isSandbox: true, onSimulate: vi.fn() },
    );
    const select = cardContainer.querySelector("select");
    expect(select?.className).toBe("select-auto");
    expect(select?.getAttribute("style")).toBeNull();
    expect(Array.from(select?.options ?? []).map((o) => o.value)).toEqual(["cancel"]);

    const listContainer = document.getElementById("invoices-list");
    renderInvoiceList(
      document,
      listContainer,
      [
        { invoice_id: "inv_1", status: "awaiting_client", amount: "10.00", currency: "USD" },
        { invoice_id: "inv_2", status: "awaiting_payment", amount: "20.00", currency: "USD" },
      ],
      { isSandbox: true, onSimulate: vi.fn() },
    );
    const simButtons = Array.from(listContainer.querySelectorAll("button")).filter(
      (b) => b.textContent === "Simulate Paid",
    );
    expect(simButtons).toHaveLength(1);
  });

  it("opens Microsoft Edge Side Panel synchronously from popup button via chrome.sidePanel.open({ windowId }) and closes popup", async () => {
    const callOrder = [];
    const { extApi } = makeMemoryExtApi({ windowId: 303 });
    extApi.sidePanel.open = vi.fn((opts) => {
      callOrder.push(`open:${opts.windowId}`);
      return Promise.resolve();
    });
    const mockWindow = { close: vi.fn(() => callOrder.push("window.close")) };

    const controller = await initPanel({
      document,
      window: mockWindow,
      extApi,
      surface: "popup",
    });

    const openBtn = document.getElementById("open-side-panel-btn");
    expect(openBtn).not.toBeNull();

    openBtn.click();
    callOrder.push("after-click-sync");
    await vi.waitFor(() => {
      expect(mockWindow.close).toHaveBeenCalledTimes(1);
    });

    expect(extApi.sidePanel.open).toHaveBeenCalledWith({ windowId: 303 });
    expect(callOrder).toEqual(["open:303", "after-click-sync", "window.close"]);

    controller.destroy();
  });

  it("renders helpful error feedback when Edge Side Panel API is unavailable", async () => {
    const { extApi } = makeMemoryExtApi({ windowId: 303 });
    extApi.sidePanel = undefined;
    extApi.runtime = undefined;
    const mockWindow = { close: vi.fn() };

    const controller = await initPanel({
      document,
      window: mockWindow,
      extApi,
      surface: "popup",
    });

    document.getElementById("open-side-panel-btn").click();
    await vi.waitFor(() => {
      const fb = document.getElementById("side-panel-feedback");
      expect(fb.hidden).toBe(false);
      expect(fb.textContent).toContain("Microsoft Edge 116");
    });
    expect(mockWindow.close).not.toHaveBeenCalled();

    controller.destroy();
  });

  it("boots panel.html in native Edge Side Panel mode without popup-only launcher button", async () => {
    mountHtml(panelHtml);
    const { extApi } = makeMemoryExtApi();
    const controller = await initPanel({ document, extApi });

    expect(controller.surface).toBe("side_panel");
    expect(document.getElementById("open-side-panel-btn")).toBeNull();
    expect(document.querySelectorAll('[role="tab"]')).toHaveLength(4);
    expect(document.body.className).toBe("surface-side-panel");

    controller.destroy();
  });

  it("prevents stale delayed onChanged read from resurrecting cleared credentials via pre-await monotonic settingsTicket", async () => {
    const localStore = new Map([
      [
        PREFS_STORAGE_KEY,
        {
          environment: "live",
          apiOrigin: "https://api.paymos.io",
          projectId: "prj_race",
          defaultCurrency: "USD",
          persistSecrets: true,
        },
      ],
      [
        SECRETS_STORAGE_KEY,
        {
          apiKey: "pk_live_stale",
          apiSecret: "sk_live_stale",
          payoutApiKey: "",
          payoutApiSecret: "",
          webhookSecret: "",
        },
      ],
    ]);
    const listeners = new Set();
    let releaseDelayedRead = null;
    let interceptNextLocalSecretsRead = false;

    const extApi = {
      storage: {
        local: {
          async get(key) {
            if (key === SECRETS_STORAGE_KEY && interceptNextLocalSecretsRead) {
              interceptNextLocalSecretsRead = false;
              const staleSnapshot = {
                [SECRETS_STORAGE_KEY]: structuredClone(localStore.get(SECRETS_STORAGE_KEY)),
              };
              await new Promise((r) => {
                releaseDelayedRead = r;
              });
              return staleSnapshot;
            }
            return localStore.has(key) ? { [key]: structuredClone(localStore.get(key)) } : {};
          },
          async set(items) {
            for (const [k, v] of Object.entries(items)) {
              localStore.set(k, structuredClone(v));
            }
          },
          async remove(key) {
            localStore.delete(key);
          },
        },
        session: {
          async get() {
            return {};
          },
          async set() {},
          async remove() {},
        },
        onChanged: {
          addListener(fn) {
            listeners.add(fn);
          },
          removeListener(fn) {
            listeners.delete(fn);
          },
        },
      },
    };

    const controller = await initPanel({ document, extApi });
    expect(controller.getSettings().apiKey).toBe("pk_live_stale");

    // Start an external storage.onChanged whose loadSettings() gets stuck returning stale secret
    interceptNextLocalSecretsRead = true;
    const staleListenerPromises = [];
    for (const fn of listeners) {
      staleListenerPromises.push(
        fn(
          {
            [SECRETS_STORAGE_KEY]: {
              oldValue: undefined,
              newValue: { apiKey: "pk_live_stale", apiSecret: "sk_live_stale" },
            },
          },
          "local",
        ),
      );
    }
    await vi.waitFor(() => {
      expect(releaseDelayedRead).not.toBeNull();
    });

    // While the stale onChanged is in flight, user clicks Clear Credentials
    controller.switchTab("settings");
    document.getElementById("clear-credentials-btn").click();
    await vi.waitFor(() => {
      expect(document.getElementById("settings-api-key").value).toBe("");
      expect(controller.getSettings().apiKey).toBe("");
    });

    // Now release the stale earlier onChanged -> pre-await settingsTicket MUST reject it!
    releaseDelayedRead();
    await Promise.all(staleListenerPromises);

    expect(controller.getSettings().apiKey).toBe("");
    expect(controller.getSettings().apiSecret).toBe("");
    expect(document.getElementById("settings-api-key").value).toBe("");
    expect(document.getElementById("mode-badge").textContent).toBe("Not configured");

    controller.destroy();
  });

  it("clears persisted secrets without resurrection, locks Save/Clear buttons while in flight, and restores Copy label on rapid double-click", async () => {
    const { stores, extApi } = makeMemoryExtApi({ withSession: true, delayMs: 5 });
    const clipboard = { writeText: vi.fn(async () => undefined) };
    const mockFetch = vi.fn(async () =>
      new Response(
        JSON.stringify({
          invoice_id: "inv_copy_1",
          status: "awaiting_client",
          is_test: true,
          payment_url: "https://checkout.paymos.io/invoice/inv_copy_1",
          order: { amount: "10.00", currency: "USD" },
        }),
        { status: 201, headers: { "content-type": "application/json" } },
      ),
    );

    const controller = await initPanel({ document, extApi, fetch: mockFetch, clipboard });

    controller.switchTab("settings");
    document.getElementById("settings-api-key").value = "pk_test_persisted1";
    document.getElementById("settings-api-secret").value = "sk_test_persisted1";
    document.getElementById("settings-webhook-secret").value = "whsec_persisted1";
    document.getElementById("settings-project-id").value = "prj_c1";
    document.getElementById("settings-persist-secrets").checked = true;

    const saveBtn = document.getElementById("save-settings-btn");
    const clearBtn = document.getElementById("clear-credentials-btn");

    document
      .getElementById("settings-form")
      .dispatchEvent(new Event("submit", { cancelable: true }));
    expect(saveBtn.disabled).toBe(true);
    expect(clearBtn.disabled).toBe(true);
    await vi.waitFor(() => {
      expect(saveBtn.disabled).toBe(false);
      expect(clearBtn.disabled).toBe(false);
    });
    expect(stores.local.has(SECRETS_STORAGE_KEY)).toBe(true);
    expect(stores.session.has(SECRETS_STORAGE_KEY)).toBe(false);

    controller.switchTab("invoice");
    document.getElementById("invoice-amount").value = "10.00";
    document
      .getElementById("create-invoice-form")
      .dispatchEvent(new Event("submit", { cancelable: true }));
    await vi.waitFor(() => {
      expect(document.getElementById("create-result").hidden).toBe(false);
    });

    const copyBtn = Array.from(document.getElementById("create-result").querySelectorAll("button")).find(
      (b) => b.textContent === "Copy Payment Link",
    );
    expect(copyBtn).toBeDefined();
    vi.useFakeTimers();
    try {
      copyBtn.click();
      await Promise.resolve();
      expect(copyBtn.textContent).toBe("Copied");
      copyBtn.click();
      await Promise.resolve();
      expect(copyBtn.textContent).toBe("Copied");
      vi.advanceTimersByTime(1600);
      expect(copyBtn.textContent).toBe("Copy Payment Link");
    } finally {
      vi.useRealTimers();
    }

    controller.switchTab("settings");
    clearBtn.click();
    expect(saveBtn.disabled).toBe(true);
    expect(clearBtn.disabled).toBe(true);
    await vi.waitFor(() => {
      expect(saveBtn.disabled).toBe(false);
      expect(clearBtn.disabled).toBe(false);
    });
    expect(stores.local.has(SECRETS_STORAGE_KEY)).toBe(false);
    expect(stores.session.has(SECRETS_STORAGE_KEY)).toBe(false);
    expect(document.getElementById("settings-api-key").value).toBe("");
    expect(document.getElementById("mode-badge").textContent).toBe("Not configured");

    controller.destroy();
  });

  it("supports all 4 tabs end-to-end with 100% offline webhook verification and preserves active Quick Invoice currency", async () => {
    const { extApi } = makeMemoryExtApi({ withSession: false });
    const mockFetch = vi.fn(async (url, init) => {
      if (url === "https://api.paymos.io/v1/invoices" && init.method === "POST") {
        return new Response(
          JSON.stringify({
            invoice_id: "inv_ui_1",
            status: "awaiting_client",
            is_test: true,
            payment_url: "https://checkout.paymos.io/invoice/inv_ui_1",
            order: {
              amount: "100",
              currency: "JPY",
              external_id: "order-ui-1",
              products: [{ title: "<img onerror=alert(1)>", description: "Safe text" }],
            },
          }),
          { status: 201, headers: { "content-type": "application/json" } },
        );
      }
      if (url === "https://api.paymos.io/v1/balances" && init.method === "GET") {
        return new Response(
          JSON.stringify([{ currency: "USDT", available: "500.00" }]),
          { status: 200, headers: { "content-type": "application/json" } },
        );
      }
      throw new Error(`Unexpected fetch: ${init.method} ${url}`);
    });

    const controller = await initPanel({ document, extApi, fetch: mockFetch });
    expect(document.getElementById("storage-badge").textContent).toBe("In-memory (current view)");

    const curSel = document.getElementById("invoice-currency");
    curSel.value = "JPY";
    curSel.dispatchEvent(new Event("change"));

    controller.switchTab("settings");
    document.getElementById("settings-api-key").value = "pk_test_ui1";
    document.getElementById("settings-api-secret").value = "sk_test_ui1";
    document.getElementById("settings-payout-key").value = "rk_test_ui1";
    document.getElementById("settings-payout-secret").value = "sk_test_ui1";
    document.getElementById("settings-project-id").value = "prj_ui1";
    document
      .getElementById("settings-form")
      .dispatchEvent(new Event("submit", { cancelable: true }));
    await new Promise((r) => setTimeout(r, 25));

    expect(document.getElementById("mode-badge").textContent).toBe("Sandbox");
    expect(document.getElementById("invoice-currency").value).toBe("JPY");
    expect(document.getElementById("invoice-project-id").value).toBe("prj_ui1");

    controller.switchTab("invoice");
    document.getElementById("invoice-amount").value = "100";
    document.getElementById("invoice-order-ref").value = "order-ui-1";
    document
      .getElementById("create-invoice-form")
      .dispatchEvent(new Event("submit", { cancelable: true }));
    await new Promise((r) => setTimeout(r, 30));

    const createResult = document.getElementById("create-result");
    expect(createResult.hidden).toBe(false);
    expect(createResult.querySelector("a")?.href).toBe(
      "https://checkout.paymos.io/invoice/inv_ui_1",
    );
    expect(createResult.querySelectorAll("img")).toHaveLength(0);
    expect(createResult.textContent).toContain("<img onerror=alert(1)>");

    controller.switchTab("activity");
    document.getElementById("load-balances-btn").click();
    await new Promise((r) => setTimeout(r, 30));
    expect(document.getElementById("balances-list").textContent).toContain("USDT");
    expect(document.getElementById("balances-list").textContent).toContain("500.00");

    const fetchCallsBefore = mockFetch.mock.calls.length;
    controller.switchTab("webhook");
    const rawBody =
      '{"event_id":"evt_ui_1","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_ui_1"}}';
    const signed = await signWebhook({
      secret: "whsec_ui_secret",
      timestamp: 1700000000,
      rawBody,
    });
    document.getElementById("webhook-header").value = signed.header;
    document.getElementById("webhook-body").value = rawBody;
    document.getElementById("webhook-secret").value = "whsec_ui_secret";
    document.getElementById("webhook-now").value = "1700000000";
    document
      .getElementById("webhook-form")
      .dispatchEvent(new Event("submit", { cancelable: true }));
    await new Promise((r) => setTimeout(r, 30));

    expect(mockFetch.mock.calls.length).toBe(fetchCallsBefore);
    const webhookResult = document.getElementById("webhook-result");
    expect(webhookResult.hidden).toBe(false);
    expect(webhookResult.textContent).toContain("Valid Paymos Webhook Signature");
    expect(webhookResult.textContent).toContain("evt_ui_1");

    controller.destroy();
  });
});
