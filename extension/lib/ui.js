/**
 * Shared pure-DOM UI controller for Microsoft Edge Side Panel (`side_panel`: `panel.html`)
 * and Toolbar Popup (`action`: `popup.html`).
 *
 * Security invariants:
 * - Builds all dynamic UI strictly via `document.createElement` and `textContent` (zero raw HTML
 *   injection, zero inline event handlers, zero dynamic code execution).
 * - All external links are validated (`https://` only; checkout links restricted to `*.paymos.io`,
 *   including `https://checkout.paymos.io/invoice/{id}` and `https://pay.paymos.io/i/{id}`)
 *   and opened with `target="_blank"` and `rel="noopener noreferrer"`.
 * - Pre-resolves `windowId` via `chrome.windows.getCurrent()` (requiring ZERO `tabs` permission)
 *   so clicking "Side Panel" from the popup invokes `chrome.sidePanel.open({ windowId })`
 *   synchronously within the user gesture turn.
 * - Uses pre-await monotonic `settingsTicket` version checks to prevent out-of-order storage sync
 *   races from resurrecting cleared or rotated secrets.
 * - Scrubs control characters and redacts stored secrets on every user-facing error.
 */

import {
  PaymosClient,
  fetchServerTime,
  isSafeHttpsUrl,
  isSafePaymosCheckoutUrl,
} from "./api.js";
import {
  NETWORK_METADATA,
  PAYMOS_API_ORIGIN,
  PAYMOS_FIAT_CURRENCIES,
  PAYMOS_GOLD_BACKED_ASSETS,
  PAYMOS_INVOICE_STATUSES,
  PAYMOS_STABLECOINS,
  getCryptoInvoiceDecimals,
  getFiatMinorUnits,
  getSupportedNetworksForAsset,
  isPaymosCryptoAsset,
  isPaymosFiatCurrency,
} from "./constants.js";
import { redactSecrets, scrubControlChars } from "./crypto.js";
import {
  clearCredentials,
  collectStoredSecrets,
  getExtensionApi,
  loadSettings,
  saveSettings,
  subscribeStorageChanges,
} from "./storage.js";
import { verifyAndInspectWebhook } from "./webhook.js";

const OPEN_SIDE_PANEL_MESSAGE_TYPE = "paymos:openSidePanel";

function clearChildren(node) {
  while (node.firstChild) {
    node.removeChild(node.firstChild);
  }
}

function createElement(doc, tag, className, text) {
  const el = doc.createElement(tag);
  if (className) el.className = className;
  if (text !== undefined && text !== null) el.textContent = String(text);
  return el;
}

/**
 * Resolves the current Microsoft Edge browser window ID without requiring `tabs` permission.
 * Supports both MV3 Promise-returning and callback-only `chrome.windows.getCurrent`.
 */
export async function resolveCurrentWindowId(extApi) {
  const getCurrent = extApi?.windows?.getCurrent;
  if (typeof getCurrent !== "function") {
    return null;
  }

  const win = await new Promise((resolve) => {
    let settled = false;
    const finish = (value) => {
      if (settled) return;
      settled = true;
      resolve(value);
    };

    const settleAsync = async (maybePromise) => {
      try {
        finish(await maybePromise);
      } catch {
        finish(null);
      }
    };

    try {
      const maybePromise = getCurrent.call(extApi.windows, (result) => {
        if (globalThis.chrome?.runtime?.lastError) {
          finish(null);
        } else {
          finish(result ?? null);
        }
      });
      if (maybePromise && typeof maybePromise.then === "function") {
        void settleAsync(maybePromise);
      }
    } catch {
      try {
        const retryPromise = getCurrent.call(extApi.windows);
        if (retryPromise && typeof retryPromise.then === "function") {
          void settleAsync(retryPromise);
          return;
        }
        finish(retryPromise ?? null);
      } catch {
        finish(null);
      }
    }
  });

  return Number.isSafeInteger(win?.id) && win.id >= 0 ? win.id : null;
}

/**
 * Returns the Paymos Sandbox simulation stages valid for an invoice's current lifecycle state:
 * - `awaiting_client`: `["cancel"]` (payer must open checkout URL / confirm token & network before simulating payment)
 * - `awaiting_payment` | `underpaid_waiting`: `["paid", "overpaid", "underpay", "paid_late"]`
 * - `expired` | `underpaid` | `cancelled` with payment terms assigned and no `paid_late_at`: `["paid_late"]`
 */
export function getAvailableSimulationStages(invoice) {
  if (!invoice || typeof invoice !== "object") return [];
  const status = invoice.status;
  if (status === "awaiting_client") {
    return ["cancel"];
  }
  if (status === "awaiting_payment" || status === "underpaid_waiting") {
    return ["paid", "overpaid", "underpay", "paid_late"];
  }
  if (status === "expired" || status === "underpaid" || status === "cancelled") {
    const hasPaymentTerms = Boolean(
      invoice.payment?.expected || invoice.payment?.network || invoice.payment?.address,
    );
    const alreadyPaidLate = invoice.paid_late_at !== undefined && invoice.paid_late_at !== null;
    if (hasPaymentTerms && !alreadyPaidLate) {
      return ["paid_late"];
    }
  }
  return [];
}

/**
 * Creates a safe external `<a>` element only when `rawUrl` passes strict HTTPS validation.
 * For Paymos checkout URLs (`requirePaymosHost: true`), requires `*.paymos.io` / `paymos.io`.
 * Returns `null` if the URL fails validation (e.g., `javascript:`, `data:`, `http:`, wrong host).
 */
export function createSafeExternalLink(doc, rawUrl, label, { requirePaymosHost = false } = {}) {
  const isValid = requirePaymosHost
    ? isSafePaymosCheckoutUrl(rawUrl)
    : isSafeHttpsUrl(rawUrl);
  if (!isValid) return null;

  const link = doc.createElement("a");
  link.href = rawUrl.trim();
  link.target = "_blank";
  link.rel = "noopener noreferrer";
  link.className = "result-link";
  link.textContent = label ?? rawUrl.trim();
  return link;
}

function createKvItem(doc, label, value, { mono = false } = {}) {
  const li = createElement(doc, "li", "kv-item");
  li.appendChild(createElement(doc, "span", "kv-label", `${label}: `));
  li.appendChild(createElement(doc, "span", mono ? "mono" : "", value));
  return li;
}

function formatSafeError(err, settings) {
  const secrets = collectStoredSecrets(settings);
  const raw = err instanceof Error ? err.message : String(err);
  return scrubControlChars(redactSecrets(raw, secrets));
}

function generateOrderRef() {
  const ts = Date.now().toString(36);
  const randBytes = new Uint8Array(4);
  if (globalThis.crypto?.getRandomValues) {
    globalThis.crypto.getRandomValues(randBytes);
  }
  let suffix = "";
  for (let i = 0; i < randBytes.length; i += 1) {
    suffix += randBytes[i].toString(16).padStart(2, "0");
  }
  return `ed-${ts}-${suffix}`;
}

function populateCurrencySelect(doc, selectEl, selectedCode) {
  clearChildren(selectEl);

  const stableGroup = doc.createElement("optgroup");
  stableGroup.label = "Stablecoins (4)";
  for (const code of PAYMOS_STABLECOINS) {
    const opt = doc.createElement("option");
    opt.value = code;
    opt.textContent = `${code} (2dp)`;
    stableGroup.appendChild(opt);
  }
  selectEl.appendChild(stableGroup);

  const goldGroup = doc.createElement("optgroup");
  goldGroup.label = "Gold-Backed Asset (1)";
  for (const code of PAYMOS_GOLD_BACKED_ASSETS) {
    const opt = doc.createElement("option");
    opt.value = code;
    opt.textContent = `${code} (Gold-backed, 6dp)`;
    goldGroup.appendChild(opt);
  }
  selectEl.appendChild(goldGroup);

  const fiatGroup = doc.createElement("optgroup");
  fiatGroup.label = "Fiat Currencies (45)";
  for (const code of PAYMOS_FIAT_CURRENCIES) {
    const opt = doc.createElement("option");
    opt.value = code;
    const decimals = getFiatMinorUnits(code);
    opt.textContent = `${code} (${decimals}dp)`;
    fiatGroup.appendChild(opt);
  }
  selectEl.appendChild(fiatGroup);

  if (selectedCode) {
    selectEl.value = selectedCode;
  }
}

function populateNetworkSelect(doc, selectEl, currencyCode) {
  clearChildren(selectEl);

  const autoOpt = doc.createElement("option");
  autoOpt.value = "";
  autoOpt.textContent = isPaymosCryptoAsset(currencyCode)
    ? "Let customer choose network on checkout"
    : "Customer picks asset & network on checkout";
  selectEl.appendChild(autoOpt);

  if (!isPaymosCryptoAsset(currencyCode)) {
    selectEl.disabled = true;
    return;
  }

  selectEl.disabled = false;
  const supported = getSupportedNetworksForAsset(currencyCode);
  for (const code of supported) {
    const meta = NETWORK_METADATA[code];
    const opt = doc.createElement("option");
    opt.value = code;
    opt.textContent = meta ? `${meta.label} — ${code}` : code;
    selectEl.appendChild(opt);
  }
}

function populateStatusFilter(doc, selectEl) {
  clearChildren(selectEl);
  const allOpt = doc.createElement("option");
  allOpt.value = "";
  allOpt.textContent = "All statuses";
  selectEl.appendChild(allOpt);

  for (const status of PAYMOS_INVOICE_STATUSES) {
    const opt = doc.createElement("option");
    opt.value = status;
    opt.textContent = status;
    selectEl.appendChild(opt);
  }
}

/**
 * Renders a Paymos invoice detail card into `container` using pure DOM APIs.
 * Rejects any unsafe `payment_url` (e.g. `javascript:`) and renders product titles/descriptions
 * strictly via `textContent`.
 */
export function renderInvoiceCard(doc, container, invoice, options = {}) {
  clearChildren(container);
  container.hidden = false;
  container.className = "feedback feedback-ok";

  const titleText = options.heading || `Invoice ${invoice.invoice_id || ""}`;
  container.appendChild(createElement(doc, "h3", "feedback-title", titleText));

  const list = createElement(doc, "ul", "kv-list");
  list.appendChild(createKvItem(doc, "Invoice ID", invoice.invoice_id || "—", { mono: true }));
  list.appendChild(createKvItem(doc, "Status", invoice.status || "—"));
  list.appendChild(
    createKvItem(doc, "Mode", invoice.is_test === true ? "Sandbox" : "Live"),
  );

  const orderAmount = invoice.order?.amount ?? invoice.amount;
  const orderCurrency = invoice.order?.currency ?? invoice.currency;
  if (orderAmount !== undefined && orderCurrency) {
    list.appendChild(createKvItem(doc, "Amount", `${orderAmount} ${orderCurrency}`));
  }

  const orderRef = invoice.order?.external_id ?? invoice.external_order_id;
  if (orderRef) {
    list.appendChild(createKvItem(doc, "Order Ref", orderRef, { mono: true }));
  }

  const network = invoice.payment?.network ?? invoice.network;
  if (network) {
    list.appendChild(createKvItem(doc, "Network", network));
  }

  if (Array.isArray(invoice.order?.products) && invoice.order.products.length > 0) {
    for (const product of invoice.order.products) {
      if (!product || typeof product !== "object") continue;
      const summaryParts = [];
      if (typeof product.title === "string" && product.title !== "") {
        summaryParts.push(product.title);
      }
      if (typeof product.description === "string" && product.description !== "") {
        summaryParts.push(product.description);
      }
      if (summaryParts.length > 0) {
        list.appendChild(createKvItem(doc, "Item", summaryParts.join(" — ")));
      }
    }
  }

  if (typeof invoice.payment_url === "string" && invoice.payment_url.trim() !== "") {
    const linkLi = createElement(doc, "li", "kv-item");
    linkLi.appendChild(createElement(doc, "span", "kv-label", "Checkout URL: "));
    const safeLink = createSafeExternalLink(doc, invoice.payment_url, invoice.payment_url, {
      requirePaymosHost: true,
    });
    if (safeLink) {
      linkLi.appendChild(safeLink);
    } else {
      linkLi.appendChild(
        createElement(
          doc,
          "span",
          "badge badge-err",
          "Blocked unsafe checkout URL (must be https://*.paymos.io)",
        ),
      );
    }
    list.appendChild(linkLi);
  }

  container.appendChild(list);

  const actions = createElement(doc, "div", "result-actions");

  if (
    typeof invoice.payment_url === "string" &&
    isSafePaymosCheckoutUrl(invoice.payment_url) &&
    typeof options.onCopyUrl === "function"
  ) {
    const copyBtn = createElement(doc, "button", "btn btn-small", "Copy Payment Link");
    copyBtn.type = "button";
    copyBtn.addEventListener("click", () => options.onCopyUrl(invoice.payment_url, copyBtn));
    actions.appendChild(copyBtn);
  }

  if (
    invoice.status === "awaiting_client" &&
    typeof options.onCancel === "function"
  ) {
    const cancelBtn = createElement(doc, "button", "btn btn-danger btn-small", "Cancel Invoice");
    cancelBtn.type = "button";
    cancelBtn.addEventListener("click", () => options.onCancel(invoice.invoice_id));
    actions.appendChild(cancelBtn);
  }

  const allowedSimStages = options.isSandbox === true ? getAvailableSimulationStages(invoice) : [];
  if (allowedSimStages.length > 0 && typeof options.onSimulate === "function") {
    const stageSelect = doc.createElement("select");
    stageSelect.className = "select-auto";
    stageSelect.setAttribute("aria-label", "Sandbox simulation stage");
    for (const stage of allowedSimStages) {
      const opt = doc.createElement("option");
      opt.value = stage;
      opt.textContent = stage;
      stageSelect.appendChild(opt);
    }
    const simBtn = createElement(doc, "button", "btn btn-small", "Simulate");
    simBtn.type = "button";
    simBtn.addEventListener("click", () =>
      options.onSimulate(invoice.invoice_id, stageSelect.value),
    );
    actions.appendChild(stageSelect);
    actions.appendChild(simBtn);
  }

  if (actions.childNodes.length > 0) {
    container.appendChild(actions);
  }

  if (options.isSandbox === true && invoice.status === "awaiting_client") {
    container.appendChild(
      createElement(
        doc,
        "p",
        "sim-hint",
        "Sandbox tip: open the checkout URL and confirm token & network before simulating paid/overpaid/underpay.",
      ),
    );
  }
}

/**
 * Renders an error feedback box strictly via `textContent`.
 */
export function renderFeedbackError(doc, container, message, title = "Error") {
  clearChildren(container);
  container.hidden = false;
  container.className = "feedback feedback-err";
  container.appendChild(createElement(doc, "h3", "feedback-title", title));
  container.appendChild(createElement(doc, "p", "", message));
}

/**
 * Renders an informational/success feedback box strictly via `textContent`.
 */
export function renderFeedbackSuccess(doc, container, title, entries = [], codeBlockText = "") {
  clearChildren(container);
  container.hidden = false;
  container.className = "feedback feedback-ok";
  container.appendChild(createElement(doc, "h3", "feedback-title", title));
  if (entries.length > 0) {
    const list = createElement(doc, "ul", "kv-list");
    for (const entry of entries) {
      list.appendChild(createKvItem(doc, entry.label, entry.value, { mono: Boolean(entry.mono) }));
    }
    container.appendChild(list);
  }
  if (codeBlockText) {
    container.appendChild(createElement(doc, "pre", "code-block", codeBlockText));
  }
}

/**
 * Renders merchant balances into `container` via pure DOM nodes.
 */
export function renderBalances(doc, container, balances) {
  clearChildren(container);
  if (!Array.isArray(balances) || balances.length === 0) {
    container.appendChild(createElement(doc, "p", "hint", "No asset balances returned."));
    return;
  }
  for (const item of balances) {
    const tile = createElement(doc, "div", "balance-tile");
    tile.appendChild(createElement(doc, "div", "balance-asset", item.currency));
    tile.appendChild(createElement(doc, "div", "balance-amount mono", item.available));
    container.appendChild(tile);
  }
}

/**
 * Renders a list of invoice summary items into `container` via pure DOM nodes.
 */
export function renderInvoiceList(doc, container, items, options = {}) {
  if (!options.append) {
    clearChildren(container);
  }
  if (!Array.isArray(items) || items.length === 0) {
    if (!options.append) {
      container.appendChild(createElement(doc, "p", "hint", "No invoices found for this filter."));
    }
    return;
  }

  for (const item of items) {
    const card = createElement(doc, "div", "invoice-item");
    const header = createElement(doc, "div", "invoice-item-header");
    header.appendChild(createElement(doc, "span", "mono", item.invoice_id || "—"));
    const statusClass =
      item.status === "paid" || item.status === "paid_over"
        ? "badge badge-live"
        : item.status === "expired" || item.status === "cancelled" || item.status === "underpaid"
          ? "badge badge-err"
          : "badge badge-sandbox";
    header.appendChild(createElement(doc, "span", statusClass, item.status || "unknown"));
    card.appendChild(header);

    const summary = `${item.amount ?? "—"} ${item.currency ?? ""}${item.network ? ` (${item.network})` : ""}`;
    card.appendChild(createElement(doc, "div", "", summary));
    if (item.external_order_id) {
      card.appendChild(createElement(doc, "div", "hint mono", `Ref: ${item.external_order_id}`));
    }

    const actions = createElement(doc, "div", "result-actions");
    if (typeof options.onInspect === "function") {
      const inspectBtn = createElement(doc, "button", "btn btn-ghost btn-small", "Inspect");
      inspectBtn.type = "button";
      inspectBtn.addEventListener("click", () => options.onInspect(item.invoice_id));
      actions.appendChild(inspectBtn);
    }
    if (item.status === "awaiting_client" && typeof options.onCancel === "function") {
      const cancelBtn = createElement(doc, "button", "btn btn-danger btn-small", "Cancel");
      cancelBtn.type = "button";
      cancelBtn.addEventListener("click", () => options.onCancel(item.invoice_id));
      actions.appendChild(cancelBtn);
    }
    if (
      options.isSandbox === true &&
      (item.status === "awaiting_payment" || item.status === "underpaid_waiting") &&
      typeof options.onSimulate === "function"
    ) {
      const simBtn = createElement(doc, "button", "btn btn-small", "Simulate Paid");
      simBtn.type = "button";
      simBtn.addEventListener("click", () => options.onSimulate(item.invoice_id, "paid"));
      actions.appendChild(simBtn);
    }

    if (actions.childNodes.length > 0) {
      card.appendChild(actions);
    }
    container.appendChild(card);
  }
}

/**
 * Initializes the Microsoft Edge Side Panel / Toolbar Popup UI controller.
 * Accepts optional dependency overrides (`document`, `window`, `extApi`, `fetch`, `clipboard`, `surface`) for testing.
 */
export async function initPanel(overrides = {}) {
  const doc = overrides.document ?? globalThis.document;
  const win = overrides.window ?? globalThis.window;
  const extApi = overrides.extApi !== undefined ? overrides.extApi : getExtensionApi();
  const fetchImpl = overrides.fetch ?? globalThis.fetch;
  const clipboard = overrides.clipboard ?? globalThis.navigator?.clipboard;
  const appRoot = doc.getElementById("paymos-app");
  const surface = overrides.surface ?? appRoot?.dataset?.surface ?? "side_panel";

  let settings = await loadSettings(extApi);
  let cachedWindowId = await resolveCurrentWindowId(extApi);
  let settingsTicket = 0;
  let appliedSettingsVersion = 0;
  let nextInvoicesCursor = null;
  let userEditedInvoiceCurrency = false;
  let lastAppliedDefaultProjectId = "";
  const copyTimers = new WeakMap();

  // Header & navigation elements
  const modeBadge = doc.getElementById("mode-badge");
  const storageBadge = doc.getElementById("storage-badge");
  const configBanner = doc.getElementById("config-banner");
  const sidePanelFeedback = doc.getElementById("side-panel-feedback");
  const openSidePanelBtn = doc.getElementById("open-side-panel-btn");
  const quickSettingsBtn = doc.getElementById("quick-settings-btn");
  const bannerSettingsBtn = doc.getElementById("banner-settings-btn");

  const tabButtons = Array.from(doc.querySelectorAll('[role="tab"]'));
  const tabPanels = {
    invoice: doc.getElementById("panel-invoice"),
    activity: doc.getElementById("panel-activity"),
    webhook: doc.getElementById("panel-webhook"),
    settings: doc.getElementById("panel-settings"),
  };

  // Tab 1: Create invoice elements
  const createForm = doc.getElementById("create-invoice-form");
  const amountInput = doc.getElementById("invoice-amount");
  const amountHint = doc.getElementById("amount-precision-hint");
  const currencySelect = doc.getElementById("invoice-currency");
  const networkSelect = doc.getElementById("invoice-network");
  const projectInput = doc.getElementById("invoice-project-id");
  const titleInput = doc.getElementById("invoice-title");
  const descInput = doc.getElementById("invoice-description");
  const orderRefInput = doc.getElementById("invoice-order-ref");
  const feePercentInput = doc.getElementById("invoice-fee-percent");
  const createBtn = doc.getElementById("create-invoice-btn");
  const createResult = doc.getElementById("create-result");

  // Tab 2: Invoices & Balances elements
  const lookupForm = doc.getElementById("lookup-invoice-form");
  const lookupIdInput = doc.getElementById("lookup-invoice-id");
  const lookupBtn = doc.getElementById("lookup-invoice-btn");
  const lookupResult = doc.getElementById("lookup-result");
  const filterStatusSelect = doc.getElementById("filter-status");
  const filterLimitSelect = doc.getElementById("filter-limit");
  const loadInvoicesBtn = doc.getElementById("load-invoices-btn");
  const loadMoreBtn = doc.getElementById("load-more-invoices-btn");
  const invoicesFeedback = doc.getElementById("invoices-feedback");
  const invoicesList = doc.getElementById("invoices-list");
  const loadBalancesBtn = doc.getElementById("load-balances-btn");
  const balancesFeedback = doc.getElementById("balances-feedback");
  const balancesList = doc.getElementById("balances-list");

  // Tab 3: Webhook verifier elements
  const webhookForm = doc.getElementById("webhook-form");
  const webhookHeaderInput = doc.getElementById("webhook-header");
  const webhookBodyInput = doc.getElementById("webhook-body");
  const webhookSecretInput = doc.getElementById("webhook-secret");
  const webhookSecondaryInput = doc.getElementById("webhook-secondary-secret");
  const webhookToleranceInput = doc.getElementById("webhook-tolerance");
  const webhookNowInput = doc.getElementById("webhook-now");
  const webhookResult = doc.getElementById("webhook-result");

  // Tab 4: Settings elements
  const settingsForm = doc.getElementById("settings-form");
  const envSandboxRadio = doc.getElementById("env-sandbox");
  const envLiveRadio = doc.getElementById("env-live");
  const apiKeyInput = doc.getElementById("settings-api-key");
  const apiSecretInput = doc.getElementById("settings-api-secret");
  const payoutKeyInput = doc.getElementById("settings-payout-key");
  const payoutSecretInput = doc.getElementById("settings-payout-secret");
  const settingsProjectInput = doc.getElementById("settings-project-id");
  const settingsCurrencySelect = doc.getElementById("settings-default-currency");
  const settingsWebhookSecretInput = doc.getElementById("settings-webhook-secret");
  const persistSecretsCheckbox = doc.getElementById("settings-persist-secrets");
  const saveSettingsBtn = doc.getElementById("save-settings-btn");
  const testConnectionBtn = doc.getElementById("test-connection-btn");
  const clearCredentialsBtn = doc.getElementById("clear-credentials-btn");
  const settingsFeedback = doc.getElementById("settings-feedback");

  function switchTab(targetTab) {
    for (const btn of tabButtons) {
      const isTarget = btn.dataset.tab === targetTab;
      btn.classList.toggle("is-active", isTarget);
      btn.setAttribute("aria-selected", isTarget ? "true" : "false");
    }
    for (const [key, panel] of Object.entries(tabPanels)) {
      if (panel) panel.hidden = key !== targetTab;
    }
  }

  for (const btn of tabButtons) {
    btn.addEventListener("click", () => switchTab(btn.dataset.tab));
    btn.addEventListener("keydown", (event) => {
      const idx = tabButtons.indexOf(btn);
      if (event.key === "ArrowRight") {
        event.preventDefault();
        const next = tabButtons[(idx + 1) % tabButtons.length];
        next.focus();
        switchTab(next.dataset.tab);
      } else if (event.key === "ArrowLeft") {
        event.preventDefault();
        const prev = tabButtons[(idx - 1 + tabButtons.length) % tabButtons.length];
        prev.focus();
        switchTab(prev.dataset.tab);
      }
    });
  }

  quickSettingsBtn.addEventListener("click", () => switchTab("settings"));
  bannerSettingsBtn.addEventListener("click", () => switchTab("settings"));

  // Native Microsoft Edge Side Panel launch button (present in popup.html)
  if (openSidePanelBtn) {
    openSidePanelBtn.addEventListener("click", async () => {
      if (sidePanelFeedback) sidePanelFeedback.hidden = true;
      const canOpenDirect = typeof extApi?.sidePanel?.open === "function";

      if (canOpenDirect && Number.isSafeInteger(cachedWindowId) && cachedWindowId >= 0) {
        try {
          // Synchronous call before the first `await` preserves the browser user gesture.
          await extApi.sidePanel.open({ windowId: cachedWindowId });
          if (
            surface === "popup" &&
            overrides.closePopupOnSidePanelOpen !== false &&
            typeof win?.close === "function"
          ) {
            win.close();
          }
          return;
        } catch (err) {
          if (sidePanelFeedback) {
            renderFeedbackError(
              doc,
              sidePanelFeedback,
              formatSafeError(err, settings),
              "Edge Side Panel",
            );
          }
          return;
        }
      }

      try {
        const resolvedId =
          Number.isSafeInteger(cachedWindowId) && cachedWindowId >= 0
            ? cachedWindowId
            : await resolveCurrentWindowId(extApi);
        if (canOpenDirect && Number.isSafeInteger(resolvedId) && resolvedId >= 0) {
          cachedWindowId = resolvedId;
          await extApi.sidePanel.open({ windowId: resolvedId });
          if (
            surface === "popup" &&
            overrides.closePopupOnSidePanelOpen !== false &&
            typeof win?.close === "function"
          ) {
            win.close();
          }
          return;
        }
        if (
          typeof extApi?.runtime?.sendMessage === "function" &&
          Number.isSafeInteger(resolvedId) &&
          resolvedId >= 0
        ) {
          const response = await extApi.runtime.sendMessage({
            type: OPEN_SIDE_PANEL_MESSAGE_TYPE,
            windowId: resolvedId,
          });
          if (response?.ok) {
            if (
              surface === "popup" &&
              overrides.closePopupOnSidePanelOpen !== false &&
              typeof win?.close === "function"
            ) {
              win.close();
            }
            return;
          }
        }
        if (sidePanelFeedback) {
          renderFeedbackError(
            doc,
            sidePanelFeedback,
            "Edge Side Panel requires Microsoft Edge 116 or newer.",
            "Edge Side Panel",
          );
        }
      } catch (err) {
        if (sidePanelFeedback) {
          renderFeedbackError(
            doc,
            sidePanelFeedback,
            formatSafeError(err, settings),
            "Edge Side Panel",
          );
        }
      }
    });
  }

  // Toggle password reveal buttons
  for (const toggleBtn of doc.querySelectorAll(".toggle-secret-btn")) {
    toggleBtn.addEventListener("click", () => {
      const targetId = toggleBtn.getAttribute("data-target");
      const inputEl = targetId ? doc.getElementById(targetId) : null;
      if (!inputEl) return;
      const showing = inputEl.type === "text";
      inputEl.type = showing ? "password" : "text";
      toggleBtn.textContent = showing ? "Show" : "Hide";
      toggleBtn.setAttribute("aria-pressed", showing ? "false" : "true");
    });
  }

  function updateCurrencyUI() {
    const code = currencySelect.value;
    populateNetworkSelect(doc, networkSelect, code);
    if (isPaymosFiatCurrency(code)) {
      const decimals = getFiatMinorUnits(code);
      amountHint.textContent =
        decimals === 0
          ? `${code} is a zero-decimal currency (whole numbers only).`
          : `Up to ${decimals} decimal places for ${code}.`;
    } else if (code === "XAUT") {
      amountHint.textContent = "Up to 6 decimal places for gold-backed XAUT (Ethereum ERC20).";
    } else {
      const decimals = getCryptoInvoiceDecimals(code) ?? 2;
      amountHint.textContent = `Up to ${decimals} decimal places for ${code} stablecoin.`;
    }
  }

  function syncPlaceholdersWithEnv() {
    const isLive = envLiveRadio.checked;
    apiKeyInput.placeholder = isLive ? "pk_live_..." : "pk_test_...";
    apiSecretInput.placeholder = isLive ? "sk_live_..." : "sk_test_...";
    payoutKeyInput.placeholder = isLive ? "rk_live_..." : "rk_test_...";
    payoutSecretInput.placeholder = isLive ? "sk_live_..." : "sk_test_...";
  }

  envSandboxRadio.addEventListener("change", syncPlaceholdersWithEnv);
  envLiveRadio.addEventListener("change", syncPlaceholdersWithEnv);

  function applySettingsToUi(nextSettings, { isInitial = false, version = ++settingsTicket } = {}) {
    if (version < appliedSettingsVersion) return;
    appliedSettingsVersion = version;
    settings = nextSettings;
    const hasPaymentCreds = Boolean(settings.apiKey && settings.apiSecret);

    configBanner.hidden = hasPaymentCreds;

    if (!hasPaymentCreds) {
      modeBadge.textContent = "Not configured";
      modeBadge.className = "badge badge-muted";
    } else if (settings.environment === "live") {
      modeBadge.textContent = "Live";
      modeBadge.className = "badge badge-live";
    } else {
      modeBadge.textContent = "Sandbox";
      modeBadge.className = "badge badge-sandbox";
    }

    if (settings.storageBackend === "memory") {
      storageBadge.textContent = "In-memory (current view)";
      storageBadge.className = "badge badge-muted";
    } else if (settings.persistSecrets || settings.storageBackend === "local") {
      storageBadge.textContent = "Local";
      storageBadge.className = "badge badge-sandbox";
    } else {
      storageBadge.textContent = "Session";
      storageBadge.className = "badge badge-muted";
    }

    // Sync default projectId cleanly without overwriting user-entered project overrides
    const currentProjectValue = projectInput.value.trim();
    if (
      currentProjectValue === "" ||
      currentProjectValue === lastAppliedDefaultProjectId
    ) {
      projectInput.value = settings.projectId || "";
      lastAppliedDefaultProjectId = settings.projectId || "";
    }

    if (settings.defaultCurrency) {
      settingsCurrencySelect.value = settings.defaultCurrency;
      if (isInitial || !userEditedInvoiceCurrency) {
        currencySelect.value = settings.defaultCurrency;
        updateCurrencyUI();
      }
    }

    envLiveRadio.checked = settings.environment === "live";
    envSandboxRadio.checked = settings.environment !== "live";
    syncPlaceholdersWithEnv();

    apiKeyInput.value = settings.apiKey || "";
    apiSecretInput.value = settings.apiSecret || "";
    payoutKeyInput.value = settings.payoutApiKey || "";
    payoutSecretInput.value = settings.payoutApiSecret || "";
    settingsProjectInput.value = settings.projectId || "";
    settingsWebhookSecretInput.value = settings.webhookSecret || "";
    persistSecretsCheckbox.checked = Boolean(settings.persistSecrets);
  }

  function createPaymentClient() {
    if (!settings.apiKey || !settings.apiSecret) {
      throw new Error("Configure your Payment API Key and Secret in Settings first.");
    }
    return new PaymosClient({
      apiKey: settings.apiKey,
      apiSecret: settings.apiSecret,
      baseUrl: PAYMOS_API_ORIGIN,
      fetch: fetchImpl,
    });
  }

  function createPayoutClient() {
    if (!settings.payoutApiKey || !settings.payoutApiSecret) {
      throw new Error(
        "Configure an optional Payout API Key (rk_*) and Secret (sk_*) in Settings to read balances.",
      );
    }
    return new PaymosClient({
      apiKey: settings.payoutApiKey,
      apiSecret: settings.payoutApiSecret,
      baseUrl: PAYMOS_API_ORIGIN,
      fetch: fetchImpl,
    });
  }

  async function copyUrlToClipboard(url, buttonEl) {
    if (!isSafePaymosCheckoutUrl(url)) return;
    if (!buttonEl.dataset.origLabel) {
      buttonEl.dataset.origLabel = buttonEl.textContent || "Copy Payment Link";
    }
    const pendingTimer = copyTimers.get(buttonEl);
    if (pendingTimer !== undefined) {
      clearTimeout(pendingTimer);
      copyTimers.delete(buttonEl);
    }
    try {
      if (clipboard && typeof clipboard.writeText === "function") {
        await clipboard.writeText(url);
        buttonEl.textContent = "Copied";
        const timerId = setTimeout(() => {
          buttonEl.textContent = buttonEl.dataset.origLabel || "Copy Payment Link";
          copyTimers.delete(buttonEl);
        }, 1500);
        copyTimers.set(buttonEl, timerId);
      }
    } catch {
      buttonEl.textContent = "Copy unavailable";
      const timerId = setTimeout(() => {
        buttonEl.textContent = buttonEl.dataset.origLabel || "Copy Payment Link";
        copyTimers.delete(buttonEl);
      }, 1500);
      copyTimers.set(buttonEl, timerId);
    }
  }

  async function handleCancelInvoice(invoiceId, targetContainer) {
    try {
      const client = createPaymentClient();
      const updated = await client.cancelInvoice(invoiceId, "Cancelled from Paymos Edge extension");
      renderInvoiceCard(doc, targetContainer, updated, {
        heading: "Invoice Cancelled",
        isSandbox: client.isSandbox,
        onCopyUrl: copyUrlToClipboard,
        onSimulate: (id, stage) => handleSimulateInvoice(id, stage, targetContainer),
      });
    } catch (err) {
      renderFeedbackError(doc, targetContainer, formatSafeError(err, settings));
    }
  }

  async function handleSimulateInvoice(invoiceId, stage, targetContainer) {
    try {
      const client = createPaymentClient();
      const updated = await client.simulatePayment(invoiceId, stage);
      renderInvoiceCard(doc, targetContainer, updated, {
        heading: `Sandbox Payment Simulated (${stage})`,
        isSandbox: client.isSandbox,
        onCopyUrl: copyUrlToClipboard,
        onCancel: (id) => handleCancelInvoice(id, targetContainer),
        onSimulate: (id, nextStage) => handleSimulateInvoice(id, nextStage, targetContainer),
      });
    } catch (err) {
      renderFeedbackError(doc, targetContainer, formatSafeError(err, settings));
    }
  }

  // Initial select population
  populateCurrencySelect(doc, currencySelect, settings.defaultCurrency || "USD");
  populateCurrencySelect(doc, settingsCurrencySelect, settings.defaultCurrency || "USD");
  populateStatusFilter(doc, filterStatusSelect);
  currencySelect.addEventListener("change", () => {
    userEditedInvoiceCurrency = true;
    updateCurrencyUI();
  });
  applySettingsToUi(settings, { isInitial: true });

  // Tab 1 submit: Create invoice
  createForm.addEventListener("submit", async (event) => {
    event.preventDefault();
    createBtn.disabled = true;
    try {
      const client = createPaymentClient();
      const externalOrderId = orderRefInput.value.trim() || generateOrderRef();
      const invoice = await client.createInvoice({
        projectId: projectInput.value.trim() || settings.projectId,
        amount: amountInput.value.trim(),
        currency: currencySelect.value,
        network: networkSelect.disabled ? undefined : networkSelect.value || undefined,
        externalOrderId,
        title: titleInput.value.trim() || undefined,
        description: descInput.value.trim() || undefined,
        customerFeePercent: feePercentInput.value.trim() || undefined,
      });
      renderInvoiceCard(doc, createResult, invoice, {
        heading: "Invoice Created",
        isSandbox: client.isSandbox,
        onCopyUrl: copyUrlToClipboard,
        onCancel: (id) => handleCancelInvoice(id, createResult),
        onSimulate: (id, stage) => handleSimulateInvoice(id, stage, createResult),
      });
    } catch (err) {
      renderFeedbackError(doc, createResult, formatSafeError(err, settings));
    } finally {
      createBtn.disabled = false;
    }
  });

  // Tab 2: Single invoice lookup
  async function lookupInvoiceById(invoiceId) {
    lookupBtn.disabled = true;
    try {
      const client = createPaymentClient();
      const invoice = await client.getInvoice(invoiceId);
      renderInvoiceCard(doc, lookupResult, invoice, {
        heading: `Invoice ${invoice.invoice_id}`,
        isSandbox: client.isSandbox,
        onCopyUrl: copyUrlToClipboard,
        onCancel: (id) => handleCancelInvoice(id, lookupResult),
        onSimulate: (id, stage) => handleSimulateInvoice(id, stage, lookupResult),
      });
    } catch (err) {
      renderFeedbackError(doc, lookupResult, formatSafeError(err, settings));
    } finally {
      lookupBtn.disabled = false;
    }
  }

  lookupForm.addEventListener("submit", async (event) => {
    event.preventDefault();
    await lookupInvoiceById(lookupIdInput.value.trim());
  });

  // Tab 2: List invoices
  async function fetchInvoicesPage({ append = false } = {}) {
    loadInvoicesBtn.disabled = true;
    loadMoreBtn.disabled = true;
    invoicesFeedback.hidden = true;
    try {
      const client = createPaymentClient();
      const page = await client.listInvoices({
        projectId: settings.projectId || undefined,
        status: filterStatusSelect.value || undefined,
        limit: Number(filterLimitSelect.value) || 10,
        cursor: append && nextInvoicesCursor ? nextInvoicesCursor : undefined,
      });
      nextInvoicesCursor = page.next_cursor;
      loadMoreBtn.hidden = !nextInvoicesCursor;
      renderInvoiceList(doc, invoicesList, page.items, {
        append,
        isSandbox: client.isSandbox,
        onInspect: (id) => {
          lookupIdInput.value = id;
          lookupInvoiceById(id);
        },
        onCancel: (id) => handleCancelInvoice(id, lookupResult),
        onSimulate: (id, stage) => handleSimulateInvoice(id, stage, lookupResult),
      });
    } catch (err) {
      renderFeedbackError(doc, invoicesFeedback, formatSafeError(err, settings));
    } finally {
      loadInvoicesBtn.disabled = false;
      loadMoreBtn.disabled = false;
    }
  }

  loadInvoicesBtn.addEventListener("click", () => {
    nextInvoicesCursor = null;
    fetchInvoicesPage({ append: false });
  });
  loadMoreBtn.addEventListener("click", () => fetchInvoicesPage({ append: true }));

  // Tab 2: Load balances
  loadBalancesBtn.addEventListener("click", async () => {
    loadBalancesBtn.disabled = true;
    balancesFeedback.hidden = true;
    try {
      const client = createPayoutClient();
      const balances = await client.getBalances();
      renderBalances(doc, balancesList, balances);
    } catch (err) {
      clearChildren(balancesList);
      renderFeedbackError(doc, balancesFeedback, formatSafeError(err, settings));
    } finally {
      loadBalancesBtn.disabled = false;
    }
  });

  // Tab 3: Offline webhook verification
  webhookForm.addEventListener("submit", async (event) => {
    event.preventDefault();
    try {
      const primarySecret = webhookSecretInput.value.trim() || settings.webhookSecret;
      const secondarySecret = webhookSecondaryInput.value.trim();
      const secretArg = secondarySecret
        ? [primarySecret, secondarySecret].filter(Boolean)
        : primarySecret;

      const toleranceRaw = webhookToleranceInput.value.trim();
      const toleranceSeconds = toleranceRaw === "" ? 300 : Number(toleranceRaw);
      const nowRaw = webhookNowInput.value.trim();
      const nowSeconds = nowRaw === "" ? undefined : Number(nowRaw);

      const res = await verifyAndInspectWebhook({
        secret: secretArg,
        signatureHeader: webhookHeaderInput.value.trim(),
        rawBody: webhookBodyInput.value,
        toleranceSeconds,
        nowSeconds,
      });

      if (!res.ok) {
        renderFeedbackError(
          doc,
          webhookResult,
          `${res.message} (stage: ${res.stage}, reason: ${res.reason})`,
          "Webhook Verification Failed",
        );
        return;
      }

      renderFeedbackSuccess(
        doc,
        webhookResult,
        "Valid Paymos Webhook Signature",
        [
          { label: "Event ID", value: res.eventId, mono: true },
          {
            label: "Event Type",
            value: `${res.eventType}${res.knownEventType ? " (canonical)" : " (custom/unknown)"}`,
            mono: true,
          },
          { label: "Schema Version", value: String(res.version) },
          { label: "Matched v1 Index", value: String(res.verification.matchedIndex) },
          { label: "Timestamp Skew", value: `${res.verification.skewSeconds}s` },
        ],
        JSON.stringify(res.data, null, 2),
      );
    } catch (err) {
      renderFeedbackError(doc, webhookResult, formatSafeError(err, settings));
    }
  });

  // Tab 4: Save settings
  settingsForm.addEventListener("submit", async (event) => {
    event.preventDefault();
    saveSettingsBtn.disabled = true;
    clearCredentialsBtn.disabled = true;
    try {
      const saved = await saveSettings(extApi, {
        environment: envLiveRadio.checked ? "live" : "sandbox",
        apiKey: apiKeyInput.value,
        apiSecret: apiSecretInput.value,
        payoutApiKey: payoutKeyInput.value,
        payoutApiSecret: payoutSecretInput.value,
        projectId: settingsProjectInput.value,
        defaultCurrency: settingsCurrencySelect.value,
        webhookSecret: settingsWebhookSecretInput.value,
        persistSecrets: persistSecretsCheckbox.checked,
      });
      const opVersion = ++settingsTicket;
      applySettingsToUi(saved, { version: opVersion });
      const storageSummary =
        saved.storageBackend === "memory"
          ? "In-memory (current view only)"
          : saved.persistSecrets
            ? "Persistent local storage (opt-in)"
            : "Session memory only (cleared when Microsoft Edge closes)";
      renderFeedbackSuccess(doc, settingsFeedback, "Settings Saved", [
        { label: "Environment", value: saved.environment === "live" ? "Live" : "Sandbox" },
        { label: "API Origin", value: PAYMOS_API_ORIGIN, mono: true },
        { label: "Credential Storage", value: storageSummary },
      ]);
    } catch (err) {
      renderFeedbackError(doc, settingsFeedback, formatSafeError(err, settings));
    } finally {
      saveSettingsBtn.disabled = false;
      clearCredentialsBtn.disabled = false;
    }
  });

  // Tab 4: Test GET /v1/time
  testConnectionBtn.addEventListener("click", async () => {
    testConnectionBtn.disabled = true;
    try {
      const res = await fetchServerTime({
        baseUrl: PAYMOS_API_ORIGIN,
        fetch: fetchImpl,
      });
      renderFeedbackSuccess(doc, settingsFeedback, "API Connection OK", [
        { label: "Origin", value: res.origin, mono: true },
        { label: "Server Unix Time", value: String(res.serverTime), mono: true },
        { label: "Local Clock Skew", value: `${res.skewSeconds}s` },
      ]);
    } catch (err) {
      renderFeedbackError(doc, settingsFeedback, formatSafeError(err, settings));
    } finally {
      testConnectionBtn.disabled = false;
    }
  });

  // Tab 4: Clear credentials
  clearCredentialsBtn.addEventListener("click", async () => {
    saveSettingsBtn.disabled = true;
    clearCredentialsBtn.disabled = true;
    try {
      const cleared = await clearCredentials(extApi);
      const opVersion = ++settingsTicket;
      applySettingsToUi(cleared, { version: opVersion });
      renderFeedbackSuccess(
        doc,
        settingsFeedback,
        "Credentials Cleared",
        [{ label: "Status", value: "Removed all API & webhook secrets from session, memory, and local storage." }],
      );
    } catch (err) {
      renderFeedbackError(doc, settingsFeedback, formatSafeError(err, settings));
    } finally {
      saveSettingsBtn.disabled = false;
      clearCredentialsBtn.disabled = false;
    }
  });

  const unsubscribe = subscribeStorageChanges(
    extApi,
    (refreshed, version) => {
      applySettingsToUi(refreshed, { version });
    },
    { getVersion: () => ++settingsTicket },
  );

  return {
    surface,
    switchTab,
    getSettings: () => ({ ...settings }),
    destroy: () => unsubscribe(),
  };
}
