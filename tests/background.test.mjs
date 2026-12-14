import { beforeEach, describe, expect, it, vi } from "vitest";

globalThis.__PAYMOS_DISABLE_BACKGROUND_AUTOBOOT__ = true;

const {
  OPEN_SIDE_PANEL_MESSAGE_TYPE,
  configureSidePanelBehavior,
  openSidePanelForWindow,
  registerBackgroundListeners,
} = await import("../extension/background.js");

function createMockEdgeApi(overrides = {}) {
  const installedListeners = new Set();
  const startupListeners = new Set();
  const messageListeners = new Set();

  const setPanelBehavior = vi.fn(async () => undefined);
  const openSidePanel = vi.fn(async () => undefined);

  const api = {
    runtime: {
      id: "edge-paymos-ext-id",
      onInstalled: {
        addListener: vi.fn((fn) => installedListeners.add(fn)),
        removeListener: vi.fn((fn) => installedListeners.delete(fn)),
      },
      onStartup: {
        addListener: vi.fn((fn) => startupListeners.add(fn)),
        removeListener: vi.fn((fn) => startupListeners.delete(fn)),
      },
      onMessage: {
        addListener: vi.fn((fn) => messageListeners.add(fn)),
        removeListener: vi.fn((fn) => messageListeners.delete(fn)),
      },
    },
    sidePanel: {
      setPanelBehavior,
      open: openSidePanel,
    },
    ...overrides,
  };

  return {
    api,
    installedListeners,
    startupListeners,
    messageListeners,
    setPanelBehavior,
    openSidePanel,
  };
}

describe("Microsoft Edge MV3 background service worker (chrome.sidePanel)", () => {
  beforeEach(() => {
    vi.clearAllMocks();
  });

  it("configures chrome.sidePanel.setPanelBehavior({ openPanelOnActionClick: false }) cleanly", async () => {
    const { api, setPanelBehavior } = createMockEdgeApi();
    const res = await configureSidePanelBehavior(api);
    expect(res).toEqual({ ok: true });
    expect(setPanelBehavior).toHaveBeenCalledTimes(1);
    expect(setPanelBehavior).toHaveBeenCalledWith({ openPanelOnActionClick: false });
  });

  it("handles missing sidePanel API or rejected setPanelBehavior without throwing unhandled errors", async () => {
    const missingRes = await configureSidePanelBehavior({ runtime: {} });
    expect(missingRes).toEqual({ ok: false, reason: "side_panel_unavailable" });

    const failingApi = {
      sidePanel: {
        setPanelBehavior: vi.fn(async () => {
          throw new Error("Simulated Edge API error");
        }),
      },
    };
    const failRes = await configureSidePanelBehavior(failingApi);
    expect(failRes).toEqual({ ok: false, reason: "configure_failed" });
  });

  it("validates windowId and opens the Edge Side Panel synchronously before any await", async () => {
    const callOrder = [];
    const api = {
      sidePanel: {
        open: vi.fn((opts) => {
          callOrder.push(`open:${opts.windowId}`);
          return Promise.resolve();
        }),
      },
    };

    const openPromise = openSidePanelForWindow(api, 42);
    callOrder.push("after-sync-call");
    const result = await openPromise;

    expect(result).toEqual({ ok: true });
    expect(callOrder).toEqual(["open:42", "after-sync-call"]);

    for (const invalidId of [null, undefined, -1, "42", Number.NaN, 1.5]) {
      const bad = await openSidePanelForWindow(api, invalidId);
      expect(bad).toEqual({ ok: false, reason: "invalid_window_id" });
    }
  });

  it("registers onInstalled, onStartup, and onMessage listeners and configures sidePanel on lifecycle events", async () => {
    const { api, installedListeners, startupListeners, setPanelBehavior } = createMockEdgeApi();
    const handle = registerBackgroundListeners(api);

    expect(handle.registered).toBe(true);
    expect(setPanelBehavior).toHaveBeenCalledTimes(1);
    expect(installedListeners.size).toBe(1);
    expect(startupListeners.size).toBe(1);

    for (const fn of installedListeners) fn({ reason: "install" });
    for (const fn of startupListeners) fn();
    expect(setPanelBehavior).toHaveBeenCalledTimes(3);

    handle.cleanup();
    expect(installedListeners.size).toBe(0);
    expect(startupListeners.size).toBe(0);
  });

  it("handles internal paymos:openSidePanel message synchronously to preserve user gesture", async () => {
    const callOrder = [];
    const { api, messageListeners } = createMockEdgeApi({
      sidePanel: {
        setPanelBehavior: vi.fn(async () => undefined),
        open: vi.fn((opts) => {
          callOrder.push(`sidePanel.open:${opts.windowId}`);
          return Promise.resolve();
        }),
      },
    });
    const handle = registerBackgroundListeners(api);
    const [listener] = [...messageListeners];

    const responsePromise = new Promise((resolve) => {
      const keepAlive = listener(
        { type: OPEN_SIDE_PANEL_MESSAGE_TYPE, windowId: 77 },
        { id: "edge-paymos-ext-id" },
        resolve,
      );
      callOrder.push("listener-returned");
      expect(keepAlive).toBe(true);
    });

    const response = await responsePromise;
    expect(response).toEqual({ ok: true });
    expect(callOrder).toEqual(["sidePanel.open:77", "listener-returned"]);

    handle.cleanup();
  });

  it("fails closed on untrusted, missing, or empty senders, missing runtime.id, tab senders, and unknown messages", () => {
    const { api, messageListeners, openSidePanel } = createMockEdgeApi();
    const handle = registerBackgroundListeners(api);
    const [listener] = [...messageListeners];
    const sendResponse = vi.fn();

    expect(
      listener(
        { type: OPEN_SIDE_PANEL_MESSAGE_TYPE, windowId: 10 },
        { id: "foreign-extension-id" },
        sendResponse,
      ),
    ).toBe(false);

    expect(
      listener({ type: OPEN_SIDE_PANEL_MESSAGE_TYPE, windowId: 10 }, undefined, sendResponse),
    ).toBe(false);

    expect(
      listener({ type: OPEN_SIDE_PANEL_MESSAGE_TYPE, windowId: 10 }, {}, sendResponse),
    ).toBe(false);

    expect(
      listener({ type: OPEN_SIDE_PANEL_MESSAGE_TYPE, windowId: 10 }, { id: "" }, sendResponse),
    ).toBe(false);

    expect(
      listener(
        { type: OPEN_SIDE_PANEL_MESSAGE_TYPE, windowId: 10 },
        { id: "edge-paymos-ext-id", tab: { id: 9 } },
        sendResponse,
      ),
    ).toBe(false);

    expect(
      listener({ type: "unrelated:message" }, { id: "edge-paymos-ext-id" }, sendResponse),
    ).toBe(false);

    expect(openSidePanel).not.toHaveBeenCalled();
    expect(sendResponse).not.toHaveBeenCalled();

    handle.cleanup();

    // Also fail closed when extApi.runtime.id itself is missing or empty
    for (const missingRuntimeId of [undefined, ""]) {
      const noIdMock = createMockEdgeApi();
      noIdMock.api.runtime.id = missingRuntimeId;
      const noIdHandle = registerBackgroundListeners(noIdMock.api);
      const [noIdListener] = [...noIdMock.messageListeners];
      const noIdSendResponse = vi.fn();

      expect(
        noIdListener(
          { type: OPEN_SIDE_PANEL_MESSAGE_TYPE, windowId: 10 },
          { id: missingRuntimeId },
          noIdSendResponse,
        ),
      ).toBe(false);
      expect(noIdMock.openSidePanel).not.toHaveBeenCalled();
      expect(noIdSendResponse).not.toHaveBeenCalled();
      noIdHandle.cleanup();
    }
  });
});
