/**
 * Microsoft Edge Manifest V3 background service worker for Paymos Crypto Payments.
 *
 * Responsibilities:
 * - Configures native Edge Side Panel behavior (`openPanelOnActionClick: false`) so clicking
 *   the toolbar action opens the quick popup (`popup.html`) while keeping the persistent Edge
 *   Side Panel (`panel.html`) launchable on demand via `chrome.sidePanel.open({ windowId })`.
 * - Handles internal extension messages from the popup to open the Edge Side Panel while
 *   preserving user-gesture propagation (zero `await` before calling `sidePanel.open`).
 * - Stores zero mutable state in service worker globals (MV3 service workers are ephemeral).
 */

export const OPEN_SIDE_PANEL_MESSAGE_TYPE = "paymos:openSidePanel";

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
 * Configures Edge Side Panel behavior so toolbar clicks open `popup.html` and the popup's
 * Side Panel button opens `panel.html` cleanly on demand.
 */
export async function configureSidePanelBehavior(extApi = getExtensionApi()) {
  const setBehavior = extApi?.sidePanel?.setPanelBehavior;
  if (typeof setBehavior !== "function") {
    return { ok: false, reason: "side_panel_unavailable" };
  }
  try {
    await setBehavior.call(extApi.sidePanel, { openPanelOnActionClick: false });
    return { ok: true };
  } catch {
    return { ok: false, reason: "configure_failed" };
  }
}

/**
 * Opens the native Microsoft Edge Side Panel for a validated numeric `windowId`.
 * Calls `sidePanel.open` synchronously before the first `await` so the user gesture is preserved.
 */
export async function openSidePanelForWindow(extApi, windowId) {
  const openFn = extApi?.sidePanel?.open;
  if (typeof openFn !== "function") {
    return { ok: false, reason: "side_panel_unavailable" };
  }
  if (!Number.isSafeInteger(windowId) || windowId < 0) {
    return { ok: false, reason: "invalid_window_id" };
  }
  try {
    await openFn.call(extApi.sidePanel, { windowId });
    return { ok: true };
  } catch {
    return { ok: false, reason: "open_failed" };
  }
}

/**
 * Registers MV3 lifecycle and internal message listeners on the service worker.
 */
export function registerBackgroundListeners(extApi = getExtensionApi()) {
  if (!extApi) {
    return { registered: false, cleanup: () => undefined };
  }

  const onInstalledHandler = () => {
    void configureSidePanelBehavior(extApi);
  };

  const onStartupHandler = () => {
    void configureSidePanelBehavior(extApi);
  };

  const onMessageHandler = (message, sender, sendResponse) => {
    if (!message || typeof message !== "object") {
      return false;
    }
    if (message.type !== OPEN_SIDE_PANEL_MESSAGE_TYPE) {
      return false;
    }
    const ownExtensionId = extApi.runtime?.id;
    if (!ownExtensionId || !sender || sender.id !== ownExtensionId || sender.tab !== undefined) {
      return false;
    }

    // Invoke `sidePanel.open` synchronously on this turn before any async gap to preserve user gesture.
    const openPromise = openSidePanelForWindow(extApi, message.windowId);
    (async () => {
      try {
        const result = await openPromise;
        if (typeof sendResponse === "function") {
          sendResponse(result);
        }
      } catch {
        if (typeof sendResponse === "function") {
          sendResponse({ ok: false, reason: "open_failed" });
        }
      }
    })();

    return true;
  };

  if (typeof extApi.runtime?.onInstalled?.addListener === "function") {
    extApi.runtime.onInstalled.addListener(onInstalledHandler);
  }
  if (typeof extApi.runtime?.onStartup?.addListener === "function") {
    extApi.runtime.onStartup.addListener(onStartupHandler);
  }
  if (typeof extApi.runtime?.onMessage?.addListener === "function") {
    extApi.runtime.onMessage.addListener(onMessageHandler);
  }

  void configureSidePanelBehavior(extApi);

  return {
    registered: true,
    cleanup: () => {
      extApi.runtime?.onInstalled?.removeListener?.(onInstalledHandler);
      extApi.runtime?.onStartup?.removeListener?.(onStartupHandler);
      extApi.runtime?.onMessage?.removeListener?.(onMessageHandler);
    },
  };
}

if (!globalThis.__PAYMOS_DISABLE_BACKGROUND_AUTOBOOT__) {
  registerBackgroundListeners(getExtensionApi());
}
