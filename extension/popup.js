/**
 * Toolbar Popup (`action.default_popup`) entrypoint for Microsoft Edge MV3.
 */

import { initPanel } from "./lib/ui.js";

if (
  typeof globalThis.document !== "undefined" &&
  globalThis.document.getElementById("paymos-app") &&
  !globalThis.__PAYMOS_DISABLE_AUTOBOOT__
) {
  if (globalThis.document.readyState === "loading") {
    globalThis.document.addEventListener("DOMContentLoaded", () => {
      void initPanel({ surface: "popup" });
    });
  } else {
    void initPanel({ surface: "popup" });
  }
}
