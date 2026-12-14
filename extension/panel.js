/**
 * Native Microsoft Edge Side Panel (`side_panel.default_path`) entrypoint.
 */

import { initPanel } from "./lib/ui.js";

if (
  typeof globalThis.document !== "undefined" &&
  globalThis.document.getElementById("paymos-app") &&
  !globalThis.__PAYMOS_DISABLE_AUTOBOOT__
) {
  if (globalThis.document.readyState === "loading") {
    globalThis.document.addEventListener("DOMContentLoaded", () => {
      void initPanel({ surface: "side_panel" });
    });
  } else {
    void initPanel({ surface: "side_panel" });
  }
}
