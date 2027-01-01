import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { describe, expect, it } from "vitest";
import {
  EXPECTED_EXTENSION_CSP,
  EXPECTED_MINIMUM_CHROME_VERSION,
  EXPECTED_STORE_LOGO_SIZE,
  EXTENSION_ZIP_ENTRIES,
  MAX_MANIFEST_DESCRIPTION_LENGTH,
  lintPackagedSource,
  listExtensionFiles,
  packExtension,
  validateManifest,
  verifyPngDimensions,
  verifyZipArchive,
} from "../scripts/build_zip.mjs";

const rootDir = resolve(".");

describe("Microsoft Edge Manifest V3, sidePanel, icons, and deterministic ZIP packaging", () => {
  it("validates extension/manifest.json for Edge 116+ MV3, native side_panel, background module, least-privilege permissions, single host, and hardened CSP", () => {
    const pkg = JSON.parse(readFileSync(resolve(rootDir, "package.json"), "utf8"));
    const manifest = JSON.parse(readFileSync(resolve(rootDir, "extension/manifest.json"), "utf8"));

    expect(validateManifest(manifest, pkg.version)).toEqual([]);
    expect(manifest.manifest_version).toBe(3);
    expect(manifest.name).toBe("Paymos Crypto Payments");
    expect(manifest.short_name).toBe("Paymos");
    expect(manifest.version).toBe(pkg.version);
    expect(manifest.version).toMatch(/^\d+\.\d+\.\d+$/);
    expect(manifest.minimum_chrome_version).toBe(EXPECTED_MINIMUM_CHROME_VERSION);
    expect(manifest.description.length).toBeGreaterThan(0);
    expect(manifest.description.length).toBeLessThanOrEqual(MAX_MANIFEST_DESCRIPTION_LENGTH);
    expect(manifest.homepage_url).toBe("https://paymos.io/docs/overview");
    expect(manifest.action.default_popup).toBe("popup.html");
    expect(manifest.side_panel.default_path).toBe("panel.html");
    expect(manifest.background).toEqual({
      service_worker: "background.js",
      type: "module",
    });
    expect(manifest.sidebar_action).toBeUndefined();
    expect([...manifest.permissions].sort()).toEqual(["sidePanel", "storage"]);
    expect(manifest.host_permissions).toEqual(["https://api.paymos.io/*"]);
    expect(manifest.content_security_policy.extension_pages).toBe(EXPECTED_EXTENSION_CSP);

    // Reject descriptions > 132 characters, over-broad permissions, or wrong manifest keys
    expect(
      validateManifest({ ...manifest, description: "a".repeat(133) }, pkg.version).join("\n"),
    ).toMatch(/132/);
    expect(
      validateManifest({ ...manifest, permissions: ["storage", "sidePanel", "tabs"] }, pkg.version)
        .join("\n"),
    ).toMatch(/least-privilege/);
    expect(
      validateManifest({ ...manifest, sidebar_action: { default_panel: "panel.html" } }, pkg.version)
        .join("\n"),
    ).toMatch(/sidebar_action/);
  });

  it("verifies real 16/32/48/128 extension icons and 300x300 Edge Partner Center store logo PNGs", () => {
    for (const size of [16, 32, 48, 128]) {
      const iconBytes = readFileSync(resolve(rootDir, `extension/icons/icon-${size}.png`));
      expect(verifyPngDimensions(iconBytes, size, `icon-${size}.png`)).toBeNull();
    }

    const storeLogoBytes = readFileSync(resolve(rootDir, "store/store-logo-300.png"));
    expect(
      verifyPngDimensions(storeLogoBytes, EXPECTED_STORE_LOGO_SIZE, "store-logo-300.png"),
    ).toBeNull();
  });

  it("confirms extension/ contains strictly allowlisted runtime files with zero stray artifacts", () => {
    const actualFiles = listExtensionFiles(resolve(rootDir, "extension"));
    expect(actualFiles).toEqual([...EXTENSION_ZIP_ENTRIES]);
  });

  it("builds a byte-deterministic dist/edge-paymos-<version>.zip rooted at manifest.json containing strictly extension/ files", () => {
    const pkg = JSON.parse(readFileSync(resolve(rootDir, "package.json"), "utf8"));
    const first = packExtension(rootDir);
    const firstBytes = readFileSync(first.zipPath);

    const second = packExtension(rootDir);
    const secondBytes = readFileSync(second.zipPath);

    expect(first.zipName).toBe(`edge-paymos-${pkg.version}.zip`);
    expect(first.sha256).toBe(second.sha256);
    expect(firstBytes.equals(secondBytes)).toBe(true);

    const entries = verifyZipArchive(firstBytes);
    const entryNames = entries.map((e) => e.name).sort();
    expect(entryNames).toEqual([...EXTENSION_ZIP_ENTRIES]);
    expect(entryNames).toContain("manifest.json");
    expect(entryNames).toContain("background.js");
    expect(entryNames).toContain("popup.html");
    expect(entryNames).toContain("panel.html");

    for (const entry of entries) {
      expect(entry.name.startsWith(".")).toBe(false);
      expect(entry.name.includes("/.")).toBe(false);
      expect(entry.name.includes("node_modules")).toBe(false);
      expect(entry.name.startsWith("tests/")).toBe(false);
      expect(entry.name.startsWith("store/")).toBe(false);
      expect(entry.name).not.toBe("package.json");
      expect(entry.name).not.toBe("package-lock.json");

      if (!entry.name.endsWith(".png")) {
        const text = entry.data.toString("utf8");
        expect(lintPackagedSource(entry.name, text)).toEqual([]);
      }
    }
  });

  it("static linter detects forbidden DOM sinks, eval, inline scripts, inline handlers, inline styles, javascript: URLs, and sidePanel API typos", () => {
    expect(lintPackagedSource("a.js", "el.innerHTML = x")).toHaveLength(1);
    expect(lintPackagedSource("a.js", "eval('1+1')")).toHaveLength(1);
    expect(lintPackagedSource("a.js", "new Function('return 1')")).toHaveLength(1);
    expect(
      lintPackagedSource("background.js", "setPanelBehavior({ openPanelOnActionIconClick: true })"),
    ).toHaveLength(1);
    expect(lintPackagedSource("a.html", "<script>alert(1)</script>")).toHaveLength(1);
    expect(lintPackagedSource("a.html", '<button onclick="x()">Hi</button>')).toHaveLength(1);
    expect(lintPackagedSource("a.html", '<div style="color:red">x</div>')).toHaveLength(1);
    expect(lintPackagedSource("a.html", "<style>body{color:red}</style>")).toHaveLength(1);
    expect(lintPackagedSource("a.html", '<a href="javascript:void(0)">x</a>')).toHaveLength(1);
  });
});
