/**
 * Deterministic pure-Node PKZIP packager and Microsoft Edge Add-ons
 * (`microsoftedge.microsoft.com/addons`) pre-flight verifier for `edge-paymos`.
 *
 * Builds `dist/edge-paymos-<version>.zip` containing strictly `extension/` files
 * rooted at `manifest.json` with:
 * - Fixed DOS timestamp (2026-01-01 00:00:00 UTC) and lexicographic entry sorting
 * - Zero `node_modules`, tests, dotfiles, `store/`, or dev artifacts inside the ZIP
 * - Strict MV3 + `minimum_chrome_version: "116"` + native `side_panel` + `background` module
 *   + narrow least-privilege permissions (`["sidePanel", "storage"]`, `["https://api.paymos.io/*"]`)
 *   + hardened CSP + <=132 char description validation
 * - PNG header and exact icon dimension verification (16, 32, 48, 128 + 300x300 store logo)
 * - Static source audit forbidding unsafe DOM sinks, `eval`, inline scripts, and MV3 API typos
 */

import { createHash } from "node:crypto";
import { mkdirSync, readdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, join, relative, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { deflateRawSync, inflateRawSync } from "node:zlib";

const __dirname = dirname(fileURLToPath(import.meta.url));
const defaultRootDir = resolve(__dirname, "..");

// Fixed DOS timestamp: 2026-01-01 00:00:00 UTC
// DOS date = ((2026 - 1980) << 9) | (1 << 5) | 1 = 0x5C21
const DETERMINISTIC_DOS_TIME = 0x0000;
const DETERMINISTIC_DOS_DATE = 0x5c21;
const PNG_MAGIC = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);

export const EXPECTED_EXTENSION_CSP =
  "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src https://api.paymos.io; object-src 'none'; base-uri 'none'; form-action 'none';";

export const MAX_MANIFEST_DESCRIPTION_LENGTH = 132;
export const EXPECTED_MINIMUM_CHROME_VERSION = "116";
export const EXPECTED_STORE_LOGO_SIZE = 300;

const EXPECTED_ICON_DIMENSIONS = Object.freeze({
  "icons/icon-16.png": 16,
  "icons/icon-32.png": 32,
  "icons/icon-48.png": 48,
  "icons/icon-128.png": 128,
});

/**
 * Exact allowlisted `extension/` source-to-ZIP entry mapping (rooted at `manifest.json`).
 * Strictly contains ONLY extension runtime files — zero tests, `node_modules`, or dev files.
 */
export const PACKAGED_FILE_MAP = Object.freeze([
  { source: "extension/background.js", zipPath: "background.js" },
  { source: "extension/icons/icon-16.png", zipPath: "icons/icon-16.png" },
  { source: "extension/icons/icon-32.png", zipPath: "icons/icon-32.png" },
  { source: "extension/icons/icon-48.png", zipPath: "icons/icon-48.png" },
  { source: "extension/icons/icon-128.png", zipPath: "icons/icon-128.png" },
  { source: "extension/lib/api.js", zipPath: "lib/api.js" },
  { source: "extension/lib/constants.js", zipPath: "lib/constants.js" },
  { source: "extension/lib/crypto.js", zipPath: "lib/crypto.js" },
  { source: "extension/lib/storage.js", zipPath: "lib/storage.js" },
  { source: "extension/lib/ui.js", zipPath: "lib/ui.js" },
  { source: "extension/lib/webhook.js", zipPath: "lib/webhook.js" },
  { source: "extension/manifest.json", zipPath: "manifest.json" },
  { source: "extension/panel.css", zipPath: "panel.css" },
  { source: "extension/panel.html", zipPath: "panel.html" },
  { source: "extension/panel.js", zipPath: "panel.js" },
  { source: "extension/popup.html", zipPath: "popup.html" },
  { source: "extension/popup.js", zipPath: "popup.js" },
]);

export const EXTENSION_ZIP_ENTRIES = Object.freeze(
  PACKAGED_FILE_MAP.map((item) => item.zipPath).sort(),
);

const FORBIDDEN_JS_PATTERNS = [
  { label: "innerHTML", re: /\binnerHTML\b/ },
  { label: "outerHTML", re: /\bouterHTML\b/ },
  { label: "insertAdjacentHTML", re: /\binsertAdjacentHTML\b/ },
  { label: "document.write", re: /\bdocument\.write(?:ln)?\s*\(/ },
  { label: "eval()", re: /\beval\s*\(/ },
  { label: "Function constructor", re: /\b(?:new\s+)?Function\s*\(/ },
  { label: "openPanelOnActionIconClick typo", re: /\bopenPanelOnActionIconClick\b/ },
];

const FORBIDDEN_HTML_PATTERNS = [
  { label: "inline <script> without src", re: /<script\b(?![^>]*\bsrc=)[^>]*>/i },
  { label: "inline on* event handler", re: /\son[a-z]+\s*=/i },
  { label: "inline style attribute", re: /\sstyle\s*=/i },
  { label: "inline <style> element", re: /<style\b/i },
  { label: "javascript: URL", re: /javascript:/i },
];

const CRC32_TABLE = (() => {
  const table = new Uint32Array(256);
  for (let i = 0; i < 256; i += 1) {
    let c = i;
    for (let k = 0; k < 8; k += 1) {
      c = (c & 1) !== 0 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
    }
    table[i] = c >>> 0;
  }
  return table;
})();

export function crc32(buffer) {
  let crc = 0xffffffff;
  for (let i = 0; i < buffer.length; i += 1) {
    crc = CRC32_TABLE[(crc ^ buffer[i]) & 0xff] ^ (crc >>> 8);
  }
  return (crc ^ 0xffffffff) >>> 0;
}

export function verifyPngDimensions(buffer, expectedSize, label) {
  if (!Buffer.isBuffer(buffer) || buffer.length < 24 || !buffer.subarray(0, 8).equals(PNG_MAGIC)) {
    return `${label}: invalid PNG signature.`;
  }
  const chunkType = buffer.subarray(12, 16).toString("ascii");
  if (chunkType !== "IHDR") {
    return `${label}: missing PNG IHDR chunk.`;
  }
  const width = buffer.readUInt32BE(16);
  const height = buffer.readUInt32BE(20);
  if (width !== expectedSize || height !== expectedSize) {
    return `${label}: expected ${expectedSize}x${expectedSize} PNG, got ${width}x${height}.`;
  }
  return null;
}

export function listExtensionFiles(extensionDir) {
  const found = [];
  function walk(currentDir) {
    for (const entry of readdirSync(currentDir, { withFileTypes: true })) {
      const fullPath = join(currentDir, entry.name);
      if (entry.isDirectory()) {
        walk(fullPath);
      } else if (entry.isFile()) {
        found.push(relative(extensionDir, fullPath).split("\\").join("/"));
      }
    }
  }
  walk(extensionDir);
  return found.sort();
}

export function validateManifest(manifest, expectedVersion) {
  const errors = [];
  if (!manifest || typeof manifest !== "object" || Array.isArray(manifest)) {
    return ["manifest.json must be a JSON object."];
  }
  if (manifest.manifest_version !== 3) {
    errors.push(`manifest_version must be 3 (got ${String(manifest.manifest_version)}).`);
  }
  if (manifest.name !== "Paymos Crypto Payments") {
    errors.push(`Unexpected manifest name: ${String(manifest.name)}`);
  }
  if (manifest.short_name !== "Paymos") {
    errors.push(`Unexpected manifest short_name: ${String(manifest.short_name)}`);
  }
  if (
    typeof manifest.description !== "string" ||
    manifest.description.trim().length === 0 ||
    manifest.description.length > MAX_MANIFEST_DESCRIPTION_LENGTH
  ) {
    errors.push(
      `manifest.description must be 1..${MAX_MANIFEST_DESCRIPTION_LENGTH} characters (got ${String(manifest.description?.length)}).`,
    );
  }
  if (expectedVersion && manifest.version !== expectedVersion) {
    errors.push(`manifest.version (${manifest.version}) !== package.json version (${expectedVersion}).`);
  }
  if (manifest.minimum_chrome_version !== EXPECTED_MINIMUM_CHROME_VERSION) {
    errors.push(
      `minimum_chrome_version must be "${EXPECTED_MINIMUM_CHROME_VERSION}" (got ${String(manifest.minimum_chrome_version)}).`,
    );
  }
  if (manifest.homepage_url !== "https://paymos.io/docs/overview") {
    errors.push(`Unexpected homepage_url: ${String(manifest.homepage_url)}`);
  }

  const perms = Array.isArray(manifest.permissions) ? [...manifest.permissions].sort() : [];
  const expectedPerms = ["sidePanel", "storage"];
  if (JSON.stringify(perms) !== JSON.stringify(expectedPerms)) {
    errors.push(
      `Expected least-privilege permissions ${JSON.stringify(expectedPerms)}, got ${JSON.stringify(perms)}.`,
    );
  }

  const hosts = Array.isArray(manifest.host_permissions)
    ? [...manifest.host_permissions].sort()
    : [];
  const expectedHosts = ["https://api.paymos.io/*"];
  if (JSON.stringify(hosts) !== JSON.stringify(expectedHosts)) {
    errors.push(
      `Expected host_permissions ${JSON.stringify(expectedHosts)}, got ${JSON.stringify(hosts)}.`,
    );
  }

  const csp = manifest.content_security_policy?.extension_pages;
  if (csp !== EXPECTED_EXTENSION_CSP) {
    errors.push(`Expected strict CSP "${EXPECTED_EXTENSION_CSP}", got ${String(csp)}`);
  }

  if (manifest.background?.service_worker !== "background.js") {
    errors.push("background.service_worker must be background.js.");
  }
  if (manifest.background?.type !== "module") {
    errors.push('background.type must be "module".');
  }
  if (manifest.side_panel?.default_path !== "panel.html") {
    errors.push("side_panel.default_path must be panel.html.");
  }
  if (manifest.action?.default_popup !== "popup.html") {
    errors.push("action.default_popup must be popup.html.");
  }
  if (manifest.sidebar_action !== undefined) {
    errors.push("Microsoft Edge MV3 manifest must use side_panel, not sidebar_action.");
  }

  for (const size of ["16", "32", "48", "128"]) {
    const expectedPath = `icons/icon-${size}.png`;
    if (manifest.icons?.[size] !== expectedPath) {
      errors.push(`manifest.icons["${size}"] must be ${expectedPath}.`);
    }
    if (manifest.action?.default_icon?.[size] !== expectedPath) {
      errors.push(`manifest.action.default_icon["${size}"] must be ${expectedPath}.`);
    }
  }

  return errors;
}

export function lintPackagedSource(relPath, content) {
  const issues = [];
  if (relPath.endsWith(".js") || relPath.endsWith(".mjs")) {
    for (const rule of FORBIDDEN_JS_PATTERNS) {
      if (rule.re.test(content)) {
        issues.push(`${relPath}: forbidden JS pattern (${rule.label})`);
      }
    }
  }
  if (relPath.endsWith(".html")) {
    for (const rule of FORBIDDEN_HTML_PATTERNS) {
      if (rule.re.test(content)) {
        issues.push(`${relPath}: forbidden HTML pattern (${rule.label})`);
      }
    }
  }
  return issues;
}

/**
 * Builds a byte-deterministic PKZIP archive from `{ name, data }` entries.
 * Uses STORE (0) for already-compressed `.png` assets and DEFLATE (8, level 9) for text.
 */
export function buildDeterministicZip(entries) {
  const sorted = [...entries].sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0));
  const localParts = [];
  const centralParts = [];
  let offset = 0;

  for (const entry of sorted) {
    if (
      typeof entry.name !== "string" ||
      entry.name.length === 0 ||
      entry.name.startsWith("/") ||
      entry.name.includes("\\") ||
      entry.name.includes("..")
    ) {
      throw new Error(`Unsafe ZIP entry name: ${String(entry.name)}`);
    }

    const nameBytes = Buffer.from(entry.name, "utf8");
    const rawData = Buffer.from(entry.data);
    const checksum = crc32(rawData);

    const storeOnly = entry.name.endsWith(".png");
    let method = 0;
    let payload = rawData;
    if (!storeOnly) {
      const deflated = deflateRawSync(rawData, { level: 9 });
      if (deflated.length < rawData.length) {
        method = 8;
        payload = deflated;
      }
    }

    // Local File Header (30 bytes + filename)
    const lfh = Buffer.alloc(30);
    lfh.writeUInt32LE(0x04034b50, 0);
    lfh.writeUInt16LE(20, 4);
    lfh.writeUInt16LE(0x0800, 6);
    lfh.writeUInt16LE(method, 8);
    lfh.writeUInt16LE(DETERMINISTIC_DOS_TIME, 10);
    lfh.writeUInt16LE(DETERMINISTIC_DOS_DATE, 12);
    lfh.writeUInt32LE(checksum, 14);
    lfh.writeUInt32LE(payload.length, 18);
    lfh.writeUInt32LE(rawData.length, 22);
    lfh.writeUInt16LE(nameBytes.length, 26);
    lfh.writeUInt16LE(0, 28);

    localParts.push(lfh, nameBytes, payload);

    // Central Directory Header (46 bytes + filename)
    const cdh = Buffer.alloc(46);
    cdh.writeUInt32LE(0x02014b50, 0);
    cdh.writeUInt16LE((3 << 8) | 20, 4);
    cdh.writeUInt16LE(20, 6);
    cdh.writeUInt16LE(0x0800, 8);
    cdh.writeUInt16LE(method, 10);
    cdh.writeUInt16LE(DETERMINISTIC_DOS_TIME, 12);
    cdh.writeUInt16LE(DETERMINISTIC_DOS_DATE, 14);
    cdh.writeUInt32LE(checksum, 16);
    cdh.writeUInt32LE(payload.length, 20);
    cdh.writeUInt32LE(rawData.length, 24);
    cdh.writeUInt16LE(nameBytes.length, 28);
    cdh.writeUInt16LE(0, 30);
    cdh.writeUInt16LE(0, 32);
    cdh.writeUInt16LE(0, 34);
    cdh.writeUInt16LE(0, 36);
    cdh.writeUInt32LE((0o100644 << 16) >>> 0, 38);
    cdh.writeUInt32LE(offset, 42);

    centralParts.push(cdh, nameBytes);
    offset += lfh.length + nameBytes.length + payload.length;
  }

  const centralDir = Buffer.concat(centralParts);
  const eocd = Buffer.alloc(22);
  eocd.writeUInt32LE(0x06054b50, 0);
  eocd.writeUInt16LE(0, 4);
  eocd.writeUInt16LE(0, 6);
  eocd.writeUInt16LE(sorted.length, 8);
  eocd.writeUInt16LE(sorted.length, 10);
  eocd.writeUInt32LE(centralDir.length, 12);
  eocd.writeUInt32LE(offset, 16);
  eocd.writeUInt16LE(0, 20);

  return Buffer.concat([...localParts, centralDir, eocd]);
}

/**
 * Parses and verifies every entry in a PKZIP buffer (signatures, bounds, sizes, CRC-32, inflate).
 */
export function verifyZipArchive(zipBuffer) {
  if (!Buffer.isBuffer(zipBuffer) || zipBuffer.length < 22) {
    throw new Error("ZIP archive is truncated.");
  }

  let eocdOffset = -1;
  for (let i = zipBuffer.length - 22; i >= Math.max(0, zipBuffer.length - 65557); i -= 1) {
    if (zipBuffer.readUInt32LE(i) === 0x06054b50) {
      eocdOffset = i;
      break;
    }
  }
  if (eocdOffset === -1) {
    throw new Error("ZIP End of Central Directory record not found.");
  }

  const totalEntries = zipBuffer.readUInt16LE(eocdOffset + 10);
  const cdSize = zipBuffer.readUInt32LE(eocdOffset + 12);
  const cdOffset = zipBuffer.readUInt32LE(eocdOffset + 16);

  if (cdOffset + cdSize !== eocdOffset) {
    throw new Error("ZIP Central Directory bounds do not match EOCD.");
  }

  const entries = [];
  const seenNames = new Set();
  let cursor = cdOffset;

  for (let idx = 0; idx < totalEntries; idx += 1) {
    if (cursor + 46 > eocdOffset || zipBuffer.readUInt32LE(cursor) !== 0x02014b50) {
      throw new Error(`Invalid Central Directory header at offset ${cursor}.`);
    }
    const method = zipBuffer.readUInt16LE(cursor + 10);
    const expectedCrc = zipBuffer.readUInt32LE(cursor + 16);
    const compressedSize = zipBuffer.readUInt32LE(cursor + 20);
    const uncompressedSize = zipBuffer.readUInt32LE(cursor + 24);
    const nameLen = zipBuffer.readUInt16LE(cursor + 28);
    const extraLen = zipBuffer.readUInt16LE(cursor + 30);
    const commentLen = zipBuffer.readUInt16LE(cursor + 32);
    const lfhOffset = zipBuffer.readUInt32LE(cursor + 42);
    if (cursor + 46 + nameLen + extraLen + commentLen > eocdOffset) {
      throw new Error(`Truncated Central Directory entry at offset ${cursor}.`);
    }
    const name = zipBuffer.subarray(cursor + 46, cursor + 46 + nameLen).toString("utf8");
    cursor += 46 + nameLen + extraLen + commentLen;

    if (
      name.length === 0 ||
      name.startsWith("/") ||
      name.includes("\\") ||
      /^[A-Za-z]:/.test(name) ||
      /[\u0000-\u001f\u007f]/.test(name) ||
      /(?:^|\/)\.\.(?:\/|$)/.test(name)
    ) {
      throw new Error(`Unsafe ZIP entry name in archive: ${name}`);
    }
    if (seenNames.has(name)) {
      throw new Error(`Duplicate ZIP entry name in archive: ${name}`);
    }
    seenNames.add(name);

    if (lfhOffset + 30 > cdOffset || zipBuffer.readUInt32LE(lfhOffset) !== 0x04034b50) {
      throw new Error(`Invalid Local File Header for ${name}.`);
    }
    const lfhFlags = zipBuffer.readUInt16LE(lfhOffset + 6);
    const lfhMethod = zipBuffer.readUInt16LE(lfhOffset + 8);
    const lfhCrc = zipBuffer.readUInt32LE(lfhOffset + 14);
    const lfhCompressedSize = zipBuffer.readUInt32LE(lfhOffset + 18);
    const lfhUncompressedSize = zipBuffer.readUInt32LE(lfhOffset + 22);
    const lfhNameLen = zipBuffer.readUInt16LE(lfhOffset + 26);
    const lfhExtraLen = zipBuffer.readUInt16LE(lfhOffset + 28);
    const dataStart = lfhOffset + 30 + lfhNameLen + lfhExtraLen;
    if (dataStart > cdOffset || dataStart + compressedSize > cdOffset) {
      throw new Error(`ZIP entry payload overflows into Central Directory for ${name}.`);
    }
    const lfhName = zipBuffer.subarray(lfhOffset + 30, lfhOffset + 30 + lfhNameLen).toString("utf8");
    if (lfhName !== name || lfhMethod !== method) {
      throw new Error(`ZIP Local File Header mismatch for ${name}.`);
    }
    if ((lfhFlags & 0x0008) === 0) {
      if (
        lfhCrc !== expectedCrc ||
        lfhCompressedSize !== compressedSize ||
        lfhUncompressedSize !== uncompressedSize
      ) {
        throw new Error(`ZIP Local File Header metadata mismatch for ${name}.`);
      }
    }

    const compressed = zipBuffer.subarray(dataStart, dataStart + compressedSize);
    let extracted;
    if (method === 0) {
      extracted = compressed;
    } else if (method === 8) {
      extracted = inflateRawSync(compressed);
    } else {
      throw new Error(`Unsupported ZIP compression method ${method} for ${name}.`);
    }

    if (extracted.length !== uncompressedSize) {
      throw new Error(`Uncompressed size mismatch for ${name}.`);
    }
    if (crc32(extracted) !== expectedCrc) {
      throw new Error(`CRC-32 mismatch for ${name}.`);
    }

    entries.push({
      name,
      method,
      compressedSize,
      uncompressedSize,
      crc32: expectedCrc,
      data: extracted,
    });
  }

  if (cursor !== eocdOffset) {
    throw new Error(`ZIP Central Directory trailing bytes detected (${cursor} !== ${eocdOffset}).`);
  }

  return entries;
}

export function packExtension(rootDir = defaultRootDir) {
  const pkg = JSON.parse(readFileSync(join(rootDir, "package.json"), "utf8"));
  const extensionDir = join(rootDir, "extension");
  const manifest = JSON.parse(readFileSync(join(extensionDir, "manifest.json"), "utf8"));

  const manifestErrors = validateManifest(manifest, pkg.version);
  if (manifestErrors.length > 0) {
    throw new Error(`Manifest validation failed:\n- ${manifestErrors.join("\n- ")}`);
  }

  const actualExtensionFiles = listExtensionFiles(extensionDir);
  if (JSON.stringify(actualExtensionFiles) !== JSON.stringify([...EXTENSION_ZIP_ENTRIES])) {
    throw new Error(
      `extension/ directory entries mismatch allowlist.\nExpected: ${JSON.stringify(EXTENSION_ZIP_ENTRIES)}\nActual: ${JSON.stringify(actualExtensionFiles)}`,
    );
  }

  const entries = [];
  const issues = [];

  // Verify Edge Partner Center 300x300 store logo exists (kept outside extension ZIP)
  const storeLogoPath = join(rootDir, "store", "store-logo-300.png");
  const storeLogoBytes = readFileSync(storeLogoPath);
  const storeLogoErr = verifyPngDimensions(
    storeLogoBytes,
    EXPECTED_STORE_LOGO_SIZE,
    "store/store-logo-300.png",
  );
  if (storeLogoErr) issues.push(storeLogoErr);

  for (const item of PACKAGED_FILE_MAP) {
    const absPath = join(rootDir, item.source);
    const data = readFileSync(absPath);

    if (item.zipPath.endsWith(".png")) {
      const expectedSize = EXPECTED_ICON_DIMENSIONS[item.zipPath];
      const pngErr = verifyPngDimensions(data, expectedSize, item.zipPath);
      if (pngErr) issues.push(pngErr);
    } else {
      const text = data.toString("utf8");
      issues.push(...lintPackagedSource(item.zipPath, text));
    }

    entries.push({ name: item.zipPath, data });
  }

  if (issues.length > 0) {
    throw new Error(`Pre-flight extension audit failed:\n- ${issues.join("\n- ")}`);
  }

  const zipBytes = buildDeterministicZip(entries);
  const verified = verifyZipArchive(zipBytes);
  if (verified.length !== PACKAGED_FILE_MAP.length) {
    throw new Error(`Expected ${PACKAGED_FILE_MAP.length} ZIP entries, got ${verified.length}.`);
  }

  const distDir = join(rootDir, "dist");
  mkdirSync(distDir, { recursive: true });
  const zipName = `edge-paymos-${pkg.version}.zip`;
  const zipPath = join(distDir, zipName);
  writeFileSync(zipPath, zipBytes);

  const sha256 = createHash("sha256").update(zipBytes).digest("hex");
  return {
    zipPath,
    zipName,
    byteLength: zipBytes.length,
    sha256,
    entries: verified.map((e) => e.name),
  };
}

const isMain =
  process.argv[1] !== undefined && resolve(process.argv[1]) === fileURLToPath(import.meta.url);

if (isMain) {
  const result = packExtension();
  console.log(`Built ${result.zipName} (${result.byteLength} bytes, ${result.entries.length} entries)`);
  console.log(`SHA-256: ${result.sha256}`);
  for (const name of result.entries) {
    console.log(`  - ${name}`);
  }
}
