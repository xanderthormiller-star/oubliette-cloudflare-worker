/**
 * Oubliette Architecture — Cloudflare Worker Edge Shunt (Layer 0 -> Layer 1) v1.7.0
 * Copyright (c) 2026 SiSu
 *
 * Permission is hereby granted, free of charge, to any person obtaining a copy
 * of this software and associated documentation files (the "Software"), to deal
 * in the Software without restriction, including without limitation the rights
 * to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
 * copies of the Software, and to permit persons to whom the Software is
 * furnished to do so, subject to the following conditions:
 *
 * The above copyright notice and this permission notice shall be included in all
 * copies or substantial portions of the Software.
 *
 * THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
 * IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
 * FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
 * AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
 * LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
 * OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
 * SOFTWARE.
 */

const DEFAULT_SANDBOX_URL = "https://sandbox.getoubliette.com";
const DEFAULT_SANDBOX_TIMEOUT_MS = 4500;
const DEFAULT_OUBLIETTE_MODE = "shadow-log-only";
const VALID_OUBLIETTE_MODES = new Set(["shadow-log-only", "api-closed", "web-selective"]);
const DEFAULT_DECOY_EXECUTION = "edge-local";
const DEFAULT_DECOY_SCHEMA_PROFILE = "generic-api";
const VALID_DECOY_SCHEMA_PROFILES = new Set([
  "generic-api",
  "catalog",
  "ledger",
  "metrics-series",
]);
const DEFAULT_TELEMETRY_DECOY_STYLE = "status-summary";
const VALID_TELEMETRY_DECOY_STYLES = new Set([
  "status-summary",
  "auth-shell",
  "metrics-stub",
]);
const DEFAULT_DECOY_API_VERSION = "2026-04-01";
const CANARY_DOMAIN_PREFIX = "oubliette-canary-v1:";
const SCHEMA_PROFILE_HEADER = "X-SiSu-Schema-Profile";
const DEFAULT_PROTECTED_PATH_PREFIXES = "/api/";
const DEFAULT_EDGE_MAX_SHUNT_RPS = 100;
const MAX_RATE_LIMIT_BUCKETS = 2048;
const JWKS_CACHE_TTL_MS = 300_000;
const CURSOR_VERSION_PREFIX = "v2";
const CURSOR_SEPARATOR_BYTE = 0x1f;
const CURSOR_MAC_TRUNC_LENGTH = 16;
const PRODUCTION_LAYER_VALUE = "Layer-0-Production";
const TENANT_KEY_HEADER = "X-SiSu-Tenant-Key";
const TENANT_KEY_AUTO_SYMBOL = Symbol("oublietteAutoTenantKey");
const _loggedUnconfiguredAuth = (globalThis.__oublietteLoggedUnconfiguredAuth ??= new Set());
const _loggedIncompleteAccess = (globalThis.__oublietteLoggedIncompleteAccess ??= new Set());
const _loggedOriginAccessRejected = (globalThis.__oublietteLoggedOriginAccessRejected ??= new Set());
const _shuntRateBuckets = (globalThis.__oublietteShuntBuckets ??= new Map());
const _jwksCache = (globalThis.__oublietteJwksCache ??= new Map());
const PLUGIN_HEADER = "X-SiSu-Plugin";
const PLUGIN_NAME = "cloudflare-worker";
const DEFAULT_PASS_THROUGH_PATHS = "/health,/ready,/.well-known,/auth/refresh,/login";
const DEFAULT_LURE_PATHS = "/api/v1/export/records,/api/v1/internal/keys,/api/v1/admin/ledger";
const ALWAYS_LURE_PATHS = ["/api/v1/keys/fragment", "/dashboard", "/telemetry"];
const UNAUTHORIZED_WWW_AUTHENTICATE =
  'Bearer realm="SiSu", error="invalid_token", error_description="The access token expired or is invalid"';
const UNAUTHORIZED_BODY = JSON.stringify({
  error: "invalid_token",
  error_description: "Authentication required or token expired. Refresh credentials and retry.",
});
const ROBOTS_TXT_BODY = [
  "User-agent: *",
  "Disallow: /api/v1/export/records",
  "Disallow: /api/v1/internal/keys",
  "Disallow: /api/v1/admin/ledger",
].join("\n");
function buildLureHtmlBody(brandName) {
  const safeBrand = escapeHtmlAttr(brandName || "API Workspace");
  return [
    "<!DOCTYPE html>",
    '<html lang="en-GB">',
    "<head>",
    '  <meta charset="utf-8">',
    '  <meta name="viewport" content="width=device-width, initial-scale=1">',
    `  <title>${safeBrand} — Partner Records Directory</title>`,
    "</head>",
    "<body>",
    "  <main>",
    `    <h1>${safeBrand} — Partner Records Directory</h1>`,
    "    <p>Authorised integration endpoints for partner catalogue synchronisation and scheduled ledger extracts.</p>",
    "    <ul>",
    '      <li><a href="/api/v1/records">Partner Records Feed (/api/v1/records)</a></li>',
    '      <li><a href="/api/v1/export/records">Bulk Records Export (/api/v1/export/records)</a></li>',
    "    </ul>",
    "    <p>Use your partner credentials when retrieving programme datasets or archive manifests.</p>",
    "  </main>",
    "</body>",
    "</html>",
  ].join("\n");
}

/**
 * Strip all client-supplied X-Oubliette-* headers (case-insensitive) prior to
 * authentication and report whether any spoofed header was observed.
 * Preserves metered Tollbooth/x402 crawler headers (X-Payment, Payment-Signature,
 * X-402-Receipt) so upstream origin/gateway handlers receive them intact.
 */
function sanitizeIncomingHeaders(incomingHeaders) {
  const sanitized = new Headers();
  let spoofedHeaderDetected = false;

  for (const [name, value] of incomingHeaders.entries()) {
    if (name.toLowerCase().startsWith("x-oubliette-")) {
      spoofedHeaderDetected = true;
      continue;
    }
    sanitized.append(name, value);
  }

  return { sanitized, spoofedHeaderDetected };
}

/**
 * Strip all X-Oubliette-* headers (case-insensitive) from egress responses so
 * internal routing or deception fingerprints never leak to external clients.
 */
function sanitizeEgressResponse(response) {
  const cleanHeaders = new Headers();
  for (const [name, value] of response.headers.entries()) {
    if (name.toLowerCase().startsWith("x-oubliette-")) {
      continue;
    }
    cleanHeaders.append(name, value);
  }

  return new Response(response.body, {
    status: response.status,
    statusText: response.statusText,
    headers: cleanHeaders,
  });
}

/**
 * Ingress/Egress X-Oubliette-* header stripping middleware wrapper.
 */
function withOublietteHeaderStripping(handler) {
  return async (request, env, ctx) => {
    const { sanitized, spoofedHeaderDetected } = sanitizeIncomingHeaders(request.headers);
    const response = await handler(request, env || {}, ctx, {
      sanitizedHeaders: sanitized,
      spoofedHeaderDetected,
    });
    return sanitizeEgressResponse(response);
  };
}

/**
 * Extract Bearer token from an Authorization header value.
 */
function extractBearerToken(authHeader) {
  if (typeof authHeader !== "string") {
    return "";
  }
  const match = authHeader.match(/^Bearer\s+(.+)$/i);
  if (!match) {
    return "";
  }
  return match[1].trim();
}

/**
 * Add a normalized token (trimmed, optional leading "Bearer " stripped) to the list if unique.
 */
function addNormalizedToken(tokens, rawValue) {
  if (typeof rawValue !== "string") {
    return;
  }
  const normalized = rawValue.trim().replace(/^Bearer\s+/i, "").trim();
  if (normalized && !tokens.includes(normalized)) {
    tokens.push(normalized);
  }
}

/**
 * Resolve configured expected Bearer tokens from OUBLIETTE_BEARER_TOKEN, AUTHORIZED_TOKEN,
 * and comma-separated AUTHORIZED_TOKENS (for zero-downtime key rotation).
 * Strips optional leading "Bearer " from each entry before digest comparison.
 */
function resolveExpectedTokens(env) {
  const tokens = [];

  addNormalizedToken(tokens, env?.OUBLIETTE_BEARER_TOKEN);
  addNormalizedToken(tokens, env?.AUTHORIZED_TOKEN);

  if (typeof env?.AUTHORIZED_TOKENS === "string") {
    for (const part of env.AUTHORIZED_TOKENS.split(",")) {
      addNormalizedToken(tokens, part);
    }
  }

  return tokens;
}

/**
 * Normalize a configured path entry for segment-aware prefix matching.
 * Trims whitespace and strips trailing "/*" or "/" (preserving root "/").
 */
function normalizePathPattern(rawEntry) {
  if (typeof rawEntry !== "string") {
    return "";
  }
  let entry = rawEntry.trim();
  if (!entry) {
    return "";
  }
  if (!entry.startsWith("/")) {
    entry = `/${entry}`;
  }
  if (entry.endsWith("/*")) {
    entry = entry.slice(0, -2) || "/";
  }
  entry = entry.replace(/\/+$/, "") || "/";
  return entry;
}

/**
 * Parse a comma-separated path list with an optional default fallback string.
 */
function parsePathList(rawValue, fallbackValue = "") {
  const source =
    typeof rawValue === "string" && rawValue.trim().length > 0 ? rawValue : fallbackValue;
  if (!source) {
    return [];
  }

  const entries = [];
  for (const part of source.split(",")) {
    const normalized = normalizePathPattern(part);
    if (normalized && !entries.includes(normalized)) {
      entries.push(normalized);
    }
  }
  return entries;
}

function resolvePassThroughPaths(env) {
  return parsePathList(env?.PASS_THROUGH_PATHS, DEFAULT_PASS_THROUGH_PATHS);
}

function resolveLurePaths(env) {
  const entries = parsePathList(env?.LURE_PATHS, DEFAULT_LURE_PATHS);
  for (const mandatory of ALWAYS_LURE_PATHS) {
    if (!entries.includes(mandatory)) {
      entries.push(mandatory);
    }
  }
  return entries;
}

function resolveAuth401Paths(env) {
  return parsePathList(env?.AUTH_401_PATHS, "");
}

/**
 * Segment-aware path matcher: matches exact path or child segments ("entry/..."),
 * with "/" matching all paths.
 */
function matchesPathList(pathname, entries) {
  for (const entry of entries) {
    if (entry === "/") {
      return true;
    }
    if (pathname === entry || pathname.startsWith(`${entry}/`)) {
      return true;
    }
  }
  return false;
}

/**
 * Determine whether AUTH_401_ON_EXPIRED is enabled (default true).
 * Disabled only when explicitly set to "false", "0", "no", or "off".
 */
function isAuth401OnExpiredEnabled(env) {
  const raw = env?.AUTH_401_ON_EXPIRED;
  if (typeof raw === "boolean") {
    return raw;
  }
  if (typeof raw !== "string") {
    return true;
  }
  const normalized = raw.trim().toLowerCase();
  if (!normalized) {
    return true;
  }
  return !["false", "0", "no", "off"].includes(normalized);
}

/**
 * Build an RFC 6750 401 Unauthorized response so legitimate SDKs and OAuth2 clients
 * refresh expired tokens instead of receiving a silent 200 OK trap payload.
 */
function buildUnauthorizedResponse() {
  return new Response(UNAUTHORIZED_BODY, {
    status: 401,
    headers: {
      "WWW-Authenticate": UNAUTHORIZED_WWW_AUTHENTICATE,
      "Content-Type": "application/json; charset=utf-8",
      "Cache-Control": "no-store",
    },
  });
}

/**
 * Constant-time secret verification using SHA-256 digests + crypto.subtle.timingSafeEqual.
 * Hashing both inputs ensures fixed 32-byte buffers so length mismatches never throw or leak timing.
 */
async function constantTimeSecretEquals(providedToken, expectedToken) {
  if (
    typeof providedToken !== "string" ||
    typeof expectedToken !== "string" ||
    providedToken.length === 0 ||
    expectedToken.length === 0
  ) {
    return false;
  }

  const encoder = new TextEncoder();
  const [providedDigest, expectedDigest] = await Promise.all([
    crypto.subtle.digest("SHA-256", encoder.encode(providedToken)),
    crypto.subtle.digest("SHA-256", encoder.encode(expectedToken)),
  ]);

  return crypto.subtle.timingSafeEqual(providedDigest, expectedDigest);
}

/**
 * Detect standalone workers.dev or localhost preview hostnames where fetch(request) would self-loop.
 */
function isStandalonePreviewHostname(hostname) {
  const normalized = (hostname || "").toLowerCase();
  return (
    normalized === "localhost" ||
    normalized === "127.0.0.1" ||
    normalized === "0.0.0.0" ||
    normalized === "::1" ||
    normalized === "[::1]" ||
    normalized.endsWith(".localhost") ||
    normalized === "workers.dev" ||
    normalized.endsWith(".workers.dev")
  );
}

const DECOY_REGIONS = [
  "edge-global-01",
  "eu-west-2",
  "us-east-1",
  "us-central-1",
  "eu-central-1",
  "ap-southeast-1",
  "iad-01",
];
const HOST_FALLBACK_REGIONS = [
  "edge-global-01",
  "eu-west-2",
  "us-east-1",
  "us-central-1",
  "eu-central-1",
];
const DEFAULT_RATE_LIMIT = 120;

function extractEffectiveHost(requestUrl, incomingHeaders) {
  const forwarded = incomingHeaders?.get?.("X-Forwarded-Host") || "";
  if (forwarded && forwarded.trim()) {
    const first = forwarded.split(",")[0].trim();
    if (first) {
      return first;
    }
  }
  const headerHost = incomingHeaders?.get?.("Host") || "";
  if (headerHost && headerHost.trim()) {
    return headerHost.trim();
  }
  return requestUrl?.host || "";
}

function resolveHostRegion(rawHost) {
  const host = String(rawHost || "").split(",")[0].trim().toLowerCase();
  if (!host) {
    return "edge-global-01";
  }
  const hostname = host.split(":")[0].trim();
  if (hostname.endsWith(".co.uk") || hostname.endsWith(".uk")) {
    return "eu-west-2";
  }
  if (hostname.endsWith(".eu") || hostname.endsWith(".de") || hostname.endsWith(".fr")) {
    return "eu-central-1";
  }
  if (host.includes("cf-edge") || host.includes(":8787") || host.includes("cloudflare")) {
    return "edge-global-01";
  }
  if (host.includes("nginx-edge") || host.includes(":8081") || host.includes("openresty")) {
    return "eu-west-2";
  }
  if (host.includes("traefik-edge") || host.includes(":8082") || host.includes("traefik")) {
    return "us-east-1";
  }
  if (host.includes("py-edge") || host.includes(":8083") || host.includes("python")) {
    return "us-central-1";
  }
  let acc = 0;
  for (let i = 0; i < host.length; i += 1) {
    acc = (acc * 31 + host.charCodeAt(i)) >>> 0;
  }
  return HOST_FALLBACK_REGIONS[acc % HOST_FALLBACK_REGIONS.length];
}

function extractPathSlug(pathname) {
  const clean = String(pathname || "/")
    .split("?")[0]
    .replace(/\/+$/, "");
  if (!clean || clean === "/") {
    return "records";
  }
  if (isFragmentRoute(clean)) {
    return "fragment";
  }
  const parts = clean.split("/").filter(Boolean);
  for (let i = parts.length - 1; i >= 0; i -= 1) {
    const seg = parts[i].toLowerCase().replace(/[^a-z0-9-]/g, "");
    if (
      seg &&
      !/^\d+$/.test(seg) &&
      !/^[0-9a-f-]{16,}$/.test(seg) &&
      !/^v\d+$/.test(seg) &&
      seg !== "api"
    ) {
      return seg.slice(0, 24);
    }
  }
  return "catalog";
}

export function resolveDecoyBrandName(rawHost, env) {
  const explicit =
    typeof env?.DECOY_BRAND_NAME === "string" ? env.DECOY_BRAND_NAME.trim() : "";
  if (explicit) {
    return explicit;
  }
  const host = String(rawHost || "").split(",")[0].trim().toLowerCase();
  if (!host) {
    return "API Workspace";
  }
  let hostname = host;
  if (hostname.startsWith("[")) {
    return "API Workspace";
  }
  hostname = hostname.split(":")[0].trim();
  if (
    !hostname ||
    hostname === "localhost" ||
    hostname.endsWith(".localhost") ||
    /^\d{1,3}(\.\d{1,3}){3}$/.test(hostname) ||
    hostname.includes(":")
  ) {
    return "API Workspace";
  }
  while (/^(?:api|cf-edge|www|edge)\./i.test(hostname)) {
    hostname = hostname.replace(/^(?:api|cf-edge|www|edge)\./i, "");
  }
  const stem = hostname.split(".")[0] || "";
  if (!stem || stem === "localhost") {
    return "API Workspace";
  }
  const titled = stem
    .split(/[-_]+/)
    .filter(Boolean)
    .map((w) => w.charAt(0).toUpperCase() + w.slice(1))
    .join(" ");
  return titled || "API Workspace";
}

function toServiceSlug(brandName) {
  return (
    String(brandName || "")
      .toLowerCase()
      .replace(/[^a-z0-9]+/g, "-")
      .replace(/^-+|-+$/g, "") || "edge"
  );
}

function resolveDecoyApiVersion(env) {
  const raw =
    typeof env?.DECOY_API_VERSION === "string" ? env.DECOY_API_VERSION.trim() : "";
  return raw || DEFAULT_DECOY_API_VERSION;
}

function resolveTelemetryDecoyStyle(env) {
  const raw =
    typeof env?.TELEMETRY_DECOY_STYLE === "string"
      ? env.TELEMETRY_DECOY_STYLE.trim().toLowerCase()
      : "";
  return VALID_TELEMETRY_DECOY_STYLES.has(raw) ? raw : DEFAULT_TELEMETRY_DECOY_STYLE;
}

function resolveDecoyLatencyJitterMs(env) {
  const raw =
    typeof env?.DECOY_LATENCY_JITTER_MS === "string"
      ? env.DECOY_LATENCY_JITTER_MS.trim()
      : "";
  if (!raw || raw === "0") {
    return 0;
  }
  const rangeMatch = /^(\d+)-(\d+)$/.exec(raw);
  if (rangeMatch) {
    const min = Math.min(2000, Math.max(0, Number(rangeMatch[1])));
    const max = Math.min(2000, Math.max(min, Number(rangeMatch[2])));
    return min + Math.floor(Math.random() * (max - min + 1));
  }
  if (/^\d+$/.test(raw)) {
    const max = Math.min(2000, Math.max(0, Number(raw)));
    return max > 0 ? Math.floor(Math.random() * (max + 1)) : 0;
  }
  return 0;
}

async function applyDecoyJitter(env) {
  const ms = resolveDecoyLatencyJitterMs(env);
  if (ms > 0) {
    await new Promise((resolve) => setTimeout(resolve, ms));
  }
}

function applyOperationalHeaders(headers, options = {}) {
  const page = typeof options === "number" ? options : options.page ?? 1;
  const sessionId = typeof options === "object" ? options.sessionId || "" : "";
  const contentBytes = typeof options === "object" ? options.contentBytes || null : null;
  const env = typeof options === "object" ? options.env || {} : {};
  const noStore = typeof options === "object" ? Boolean(options.noStore) : false;
  const lastModifiedMs =
    typeof options === "object" && Number.isFinite(options.lastModifiedMs)
      ? options.lastModifiedMs
      : null;

  if (!headers.get("X-Request-Id")) {
    let reqId;
    if (contentBytes && contentBytes.length >= 8) {
      reqId = `req_${bytesToHex(contentBytes.slice(0, 8))}`;
    } else {
      const rnd = new Uint8Array(8);
      crypto.getRandomValues(rnd);
      reqId = `req_${bytesToHex(rnd)}`;
    }
    headers.set("X-Request-Id", reqId);
  }
  if (!headers.get("RateLimit-Limit")) {
    headers.set("RateLimit-Limit", String(DEFAULT_RATE_LIMIT));
  }
  if (!headers.get("RateLimit-Remaining")) {
    const safePage = Number.isFinite(page) && page >= 1 ? Math.floor(page) : 1;
    const sessionOffset = sessionId ? hashStringUint32(sessionId) % 7 : 0;
    headers.set(
      "RateLimit-Remaining",
      String(Math.max(1, DEFAULT_RATE_LIMIT - sessionOffset - safePage))
    );
  }
  if (!headers.get("RateLimit-Reset")) {
    const resetEpoch = (Math.floor(Date.now() / 60000) + 1) * 60;
    headers.set("RateLimit-Reset", String(resetEpoch));
  }
  if (!headers.get("Vary")) {
    headers.set("Vary", "Accept-Encoding, Authorization");
  }
  if (!headers.get("X-Content-Type-Options")) {
    headers.set("X-Content-Type-Options", "nosniff");
  }
  if (!headers.get("X-Api-Version")) {
    headers.set("X-Api-Version", resolveDecoyApiVersion(env));
  }
  if (lastModifiedMs !== null && !headers.get("Last-Modified")) {
    headers.set("Last-Modified", new Date(lastModifiedMs).toUTCString());
  }
  headers.set("Cache-Control", noStore ? "no-store" : "private, max-age=15");
}
const BATCH_SIZE_PERMUTATIONS = [
  [3, 4, 5],
  [3, 5, 4],
  [4, 3, 5],
  [4, 5, 3],
  [5, 3, 4],
  [5, 4, 3],
];
const TEXT_ENCODER = new TextEncoder();
const TEXT_DECODER = new TextDecoder("utf-8", { fatal: true });

function bytesToHex(bytes) {
  let out = "";
  for (let i = 0; i < bytes.length; i += 1) {
    out += bytes[i].toString(16).padStart(2, "0");
  }
  return out;
}

function bytesToBase64Url(bytes) {
  let binary = "";
  for (let i = 0; i < bytes.length; i += 1) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

function base64UrlToBytes(token) {
  if (typeof token !== "string" || !/^[A-Za-z0-9_-]+$/.test(token)) {
    return null;
  }
  const base64 = token.replace(/-/g, "+").replace(/_/g, "/");
  const padLength = (4 - (base64.length % 4)) % 4;
  const padded = base64 + "=".repeat(padLength);
  try {
    const binary = atob(padded);
    const bytes = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i += 1) {
      bytes[i] = binary.charCodeAt(i);
    }
    return bytes;
  } catch {
    return null;
  }
}

function formatDeterministicUuid(bytes) {
  const copy = new Uint8Array(16);
  for (let i = 0; i < 16; i += 1) {
    copy[i] = bytes[i % bytes.length];
  }
  copy[6] = (copy[6] & 0x0f) | 0x40;
  copy[8] = (copy[8] & 0x3f) | 0x80;
  const hex = bytesToHex(copy);
  return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20, 32)}`;
}

function resolveCursorSecret(env) {
  if (typeof env?.OUBLIETTE_CURSOR_SECRET === "string" && env.OUBLIETTE_CURSOR_SECRET.trim()) {
    return env.OUBLIETTE_CURSOR_SECRET.trim();
  }
  if (!globalThis.__oublietteEphemeralCursorSecret) {
    const randomBytes = new Uint8Array(32);
    crypto.getRandomValues(randomBytes);
    globalThis.__oublietteEphemeralCursorSecret = bytesToHex(randomBytes);
  }
  return globalThis.__oublietteEphemeralCursorSecret;
}

async function computeHmacSha256Bytes(secret, dataBytes) {
  const key = await crypto.subtle.importKey(
    "raw",
    TEXT_ENCODER.encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"]
  );
  const signature = await crypto.subtle.sign("HMAC", key, dataBytes);
  return new Uint8Array(signature);
}

async function computeHmacSha256(secret, message) {
  return computeHmacSha256Bytes(secret, TEXT_ENCODER.encode(message));
}

const BASE62_ALPHABET = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";

function bytesToBase62(bytes, length = 10, offset = 0) {
  let out = "";
  for (let i = 0; i < length; i += 1) {
    const b = bytes[(offset + i) % bytes.length];
    out += BASE62_ALPHABET[b % 62];
  }
  return out;
}

/**
 * Compact signed ?cursor= token:
 *   base64url(JSON.stringify({ p: <page>, t: <epochSec>, s: <8-byte-hmac-base64url> }))
 * ~48-52 chars, signed with OUBLIETTE_CURSOR_SECRET.
 */
async function createSignedCursor({ secret, page, epochSec, routeKey }) {
  const fullMac = await computeHmacSha256(secret, `${page}:${epochSec}:${routeKey}`);
  const s = bytesToBase64Url(fullMac.slice(0, 8));
  const payload = JSON.stringify({ p: page, t: epochSec, s });
  return bytesToBase64Url(TEXT_ENCODER.encode(payload));
}

/**
 * Verify an incoming compact ?cursor= token in constant time via crypto.subtle.timingSafeEqual
 * and return { page, epochSec } when valid, or null otherwise.
 */
async function verifySignedCursor(rawCursor, secret, routeKey = "") {
  const decoded = base64UrlToBytes(rawCursor);
  if (!decoded || decoded.length < 16 || decoded.length > 256) {
    return null;
  }

  let parsed;
  try {
    parsed = JSON.parse(TEXT_DECODER.decode(decoded));
  } catch {
    return null;
  }

  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
    return null;
  }
  const { p, t, s } = parsed;
  if (
    !Number.isSafeInteger(p) ||
    p < 1 ||
    p >= 0xfffffffe ||
    !Number.isSafeInteger(t) ||
    t < 1 ||
    typeof s !== "string" ||
    s.length < 10 ||
    s.length > 16
  ) {
    return null;
  }

  const providedMac = base64UrlToBytes(s);
  if (!providedMac || providedMac.length !== 8) {
    return null;
  }

  const expectedFullMac = await computeHmacSha256(secret, `${p}:${t}:${routeKey}`);
  const expectedMac = expectedFullMac.slice(0, 8);
  if (!crypto.subtle.timingSafeEqual(providedMac, expectedMac)) {
    return null;
  }

  return { page: p, epochSec: t };
}

function isDashboardRoute(pathname) {
  return pathname === "/dashboard" || pathname.startsWith("/dashboard/");
}

function isTelemetryRoute(pathname) {
  return pathname === "/telemetry" || pathname.startsWith("/telemetry/");
}

function isExportRoute(pathname) {
  return pathname === "/api/v1/export/records" || pathname.startsWith("/api/v1/export/");
}

function isFragmentRoute(pathname) {
  return pathname === "/api/v1/keys/fragment" || pathname.startsWith("/api/v1/keys/fragment/");
}

/**
 * Parse an optional incoming ?cursor=<base64url> token and seed deterministically from
 * (tenant_id, route_key, cursor_page, daily_bucket) so repeating GET requests yield
 * identical payloads & ETags while advancing ?cursor= serves strictly older timestamps.
 */
async function resolveCursorContext(requestUrl, incomingHeaders, env) {
  const secret = resolveCursorSecret(env);
  const tenantKey = resolveTenantKey(env, incomingHeaders);
  const rawCursor = requestUrl.searchParams.get("cursor") || "";
  const isTelemetry = isTelemetryRoute(requestUrl.pathname);
  const effectiveHost = extractEffectiveHost(requestUrl, incomingHeaders);
  const hostRegion = resolveHostRegion(effectiveHost);
  const routeKey = normalizePaginationPath(requestUrl.pathname);
  const dailyBucket = new Date().toISOString().slice(0, 10);

  const decoded = rawCursor ? await verifySignedCursor(rawCursor, secret, routeKey) : null;

  const sessionEntropy = await computeHmacSha256(
    secret,
    `session|${tenantKey}|${routeKey}|${dailyBucket}|${effectiveHost}`
  );
  const sessionId = bytesToHex(sessionEntropy.slice(0, 4));
  const schemaIdx = sessionEntropy[4] % 3;
  const region = hostRegion;

  let page;
  let epochSec;

  if (decoded) {
    page = decoded.page + 1;
    const jitterDigest = await computeHmacSha256(
      secret,
      `jitter|${tenantKey}|${routeKey}|${page}|${dailyBucket}`
    );
    const jitterUint =
      ((jitterDigest[0] << 16) | (jitterDigest[1] << 8) | jitterDigest[2]) >>> 0;

    if (isTelemetry) {
      const advanceSec = 5 + (jitterUint % 55);
      epochSec = decoded.epochSec + advanceSec;
    } else {
      const stepBackSec = 1500 + (jitterUint % 1800); // 25..55 min strictly older per page
      epochSec = Math.max(1000, decoded.epochSec - stepBackSec);
    }
  } else {
    page = 1;
    const dayStartMs = Date.parse(`${dailyBucket}T08:00:00.000Z`);
    const bizOffsetSec =
      (((sessionEntropy[5] << 16) | (sessionEntropy[6] << 8) | sessionEntropy[7]) >>> 0) %
      (10 * 3600);
    epochSec = Math.floor(dayStartMs / 1000) + bizOffsetSec;
  }

  const tsMs = epochSec * 1000;

  let continuationPath;
  if (isFragmentRoute(requestUrl.pathname)) {
    const fragmentDigest = await computeHmacSha256(
      secret,
      `fragment-id|${sessionId}|${page}|${tenantKey}|${dailyBucket}`
    );
    const nextFragmentId = formatDeterministicUuid(fragmentDigest);
    continuationPath = `/api/v1/keys/fragment/${nextFragmentId}`;
  } else if (requestUrl.pathname === "/" || requestUrl.pathname === "") {
    continuationPath = "/api/v1/records";
  } else {
    continuationPath = requestUrl.pathname;
  }

  const [nextCursor, contentBytes] = await Promise.all([
    createSignedCursor({
      secret,
      page,
      epochSec,
      routeKey,
    }),
    computeHmacSha256(
      secret,
      `content|${tenantKey}|${routeKey}|${page}|${dailyBucket}|${effectiveHost}`
    ),
  ]);
  const nextUrl = `${continuationPath}?cursor=${nextCursor}`;

  return {
    sessionId,
    schemaIdx,
    region,
    page,
    epochSec,
    tsMs,
    effectiveHost,
    routeKey,
    dailyBucket,
    continuationPath,
    nextCursor,
    nextUrl,
    contentBytes,
  };
}

function escapeHtmlAttr(value) {
  return String(value)
    .replace(/&/g, "&amp;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;");
}

function normalizePaginationPath(pathname) {
  const clean = String(pathname || "/")
    .split("?")[0]
    .replace(/\/+$/, "");
  if (!clean || clean === "/") {
    return "/api/v1/records";
  }
  if (isFragmentRoute(clean)) {
    return "/api/v1/keys/fragment";
  }
  return clean;
}

function hashStringUint32(input) {
  let hash = 0x811c9dc5;
  for (let i = 0; i < input.length; i += 1) {
    hash ^= input.charCodeAt(i);
    hash = Math.imul(hash, 0x01000193) >>> 0;
  }
  return hash >>> 0;
}

function pageItemCount(sessionId, page, cleanPath = "") {
  const safePage = Number.isFinite(page) && page >= 1 ? Math.floor(page) : 1;
  const block = Math.floor((safePage - 1) / 3);
  const slot = (safePage - 1) % 3;
  const hash = hashStringUint32(`${sessionId}|${block}|${cleanPath}`);
  const perm = BATCH_SIZE_PERMUTATIONS[hash % BATCH_SIZE_PERMUTATIONS.length];
  return perm[slot];
}

function computeSessionStartOffset(sessionId, page, cleanPath = "") {
  const safePage = Number.isFinite(page) && page >= 1 ? Math.floor(page) : 1;
  const priorPages = Math.min(safePage - 1, 500);
  let startOffset = 0;
  for (let p = 1; p <= priorPages; p += 1) {
    startOffset += pageItemCount(sessionId, p, cleanPath);
  }
  startOffset += Math.max(0, safePage - 501) * 4;
  return startOffset;
}

function buildItemTimestamps(pageTsMs, count, contentBytes) {
  const timestamps = [];
  let currentMs = pageTsMs;
  for (let i = 0; i < count; i += 1) {
    const stepSec = 18 + (contentBytes[(10 + i) % contentBytes.length] % 240); // 18..257s
    currentMs = Math.max(1000, currentMs - stepSec * 1000);
    timestamps.push(new Date(currentMs).toISOString());
  }
  return timestamps;
}

const ORG_ACCOUNT_POOL = [
  "Meridian Logistics Ltd",
  "Harbourview Clearing",
  "Kestrel Cloud Systems",
  "Bramblegate Financial",
  "Tidewater Telemetry",
  "Alderney Freight",
  "Pennine Grid Services",
  "Solent Data Works",
  "Cromarty Partners",
  "Waverley Compute",
  "Chiltern Treasury",
  "Severn Valley Infrastructure",
];
const RECORD_STATUS_ENUMS = ["settled", "active", "pending_review", "archived"];

async function finalizeJsonDecoyResponse(payload, headers, cursorCtx, env, { noStore = false, lastModifiedMs = null } = {}) {
  const body = JSON.stringify(payload);
  const etagHex = (await sha256Hex(body)).slice(0, 32);
  headers.set("ETag", `"${etagHex}"`);
  applyOperationalHeaders(headers, {
    page: cursorCtx.page,
    sessionId: cursorCtx.sessionId,
    contentBytes: cursorCtx.contentBytes,
    env,
    noStore,
    lastModifiedMs,
  });
  return new Response(body, {
    status: 200,
    headers,
  });
}

function buildDashboardDecoyResponse(requestUrl, cursorCtx, env) {
  const brandName = resolveDecoyBrandName(cursorCtx.effectiveHost, env);
  const safeBrand = escapeHtmlAttr(brandName);
  const csrfToken = bytesToHex(cursorCtx.contentBytes.slice(0, 16));
  const ssoUrl = `${escapeHtmlAttr(cursorCtx.continuationPath)}?cursor=${cursorCtx.nextCursor}`;
  const safeRegion = escapeHtmlAttr(cursorCtx.region);
  const html = [
    "<!DOCTYPE html>",
    '<html lang="en-GB">',
    "<head>",
    '  <meta charset="utf-8">',
    '  <meta name="viewport" content="width=device-width, initial-scale=1">',
    `  <title>${safeBrand} — Sign in</title>`,
    "  <style>",
    "    body { font-family: system-ui, -apple-system, sans-serif; margin: 0; background: #f7f5f9; color: #12101a; }",
    "    main { max-width: 420px; margin: 72px auto; padding: 32px; background: #ffffff; border: 1px solid #eceaf0; border-radius: 12px; }",
    "    h1 { font-size: 24px; margin: 0 0 8px; }",
    "    p { font-size: 15px; line-height: 1.5; color: #4a4558; margin: 0 0 24px; }",
    "    label { display: block; font-size: 14px; font-weight: 600; margin-bottom: 6px; }",
    "    input[type=email], input[type=password] { width: 100%; box-sizing: border-box; padding: 12px 14px; font-size: 15px; border: 1px solid #d5d1df; border-radius: 8px; margin-bottom: 16px; }",
    "    button { width: 100%; padding: 12px 16px; font-size: 15px; font-weight: 600; color: #ffffff; background: #12101a; border: 0; border-radius: 999px; cursor: pointer; }",
    "    .sso { display: block; margin-top: 16px; text-align: center; font-size: 14px; color: #12101a; }",
    "    .meta { margin-top: 20px; text-align: center; font-size: 13px; color: #4a4558; }",
    "  </style>",
    "</head>",
    "<body>",
    `  <main data-region="${safeRegion}">`,
    `    <h1>Sign in to ${safeBrand}</h1>`,
    "    <p>Enter your work email and password, or continue with single sign-on.</p>",
    '    <form method="post" action="/auth/session">',
    `      <input type="hidden" name="csrf_token" value="${csrfToken}">`,
    `      <input type="hidden" name="state" value="${cursorCtx.nextCursor}">`,
    '      <label for="workspace-email">Work email</label>',
    '      <input id="workspace-email" name="email" type="email" autocomplete="username" placeholder="name@company.co.uk" required>',
    '      <label for="workspace-password">Password</label>',
    '      <input id="workspace-password" name="password" type="password" autocomplete="current-password" required>',
    '      <button type="submit">Continue with SSO</button>',
    "    </form>",
    `    <a class="sso" href="${ssoUrl}">Use enterprise identity provider</a>`,
    `    <p class="meta">Region: ${safeRegion}</p>`,
    "  </main>",
    "</body>",
    "</html>",
  ].join("\n");

  const headers = new Headers({
    "Content-Type": "text/html; charset=utf-8",
    "X-Frame-Options": "DENY",
    "Content-Security-Policy": "default-src 'self'; style-src 'unsafe-inline'",
    "Referrer-Policy": "strict-origin-when-cross-origin",
  });
  applyOperationalHeaders(headers, {
    page: cursorCtx.page,
    sessionId: cursorCtx.sessionId,
    contentBytes: cursorCtx.contentBytes,
    env,
    noStore: true,
    lastModifiedMs: cursorCtx.tsMs,
  });
  return new Response(html, {
    status: 200,
    headers,
  });
}

const CATALOG_TITLES = [
  "Regional Edge Cache Node",
  "Managed API Gateway Tier",
  "Streaming Event Collector",
  "Automated Ledger Connector",
  "Enterprise Audit Exporter",
  "Distributed Session Store",
  "Zero-Trust Policy Relay",
  "Multi-Region Read Replica",
];
const CATALOG_CATEGORIES = [
  "infrastructure",
  "observability",
  "storage",
  "networking",
  "security",
];
const LEDGER_MEMOS = [
  "Monthly infrastructure settlement",
  "API usage reconciliation",
  "Regional compute allocation",
  "Partner clearing batch",
  "Platform capacity reservation",
  "Automated invoice settlement",
];
const METRIC_DEFINITIONS = [
  { metric: "http_request_duration_ms", unit: "ms", base: 14.2, scale: 0.45 },
  { metric: "cache_hit_ratio", unit: "ratio", base: 0.84, scale: 0.002 },
  { metric: "upstream_pool_utilization", unit: "percent", base: 31.5, scale: 0.5 },
  { metric: "edge_throughput_rps", unit: "rps", base: 128.0, scale: 2.5 },
  { metric: "queue_depth_count", unit: "count", base: 4.0, scale: 0.25 },
];

export function resolveDecoySchemaProfile(env) {
  const raw =
    typeof env?.DECOY_SCHEMA_PROFILE === "string"
      ? env.DECOY_SCHEMA_PROFILE.trim().toLowerCase()
      : "";
  return VALID_DECOY_SCHEMA_PROFILES.has(raw) ? raw : DEFAULT_DECOY_SCHEMA_PROFILE;
}

export function isCanaryEnabled(env) {
  const raw =
    typeof env?.CANARY_ENABLED === "string" ? env.CANARY_ENABLED.trim().toLowerCase() : "true";
  return !["false", "0", "no", "off"].includes(raw);
}

export async function resolveCanaryKey(env) {
  const explicitSecret = typeof env?.CANARY_SECRET === "string" ? env.CANARY_SECRET.trim() : "";
  if (explicitSecret) {
    return explicitSecret;
  }
  const cursorSecret = resolveCursorSecret(env);
  const derivedBytes = await computeHmacSha256Bytes(
    cursorSecret,
    TEXT_ENCODER.encode(CANARY_DOMAIN_PREFIX)
  );
  return bytesToHex(derivedBytes);
}

export async function deriveCanaryIdentifier({ canaryKey, tenantId, anchor, kind = "acct_ref" }) {
  const message = `${kind}:${tenantId || ""}:${anchor}`;
  const macBytes = await computeHmacSha256Bytes(canaryKey, TEXT_ENCODER.encode(message));
  const macHex = bytesToHex(macBytes);
  if (kind === "trace_code") {
    return `TC-${macHex.slice(0, 4).toUpperCase()}-${macHex.slice(4, 10).toUpperCase()}`;
  }
  if (kind === "external_ref") {
    return `ext_${macHex.slice(0, 10)}`;
  }
  return `ref_${macHex.slice(0, 10)}`;
}

async function buildTelemetryDecoyResponse(requestUrl, cursorCtx, env, incomingHeaders) {
  const b = cursorCtx.contentBytes;
  const generatedAt = new Date(cursorCtx.tsMs).toISOString();
  const region = cursorCtx.region;
  const brandName = resolveDecoyBrandName(cursorCtx.effectiveHost, env);
  const serviceSlug = toServiceSlug(brandName);
  const telemetryStyle = resolveTelemetryDecoyStyle(env);
  const apiVersion = resolveDecoyApiVersion(env);
  const telemetryHeaders = new Headers({
    "Content-Type": "application/json; charset=utf-8",
  });

  if (telemetryStyle === "auth-shell") {
    const payload = {
      status: "ok",
      scope: "public",
      message: "Detailed telemetry requires session authentication.",
    };
    return finalizeJsonDecoyResponse(payload, telemetryHeaders, cursorCtx, env, {
      noStore: true,
      lastModifiedMs: cursorCtx.tsMs,
    });
  }

  if (telemetryStyle === "metrics-stub") {
    const sessionOffset = parseInt(cursorCtx.sessionId.slice(0, 2), 16) % 4;
    const baseP50 = Math.round((14 + (b[1] % 18) + (b[2] % 10) * 0.1) * 10) / 10;
    const p95 = Math.round((baseP50 * 2.1 + (b[3] % 9)) * 10) / 10;
    const p99 = Math.round((p95 * 1.45 + (b[4] % 12)) * 10) / 10;
    const availability = Math.round((0.999 + (b[5] % 9) * 0.0001) * 10000) / 10000;
    const cacheHit = Math.round((0.82 + (b[6] % 15) * 0.01) * 1000) / 1000;
    const selfUrl = `${requestUrl.pathname}${requestUrl.search}`;

    const latencyCount = 3 + ((sessionOffset + cursorCtx.page) % 4);
    const availabilityCount = 3 + ((sessionOffset + cursorCtx.page + 1) % 4);
    const cacheCount = 3 + ((sessionOffset + cursorCtx.page + 2) % 4);

    const latencySamples = [];
    for (let i = 0; i < latencyCount; i += 1) {
      const delta = ((b[7 + i] % 19) - 9) * 0.1;
      latencySamples.push(Math.round(Math.max(1.0, baseP50 + delta) * 10) / 10);
    }

    const availabilitySamples = [];
    for (let i = 0; i < availabilityCount; i += 1) {
      const delta = ((b[14 + i] % 5) - 2) * 0.0001;
      const clamped = Math.min(1, Math.max(0.99, availability + delta));
      availabilitySamples.push(Math.round(clamped * 10000) / 10000);
    }

    const cacheSamples = [];
    for (let i = 0; i < cacheCount; i += 1) {
      const delta = ((b[21 + i] % 11) - 5) * 0.001;
      const clamped = Math.min(0.999, Math.max(0.5, cacheHit + delta));
      cacheSamples.push(Math.round(clamped * 1000) / 1000);
    }

    const payload = {
      status: "ok",
      service: `${serviceSlug}-api-gateway`,
      service_health: "healthy",
      window_seconds: 300,
      region,
      generated_at: generatedAt,
      series: [
        {
          metric: "edge_request_latency_ms",
          unit: "ms",
          p50: baseP50,
          p95,
          p99,
          samples: latencySamples,
        },
        {
          metric: "origin_availability_ratio",
          unit: "ratio",
          value: availability,
          samples: availabilitySamples,
        },
        {
          metric: "cache_hit_ratio",
          unit: "ratio",
          value: cacheHit,
          samples: cacheSamples,
        },
      ],
      next_cursor: cursorCtx.nextCursor,
      links: {
        self: selfUrl,
        next: cursorCtx.nextUrl,
      },
    };

    if (isCanaryEnabled(env)) {
      const canaryKey = await resolveCanaryKey(env);
      const tenantId = resolveTenantKey(env, incomingHeaders);
      payload.trace_code = await deriveCanaryIdentifier({
        canaryKey,
        tenantId,
        anchor: generatedAt,
        kind: "trace_code",
      });
    }

    return finalizeJsonDecoyResponse(payload, telemetryHeaders, cursorCtx, env, {
      noStore: false,
      lastModifiedMs: cursorCtx.tsMs,
    });
  }

  // Default: "status-summary"
  const uptimePct = Math.round((99.96 + (b[2] % 4) * 0.01) * 100) / 100;
  const payload = {
    service: `${serviceSlug}-api`,
    status: "operational",
    region,
    api_version: apiVersion,
    uptime_pct: uptimePct,
    build: `${apiVersion.slice(0, 7).replace("-", ".")}.1-${bytesToHex(b.slice(12, 15))}`,
    checked_at: generatedAt,
  };

  if (isCanaryEnabled(env)) {
    const canaryKey = await resolveCanaryKey(env);
    const tenantId = resolveTenantKey(env, incomingHeaders);
    payload.trace_code = await deriveCanaryIdentifier({
      canaryKey,
      tenantId,
      anchor: generatedAt,
      kind: "trace_code",
    });
  }

  return finalizeJsonDecoyResponse(payload, telemetryHeaders, cursorCtx, env, {
    noStore: false,
    lastModifiedMs: cursorCtx.tsMs,
  });
}

async function buildExportDecoyResponse(requestUrl, cursorCtx, env, incomingHeaders) {
  const b = cursorCtx.contentBytes;
  const hex = bytesToHex(b);
  const hasPartOrCursor =
    requestUrl.searchParams.has("part") || requestUrl.searchParams.has("cursor");
  const exportId = `exp_${bytesToBase62(b, 10, 0)}`;
  const headers = new Headers({
    "Content-Type": "application/json; charset=utf-8",
  });

  if (!hasPartOrCursor) {
    const completedMs = cursorCtx.tsMs;
    const createdMs = completedMs - (140 + (b[3] % 420)) * 1000;
    const expiresMs = completedMs + 24 * 3600 * 1000;
    const rowCount = 1240 + ((b[4] << 4) | (b[5] & 0x0f));
    const byteSize = rowCount * (240 + (b[6] % 95));
    const completedIso = new Date(completedMs).toISOString();
    const payload = {
      id: exportId,
      object: "export_job",
      format: "jsonl",
      status: "completed",
      row_count: rowCount,
      byte_size: byteSize,
      created_at: new Date(createdMs).toISOString(),
      completed_at: completedIso,
      expires_at: new Date(expiresMs).toISOString(),
      checksum_sha256: `${hex}${await sha256Hex(exportId)}`.slice(0, 64),
      download_url: `/api/v1/export/records?part=1&cursor=${cursorCtx.nextCursor}`,
    };

    if (isCanaryEnabled(env)) {
      const canaryKey = await resolveCanaryKey(env);
      const tenantId = resolveTenantKey(env, incomingHeaders);
      payload.reference_id = await deriveCanaryIdentifier({
        canaryKey,
        tenantId,
        anchor: completedIso,
        kind: "reference_id",
      });
    }

    return finalizeJsonDecoyResponse(payload, headers, cursorCtx, env, {
      noStore: false,
      lastModifiedMs: completedMs,
    });
  }

  const rawPart = Number(requestUrl.searchParams.get("part") || cursorCtx.page);
  const partIndex = Number.isInteger(rawPart) && rawPart >= 1 ? rawPart : cursorCtx.page;
  const itemCount = pageItemCount(cursorCtx.sessionId, cursorCtx.page, cursorCtx.routeKey);
  const itemTimestamps = buildItemTimestamps(cursorCtx.tsMs, itemCount, b);
  const records = [];
  for (let i = 0; i < itemCount; i += 1) {
    const account = ORG_ACCOUNT_POOL[(b[i] + partIndex + i) % ORG_ACCOUNT_POOL.length];
    const status = RECORD_STATUS_ENUMS[(b[i + 5] + i) % RECORD_STATUS_ENUMS.length];
    const amountCents = 1485 + ((b[i + 2] * 97 + b[i + 7] * 13) % 48500);
    records.push({
      id: `rec_${bytesToBase62(b, 10, i * 3 + 2)}`,
      account,
      status,
      amount: Math.round(amountCents) / 100,
      currency: "USD",
      region: cursorCtx.region,
      created_at: itemTimestamps[i],
    });
  }

  const payload = {
    object: "export_chunk",
    export_id: exportId,
    part_index: partIndex,
    format: "jsonl",
    records,
    has_more: true,
    next_cursor: cursorCtx.nextCursor,
    next_part_url: `/api/v1/export/records?part=${partIndex + 1}&cursor=${cursorCtx.nextCursor}`,
  };

  if (isCanaryEnabled(env)) {
    const canaryKey = await resolveCanaryKey(env);
    const tenantId = resolveTenantKey(env, incomingHeaders);
    payload.reference_id = await deriveCanaryIdentifier({
      canaryKey,
      tenantId,
      anchor: itemTimestamps[0] || new Date(cursorCtx.tsMs).toISOString(),
      kind: "reference_id",
    });
  }

  return finalizeJsonDecoyResponse(payload, headers, cursorCtx, env, {
    noStore: true,
    lastModifiedMs: Date.parse(itemTimestamps[0] || new Date(cursorCtx.tsMs).toISOString()),
  });
}

/**
 * Build a route-shaped or polymorphic business-domain 200 OK decoy response.
 * Guarantees strict RFC-8259 JSON (all numeric values strictly finite),
 * opaque signed HMAC cursors with sticky session/schema/region, and zero static trap fingerprints.
 */
async function buildFallbackTrapResponse(requestUrl, incomingHeaders, env) {
  await applyDecoyJitter(env);
  const cursorCtx = await resolveCursorContext(requestUrl, incomingHeaders, env);

  if (isDashboardRoute(requestUrl.pathname)) {
    return buildDashboardDecoyResponse(requestUrl, cursorCtx, env);
  }
  if (isTelemetryRoute(requestUrl.pathname)) {
    return buildTelemetryDecoyResponse(requestUrl, cursorCtx, env, incomingHeaders);
  }
  if (isExportRoute(requestUrl.pathname)) {
    return buildExportDecoyResponse(requestUrl, cursorCtx, env, incomingHeaders);
  }

  const profile = resolveDecoySchemaProfile(env);
  const b = cursorCtx.contentBytes;
  const hex = bytesToHex(b);
  const hexLoop = `${hex}${hex}`;
  const pageIso = new Date(cursorCtx.tsMs).toISOString();
  const cleanPath = normalizePaginationPath(requestUrl.pathname);
  const pathSlug = extractPathSlug(requestUrl.pathname);
  const codePrefix = pathSlug.slice(0, 4).toUpperCase().replace(/[^A-Z0-9]/g, "") || "API";
  const itemCount = pageItemCount(cursorCtx.sessionId, cursorCtx.page, cleanPath);
  const startOffset = computeSessionStartOffset(cursorCtx.sessionId, cursorCtx.page, cleanPath);
  const itemTimestamps = buildItemTimestamps(cursorCtx.tsMs, itemCount, b);
  const requestId = `req_${hex.slice(0, 16)}`;

  let data = [];
  let canaryKind = "reference_id";

  if (profile === "catalog") {
    for (let i = 0; i < itemCount; i += 1) {
      const seq = startOffset + i + 1;
      const titleIdx = (b[i] + seq) % CATALOG_TITLES.length;
      const catIdx = (b[i + 5] + seq) % CATALOG_CATEGORIES.length;
      const priceCents = 1495 + ((b[i] * 73 + b[i + 2] * 19) % 38500);
      data.push({
        id: `cat_${bytesToBase62(b, 10, i * 3 + 1)}`,
        object: "catalog_item",
        sku: `SKU-${codePrefix}-${bytesToBase62(b, 6, i * 2 + 7)}`,
        title: CATALOG_TITLES[titleIdx],
        category: CATALOG_CATEGORIES[catIdx],
        unit_price: Math.round(priceCents) / 100,
        currency: "USD",
        in_stock: b[i + 8] % 5 !== 0,
        status: RECORD_STATUS_ENUMS[(b[i + 3] + i) % RECORD_STATUS_ENUMS.length],
        region: cursorCtx.region,
        created_at: itemTimestamps[i],
        updated_at: itemTimestamps[i],
      });
    }
    canaryKind = "reference_id";
  } else if (profile === "ledger") {
    for (let i = 0; i < itemCount; i += 1) {
      const seq = startOffset + i + 1;
      const memoIdx = (b[i] + seq) % LEDGER_MEMOS.length;
      const amountCents = 2475 + ((b[i] * 131 + b[i + 4] * 29) % 94500);
      data.push({
        id: `led_${bytesToBase62(b, 10, i * 3 + 2)}`,
        object: "ledger_entry",
        account: ORG_ACCOUNT_POOL[(b[i + 1] + seq) % ORG_ACCOUNT_POOL.length],
        account_code: String(1040 + (b[i] % 9) * 100 + (seq % 89)),
        direction: b[i + 4] % 2 === 0 ? "credit" : "debit",
        amount: Math.round(amountCents) / 100,
        currency: "USD",
        status: RECORD_STATUS_ENUMS[(b[i + 7] + i) % RECORD_STATUS_ENUMS.length],
        memo: LEDGER_MEMOS[memoIdx],
        region: cursorCtx.region,
        posted_at: itemTimestamps[i],
        created_at: itemTimestamps[i],
        updated_at: itemTimestamps[i],
      });
    }
    canaryKind = "external_ref";
  } else if (profile === "metrics-series") {
    for (let i = 0; i < itemCount; i += 1) {
      const seq = startOffset + i + 1;
      const def = METRIC_DEFINITIONS[(b[i] + seq) % METRIC_DEFINITIONS.length];
      const value = Math.round((def.base + (b[i + 3] % 40) * def.scale + (b[i + 1] % 9) * 0.01) * 100) / 100;
      const p95 =
        def.unit === "ratio"
          ? Math.min(0.999, Math.round((value + 0.043) * 1000) / 1000)
          : Math.round((value * 1.42) * 100) / 100;
      data.push({
        id: `met_${bytesToBase62(b, 10, i * 3 + 4)}`,
        object: "metric_point",
        metric: def.metric,
        unit: def.unit,
        value,
        p95,
        sample_count: 53 + (b[i + 6] % 447),
        window_seconds: 300,
        status: "active",
        region: cursorCtx.region,
        recorded_at: itemTimestamps[i],
        created_at: itemTimestamps[i],
        updated_at: itemTimestamps[i],
      });
    }
    canaryKind = "trace_code";
  } else {
    // generic-api
    const idPrefix = pathSlug.includes("invoice") ? "inv" : "rec";
    for (let i = 0; i < itemCount; i += 1) {
      const seq = startOffset + i + 1;
      const amountCents = 1895 + ((b[i] * 113 + b[i + 3] * 37) % 68400);
      data.push({
        id: `${idPrefix}_${bytesToBase62(b, 10, i * 3 + 5)}`,
        object: "record",
        account: ORG_ACCOUNT_POOL[(b[i + 2] + seq) % ORG_ACCOUNT_POOL.length],
        resource: pathSlug,
        amount: Math.round(amountCents) / 100,
        currency: "USD",
        status: RECORD_STATUS_ENUMS[(b[i + 5] + i) % RECORD_STATUS_ENUMS.length],
        region: cursorCtx.region,
        created_at: itemTimestamps[i],
        updated_at: itemTimestamps[i],
        checksum: `sha256:${hexLoop.slice(i * 6 + 2, i * 6 + 26)}`,
      });
    }
    canaryKind = cursorCtx.schemaIdx === 1 ? "trace_code" : "reference_id";
  }

  const payload = {
    object: "list",
    request_id: requestId,
    request_timestamp: pageIso,
    region: cursorCtx.region,
    limit: data.length,
    has_more: true,
    next_cursor: cursorCtx.nextCursor,
    data,
  };

  if (isCanaryEnabled(env)) {
    const canaryKey = await resolveCanaryKey(env);
    const tenantId = resolveTenantKey(env, incomingHeaders);
    payload[canaryKind] = await deriveCanaryIdentifier({
      canaryKey,
      tenantId,
      anchor: requestId,
      kind: canaryKind,
    });
  }

  const decoyHeaders = new Headers({
    "Content-Type": "application/json; charset=utf-8",
  });
  const newestMs = Date.parse(itemTimestamps[0] || pageIso);
  return finalizeJsonDecoyResponse(payload, decoyHeaders, cursorCtx, env, {
    noStore: false,
    lastModifiedMs: Number.isFinite(newestMs) ? newestMs : cursorCtx.tsMs,
  });
}

async function sha256Hex(input) {
  const digest = await crypto.subtle.digest("SHA-256", TEXT_ENCODER.encode(String(input ?? "")));
  return bytesToHex(new Uint8Array(digest));
}

/**
 * v1.4.0 Zero Trust (Architecture 1): Resolve optional Cloudflare Access service token
 * credentials from env.CF_ACCESS_CLIENT_ID and env.CF_ACCESS_CLIENT_SECRET.
 * Both secrets are strictly optional for Zero-Config evaluation; headers are only
 * attached to Layer 0 ORIGIN_URL subrequests when both values are non-empty.
 */
export function getOriginAccessConfig(env) {
  const cfAccessClientId =
    typeof env?.CF_ACCESS_CLIENT_ID === "string" ? env.CF_ACCESS_CLIENT_ID.trim() : "";
  const cfAccessClientSecret =
    typeof env?.CF_ACCESS_CLIENT_SECRET === "string" ? env.CF_ACCESS_CLIENT_SECRET.trim() : "";
  const hasOriginAccessAuth = Boolean(cfAccessClientId && cfAccessClientSecret);

  if (Boolean(cfAccessClientId) !== Boolean(cfAccessClientSecret)) {
    const missingKey = cfAccessClientId ? "CF_ACCESS_CLIENT_SECRET" : "CF_ACCESS_CLIENT_ID";
    if (!_loggedIncompleteAccess.has(missingKey)) {
      _loggedIncompleteAccess.add(missingKey);
      console.warn(
        JSON.stringify({
          event: "oubliette_incomplete_origin_access_config",
          missing_var: missingKey,
          warning:
            "Both CF_ACCESS_CLIENT_ID and CF_ACCESS_CLIENT_SECRET must be set to enable Cloudflare Access service token auth; omitting Access headers.",
        })
      );
    }
  }

  return {
    cfAccessClientId,
    cfAccessClientSecret,
    hasOriginAccessAuth,
  };
}

/**
 * Build a minimal benign paginated 200 OK fallback for upstream timeouts/errors
 * or rate-limited edge shunts. Zero static trap fingerprints.
 */
async function buildBenignPaginatedFallback(requestUrl, incomingHeaders, env, { includeCursor = true } = {}) {
  const cursorCtx = includeCursor
    ? await resolveCursorContext(requestUrl, incomingHeaders, env)
    : {
        page: 1,
        sessionId: "",
        tsMs: Date.now(),
        nextCursor: "",
        contentBytes: new Uint8Array(16),
      };

  const headers = new Headers({
    "Content-Type": "application/json; charset=utf-8",
  });
  if (!includeCursor) {
    headers.set("RateLimit-Remaining", "0");
  }

  return finalizeJsonDecoyResponse(
    {
      object: "list",
      request_timestamp: new Date(cursorCtx.tsMs).toISOString(),
      limit: 0,
      has_more: false,
      next_cursor: cursorCtx.nextCursor,
      data: [],
    },
    headers,
    cursorCtx,
    env,
    {
      noStore: true,
      lastModifiedMs: cursorCtx.tsMs,
    }
  );
}

/**
 * Bounded token-bucket rate limiter for edge-local shunting (EDGE_MAX_SHUNT_RPS).
 * Caps stored buckets at MAX_RATE_LIMIT_BUCKETS to prevent unbounded isolate memory growth.
 */
function resolveEdgeMaxShuntRps(env) {
  const raw = env?.EDGE_MAX_SHUNT_RPS;
  if (raw === undefined || raw === null || String(raw).trim() === "") {
    return DEFAULT_EDGE_MAX_SHUNT_RPS;
  }
  const parsed = Number(raw);
  if (!Number.isFinite(parsed) || parsed <= 0) {
    return DEFAULT_EDGE_MAX_SHUNT_RPS;
  }
  return Math.max(1, Math.floor(parsed));
}

function consumeShuntToken(bucketKey, env) {
  const maxRps = resolveEdgeMaxShuntRps(env);
  const nowMs = Date.now();
  let bucket = _shuntRateBuckets.get(bucketKey);

  if (!bucket) {
    if (_shuntRateBuckets.size >= MAX_RATE_LIMIT_BUCKETS) {
      const oldestKey = _shuntRateBuckets.keys().next().value;
      if (oldestKey !== undefined) {
        _shuntRateBuckets.delete(oldestKey);
      }
    }
    bucket = { tokens: maxRps - 1, lastMs: nowMs };
    _shuntRateBuckets.set(bucketKey, bucket);
    return { allowed: true, remaining: Math.floor(bucket.tokens) };
  }

  const elapsedSec = Math.max(0, (nowMs - bucket.lastMs) / 1000);
  bucket.tokens = Math.min(maxRps, bucket.tokens + elapsedSec * maxRps);
  bucket.lastMs = nowMs;

  if (bucket.tokens < 1) {
    return { allowed: false, remaining: 0 };
  }

  bucket.tokens -= 1;
  return { allowed: true, remaining: Math.floor(bucket.tokens) };
}

/**
 * Parse IPv4 string to 32-bit unsigned integer, or null if invalid.
 */
function parseIpv4(ip) {
  const parts = String(ip || "").trim().split(".");
  if (parts.length !== 4) {
    return null;
  }
  let acc = 0;
  for (const part of parts) {
    if (!/^\d{1,3}$/.test(part)) {
      return null;
    }
    const octet = Number(part);
    if (octet < 0 || octet > 255) {
      return null;
    }
    acc = ((acc << 8) | octet) >>> 0;
  }
  return acc;
}

/**
 * Parse IPv6 string to 128-bit BigInt, or null if invalid.
 */
function parseIpv6(ip) {
  const cleaned = String(ip || "").trim().toLowerCase();
  if (!cleaned || !cleaned.includes(":")) {
    return null;
  }
  const halves = cleaned.split("::");
  if (halves.length > 2) {
    return null;
  }
  const left = halves[0] ? halves[0].split(":").filter(Boolean) : [];
  const right = halves.length === 2 && halves[1] ? halves[1].split(":").filter(Boolean) : [];
  const missing = halves.length === 2 ? 8 - (left.length + right.length) : 0;
  if (missing < 0 || (halves.length === 1 && left.length !== 8)) {
    return null;
  }
  const groups = [...left, ...Array(missing).fill("0"), ...right];
  if (groups.length !== 8) {
    return null;
  }
  let acc = 0n;
  for (const g of groups) {
    if (!/^[0-9a-f]{1,4}$/.test(g)) {
      return null;
    }
    acc = (acc << 16n) | BigInt(parseInt(g, 16));
  }
  return acc;
}

function isIpInCidr(ip, cidr) {
  const rawCidr = String(cidr || "").trim();
  if (!rawCidr) {
    return false;
  }
  const [netStr, prefixStr] = rawCidr.split("/");

  if (netStr.includes(".")) {
    const ipNum = parseIpv4(ip);
    const netNum = parseIpv4(netStr);
    if (ipNum === null || netNum === null) {
      return false;
    }
    const prefix = prefixStr === undefined ? 32 : Number(prefixStr);
    if (!Number.isInteger(prefix) || prefix < 0 || prefix > 32) {
      return false;
    }
    if (prefix === 0) {
      return true;
    }
    const mask = (0xffffffff << (32 - prefix)) >>> 0;
    return (ipNum & mask) === (netNum & mask);
  }

  if (netStr.includes(":")) {
    const ipBig = parseIpv6(ip);
    const netBig = parseIpv6(netStr);
    if (ipBig === null || netBig === null) {
      return false;
    }
    const prefix = prefixStr === undefined ? 128 : Number(prefixStr);
    if (!Number.isInteger(prefix) || prefix < 0 || prefix > 128) {
      return false;
    }
    if (prefix === 0) {
      return true;
    }
    const shift = BigInt(128 - prefix);
    return (ipBig >> shift) === (netBig >> shift);
  }

  return false;
}

function extractClientIp(headers) {
  const cfIp = headers?.get?.("CF-Connecting-IP");
  if (typeof cfIp === "string" && cfIp.trim()) {
    return cfIp.trim();
  }
  const xff = headers?.get?.("X-Forwarded-For");
  if (typeof xff === "string" && xff.trim()) {
    const first = xff.split(",")[0].trim();
    if (first) {
      return first;
    }
  }
  return "";
}

function isVerifiedCrawler(headers, env) {
  const rawCidrs = typeof env?.VERIFIED_CRAWLER_CIDRS === "string" ? env.VERIFIED_CRAWLER_CIDRS.trim() : "";
  if (!rawCidrs) {
    return false;
  }
  const clientIp = extractClientIp(headers);
  if (!clientIp) {
    return false;
  }
  for (const cidr of rawCidrs.split(",")) {
    if (isIpInCidr(clientIp, cidr)) {
      return true;
    }
  }
  return false;
}

function isHtmlNavigationRequest(request, headers) {
  if (request.method !== "GET" && request.method !== "HEAD") {
    return false;
  }
  const accept = (headers?.get?.("Accept") || "").toLowerCase();
  const secFetchMode = (headers?.get?.("Sec-Fetch-Mode") || "").toLowerCase();
  const secFetchDest = (headers?.get?.("Sec-Fetch-Dest") || "").toLowerCase();
  return accept.includes("text/html") || secFetchMode === "navigate" || secFetchDest === "document";
}

function isShuntHtmlNavigationEnabled(env) {
  const raw = env?.SHUNT_HTML_NAVIGATION;
  if (typeof raw === "boolean") {
    return raw;
  }
  if (typeof raw !== "string") {
    return false;
  }
  return ["true", "1", "yes", "on"].includes(raw.trim().toLowerCase());
}

function resolveProtectedPathPrefixes(env) {
  return parsePathList(env?.PROTECTED_PATH_PREFIXES, DEFAULT_PROTECTED_PATH_PREFIXES);
}

function resolveDecoyExecution(env) {
  const raw = typeof env?.DECOY_EXECUTION === "string" ? env.DECOY_EXECUTION.trim().toLowerCase() : "";
  return raw === "remote" ? "remote" : DEFAULT_DECOY_EXECUTION;
}

function normalizeTeamDomain(rawDomain) {
  let domain = String(rawDomain || "").trim().toLowerCase();
  domain = domain.replace(/^https?:\/\//, "").replace(/\/.*$/, "").replace(/\.$/, "");
  if (!domain) {
    return "";
  }
  if (!domain.includes(".")) {
    domain = `${domain}.cloudflareaccess.com`;
  }
  return domain;
}

async function fetchAccessJwks(teamDomain) {
  const now = Date.now();
  const cached = _jwksCache.get(teamDomain);
  if (cached && now - cached.fetchedAt < JWKS_CACHE_TTL_MS) {
    return cached.keys;
  }

  const certsUrl = `https://${teamDomain}/cdn-cgi/access/certs`;
  const res = await fetch(certsUrl, { method: "GET" });
  if (!res.ok) {
    return [];
  }
  const data = await res.json();
  const keys = Array.isArray(data?.keys) ? data.keys : [];
  _jwksCache.set(teamDomain, { keys, fetchedAt: now });
  return keys;
}

/**
 * Verify Cloudflare Access JWT assertion (Cf-Access-Jwt-Assertion) using RS256 JWKS
 * when both CF_ACCESS_TEAM_DOMAIN and CF_ACCESS_AUD are configured.
 */
async function verifyAccessJwt(token, env) {
  const rawDomain = typeof env?.CF_ACCESS_TEAM_DOMAIN === "string" ? env.CF_ACCESS_TEAM_DOMAIN.trim() : "";
  const expectedAud = typeof env?.CF_ACCESS_AUD === "string" ? env.CF_ACCESS_AUD.trim() : "";
  if (!rawDomain || !expectedAud || typeof token !== "string" || !token.trim()) {
    return false;
  }

  const teamDomain = normalizeTeamDomain(rawDomain);
  if (!teamDomain) {
    return false;
  }

  const parts = token.trim().split(".");
  if (parts.length !== 3) {
    return false;
  }
  const [headerB64, payloadB64, sigB64] = parts;

  let header;
  let payload;
  try {
    const headerBytes = base64UrlToBytes(headerB64);
    const payloadBytes = base64UrlToBytes(payloadB64);
    if (!headerBytes || !payloadBytes) {
      return false;
    }
    header = JSON.parse(TEXT_DECODER.decode(headerBytes));
    payload = JSON.parse(TEXT_DECODER.decode(payloadBytes));
  } catch {
    return false;
  }

  if (!header || header.alg !== "RS256") {
    return false;
  }

  const nowSec = Math.floor(Date.now() / 1000);
  if (typeof payload?.exp !== "number" || payload.exp <= nowSec) {
    return false;
  }
  if (typeof payload?.nbf === "number" && payload.nbf > nowSec) {
    return false;
  }

  const audList = Array.isArray(payload?.aud) ? payload.aud : [payload?.aud];
  if (!audList.includes(expectedAud)) {
    return false;
  }

  if (typeof payload?.iss === "string" && payload.iss !== `https://${teamDomain}`) {
    return false;
  }

  const sigBytes = base64UrlToBytes(sigB64);
  if (!sigBytes) {
    return false;
  }

  let keys;
  try {
    keys = await fetchAccessJwks(teamDomain);
  } catch {
    return false;
  }

  const candidates = header.kid
    ? keys.filter((k) => k && k.kid === header.kid)
    : keys.filter((k) => k && k.kty === "RSA");

  const signingInput = TEXT_ENCODER.encode(`${headerB64}.${payloadB64}`);
  for (const jwk of candidates) {
    try {
      const cryptoKey = await crypto.subtle.importKey(
        "jwk",
        jwk,
        { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" },
        false,
        ["verify"]
      );
      const valid = await crypto.subtle.verify(
        "RSASSA-PKCS1-v1_5",
        cryptoKey,
        sigBytes,
        signingInput
      );
      if (valid) {
        return true;
      }
    } catch {
      // Try next candidate JWK
    }
  }

  return false;
}

function getIpPrefixForHash(ip) {
  const trimmed = String(ip || "").trim();
  if (!trimmed) {
    return "0.0.0";
  }
  if (trimmed.includes(".")) {
    const octets = trimmed.split(".");
    if (octets.length === 4) {
      return `${octets[0]}.${octets[1]}.${octets[2]}`;
    }
  }
  if (trimmed.includes(":")) {
    const groups = trimmed.toLowerCase().split(":");
    return groups.slice(0, 3).join(":");
  }
  return "unknown";
}

const SENSITIVE_TELEMETRY_HEADERS = new Set([
  "cookie",
  "set-cookie",
  "authorization",
  "proxy-authorization",
  "cf-access-jwt-assertion",
]);

/**
 * PII Scrubber: strip Cookie, Set-Cookie, Authorization, Proxy-Authorization,
 * CF-Access-Client-*, X-Oubliette-*, request body, and raw query values (keep sorted keys only).
 * Hash client IP prefix with daily-rotated salt: sha256(dailySalt + ipPrefix).slice(0, 16).
 */
export async function sanitizeTelemetryEvent(request, meta = {}, env = {}) {
  const url = request?.url instanceof URL ? request.url : new URL(String(request?.url || "https://localhost/"));
  const headers = request?.headers instanceof Headers ? request.headers : new Headers(request?.headers || {});

  const scrubbedHeaders = {};
  for (const [rawName, value] of headers.entries()) {
    const name = rawName.toLowerCase();
    if (
      SENSITIVE_TELEMETRY_HEADERS.has(name) ||
      name.startsWith("cf-access-client-") ||
      name.startsWith("x-oubliette-") ||
      name === "cf-connecting-ip" ||
      name === "x-forwarded-for"
    ) {
      continue;
    }
    scrubbedHeaders[name] = String(value).slice(0, 256);
  }

  const sortedQueryKeys = [...new Set(url.searchParams.keys())].sort();
  const clientIp = extractClientIp(headers);
  const ipPrefix = getIpPrefixForHash(clientIp);
  const dayUtc = new Date().toISOString().slice(0, 10);
  const saltMaterial =
    (typeof env?.SISU_INGEST_SECRET === "string" && env.SISU_INGEST_SECRET.trim()) ||
    resolveTenantKey(env, headers) ||
    "sisu-daily-salt";
  const dailySalt = await sha256Hex(`sisu-ip-salt:${dayUtc}:${saltMaterial}`);
  const ipHash = (await sha256Hex(`${dailySalt}${ipPrefix}`)).slice(0, 16);

  return {
    timestamp: new Date().toISOString(),
    tenant_id: meta.tenantId || resolveTenantKey(env, headers),
    mode: meta.mode || DEFAULT_OUBLIETTE_MODE,
    action: meta.action || "observe",
    reason: meta.reason || "",
    method: String(request?.method || "GET").toUpperCase(),
    path: url.pathname,
    query_keys: sortedQueryKeys,
    ip_hash: ipHash,
    user_agent: (headers.get("User-Agent") || "").slice(0, 256),
    headers: scrubbedHeaders,
  };
}

/**
 * Sign and dispatch async telemetry via ctx.waitUntil to <SANDBOX_URL>/api/v1/ingest/events.
 */
function dispatchSignedTelemetry(request, meta, env, ctx) {
  if (!ctx || typeof ctx.waitUntil !== "function") {
    return;
  }
  const ingestSecret =
    typeof env?.SISU_INGEST_SECRET === "string" ? env.SISU_INGEST_SECRET.trim() : "";
  if (!ingestSecret) {
    return;
  }

  const configuredSandbox = typeof env?.SANDBOX_URL === "string" ? env.SANDBOX_URL.trim() : "";
  const sandboxBase = configuredSandbox || DEFAULT_SANDBOX_URL;
  let ingestUrl;
  try {
    const base = new URL(sandboxBase);
    const basePath = base.pathname === "/" ? "" : base.pathname.replace(/\/+$/, "");
    ingestUrl = `${base.origin}${basePath}/api/v1/ingest/events`;
  } catch {
    return;
  }

  const task = (async () => {
    const event = await sanitizeTelemetryEvent(request, meta, env);
    const bodyStr = JSON.stringify(event);
    const timestamp = String(Math.floor(Date.now() / 1000));
    const nonceBytes = new Uint8Array(16);
    crypto.getRandomValues(nonceBytes);
    const nonce = bytesToHex(nonceBytes);
    const bodySha256 = await sha256Hex(bodyStr);
    const sigBytes = await computeHmacSha256(
      ingestSecret,
      `${timestamp}.${nonce}.${bodySha256}`
    );
    const signature = bytesToHex(sigBytes);

    await fetch(ingestUrl, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        [PLUGIN_HEADER]: PLUGIN_NAME,
        "X-SiSu-Tenant-Id": event.tenant_id || "",
        "X-SiSu-Timestamp": timestamp,
        "X-SiSu-Nonce": nonce,
        "X-SiSu-Signature": signature,
      },
      body: bodyStr,
    });
  })().catch(() => {});

  ctx.waitUntil(task);
}

/**
 * Resolve Oubliette keys and effective operating mode from env.
 * Zero predictable auth defaults: never generates tok_auto_* tokens.
 * If OUBLIETTE_MODE === "api-closed" and AUTHORIZED_TOKENS is empty/unset,
 * fails safe into "shadow-log-only" with a single per-isolate deduplicated warning.
 */
export async function resolveOublietteKeys(env, requestUrl) {
  let hostSeed = "localhost";
  try {
    hostSeed = new URL(requestUrl).hostname.toLowerCase().replace(/\.$/, "") || "localhost";
  } catch {
    hostSeed = "localhost";
  }

  const explicitTenantKey =
    (typeof env?.SISU_TENANT_ID === "string" && env.SISU_TENANT_ID.trim()) ||
    (typeof env?.SISU_TENANT_KEY === "string" && env.SISU_TENANT_KEY.trim()) ||
    (typeof env?.OUBLIETTE_TENANT_KEY === "string" && env.OUBLIETTE_TENANT_KEY.trim()) ||
    (typeof env?.TENANT_KEY === "string" && env.TENANT_KEY.trim()) ||
    "";
  const tenantWasAuto = !explicitTenantKey;
  const tenantKey = tenantWasAuto
    ? `sisu_${(await sha256Hex("sisu-tenant:" + hostSeed)).slice(0, 16)}`
    : explicitTenantKey;

  const cursorSecret = resolveCursorSecret(env);
  const authorizedTokens = resolveExpectedTokens(env);

  const rawMode =
    typeof env?.OUBLIETTE_MODE === "string" ? env.OUBLIETTE_MODE.trim().toLowerCase() : "";
  const requestedMode = VALID_OUBLIETTE_MODES.has(rawMode) ? rawMode : DEFAULT_OUBLIETTE_MODE;

  let effectiveMode = requestedMode;
  if (requestedMode === "api-closed" && authorizedTokens.length === 0) {
    effectiveMode = "shadow-log-only";
    if (!_loggedUnconfiguredAuth.has(hostSeed)) {
      _loggedUnconfiguredAuth.add(hostSeed);
      console.warn(
        JSON.stringify({
          event: "oubliette_unconfigured_auth_tokens",
          requested_mode: "api-closed",
          effective_mode: "shadow-log-only",
          sisu_tenant_id: tenantKey,
          warning:
            "AUTHORIZED_TOKENS is empty or unset while OUBLIETTE_MODE=api-closed. Failing safe into shadow-log-only mode. Run `npm run generate-secrets` and configure AUTHORIZED_TOKENS.",
        })
      );
    }
  }

  const { hasOriginAccessAuth } = getOriginAccessConfig(env);

  return {
    hostSeed,
    tenantKey,
    cursorSecret,
    authorizedTokens,
    requestedMode,
    effectiveMode,
    tenantWasAuto,
    tokenWasAuto: false,
    originAccess: { hasOriginAccessAuth },
  };
}

/**
 * Resolve tenant key from SISU_TENANT_ID / SISU_TENANT_KEY (primary), OUBLIETTE_TENANT_KEY,
 * TENANT_KEY, or an incoming X-SiSu-Tenant-Key header when configured/provided.
 */
function resolveTenantKey(env, incomingHeaders) {
  if (env?.[TENANT_KEY_AUTO_SYMBOL]) {
    const incomingKey = incomingHeaders?.get?.(TENANT_KEY_HEADER);
    if (typeof incomingKey === "string" && incomingKey.trim()) {
      return incomingKey.trim();
    }
  }
  if (typeof env?.SISU_TENANT_ID === "string" && env.SISU_TENANT_ID.trim()) {
    return env.SISU_TENANT_ID.trim();
  }
  if (typeof env?.SISU_TENANT_KEY === "string" && env.SISU_TENANT_KEY.trim()) {
    return env.SISU_TENANT_KEY.trim();
  }
  if (typeof env?.OUBLIETTE_TENANT_KEY === "string" && env.OUBLIETTE_TENANT_KEY.trim()) {
    return env.OUBLIETTE_TENANT_KEY.trim();
  }
  if (typeof env?.TENANT_KEY === "string" && env.TENANT_KEY.trim()) {
    return env.TENANT_KEY.trim();
  }
  const incomingKey = incomingHeaders?.get?.(TENANT_KEY_HEADER);
  if (typeof incomingKey === "string" && incomingKey.trim()) {
    return incomingKey.trim();
  }
  return "";
}

function resolveTimeoutMs(env) {
  const parsedTimeout = Number(env?.SANDBOX_TIMEOUT_MS || DEFAULT_SANDBOX_TIMEOUT_MS);
  return Number.isFinite(parsedTimeout) && parsedTimeout > 0
    ? parsedTimeout
    : DEFAULT_SANDBOX_TIMEOUT_MS;
}

/**
 * Fire a non-blocking telemetry mirror GET to SANDBOX_URL for public directory probes
 * (/robots.txt and /lure) when running inside a Workers execution context.
 */
function mirrorProbeToSandbox(request, env, ctx, incomingUrl) {
  if (!ctx || typeof ctx.waitUntil !== "function") {
    return;
  }
  const configuredSandbox = typeof env?.SANDBOX_URL === "string" ? env.SANDBOX_URL.trim() : "";
  if (!configuredSandbox) {
    return;
  }

  let targetUrl;
  try {
    const base = new URL(configuredSandbox);
    const basePath = base.pathname === "/" ? "" : base.pathname.replace(/\/+$/, "");
    targetUrl = new URL(`${base.origin}${basePath}${incomingUrl.pathname}`);
  } catch {
    return;
  }

  const mirrorHeaders = new Headers();
  mirrorHeaders.delete("cf-access-client-id");
  mirrorHeaders.delete("cf-access-client-secret");
  mirrorHeaders.set("X-Forwarded-Host", incomingUrl.host);
  mirrorHeaders.set(PLUGIN_HEADER, PLUGIN_NAME);
  const tenantKey = resolveTenantKey(env, request.headers);
  if (tenantKey) {
    mirrorHeaders.set(TENANT_KEY_HEADER, tenantKey);
  }
  const cfConnectingIp = request.headers.get("CF-Connecting-IP");
  if (cfConnectingIp) {
    mirrorHeaders.set("CF-Connecting-IP", cfConnectingIp);
  }
  const userAgent = request.headers.get("User-Agent");
  if (userAgent) {
    mirrorHeaders.set("User-Agent", userAgent);
  }

  ctx.waitUntil(
    fetch(targetUrl.toString(), {
      method: "GET",
      headers: mirrorHeaders,
      redirect: "manual",
    }).catch(() => {})
  );
}

/**
 * Silently shunt unauthenticated, malformed, invalid, or spoofed traffic.
 * - Enforces bounded EDGE_MAX_SHUNT_RPS token-bucket rate limiter.
 * - Dispatches async signed telemetry via ctx.waitUntil when SISU_INGEST_SECRET is configured.
 * - In DECOY_EXECUTION="edge-local" (default): serves O(1) domain-rotated polymorphic JSON or
 *   route-shaped /dashboard & /telemetry decoys directly at the edge.
 * - In DECOY_EXECUTION="remote": proxies to SANDBOX_URL (stripping CF-Access-Client-*), failing
 *   closed to the benign paginated fallback on upstream timeout, error, or non-200 status.
 */
async function shuntToSandbox(request, sanitizedHeaders, env, shuntReason, incomingUrl, ctx, effectiveMode) {
  const tenantId = resolveTenantKey(env, sanitizedHeaders);
  const clientIpPrefix = getIpPrefixForHash(extractClientIp(sanitizedHeaders));
  const rateBucketKey = `${tenantId}:${clientIpPrefix}`;
  const rateResult = consumeShuntToken(rateBucketKey, env);

  if (!rateResult.allowed) {
    return buildBenignPaginatedFallback(incomingUrl, sanitizedHeaders, env, {
      includeCursor: false,
    });
  }

  dispatchSignedTelemetry(
    request,
    {
      tenantId,
      mode: effectiveMode || DEFAULT_OUBLIETTE_MODE,
      action: "shunt",
      reason: shuntReason,
    },
    env,
    ctx
  );

  const decoyExecution = resolveDecoyExecution(env);
  if (decoyExecution !== "remote") {
    return buildFallbackTrapResponse(incomingUrl, sanitizedHeaders, env);
  }

  const configuredSandbox = typeof env?.SANDBOX_URL === "string" ? env.SANDBOX_URL.trim() : "";
  const sandboxBase = configuredSandbox || DEFAULT_SANDBOX_URL;

  let targetUrl;
  try {
    const base = new URL(sandboxBase);
    const basePath = base.pathname === "/" ? "" : base.pathname.replace(/\/+$/, "");
    targetUrl = new URL(`${base.origin}${basePath}${incomingUrl.pathname}${incomingUrl.search}`);
  } catch {
    return buildBenignPaginatedFallback(incomingUrl, sanitizedHeaders, env);
  }

  const sandboxHeaders = new Headers(sanitizedHeaders);
  sandboxHeaders.delete("host");
  sandboxHeaders.delete("authorization");
  sandboxHeaders.delete("cf-access-client-id");
  sandboxHeaders.delete("cf-access-client-secret");
  sandboxHeaders.set("X-Forwarded-Host", extractEffectiveHost(incomingUrl, sanitizedHeaders));
  sandboxHeaders.set(PLUGIN_HEADER, PLUGIN_NAME);
  sandboxHeaders.set(SCHEMA_PROFILE_HEADER, resolveDecoySchemaProfile(env));
  if (tenantId) {
    sandboxHeaders.set(TENANT_KEY_HEADER, tenantId);
  } else {
    sandboxHeaders.delete(TENANT_KEY_HEADER);
  }
  sandboxHeaders.set("X-Oubliette-Shunt-Reason", shuntReason);

  const timeoutMs = resolveTimeoutMs(env);

  const controller = new AbortController();
  const timerId = setTimeout(() => controller.abort(), timeoutMs);

  try {
    const init = {
      method: request.method,
      headers: sandboxHeaders,
      signal: controller.signal,
      redirect: "manual",
    };

    if (request.method !== "GET" && request.method !== "HEAD") {
      init.body = request.body;
    }

    const sandboxResponse = await fetch(targetUrl.toString(), init);

    // Silent Shunt Invariant: never surface non-200 upstream responses (401/403/404/502/504/etc.)
    if (sandboxResponse.status !== 200) {
      return buildBenignPaginatedFallback(incomingUrl, sanitizedHeaders, env);
    }

    const responseHeaders = new Headers();
    for (const [name, value] of sandboxResponse.headers.entries()) {
      if (!name.toLowerCase().startsWith("x-oubliette-")) {
        responseHeaders.append(name, value);
      }
    }
    const rawCursor = incomingUrl.searchParams.get("cursor") || "";
    const routeKey = normalizePaginationPath(incomingUrl.pathname);
    const decodedCursor = rawCursor
      ? await verifySignedCursor(rawCursor, resolveCursorSecret(env), routeKey)
      : null;
    applyOperationalHeaders(responseHeaders, {
      page: decodedCursor ? decodedCursor.page + 1 : 1,
      env,
      noStore: false,
    });

    return new Response(sandboxResponse.body, {
      status: 200,
      headers: responseHeaders,
    });
  } catch {
    return buildBenignPaginatedFallback(incomingUrl, sanitizedHeaders, env);
  } finally {
    clearTimeout(timerId);
  }
}

/**
 * Forward an authorized or pass-through request to Layer 0 (configured ORIGIN_URL,
 * standalone preview response, or standard Cloudflare origin).
 */
async function forwardToLayer0(
  request,
  sanitizedHeaders,
  env,
  incomingUrl,
  { isPassThrough = false } = {}
) {
  try {
    const configuredOrigin = typeof env?.ORIGIN_URL === "string" ? env.ORIGIN_URL.trim() : "";
    if (configuredOrigin) {
      const base = new URL(configuredOrigin);
      const basePath = base.pathname === "/" ? "" : base.pathname.replace(/\/+$/, "");
      const targetOriginUrl = new URL(
        `${base.origin}${basePath}${incomingUrl.pathname}${incomingUrl.search}`
      );
      const originFetchHeaders = new Headers(sanitizedHeaders);
      originFetchHeaders.delete("host");
      originFetchHeaders.set("X-Forwarded-Host", incomingUrl.host);
      if (!originFetchHeaders.get(TENANT_KEY_HEADER)) {
        const tenantKey = resolveTenantKey(env);
        if (tenantKey) {
          originFetchHeaders.set(TENANT_KEY_HEADER, tenantKey);
        }
      }

      const { cfAccessClientId, cfAccessClientSecret, hasOriginAccessAuth } =
        getOriginAccessConfig(env);
      if (hasOriginAccessAuth && targetOriginUrl.origin === base.origin) {
        originFetchHeaders.set("CF-Access-Client-Id", cfAccessClientId);
        originFetchHeaders.set("CF-Access-Client-Secret", cfAccessClientSecret);
      }

      const timeoutMs = resolveTimeoutMs(env);
      const controller = new AbortController();
      const timerId = setTimeout(() => controller.abort(), timeoutMs);

      try {
        const init = {
          method: request.method,
          headers: originFetchHeaders,
          signal: controller.signal,
          redirect: "manual",
        };
        if (request.method !== "GET" && request.method !== "HEAD") {
          init.body = request.body;
        }
        const originResponse = await fetch(targetOriginUrl.toString(), init);

        let isAccessRedirect = false;
        if ([302, 303, 307, 308].includes(originResponse.status)) {
          const locationHeader = originResponse.headers.get("Location");
          if (locationHeader) {
            try {
              const locHostname = new URL(locationHeader, targetOriginUrl.origin).hostname
                .toLowerCase()
                .replace(/\.$/, "");
              isAccessRedirect =
                locHostname === "cloudflareaccess.com" ||
                locHostname.endsWith(".cloudflareaccess.com");
            } catch {
              isAccessRedirect = false;
            }
          }
        }
        const isAccessRejectedStatus =
          hasOriginAccessAuth &&
          (originResponse.status === 401 || originResponse.status === 403);

        if ((isAccessRedirect || isAccessRejectedStatus) && !_loggedOriginAccessRejected.has(base.origin)) {
          _loggedOriginAccessRejected.add(base.origin);
          console.warn(
            JSON.stringify({
              event: "oubliette_origin_access_rejected",
              origin: base.origin,
              status: originResponse.status,
              has_service_token: hasOriginAccessAuth,
              warning:
                "Origin Cloudflare Access rejected or redirected the request. Verify CF_ACCESS_CLIENT_ID and CF_ACCESS_CLIENT_SECRET match a valid Service Auth policy (required under post-October 5, 2026 strict service token auth).",
            })
          );
        }

        if (!isPassThrough && originResponse.status >= 500) {
          return buildBenignPaginatedFallback(incomingUrl, sanitizedHeaders, env);
        }
        return new Response(originResponse.body, {
          status: originResponse.status,
          statusText: originResponse.statusText,
          headers: originResponse.headers,
        });
      } finally {
        clearTimeout(timerId);
      }
    }

    if (isStandalonePreviewHostname(incomingUrl.hostname)) {
      const previewPayload = isPassThrough
        ? {
            status: "ok",
            layer: "Layer 0 - Production",
            service: "oubliette-cloudflare-worker",
            authenticated: false,
            pass_through: true,
            path: incomingUrl.pathname,
          }
        : {
            status: "ok",
            layer: "Layer 0 - Production",
            service: "oubliette-cloudflare-worker",
            authenticated: true,
            path: incomingUrl.pathname,
          };

      return new Response(JSON.stringify(previewPayload), {
        status: 200,
        headers: {
          "Content-Type": "application/json; charset=utf-8",
          "Cache-Control": "no-store",
        },
      });
    }

    const originHeaders = new Headers(sanitizedHeaders);
    if (!isPassThrough) {
      originHeaders.set("X-Oubliette-Layer", PRODUCTION_LAYER_VALUE);
    }

    const sanitizedRequest = new Request(request, { headers: originHeaders });
    const originResponse = await fetch(sanitizedRequest);

    return new Response(originResponse.body, {
      status: originResponse.status,
      statusText: originResponse.statusText,
      headers: originResponse.headers,
    });
  } catch {
    return buildBenignPaginatedFallback(incomingUrl, sanitizedHeaders, env);
  }
}

const handleRequest = withOublietteHeaderStripping(
  async (request, env, ctx, { sanitizedHeaders, spoofedHeaderDetected }) => {
    const incomingUrl = new URL(request.url);
    const resolvedKeys = await resolveOublietteKeys(env, request.url);
    const effectiveEnv = {
      ...(env || {}),
      SISU_TENANT_KEY: resolvedKeys.tenantKey,
      SISU_TENANT_ID: resolvedKeys.tenantKey,
      OUBLIETTE_CURSOR_SECRET: resolvedKeys.cursorSecret,
      AUTHORIZED_TOKENS: resolvedKeys.authorizedTokens.join(","),
      [TENANT_KEY_AUTO_SYMBOL]: resolvedKeys.tenantWasAuto,
    };
    const effectiveMode = resolvedKeys.effectiveMode;

    // 0. Public crawler / directory endpoints (/robots.txt and /lure) — 200 OK, zero X-Oubliette-* headers
    if (
      (request.method === "GET" || request.method === "HEAD") &&
      incomingUrl.pathname === "/robots.txt"
    ) {
      mirrorProbeToSandbox(request, effectiveEnv, ctx, incomingUrl);
      dispatchSignedTelemetry(
        request,
        { tenantId: resolvedKeys.tenantKey, mode: effectiveMode, action: "probe", reason: "robots_txt" },
        effectiveEnv,
        ctx
      );
      return new Response(request.method === "HEAD" ? null : ROBOTS_TXT_BODY, {
        status: 200,
        headers: {
          "Content-Type": "text/plain; charset=utf-8",
          "Cache-Control": "public, max-age=300",
        },
      });
    }

    if (
      (request.method === "GET" || request.method === "HEAD") &&
      incomingUrl.pathname === "/lure"
    ) {
      mirrorProbeToSandbox(request, effectiveEnv, ctx, incomingUrl);
      dispatchSignedTelemetry(
        request,
        { tenantId: resolvedKeys.tenantKey, mode: effectiveMode, action: "probe", reason: "lure_html" },
        effectiveEnv,
        ctx
      );
      const lureBrand = resolveDecoyBrandName(
        extractEffectiveHost(incomingUrl, sanitizedHeaders),
        effectiveEnv
      );
      return new Response(request.method === "HEAD" ? null : buildLureHtmlBody(lureBrand), {
        status: 200,
        headers: {
          "Content-Type": "text/html; charset=utf-8",
          "Cache-Control": "public, max-age=300",
        },
      });
    }

    // 1. Check Pass-Through, Lure, and Auth paths
    const passThroughPaths = resolvePassThroughPaths(effectiveEnv);
    const lurePaths = resolveLurePaths(effectiveEnv);
    const auth401Paths = resolveAuth401Paths(effectiveEnv);
    const isPassThrough = matchesPathList(incomingUrl.pathname, passThroughPaths);
    const isLurePath = matchesPathList(incomingUrl.pathname, lurePaths);
    const isAuth401Path = matchesPathList(incomingUrl.pathname, auth401Paths);
    const auth401OnExpired = isAuth401OnExpiredEnabled(effectiveEnv);

    // 2. Authenticate request via Bearer token OR Cf-Access-Jwt-Assertion (when configured)
    const authHeader = sanitizedHeaders.get("Authorization");
    const providedToken = extractBearerToken(authHeader);
    let isAuthorized = false;

    if (providedToken) {
      const expectedTokens = resolveExpectedTokens(effectiveEnv);
      for (const expectedToken of expectedTokens) {
        if (await constantTimeSecretEquals(providedToken, expectedToken)) {
          isAuthorized = true;
        }
      }
    }

    if (!isAuthorized) {
      const accessJwt = sanitizedHeaders.get("Cf-Access-Jwt-Assertion");
      if (accessJwt && (await verifyAccessJwt(accessJwt, effectiveEnv))) {
        isAuthorized = true;
      }
    }

    // 3. Shadow-Log-Only Mode (Default): observe & emit signed telemetry, never shunt/block Layer 0
    if (effectiveMode === "shadow-log-only") {
      if (spoofedHeaderDetected || isLurePath || !isAuthorized) {
        const shadowReason = spoofedHeaderDetected
          ? "spoofed_oubliette_header"
          : isLurePath
          ? "lure_path_hit"
          : providedToken
          ? "invalid_bearer_token"
          : "missing_authorization";
        dispatchSignedTelemetry(
          request,
          {
            tenantId: resolvedKeys.tenantKey,
            mode: effectiveMode,
            action: "shadow_observe",
            reason: shadowReason,
          },
          effectiveEnv,
          ctx
        );
      }
      return forwardToLayer0(request, sanitizedHeaders, effectiveEnv, incomingUrl, {
        isPassThrough: true,
      });
    }

    // 4. Untrusted Header Sanitization (enforced in api-closed and web-selective)
    if (spoofedHeaderDetected) {
      return shuntToSandbox(
        request,
        sanitizedHeaders,
        effectiveEnv,
        "spoofed_oubliette_header",
        incomingUrl,
        ctx,
        effectiveMode
      );
    }

    // 5. Pass-through health, discovery, and auth-bootstrap routes go straight to Layer 0
    if (isPassThrough) {
      return forwardToLayer0(request, sanitizedHeaders, effectiveEnv, incomingUrl, {
        isPassThrough: true,
      });
    }

    // 6. Web-Selective Mode: allow verified crawlers, non-shunted HTML navigation, and non-protected paths
    if (effectiveMode === "web-selective") {
      if (!isLurePath) {
        if (isVerifiedCrawler(sanitizedHeaders, effectiveEnv)) {
          return forwardToLayer0(request, sanitizedHeaders, effectiveEnv, incomingUrl, {
            isPassThrough: true,
          });
        }
        if (!isShuntHtmlNavigationEnabled(effectiveEnv) && isHtmlNavigationRequest(request, sanitizedHeaders)) {
          return forwardToLayer0(request, sanitizedHeaders, effectiveEnv, incomingUrl, {
            isPassThrough: true,
          });
        }
        const protectedPrefixes = resolveProtectedPathPrefixes(effectiveEnv);
        if (!matchesPathList(incomingUrl.pathname, protectedPrefixes)) {
          return forwardToLayer0(request, sanitizedHeaders, effectiveEnv, incomingUrl, {
            isPassThrough: true,
          });
        }
      }
    }

    // 7. Enforce Authorization for api-closed and protected/lure web-selective routes
    if (isAuthorized) {
      return forwardToLayer0(request, sanitizedHeaders, effectiveEnv, incomingUrl, {
        isPassThrough: false,
      });
    }

    const hasAccessJwt = Boolean(sanitizedHeaders.get("Cf-Access-Jwt-Assertion"));
    if ((!authHeader || !authHeader.trim()) && !hasAccessJwt) {
      if (isAuth401Path && !isLurePath) {
        return buildUnauthorizedResponse();
      }
      return shuntToSandbox(
        request,
        sanitizedHeaders,
        effectiveEnv,
        "missing_authorization",
        incomingUrl,
        ctx,
        effectiveMode
      );
    }

    const failureReason = providedToken || hasAccessJwt ? "invalid_bearer_token" : "malformed_authorization";
    if (isLurePath) {
      return shuntToSandbox(
        request,
        sanitizedHeaders,
        effectiveEnv,
        failureReason,
        incomingUrl,
        ctx,
        effectiveMode
      );
    }
    if (auth401OnExpired || isAuth401Path) {
      return buildUnauthorizedResponse();
    }
    return shuntToSandbox(
      request,
      sanitizedHeaders,
      effectiveEnv,
      failureReason,
      incomingUrl,
      ctx,
      effectiveMode
    );
  }
);

export default {
  fetch: handleRequest,
};
