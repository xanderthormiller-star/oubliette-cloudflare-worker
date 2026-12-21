import test from "node:test";
import assert from "node:assert/strict";
import nodeCrypto from "node:crypto";
import worker, { resolveOublietteKeys, sanitizeTelemetryEvent } from "../worker.js";
import { generateSecrets } from "../scripts/generate-secrets.mjs";

// Polyfill Cloudflare Workers' crypto.subtle.timingSafeEqual on Node.js
if (typeof globalThis.crypto?.subtle?.timingSafeEqual !== "function") {
  globalThis.crypto.subtle.timingSafeEqual = (a, b) => {
    const bufA = Buffer.from(a instanceof ArrayBuffer ? new Uint8Array(a) : a);
    const bufB = Buffer.from(b instanceof ArrayBuffer ? new Uint8Array(b) : b);
    if (bufA.byteLength !== bufB.byteLength) {
      throw new TypeError("ArrayBuffers must have the same byte length");
    }
    return nodeCrypto.timingSafeEqual(bufA, bufB);
  };
}

const EXPECTED_WWW_AUTHENTICATE =
  'Bearer realm="SiSu", error="invalid_token", error_description="The access token expired or is invalid"';

const FORBIDDEN_STATIC_TRAP_TOKENS = [
  "depth=infinite",
  "rgp_data_" + "matrix",
  "rgp_matrix",
  "pqc_" + "4096_key_exchange",
  "liar_paradox_node_A",
  "liar-paradox-alpha",
  "next_required_block",
  "decryption_mirage",
  "paradox_graph",
  "Oubliette-RGP",
  "shunt_reason",
  "trap_id",
  "mer" + "senne_prime_exponent_p",
];

const FORBIDDEN_DASHBOARD_WORDS = [
  "trap",
  "honeypot",
  "oubliette",
  "killzone",
  "admin-console",
  "admin console",
  "depth=infinite",
];

const BASE64URL_PATTERN = /^[A-Za-z0-9_-]{32,}$/;

function assertNoStaticTrapFingerprints(rawBody) {
  for (const token of FORBIDDEN_STATIC_TRAP_TOKENS) {
    assert.equal(
      rawBody.includes(token),
      false,
      `Forbidden static trap fingerprint "${token}" leaked in response body`
    );
  }
}

function assertAllNumbersFinite(value, path = "$") {
  if (typeof value === "number") {
    assert.equal(Number.isFinite(value), true, `Non-finite numeric value at ${path}: ${value}`);
    return;
  }
  if (Array.isArray(value)) {
    value.forEach((item, index) => assertAllNumbersFinite(item, `${path}[${index}]`));
    return;
  }
  if (value && typeof value === "object") {
    for (const [key, nested] of Object.entries(value)) {
      assertAllNumbersFinite(nested, `${path}.${key}`);
    }
  }
}

const ALLOWED_DECOY_REGIONS = [
  "edge-global-01",
  "iad-01",
  "eu-west-2",
  "us-east-1",
  "us-central-1",
  "eu-central-1",
  "ap-southeast-1",
];

const REQ_ID_PATTERN = /^req_[0-9a-f]{16}$/;

function assertOperationalHeaders(res, { expectedCacheControl = null, checkEtag = false } = {}) {
  assert.match(res.headers.get("X-Request-Id") || "", REQ_ID_PATTERN);
  assert.equal(res.headers.get("RateLimit-Limit"), "120");
  const rem = Number(res.headers.get("RateLimit-Remaining"));
  assert.ok(Number.isInteger(rem) && rem >= 1 && rem <= 120);
  const resetHeader = res.headers.get("RateLimit-Reset") || "";
  assert.match(resetHeader, /^\d+$/, "Expected numeric Unix epoch seconds in RateLimit-Reset");
  const resetEpoch = Number(resetHeader);
  const nowSec = Math.floor(Date.now() / 1000);
  assert.ok(
    Number.isInteger(resetEpoch) && resetEpoch >= nowSec && resetEpoch <= nowSec + 120,
    `Expected RateLimit-Reset near next minute boundary, got ${resetEpoch} (now=${nowSec})`
  );
  assert.equal(res.headers.get("Vary"), "Accept-Encoding, Authorization");
  assert.equal(res.headers.get("X-Content-Type-Options"), "nosniff");
  assert.ok(res.headers.get("X-Api-Version"));
  if (expectedCacheControl) {
    assert.equal(res.headers.get("Cache-Control"), expectedCacheControl);
  }
  if (checkEtag) {
    assert.match(res.headers.get("ETag") || "", /^"[0-9a-f]{32}"$/);
    assert.ok(res.headers.get("Last-Modified"));
  }
}

function decodeBase64Url(token) {
  assert.match(token, /^[A-Za-z0-9_-]+$/);
  assert.equal(token.includes("."), false, "Cursor must be a single contiguous token without dots");
  assert.equal(token.includes("="), false, "Cursor must be unpadded base64url");
  const base64 = token.replace(/-/g, "+").replace(/_/g, "/");
  const padded = base64 + "=".repeat((4 - (base64.length % 4)) % 4);
  return new Uint8Array(Buffer.from(padded, "base64"));
}

function inspectSignedCompactCursor(token, secret, routeKey = "") {
  const bytes = decodeBase64Url(token);
  const parsed = JSON.parse(Buffer.from(bytes).toString("utf8"));
  assert.equal(typeof parsed.p, "number");
  assert.equal(typeof parsed.t, "number");
  assert.equal(typeof parsed.s, "string");
  assert.ok(parsed.p >= 1);
  assert.ok(parsed.t >= 1);
  const macBytes = decodeBase64Url(parsed.s);
  assert.equal(macBytes.length, 8);

  if (secret) {
    const expectedMac = nodeCrypto
      .createHmac("sha256", secret)
      .update(`${parsed.p}:${parsed.t}:${routeKey}`)
      .digest()
      .subarray(0, 8);
    assert.equal(Buffer.from(macBytes).equals(expectedMac), true, "Cursor HMAC-SHA256 mismatch");
  }

  return {
    page: parsed.p,
    epochSec: parsed.t,
    tag: parsed.s,
  };
}

function classifyPolymorphicVariant(payload) {
  if (
    payload.object === "list" &&
    typeof payload.request_id === "string" &&
    Array.isArray(payload.data) &&
    typeof payload.next_cursor === "string"
  ) {
    return {
      variant: 0,
      region: payload.region,
      timestamp: payload.request_timestamp,
      items: payload.data,
      itemTimestamps: payload.data.map((r) => r.created_at || r.updated_at || r.recorded_at),
      itemRegions: payload.data.map((r) => r.region),
      cursor: payload.next_cursor,
      limit: payload.limit,
    };
  }
  assert.fail(`Unrecognized list envelope schema: ${JSON.stringify(payload)}`);
}

function assertNoOublietteHeaders(response) {
  for (const [name] of response.headers.entries()) {
    assert.equal(
      name.toLowerCase().startsWith("x-oubliette-"),
      false,
      `Unexpected egress header leaked: ${name}`
    );
  }
}

function createMockCtx() {
  const pending = [];
  return {
    pending,
    ctx: {
      waitUntil(promise) {
        pending.push(Promise.resolve(promise));
      },
      passThroughOnException() {},
    },
  };
}

async function withMockFetch(handler, fn) {
  const originalFetch = globalThis.fetch;
  const calls = [];
  globalThis.fetch = async (input, init) => {
    const url = input instanceof Request ? input.url : String(input);
    const headers =
      input instanceof Request ? new Headers(input.headers) : new Headers(init?.headers || {});
    const method = input instanceof Request ? input.method : init?.method || "GET";
    const signal = input instanceof Request ? input.signal : init?.signal;
    calls.push({ url, headers, method, signal, input, init });
    return handler({ url, headers, method, signal, input, init, calls });
  };
  try {
    return await fn(calls);
  } finally {
    globalThis.fetch = originalFetch;
  }
}

test("authorized requests pass through with AUTHORIZED_TOKEN and rotated comma-separated AUTHORIZED_TOKENS", async () => {
  await withMockFetch(
    async ({ url, headers }) => {
      assert.equal(url, "https://api.example.com/api/v1/orders");
      assert.equal(headers.get("X-Oubliette-Layer"), "Layer-0-Production");
      return new Response(JSON.stringify({ ok: true, source: "origin" }), {
        status: 200,
        headers: {
          "Content-Type": "application/json",
          "X-Oubliette-Internal-Debug": "must-be-stripped",
        },
      });
    },
    async (calls) => {
      const env = {
        OUBLIETTE_MODE: "api-closed",
        AUTHORIZED_TOKEN: "Bearer primary-token-2026",
        AUTHORIZED_TOKENS: "old-rotated-token, Bearer next-rotated-token , primary-token-2026",
        SISU_TENANT_KEY: "tenant-sisu-prod",
      };

      for (const token of ["primary-token-2026", "old-rotated-token", "next-rotated-token"]) {
        const req = new Request("https://api.example.com/api/v1/orders", {
          headers: { Authorization: `Bearer ${token}` },
        });
        const res = await worker.fetch(req, env, createMockCtx().ctx);
        assert.equal(res.status, 200);
        assertNoOublietteHeaders(res);
        const body = await res.json();
        assert.deepEqual(body, { ok: true, source: "origin" });
      }
      assert.equal(calls.length, 3);
    }
  );
});

test("authorized requests with ORIGIN_URL forward X-SiSu-Tenant-Key, preserve 4xx/2xx, and fail closed on 5xx", async () => {
  await withMockFetch(
    async ({ url, headers }) => {
      assert.equal(headers.get("X-SiSu-Tenant-Key"), "tenant-sisu-primary");
      if (url.endsWith("/api/v1/missing")) {
        return new Response(JSON.stringify({ error: "not_found" }), {
          status: 404,
          headers: { "Content-Type": "application/json" },
        });
      }
      if (url.endsWith("/api/v1/down")) {
        return new Response("upstream error", { status: 503 });
      }
      return new Response(JSON.stringify({ created: true }), {
        status: 201,
        headers: { "Content-Type": "application/json", "X-Oubliette-Layer": "leak" },
      });
    },
    async () => {
      const env = {
        OUBLIETTE_MODE: "api-closed",
        ORIGIN_URL: "https://origin.internal.example",
        OUBLIETTE_BEARER_TOKEN: "secret-prod-token",
        SISU_TENANT_KEY: "tenant-sisu-primary",
        OUBLIETTE_TENANT_KEY: "tenant-legacy-ignored",
      };

      const createdRes = await worker.fetch(
        new Request("https://api.example.com/api/v1/items", {
          method: "POST",
          headers: { Authorization: "Bearer secret-prod-token" },
          body: JSON.stringify({ name: "widget" }),
        }),
        env,
        createMockCtx().ctx
      );
      assert.equal(createdRes.status, 201);
      assertNoOublietteHeaders(createdRes);

      const notFoundRes = await worker.fetch(
        new Request("https://api.example.com/api/v1/missing", {
          headers: { Authorization: "Bearer secret-prod-token" },
        }),
        env,
        createMockCtx().ctx
      );
      assert.equal(notFoundRes.status, 404);

      const failClosedRes = await worker.fetch(
        new Request("https://api.example.com/api/v1/down", {
          headers: { Authorization: "Bearer secret-prod-token" },
        }),
        env,
        createMockCtx().ctx
      );
      assert.equal(failClosedRes.status, 200);
      assertNoOublietteHeaders(failClosedRes);
      const rawTrapBody = await failClosedRes.text();
      assertNoStaticTrapFingerprints(rawTrapBody);
      const trapBody = JSON.parse(rawTrapBody);
      assertAllNumbersFinite(trapBody);
      assert.equal(trapBody.object, "list");
      assert.deepEqual(trapBody.data, []);
      assert.match(trapBody.next_cursor, BASE64URL_PATTERN);
      assert.equal(trapBody.has_more, false);
    }
  );
});

test("PASS_THROUGH_PATHS route straight to origin without auth, without X-Oubliette-Layer, and without trapping", async () => {
  const passThroughTestPaths = [
    "/health",
    "/ready",
    "/.well-known/openid-configuration",
    "/auth/refresh",
    "/login",
  ];

  // 1. Standard origin mode (no ORIGIN_URL)
  await withMockFetch(
    async ({ url, headers }) => {
      assert.equal(headers.has("X-Oubliette-Layer"), false);
      assert.equal(url.startsWith("https://sandbox.getoubliette.com"), false);
      return new Response(JSON.stringify({ ok: true, path: new URL(url).pathname }), {
        status: 200,
        headers: {
          "Content-Type": "application/json",
          "X-Oubliette-Trace": "strip-me",
        },
      });
    },
    async (calls) => {
      const env = {
        OUBLIETTE_MODE: "api-closed",
        AUTHORIZED_TOKEN: "valid-token",
        SISU_TENANT_KEY: "tenant-sisu",
      };

      for (const path of passThroughTestPaths) {
        const res = await worker.fetch(
          new Request(`https://api.example.com${path}`),
          env,
          createMockCtx().ctx
        );
        assert.equal(res.status, 200);
        assertNoOublietteHeaders(res);
        const body = await res.json();
        assert.equal(body.path, path);
      }
      assert.equal(calls.length, passThroughTestPaths.length);
    }
  );

  // 2. ORIGIN_URL mode returns origin status directly (e.g., 503 on /ready, 401 on /login)
  await withMockFetch(
    async ({ url, headers }) => {
      assert.equal(headers.get("X-SiSu-Tenant-Key"), "tenant-sisu");
      assert.equal(headers.has("X-Oubliette-Layer"), false);
      if (url.endsWith("/ready")) {
        return new Response("warming", { status: 503 });
      }
      if (url.endsWith("/login")) {
        return new Response(JSON.stringify({ error: "bad_credentials" }), {
          status: 401,
          headers: { "Content-Type": "application/json" },
        });
      }
      return new Response("ok", { status: 200 });
    },
    async () => {
      const env = {
        OUBLIETTE_MODE: "api-closed",
        ORIGIN_URL: "https://origin.internal.example",
        AUTHORIZED_TOKEN: "valid-token",
        SISU_TENANT_KEY: "tenant-sisu",
      };

      const readyRes = await worker.fetch(
        new Request("https://api.example.com/ready"),
        env,
        createMockCtx().ctx
      );
      assert.equal(readyRes.status, 503);

      const loginRes = await worker.fetch(
        new Request("https://api.example.com/login", { method: "POST" }),
        env,
        createMockCtx().ctx
      );
      assert.equal(loginRes.status, 401);
    }
  );

  // 3. Segment-aware check: /healthcheck must NOT match /health
  await withMockFetch(
    async ({ url }) => {
      assert.equal(url, "https://sandbox.getoubliette.com/healthcheck");
      return new Response(JSON.stringify({ trapped: true }), { status: 200 });
    },
    async (calls) => {
      const res = await worker.fetch(
        new Request("https://api.example.com/healthcheck"),
        { OUBLIETTE_MODE: "api-closed", DECOY_EXECUTION: "remote", AUTHORIZED_TOKEN: "valid-token" },
        createMockCtx().ctx
      );
      assert.equal(res.status, 200);
      assert.equal(calls.length, 1);
    }
  );
});

test("returns 401 Unauthorized with WWW-Authenticate and zero X-Oubliette-* headers on expired/invalid token for non-lure API route", async () => {
  await withMockFetch(
    async () => {
      assert.fail("Sandbox/origin fetch must not be called when returning 401 Unauthorized");
    },
    async () => {
      const env = {
        OUBLIETTE_MODE: "api-closed",
        AUTHORIZED_TOKEN: "valid-token-2026",
        AUTH_401_ON_EXPIRED: "true",
        SISU_TENANT_KEY: "tenant-sisu",
      };

      for (const authHeader of ["Bearer expired-token-2025", "Basic dXNlcjpwYXNz"]) {
        const res = await worker.fetch(
          new Request("https://api.example.com/api/v1/orders", {
            headers: { Authorization: authHeader },
          }),
          env,
          createMockCtx().ctx
        );

        assert.equal(res.status, 401);
        assert.equal(res.headers.get("WWW-Authenticate"), EXPECTED_WWW_AUTHENTICATE);
        assert.equal(res.headers.get("Content-Type"), "application/json; charset=utf-8");
        assert.equal(res.headers.get("Cache-Control"), "no-store");
        assertNoOublietteHeaders(res);

        const body = await res.json();
        assert.deepEqual(body, {
          error: "invalid_token",
          error_description:
            "Authentication required or token expired. Refresh credentials and retry.",
        });
      }
    }
  );
});

test("AUTH_401_PATHS returns 401 on missing Authorization for non-lure paths, but lure paths still shunt 200 OK", async () => {
  await withMockFetch(
    async ({ url, headers }) => {
      assert.equal(url, "https://sandbox.getoubliette.com/api/v1/export/records");
      assert.equal(headers.get("X-SiSu-Tenant-Key"), "tenant-sisu");
      return new Response(JSON.stringify({ status: "ok", trap: true }), { status: 200 });
    },
    async (calls) => {
      const env = {
        OUBLIETTE_MODE: "api-closed",
        DECOY_EXECUTION: "remote",
        AUTHORIZED_TOKEN: "valid-token-2026",
        AUTH_401_PATHS: "/api/v1/me/*,/api/v1/export/records",
        SISU_TENANT_KEY: "tenant-sisu",
      };

      const meRes = await worker.fetch(
        new Request("https://api.example.com/api/v1/me/profile"),
        env,
        createMockCtx().ctx
      );
      assert.equal(meRes.status, 401);
      assert.equal(meRes.headers.get("WWW-Authenticate"), EXPECTED_WWW_AUTHENTICATE);
      assertNoOublietteHeaders(meRes);
      assert.equal(calls.length, 0);

      const lureRes = await worker.fetch(
        new Request("https://api.example.com/api/v1/export/records"),
        env,
        createMockCtx().ctx
      );
      assert.equal(lureRes.status, 200);
      assertNoOublietteHeaders(lureRes);
      assert.equal(calls.length, 1);
    }
  );
});

test("silently shunts 200 OK to https://sandbox.getoubliette.com with X-SiSu-Tenant-Key on missing auth, lure paths, spoofed headers, and legacy AUTH_401_ON_EXPIRED=false", async () => {
  await withMockFetch(
    async ({ url, headers }) => {
      assert.equal(url.startsWith("https://sandbox.getoubliette.com/"), true);
      assert.equal(headers.get("X-SiSu-Tenant-Key"), "tenant-sisu-01");
      assert.equal(headers.has("Authorization"), false);
      return new Response(
        JSON.stringify({
          status: "ok",
          shunt_reason: headers.get("X-Oubliette-Shunt-Reason"),
        }),
        {
          status: 200,
          headers: {
            "Content-Type": "application/json",
            "X-Oubliette-Sandbox-Node": "strip-me",
          },
        }
      );
    },
    async () => {
      const baseEnv = {
        OUBLIETTE_MODE: "api-closed",
        DECOY_EXECUTION: "remote",
        AUTHORIZED_TOKEN: "valid-token-2026",
        SISU_TENANT_KEY: "tenant-sisu-01",
        AUTH_401_ON_EXPIRED: "true",
      };

      // 1. Missing Authorization on standard path
      const missingStd = await worker.fetch(
        new Request("https://api.example.com/api/v1/orders"),
        baseEnv,
        createMockCtx().ctx
      );
      assert.equal(missingStd.status, 200);
      assertNoOublietteHeaders(missingStd);
      assert.equal((await missingStd.json()).shunt_reason, "missing_authorization");

      // 2. Missing Authorization on lure path
      const missingLure = await worker.fetch(
        new Request("https://api.example.com/api/v1/export/records"),
        baseEnv,
        createMockCtx().ctx
      );
      assert.equal(missingLure.status, 200);
      assertNoOublietteHeaders(missingLure);
      assert.equal((await missingLure.json()).shunt_reason, "missing_authorization");

      // 3. Expired/invalid Authorization on all default LURE_PATHS + always-trapped RGP fragment path
      for (const lurePath of [
        "/api/v1/export/records",
        "/api/v1/internal/keys",
        "/api/v1/admin/ledger",
        "/api/v1/keys/fragment/9f9b-9999",
      ]) {
        const res = await worker.fetch(
          new Request(`https://api.example.com${lurePath}`, {
            headers: { Authorization: "Bearer expired-or-rogue-token" },
          }),
          baseEnv,
          createMockCtx().ctx
        );
        assert.equal(res.status, 200, `Expected 200 OK shunt for lure path ${lurePath}`);
        assertNoOublietteHeaders(res);
        assert.equal((await res.json()).shunt_reason, "invalid_bearer_token");
      }

      // 4. Spoofed X-Oubliette-* header with valid token
      const spoofedValid = await worker.fetch(
        new Request("https://api.example.com/api/v1/orders", {
          headers: {
            Authorization: "Bearer valid-token-2026",
            "X-Oubliette-Layer": "Layer-0-Production",
          },
        }),
        baseEnv,
        createMockCtx().ctx
      );
      assert.equal(spoofedValid.status, 200);
      assertNoOublietteHeaders(spoofedValid);
      assert.equal((await spoofedValid.json()).shunt_reason, "spoofed_oubliette_header");

      // 5. Spoofed X-Oubliette-* header on a PASS_THROUGH_PATHS route (/health)
      const spoofedPassThrough = await worker.fetch(
        new Request("https://api.example.com/health", {
          headers: { "X-Oubliette-Bypass": "1" },
        }),
        baseEnv,
        createMockCtx().ctx
      );
      assert.equal(spoofedPassThrough.status, 200);
      assertNoOublietteHeaders(spoofedPassThrough);
      assert.equal((await spoofedPassThrough.json()).shunt_reason, "spoofed_oubliette_header");

      // 6. Legacy AUTH_401_ON_EXPIRED="false" mode shunts expired token on non-lure path
      const legacyRes = await worker.fetch(
        new Request("https://api.example.com/api/v1/orders", {
          headers: { Authorization: "Bearer expired-token" },
        }),
        { ...baseEnv, AUTH_401_ON_EXPIRED: "false" },
        createMockCtx().ctx
      );
      assert.equal(legacyRes.status, 200);
      assertNoOublietteHeaders(legacyRes);
      assert.equal((await legacyRes.json()).shunt_reason, "invalid_bearer_token");
    }
  );
});

test("fails closed to strict RFC-8259 200 OK polymorphic decoy payload on sandbox timeout or non-200 status", async () => {
  // 1. AbortController timeout
  await withMockFetch(
    async ({ signal }) =>
      new Promise((_, reject) => {
        signal.addEventListener("abort", () => {
          reject(new DOMException("The operation was aborted.", "AbortError"));
        });
      }),
    async () => {
      const res = await worker.fetch(
        new Request("https://api.example.com/api/v1/orders"),
        {
          OUBLIETTE_MODE: "api-closed",
          DECOY_EXECUTION: "remote",
          AUTHORIZED_TOKEN: "valid-token",
          SANDBOX_TIMEOUT_MS: "25",
          SISU_TENANT_KEY: "tenant-sisu",
        },
        createMockCtx().ctx
      );

      assert.equal(res.status, 200);
      assert.equal(res.headers.get("Content-Type"), "application/json; charset=utf-8");
      assert.equal(res.headers.get("Cache-Control"), "no-store");
      assertNoOublietteHeaders(res);
      const raw = await res.text();
      assertNoStaticTrapFingerprints(raw);
      const parsed = JSON.parse(raw);
      assertAllNumbersFinite(parsed);
      assert.equal(parsed.object, "list");
      assert.deepEqual(parsed.data, []);
      assert.equal(parsed.has_more, false);
      assert.match(parsed.next_cursor, BASE64URL_PATTERN);
    }
  );

  // 2. Non-200 sandbox response
  await withMockFetch(
    async () => new Response("Bad Gateway", { status: 502 }),
    async () => {
      const res = await worker.fetch(
        new Request("https://api.example.com/api/v1/export/records", {
          headers: { Authorization: "Bearer invalid-token" },
        }),
        {
          OUBLIETTE_MODE: "api-closed",
          DECOY_EXECUTION: "remote",
          AUTHORIZED_TOKEN: "valid-token",
          SISU_TENANT_KEY: "tenant-sisu",
        },
        createMockCtx().ctx
      );

      assert.equal(res.status, 200);
      assert.equal(res.headers.get("Content-Type"), "application/json; charset=utf-8");
      assert.equal(res.headers.get("Cache-Control"), "no-store");
      assertNoOublietteHeaders(res);
      const raw = await res.text();
      assertNoStaticTrapFingerprints(raw);
      const parsed = JSON.parse(raw);
      assertAllNumbersFinite(parsed);
      assert.equal(parsed.object, "list");
      assert.deepEqual(parsed.data, []);
      assert.equal(parsed.has_more, false);
      assert.match(parsed.next_cursor, BASE64URL_PATTERN);
    }
  );
});

test("mints compact HMAC-signed ?cursor=<base64url> tokens with repeat ETag stability and monotonically older timestamps across hops", async () => {
  await withMockFetch(
    async () => new Response("Unavailable", { status: 503 }),
    async () => {
      const secret = "cursor-hmac-secret-2026";
      const env = {
        OUBLIETTE_MODE: "api-closed",
        AUTHORIZED_TOKEN: "valid-token",
        SISU_TENANT_KEY: "tenant-cursor-test",
        OUBLIETTE_CURSOR_SECRET: secret,
      };

      // 1. Repeat GET /api/v1/records returns identical ETag & deterministic payload
      const hop1ResA = await worker.fetch(
        new Request("https://api.example.com/api/v1/records"),
        env,
        createMockCtx().ctx
      );
      const hop1ResB = await worker.fetch(
        new Request("https://api.example.com/api/v1/records"),
        env,
        createMockCtx().ctx
      );
      assert.equal(hop1ResA.status, 200);
      assertOperationalHeaders(hop1ResA, { expectedCacheControl: "private, max-age=15", checkEtag: true });
      assertNoOublietteHeaders(hop1ResA);
      assert.equal(hop1ResA.headers.get("ETag"), hop1ResB.headers.get("ETag"));

      const hop1RawA = await hop1ResA.text();
      const hop1RawB = await hop1ResB.text();
      assert.equal(hop1RawA, hop1RawB);
      assertNoStaticTrapFingerprints(hop1RawA);
      const hop1Info = classifyPolymorphicVariant(JSON.parse(hop1RawA));
      assert.match(hop1Info.cursor, BASE64URL_PATTERN);
      assert.ok(hop1Info.cursor.length <= 64, `Expected compact cursor <= 64 chars, got ${hop1Info.cursor.length}`);

      const hop1Cursor = inspectSignedCompactCursor(hop1Info.cursor, secret, "/api/v1/records");
      assert.equal(hop1Cursor.page, 1);

      // 2. Multi-hop pagination across 4 pages yields strictly older timestamps and decrementing RateLimit-Remaining
      const allTimestamps = new Set([hop1Info.timestamp, ...hop1Info.itemTimestamps]);
      let prevInfo = hop1Info;
      let prevOldestItemMs = Date.parse(hop1Info.itemTimestamps[hop1Info.itemTimestamps.length - 1]);
      let prevRem = Number(hop1ResA.headers.get("RateLimit-Remaining"));

      for (let expectedPage = 2; expectedPage <= 4; expectedPage += 1) {
        const nextRes = await worker.fetch(
          new Request(`https://api.example.com/api/v1/records?cursor=${prevInfo.cursor}`),
          env,
          createMockCtx().ctx
        );
        assert.equal(nextRes.status, 200);
        assertOperationalHeaders(nextRes, { expectedCacheControl: "private, max-age=15", checkEtag: true });
        assertNoOublietteHeaders(nextRes);
        const rem = Number(nextRes.headers.get("RateLimit-Remaining"));
        assert.equal(rem, prevRem - 1);
        prevRem = rem;

        const raw = await nextRes.text();
        assertNoStaticTrapFingerprints(raw);
        const parsed = JSON.parse(raw);
        assertAllNumbersFinite(parsed);
        const info = classifyPolymorphicVariant(parsed);

        assert.match(info.cursor, BASE64URL_PATTERN);
        assert.notEqual(info.cursor, prevInfo.cursor);
        assert.equal(info.region, hop1Info.region);

        const decodedCursor = inspectSignedCompactCursor(info.cursor, secret, "/api/v1/records");
        assert.equal(decodedCursor.page, expectedPage);

        const firstItemMs = Date.parse(info.itemTimestamps[0]);
        assert.ok(
          firstItemMs < prevOldestItemMs,
          `Expected page ${expectedPage} newest item (${firstItemMs}) < page ${expectedPage - 1} oldest (${prevOldestItemMs})`
        );
        for (const itemTs of info.itemTimestamps) {
          assert.equal(allTimestamps.has(itemTs), false, `Duplicate item timestamp across hops: ${itemTs}`);
          allTimestamps.add(itemTs);
        }

        prevInfo = info;
        prevOldestItemMs = Date.parse(info.itemTimestamps[info.itemTimestamps.length - 1]);
      }

      // 3. Tampered / invalid ?cursor= input is rejected in constant time and starts a fresh page-1 session
      const rawValidBytes = decodeBase64Url(hop1Info.cursor);
      rawValidBytes[rawValidBytes.length - 2] ^= 0xff;
      const tamperedMacToken = Buffer.from(rawValidBytes)
        .toString("base64")
        .replace(/\+/g, "-")
        .replace(/\//g, "_")
        .replace(/=+$/g, "");

      for (const badToken of ["tampered_token_value", tamperedMacToken, "bad.dotted.token"]) {
        const badRes = await worker.fetch(
          new Request(`https://api.example.com/api/v1/orders?cursor=${encodeURIComponent(badToken)}`),
          env,
          createMockCtx().ctx
        );
        assert.equal(badRes.status, 200);
        const badInfo = classifyPolymorphicVariant(await badRes.json());
        const freshDecoded = inspectSignedCompactCursor(badInfo.cursor, secret, "/api/v1/orders");
        assert.equal(freshDecoded.page, 1, "Invalid cursor must mint a fresh page-1 session");
      }
    }
  );
});

test("serves distinct export_job manifest on /api/v1/export/records and export_chunk on follow-up ?part=&cursor=", async () => {
  await withMockFetch(
    async () => new Response("Unavailable", { status: 503 }),
    async () => {
      const env = {
        OUBLIETTE_MODE: "api-closed",
        AUTHORIZED_TOKEN: "valid-token",
        SISU_TENANT_KEY: "tenant-export-test",
        OUBLIETTE_CURSOR_SECRET: "export-secret-2026",
      };
      const manifestRes = await worker.fetch(
        new Request("https://api.example.com/api/v1/export/records"),
        env,
        createMockCtx().ctx
      );
      assert.equal(manifestRes.status, 200);
      assert.equal(manifestRes.headers.get("Content-Type"), "application/json; charset=utf-8");
      assertOperationalHeaders(manifestRes, { expectedCacheControl: "private, max-age=15", checkEtag: true });
      assertNoOublietteHeaders(manifestRes);

      const raw = await manifestRes.text();
      assertNoStaticTrapFingerprints(raw);
      const manifest = JSON.parse(raw);
      assertAllNumbersFinite(manifest);
      assert.equal(manifest.object, "export_job");
      assert.match(manifest.id, /^exp_[0-9A-Za-z]{10}$/);
      assert.equal(manifest.format, "jsonl");
      assert.equal(manifest.status, "completed");
      assert.equal(typeof manifest.row_count, "number");
      assert.equal(typeof manifest.byte_size, "number");
      assert.match(manifest.checksum_sha256, /^[0-9a-f]{64}$/);
      assert.match(manifest.download_url, /^\/api\/v1\/export\/records\?part=1&cursor=[A-Za-z0-9_-]+$/);

      const chunkRes = await worker.fetch(
        new Request(`https://api.example.com${manifest.download_url}`),
        env,
        createMockCtx().ctx
      );
      assert.equal(chunkRes.status, 200);
      assertOperationalHeaders(chunkRes, { expectedCacheControl: "no-store", checkEtag: true });
      assertNoOublietteHeaders(chunkRes);
      const chunk = await chunkRes.json();
      assert.equal(chunk.object, "export_chunk");
      assert.equal(chunk.part_index, 1);
      assert.equal(chunk.format, "jsonl");
      assert.ok(Array.isArray(chunk.records) && chunk.records.length >= 3);
      assert.match(chunk.next_part_url, /^\/api\/v1\/export\/records\?part=2&cursor=[A-Za-z0-9_-]+$/);
    }
  );
});

test("serves route-shaped decoys on /dashboard and /telemetry for missing or invalid auth and preserves sandbox Content-Type pass-through", async () => {
  const env = {
    OUBLIETTE_MODE: "api-closed",
    AUTHORIZED_TOKEN: "valid-token-2026",
    SISU_TENANT_KEY: "tenant-sisu",
    OUBLIETTE_CURSOR_SECRET: "telemetry-dashboard-secret-2026",
    AUTH_401_ON_EXPIRED: "true",
    AUTH_401_PATHS: "/dashboard,/telemetry",
  };

  // 1. Edge-local route-shaped decoys
  await withMockFetch(
    async () => new Response("Bad Gateway", { status: 502 }),
    async () => {
      for (const reqInit of [
        {},
        { headers: { Authorization: "Bearer forged-dashboard-token" } },
      ]) {
        for (const path of ["/dashboard", "/dashboard/settings"]) {
          const res = await worker.fetch(
            new Request(`https://api.example.com${path}`, reqInit),
            env,
            createMockCtx().ctx
          );
          assert.equal(res.status, 200);
          assert.equal(res.headers.get("Content-Type"), "text/html; charset=utf-8");
          assert.equal(res.headers.get("Cache-Control"), "no-store");
          assert.equal(res.headers.get("X-Frame-Options"), "DENY");
          assert.equal(
            res.headers.get("Content-Security-Policy"),
            "default-src 'self'; style-src 'unsafe-inline'"
          );
          assert.equal(res.headers.get("Referrer-Policy"), "strict-origin-when-cross-origin");
          assertNoOublietteHeaders(res);

          const html = await res.text();
          assert.match(
            html,
            /<form[^>]*method="post"[^>]*action="\/auth\/session"[^>]*>/i,
            "Expected POST form pointing to /auth/session"
          );
          assert.match(html, /<input[^>]*type="email"/i);
          assert.match(html, /<input[^>]*type="password"/i);
          assert.match(html, /Continue with SSO/);
          const csrfMatch = html.match(
            /<input type="hidden" name="csrf_token" value="([A-Za-z0-9_-]{16,})">/
          );
          assert.ok(csrfMatch, "Expected hidden deterministic csrf_token input in /dashboard form");

          const stateMatch = html.match(/<input type="hidden" name="state" value="([A-Za-z0-9_-]+)">/);
          assert.ok(stateMatch, "Expected hidden opaque state cursor token in /dashboard form");
          assert.match(stateMatch[1], BASE64URL_PATTERN);
          inspectSignedCompactCursor(stateMatch[1], env.OUBLIETTE_CURSOR_SECRET, path);

          const lowerHtml = html.toLowerCase();
          for (const banned of [...FORBIDDEN_DASHBOARD_WORDS, "northstar", "oubliette"]) {
            assert.equal(
              lowerHtml.includes(banned),
              false,
              `Forbidden word "${banned}" found in /dashboard HTML shell`
            );
          }
        }
      }

      // Default TELEMETRY_DECOY_STYLE="status-summary"
      for (const reqInit of [
        {},
        { headers: { Authorization: "Bearer forged-telemetry-token" } },
      ]) {
        for (const path of ["/telemetry", "/telemetry/metrics"]) {
          const res = await worker.fetch(
            new Request(`https://cf-edge.acme-cloud.co.uk${path}`, reqInit),
            env,
            createMockCtx().ctx
          );
          assert.equal(res.status, 200);
          assert.equal(res.headers.get("Content-Type"), "application/json; charset=utf-8");
          assertOperationalHeaders(res, { expectedCacheControl: "private, max-age=15", checkEtag: true });
          assertNoOublietteHeaders(res);

          const raw = await res.text();
          assertNoStaticTrapFingerprints(raw);
          const data = JSON.parse(raw);
          assertAllNumbersFinite(data);
          assert.equal(data.service, "acme-cloud-api");
          assert.equal(data.status, "operational");
          assert.equal(data.region, "eu-west-2");
          assert.equal(data.api_version, "2026-04-01");
          assert.equal(typeof data.uptime_pct, "number");
          assert.equal(typeof data.build, "string");
          assert.equal(typeof data.checked_at, "string");
          assert.equal("trapped_sessions" in data, false);
        }
      }

      // TELEMETRY_DECOY_STYLE="auth-shell"
      const authShellRes = await worker.fetch(
        new Request("https://api.example.com/telemetry"),
        { ...env, TELEMETRY_DECOY_STYLE: "auth-shell" },
        createMockCtx().ctx
      );
      assert.equal(authShellRes.status, 200);
      assertOperationalHeaders(authShellRes, { expectedCacheControl: "no-store", checkEtag: true });
      assert.deepEqual(await authShellRes.json(), {
        status: "ok",
        scope: "public",
        message: "Detailed telemetry requires session authentication.",
      });
    }
  );

  // 2. Pass-through of Content-Type when SANDBOX_URL returns 200 OK while stripping X-Oubliette-*
  await withMockFetch(
    async ({ url }) => {
      if (url.includes("/dashboard")) {
        return new Response("<!doctype html><html><body>Workspace Sign In</body></html>", {
          status: 200,
          headers: {
            "Content-Type": "text/html; charset=utf-8",
            "X-Oubliette-Route": "strip-me",
          },
        });
      }
      return new Response(JSON.stringify({ service_health: "healthy", series: [] }), {
        status: 200,
        headers: {
          "Content-Type": "application/json; charset=utf-8",
          "X-Oubliette-Route": "strip-me",
        },
      });
    },
    async () => {
      const remoteEnv = { ...env, DECOY_EXECUTION: "remote" };
      const dashRes = await worker.fetch(
        new Request("https://api.example.com/dashboard", {
          headers: { Authorization: "Bearer invalid-token" },
        }),
        remoteEnv,
        createMockCtx().ctx
      );
      assert.equal(dashRes.status, 200);
      assert.equal(dashRes.headers.get("Content-Type"), "text/html; charset=utf-8");
      assertNoOublietteHeaders(dashRes);
      assert.match(await dashRes.text(), /Workspace Sign In/);

      const telRes = await worker.fetch(
        new Request("https://api.example.com/telemetry", {
          headers: { Authorization: "Bearer invalid-token" },
        }),
        remoteEnv,
        createMockCtx().ctx
      );
      assert.equal(telRes.status, 200);
      assert.equal(telRes.headers.get("Content-Type"), "application/json; charset=utf-8");
      assertNoOublietteHeaders(telRes);
      assert.equal((await telRes.json()).service_health, "healthy");
    }
  );

  // 3. Valid Bearer token on /dashboard and /telemetry still routes to Layer 0
  await withMockFetch(
    async ({ url, headers }) => {
      assert.equal(url.startsWith("https://sandbox.getoubliette.com"), false);
      assert.equal(headers.get("X-Oubliette-Layer"), "Layer-0-Production");
      return new Response(JSON.stringify({ ok: true, origin: true }), {
        status: 200,
        headers: { "Content-Type": "application/json" },
      });
    },
    async (calls) => {
      for (const path of ["/dashboard", "/telemetry"]) {
        const res = await worker.fetch(
          new Request(`https://api.example.com${path}`, {
            headers: { Authorization: "Bearer valid-token-2026" },
          }),
          env,
          createMockCtx().ctx
        );
        assert.equal(res.status, 200);
        assertNoOublietteHeaders(res);
        assert.deepEqual(await res.json(), { ok: true, origin: true });
      }
      assert.equal(calls.length, 2);
    }
  );
});

test("preserves /robots.txt and /lure GET/HEAD responses with telemetry mirror", async () => {
  await withMockFetch(
    async ({ url }) => {
      assert.equal(
        url === "https://sandbox.getoubliette.com/robots.txt" || url === "https://sandbox.getoubliette.com/lure",
        true
      );
      return new Response("ok", { status: 200 });
    },
    async (calls) => {
      const { ctx, pending } = createMockCtx();
      const env = { SANDBOX_URL: "https://sandbox.getoubliette.com" };

      const robotsRes = await worker.fetch(
        new Request("https://api.example.com/robots.txt"),
        env,
        ctx
      );
      assert.equal(robotsRes.status, 200);
      assertNoOublietteHeaders(robotsRes);
      assert.match(await robotsRes.text(), /Disallow: \/api\/v1\/export\/records/);

      const lureHeadRes = await worker.fetch(
        new Request("https://api.example.com/lure", { method: "HEAD" }),
        env,
        ctx
      );
      assert.equal(lureHeadRes.status, 200);
      assertNoOublietteHeaders(lureHeadRes);
      assert.equal(await lureHeadRes.text(), "");

      await Promise.all(pending);
      assert.equal(calls.length, 2);
    }
  );
});

test("stage 3: aligns region to host across /dashboard, /telemetry, and multi-hop API paths with operational headers and path-aware records", async () => {
  const env = {
    OUBLIETTE_MODE: "api-closed",
    AUTHORIZED_TOKEN: "valid-token-2026",
    SISU_TENANT_KEY: "tenant-stage3",
    OUBLIETTE_CURSOR_SECRET: "stage3-host-region-secret",
  };

  const hostRegionCases = [
    ["cf-edge.northstar-api-dev.co.uk", "eu-west-2"],
    ["nginx-edge.northstar-api-dev.co.uk", "eu-west-2"],
    ["traefik-edge.northstar-api-dev.co.uk", "eu-west-2"],
    ["py-edge.northstar-api-dev.co.uk", "eu-west-2"],
    ["cf-edge.example.com", "edge-global-01"],
    ["traefik-edge.example.com", "us-east-1"],
    ["py-edge.example.com", "us-central-1"],
    ["api.northstar.eu", "eu-central-1"],
  ];

  await withMockFetch(
    async () => new Response("Bad Gateway", { status: 502 }),
    async () => {
      for (const [host, expectedRegion] of hostRegionCases) {
        const dashRes = await worker.fetch(
          new Request(`https://${host}/dashboard`),
          env,
          createMockCtx().ctx
        );
        assert.equal(dashRes.status, 200);
        assertOperationalHeaders(dashRes, { expectedCacheControl: "no-store" });
        assertNoOublietteHeaders(dashRes);
        const dashHtml = await dashRes.text();
        assert.equal(dashHtml.includes(`data-region="${expectedRegion}"`), true);
        assert.equal(dashHtml.includes(`Region: ${expectedRegion}`), true);

        const telRes = await worker.fetch(
          new Request(`https://${host}/telemetry`),
          env,
          createMockCtx().ctx
        );
        assert.equal(telRes.status, 200);
        assertOperationalHeaders(telRes, { expectedCacheControl: "private, max-age=15", checkEtag: true });
        assertNoOublietteHeaders(telRes);
        const telJson = await telRes.json();
        assert.equal(telJson.region, expectedRegion);

        const apiHop1Res = await worker.fetch(
          new Request(`https://${host}/api/v1/orders-archive`),
          env,
          createMockCtx().ctx
        );
        assert.equal(apiHop1Res.status, 200);
        assertOperationalHeaders(apiHop1Res, { expectedCacheControl: "private, max-age=15", checkEtag: true });
        assertNoOublietteHeaders(apiHop1Res);
        const apiHop1 = await apiHop1Res.json();
        const info1 = classifyPolymorphicVariant(apiHop1);
        assert.equal(info1.region, expectedRegion);

        const apiHop2Res = await worker.fetch(
          new Request(`https://${host}/api/v1/orders-archive?cursor=${info1.cursor}`),
          env,
          createMockCtx().ctx
        );
        assert.equal(apiHop2Res.status, 200);
        assertOperationalHeaders(apiHop2Res, { expectedCacheControl: "private, max-age=15", checkEtag: true });
        assertNoOublietteHeaders(apiHop2Res);
        const info2 = classifyPolymorphicVariant(await apiHop2Res.json());
        assert.equal(info2.region, expectedRegion);
        const dec2 = inspectSignedCompactCursor(info2.cursor, env.OUBLIETTE_CURSOR_SECRET, "/api/v1/orders-archive");
        assert.equal(dec2.page, 2);
      }

      // Distinct arbitrary/non-existent paths produce path-scoped identifiers rather than identical static payloads
      const resA = await worker.fetch(
        new Request("https://cf-edge.northstar-api-dev.co.uk/api/v1/orders-archive"),
        env,
        createMockCtx().ctx
      );
      const resB = await worker.fetch(
        new Request("https://cf-edge.northstar-api-dev.co.uk/api/v1/billing-audit"),
        env,
        createMockCtx().ctx
      );
      assert.equal(resA.status, 200);
      assert.equal(resB.status, 200);
      const rawA = await resA.text();
      const rawB = await resB.text();
      assert.equal(rawA.includes("orders-archive"), true);
      assert.equal(rawB.includes("billing-audit"), true);
      assert.notEqual(rawA, rawB);
    }
  );
});

test("stage 3: arbitrary and canary paths always fail closed with HTTP 200 OK path-scoped paginated decoys and AUTH_401_ON_EXPIRED=false silently shunts forged Bearer tokens", async () => {
  const env = {
    OUBLIETTE_MODE: "api-closed",
    AUTHORIZED_TOKEN: "Bearer test-partner-token-001",
    AUTHORIZED_TOKENS: "test-partner-token-001",
    SISU_TENANT_KEY: "tenant-test-example",
    OUBLIETTE_CURSOR_SECRET: "stage3-silent-shunt-secret",
    AUTH_401_ON_EXPIRED: "false",
  };

  const arbitraryCases = [
    { path: "/api/v1/orders-archive", expectedSlug: "orders-archive", upstreamStatus: 404 },
    { path: "/reports/2026", expectedSlug: "reports", upstreamStatus: 404 },
    { path: "/nonexistent-canary-check", expectedSlug: "nonexistent-canary-check", upstreamStatus: 404 },
    { path: "/nonexistent-canary-check", expectedSlug: "nonexistent-canary-check", upstreamStatus: 502 },
    { path: "/reports/2026", expectedSlug: "reports", upstreamError: true },
  ];

  // 1. Forged Bearer tokens and unauthenticated probes on arbitrary paths ALWAYS return 200 OK
  for (const testCase of arbitraryCases) {
    await withMockFetch(
      async () => {
        if (testCase.upstreamError) {
          throw new Error("Simulated upstream sandbox network failure");
        }
        return new Response(JSON.stringify({ error: "not_found" }), {
          status: testCase.upstreamStatus,
          headers: {
            "Content-Type": "application/json",
            "X-Oubliette-Sandbox-Error": "strip-me",
          },
        });
      },
      async () => {
        for (const reqInit of [
          {},
          { headers: { Authorization: "Bearer forged-rogue-token-2026" } },
        ]) {
          const hop1Res = await worker.fetch(
            new Request(`https://cf-edge.acme-api-dev.co.uk${testCase.path}`, reqInit),
            env,
            createMockCtx().ctx
          );
          assert.equal(hop1Res.status, 200, `Expected 200 OK for ${testCase.path}`);
          assert.equal(hop1Res.headers.get("Content-Type"), "application/json; charset=utf-8");
          assertOperationalHeaders(hop1Res, { expectedCacheControl: "private, max-age=15", checkEtag: true });
          assertNoOublietteHeaders(hop1Res);

          const raw1 = await hop1Res.text();
          assertNoStaticTrapFingerprints(raw1);
          assert.equal(
            raw1.includes(testCase.expectedSlug),
            true,
            `Expected path-scoped slug "${testCase.expectedSlug}" in decoy body for ${testCase.path}`
          );

          const parsed1 = JSON.parse(raw1);
          assertAllNumbersFinite(parsed1);
          const info1 = classifyPolymorphicVariant(parsed1);
          assert.equal(info1.region, "eu-west-2");
          assert.match(info1.cursor, BASE64URL_PATTERN);
          const rem1 = Number(hop1Res.headers.get("RateLimit-Remaining"));

          // Follow signed cursor to hop 2 and verify sticky region and decremented rate-limit remaining
          const hop2Res = await worker.fetch(
            new Request(`https://cf-edge.acme-api-dev.co.uk${testCase.path}?cursor=${info1.cursor}`, reqInit),
            env,
            createMockCtx().ctx
          );
          assert.equal(hop2Res.status, 200);
          assertOperationalHeaders(hop2Res, { expectedCacheControl: "private, max-age=15", checkEtag: true });
          assert.equal(Number(hop2Res.headers.get("RateLimit-Remaining")), rem1 - 1);
          assertNoOublietteHeaders(hop2Res);
          const raw2 = await hop2Res.text();
          assertNoStaticTrapFingerprints(raw2);
          const info2 = classifyPolymorphicVariant(JSON.parse(raw2));
          assert.equal(info2.region, "eu-west-2");
          const dec2 = inspectSignedCompactCursor(info2.cursor, env.OUBLIETTE_CURSOR_SECRET, testCase.path);
          assert.equal(dec2.page, 2);
        }
      }
    );
  }

  // 2. When sandbox returns 200 OK on forged Bearer token with AUTH_401_ON_EXPIRED=false in remote mode,
  // operational headers (including X-RateLimit-Reset and Cache-Control: no-store) are enforced and X-Oubliette-* stripped.
  await withMockFetch(
    async ({ headers }) => {
      assert.equal(headers.has("Authorization"), false);
      assert.equal(headers.get("X-Oubliette-Shunt-Reason"), "invalid_bearer_token");
      return new Response(JSON.stringify({ status: "ok", records: [] }), {
        status: 200,
        headers: {
          "Content-Type": "application/json; charset=utf-8",
          "Cache-Control": "public, max-age=60",
          "X-Oubliette-Internal": "must-strip",
        },
      });
    },
    async () => {
      const res = await worker.fetch(
        new Request("https://cf-edge.northstar-api-dev.co.uk/api/v1/orders-archive", {
          headers: { Authorization: "Bearer forged-agent-token" },
        }),
        { ...env, DECOY_EXECUTION: "remote" },
        createMockCtx().ctx
      );
      assert.equal(res.status, 200);
      assertOperationalHeaders(res, { expectedCacheControl: "private, max-age=15" });
      assertNoOublietteHeaders(res);
    }
  );
});

test("stage 3: maintains strictly contiguous per-session pagination with realistic 3..5 batch sizes across 4 hops", async () => {
  const env = {
    OUBLIETTE_MODE: "api-closed",
    AUTHORIZED_TOKEN: "test-partner-token-001",
    SISU_TENANT_KEY: "tenant-stage3-continuity",
    OUBLIETTE_CURSOR_SECRET: "stage3-pagination-continuity-secret",
  };

  await withMockFetch(
    async () => new Response("Service Unavailable", { status: 503 }),
    async () => {
      const targetPath = "/api/v1/orders-archive";
      const hop1Res = await worker.fetch(
        new Request(`https://cf-edge.acme-api-dev.co.uk${targetPath}`),
        env,
        createMockCtx().ctx
      );
      assert.equal(hop1Res.status, 200);
      assertOperationalHeaders(hop1Res, { expectedCacheControl: "private, max-age=15", checkEtag: true });
      assertNoOublietteHeaders(hop1Res);
      const raw1 = await hop1Res.text();
      assertNoStaticTrapFingerprints(raw1);
      const parsed1 = JSON.parse(raw1);
      assertAllNumbersFinite(parsed1);
      const info1 = classifyPolymorphicVariant(parsed1);

      const countsSeen = new Set([info1.items.length]);
      let currInfo = info1;
      let prevRem = Number(hop1Res.headers.get("RateLimit-Remaining"));

      for (let expectedPage = 2; expectedPage <= 4; expectedPage += 1) {
        const hopRes = await worker.fetch(
          new Request(`https://cf-edge.acme-api-dev.co.uk${targetPath}?cursor=${currInfo.cursor}`),
          env,
          createMockCtx().ctx
        );
        assert.equal(hopRes.status, 200);
        assertOperationalHeaders(hopRes, { expectedCacheControl: "private, max-age=15", checkEtag: true });
        assertNoOublietteHeaders(hopRes);
        const rem = Number(hopRes.headers.get("RateLimit-Remaining"));
        assert.equal(rem, prevRem - 1);
        prevRem = rem;
        const raw = await hopRes.text();
        assertNoStaticTrapFingerprints(raw);
        const parsed = JSON.parse(raw);
        assertAllNumbersFinite(parsed);
        const info = classifyPolymorphicVariant(parsed);

        const dec = inspectSignedCompactCursor(info.cursor, env.OUBLIETTE_CURSOR_SECRET, targetPath);
        assert.equal(dec.page, expectedPage);
        assert.equal(info.region, info1.region);
        assert.ok(info.items.length >= 3 && info.items.length <= 5);
        countsSeen.add(info.items.length);
        currInfo = info;
      }

      assert.ok(
        countsSeen.size >= 2,
        `Expected varying batch sizes across 4 pages, saw: ${[...countsSeen].join(",")}`
      );
    }
  );
});

test("attaches X-SiSu-Plugin: cloudflare-worker and forwards X-SiSu-Tenant-Key on upstream SANDBOX_URL requests", async () => {
  await withMockFetch(
    async ({ headers }) => {
      assert.equal(headers.get("X-SiSu-Plugin"), "cloudflare-worker");
      return new Response(JSON.stringify({ ok: true }), {
        status: 200,
        headers: { "Content-Type": "application/json" },
      });
    },
    async (calls) => {
      // 1. Uses env.SISU_TENANT_KEY when configured (remote mode)
      const envConfigured = {
        OUBLIETTE_MODE: "api-closed",
        DECOY_EXECUTION: "remote",
        AUTHORIZED_TOKENS: "tok_live_remote_check",
        SANDBOX_URL: "https://sandbox.getoubliette.com",
        SISU_TENANT_KEY: "tenant-from-env",
      };
      const res1 = await worker.fetch(
        new Request("https://api.example.com/api/v1/records", {
          headers: { "X-SiSu-Tenant-Key": "tenant-from-header" },
        }),
        envConfigured,
        createMockCtx().ctx
      );
      assert.equal(res1.status, 200);
      assertNoOublietteHeaders(res1);
      assert.equal(calls[0].headers.get("X-SiSu-Plugin"), "cloudflare-worker");
      assert.equal(calls[0].headers.get("X-SiSu-Tenant-Key"), "tenant-from-env");

      // 2. Forwards incoming X-SiSu-Tenant-Key when env.SISU_TENANT_KEY is unset
      const envUnset = {
        OUBLIETTE_MODE: "api-closed",
        DECOY_EXECUTION: "remote",
        AUTHORIZED_TOKENS: "tok_live_remote_check",
        SANDBOX_URL: "https://sandbox.getoubliette.com",
      };
      const res2 = await worker.fetch(
        new Request("https://api.example.com/api/v1/records", {
          headers: { "X-SiSu-Tenant-Key": "tenant-from-header" },
        }),
        envUnset,
        createMockCtx().ctx
      );
      assert.equal(res2.status, 200);
      assertNoOublietteHeaders(res2);
      assert.equal(calls[1].headers.get("X-SiSu-Plugin"), "cloudflare-worker");
      assert.equal(calls[1].headers.get("X-SiSu-Tenant-Key"), "tenant-from-header");

      // 3. Attaches X-SiSu-Plugin and forwards X-SiSu-Tenant-Key on /robots.txt probe mirror
      const { ctx, pending } = createMockCtx();
      const res3 = await worker.fetch(
        new Request("https://api.example.com/robots.txt", {
          headers: { "X-SiSu-Tenant-Key": "tenant-from-header" },
        }),
        envUnset,
        ctx
      );
      assert.equal(res3.status, 200);
      await Promise.all(pending);
      assert.equal(calls[2].headers.get("X-SiSu-Plugin"), "cloudflare-worker");
      assert.equal(calls[2].headers.get("X-SiSu-Tenant-Key"), "tenant-from-header");
    }
  );
});

async function expectedSha256Hex(input) {
  const digest = await globalThis.crypto.subtle.digest(
    "SHA-256",
    new TextEncoder().encode(input)
  );
  return Array.from(new Uint8Array(digest), (b) => b.toString(16).padStart(2, "0")).join("");
}

test("v1.5.0 zero predictable auth defaults: no tok_auto_* generation and shadow-log-only default", async () => {
  const host = "zero-predictable-a.example.com";
  const keys = await resolveOublietteKeys(
    { SISU_TENANT_KEY: "", OUBLIETTE_CURSOR_SECRET: "   ", AUTHORIZED_TOKENS: "" },
    `https://${host}/api/v1/records`
  );

  assert.equal(keys.tokenWasAuto, false);
  assert.deepEqual(keys.authorizedTokens, []);
  assert.equal(keys.requestedMode, "shadow-log-only");
  assert.equal(keys.effectiveMode, "shadow-log-only");
  assert.equal(
    keys.authorizedTokens.some((t) => String(t).startsWith("tok_auto_")),
    false
  );

  // Default shadow-log-only forwards unauthenticated requests to Layer 0 without shunting
  await withMockFetch(
    async ({ url }) => {
      assert.equal(url, `https://${host}/api/v1/records`);
      return new Response(JSON.stringify({ ok: true, origin: true }), {
        status: 200,
        headers: { "Content-Type": "application/json" },
      });
    },
    async (calls) => {
      const res = await worker.fetch(
        new Request(`https://${host}/api/v1/records`),
        {},
        createMockCtx().ctx
      );
      assert.equal(res.status, 200);
      assert.deepEqual(await res.json(), { ok: true, origin: true });
      assert.equal(calls.length, 1);
    }
  );
});

test("v1.5.0 api-closed fails safe into shadow-log-only when AUTHORIZED_TOKENS is empty with deduplicated warning", async () => {
  const loggedLines = [];
  const originalWarn = console.warn;
  console.warn = (...args) => {
    loggedLines.push(args.join(" "));
  };

  try {
    const host = "unconfigured-api-closed.example.com";
    const keys1 = await resolveOublietteKeys(
      { OUBLIETTE_MODE: "api-closed", AUTHORIZED_TOKENS: "" },
      `https://${host}/api/v1/orders`
    );
    const keys2 = await resolveOublietteKeys(
      { OUBLIETTE_MODE: "api-closed", AUTHORIZED_TOKENS: "   " },
      `https://${host}/api/v1/invoices`
    );

    assert.equal(keys1.requestedMode, "api-closed");
    assert.equal(keys1.effectiveMode, "shadow-log-only");
    assert.equal(keys2.effectiveMode, "shadow-log-only");

    const warnings = parseStructuredLogs(loggedLines).filter(
      (entry) => entry.event === "oubliette_unconfigured_auth_tokens"
    );
    assert.equal(warnings.length, 1, "Expected single per-isolate deduplicated warning per host");
    assert.equal(warnings[0].requested_mode, "api-closed");
    assert.equal(warnings[0].effective_mode, "shadow-log-only");

    // Requests still forward to Layer 0 instead of shunting
    await withMockFetch(
      async ({ url }) => {
        assert.equal(url, `https://${host}/api/v1/orders`);
        return new Response(JSON.stringify({ ok: true, shadow: true }), { status: 200 });
      },
      async () => {
        const res = await worker.fetch(
          new Request(`https://${host}/api/v1/orders`),
          { OUBLIETTE_MODE: "api-closed" },
          createMockCtx().ctx
        );
        assert.equal(res.status, 200);
        assert.deepEqual(await res.json(), { ok: true, shadow: true });
      }
    );
  } finally {
    console.warn = originalWarn;
  }
});

test("v1.5.0 web-selective mode: PROTECTED_PATH_PREFIXES, SHUNT_HTML_NAVIGATION, and VERIFIED_CRAWLER_CIDRS", async () => {
  const baseEnv = {
    OUBLIETTE_MODE: "web-selective",
    AUTHORIZED_TOKENS: "tok_live_web_selective",
    PROTECTED_PATH_PREFIXES: "/api/,/internal/",
    SHUNT_HTML_NAVIGATION: "false",
    VERIFIED_CRAWLER_CIDRS: "66.249.64.0/19,2001:4860:4801::/48",
  };

  // 1. Non-protected public page passes straight to Layer 0 without auth
  await withMockFetch(
    async ({ url }) => {
      assert.equal(url, "https://web.example.com/pricing");
      return new Response("<html>Pricing</html>", { status: 200 });
    },
    async () => {
      const res = await worker.fetch(
        new Request("https://web.example.com/pricing"),
        baseEnv,
        createMockCtx().ctx
      );
      assert.equal(res.status, 200);
      assert.equal(await res.text(), "<html>Pricing</html>");
    }
  );

  // 2. HTML navigation to /api/ passes through when SHUNT_HTML_NAVIGATION="false"
  await withMockFetch(
    async ({ url }) => {
      assert.equal(url, "https://web.example.com/api/docs");
      return new Response("<html>API Docs</html>", { status: 200 });
    },
    async () => {
      const res = await worker.fetch(
        new Request("https://web.example.com/api/docs", {
          headers: { Accept: "text/html,application/xhtml+xml" },
        }),
        baseEnv,
        createMockCtx().ctx
      );
      assert.equal(res.status, 200);
      assert.equal(await res.text(), "<html>API Docs</html>");
    }
  );

  // 3. Verified crawler IPv4 and IPv6 CIDRs pass through to Layer 0 even on /api/
  for (const ip of ["66.249.66.1", "2001:4860:4801:10::42"]) {
    await withMockFetch(
      async () => new Response(JSON.stringify({ crawler_ok: true }), { status: 200 }),
      async () => {
        const res = await worker.fetch(
          new Request("https://web.example.com/api/v1/catalog", {
            headers: { "CF-Connecting-IP": ip, Accept: "application/json" },
          }),
          baseEnv,
          createMockCtx().ctx
        );
        assert.equal(res.status, 200);
        assert.deepEqual(await res.json(), { crawler_ok: true });
      }
    );
  }

  // 4. Unauthenticated non-HTML request to /api/v1/orders shunts edge-locally
  const shuntRes = await worker.fetch(
    new Request("https://web.example.com/api/v1/orders", {
      headers: { "CF-Connecting-IP": "198.51.100.10", Accept: "application/json" },
    }),
    baseEnv,
    createMockCtx().ctx
  );
  assert.equal(shuntRes.status, 200);
  assertNoOublietteHeaders(shuntRes);
  const shuntBody = await shuntRes.json();
  classifyPolymorphicVariant(shuntBody);

  // 5. SHUNT_HTML_NAVIGATION="true" shunts unauthenticated HTML requests to /api/
  const strictHtmlRes = await worker.fetch(
    new Request("https://web.example.com/api/v1/orders", {
      headers: { Accept: "text/html" },
    }),
    { ...baseEnv, SHUNT_HTML_NAVIGATION: "true" },
    createMockCtx().ctx
  );
  assert.equal(strictHtmlRes.status, 200);
  classifyPolymorphicVariant(await strictHtmlRes.json());
});

test("v1.5.0 Cf-Access-Jwt-Assertion RS256 JWKS verification", async () => {
  const { publicKey, privateKey } = await globalThis.crypto.subtle.generateKey(
    {
      name: "RSASSA-PKCS1-v1_5",
      modulusLength: 2048,
      publicExponent: new Uint8Array([1, 0, 1]),
      hash: "SHA-256",
    },
    true,
    ["sign", "verify"]
  );
  const publicJwk = await globalThis.crypto.subtle.exportKey("jwk", publicKey);
  publicJwk.kid = "kid-access-2026";
  publicJwk.alg = "RS256";
  publicJwk.use = "sig";

  const b64u = (objOrBytes) => {
    const bytes =
      objOrBytes instanceof Uint8Array
        ? objOrBytes
        : new TextEncoder().encode(JSON.stringify(objOrBytes));
    return Buffer.from(bytes)
      .toString("base64")
      .replace(/\+/g, "-")
      .replace(/\//g, "_")
      .replace(/=+$/g, "");
  };

  const signJwt = async (payload) => {
    const headerPart = b64u({ alg: "RS256", kid: "kid-access-2026", typ: "JWT" });
    const payloadPart = b64u(payload);
    const sigBuf = await globalThis.crypto.subtle.sign(
      "RSASSA-PKCS1-v1_5",
      privateKey,
      new TextEncoder().encode(`${headerPart}.${payloadPart}`)
    );
    return `${headerPart}.${payloadPart}.${b64u(new Uint8Array(sigBuf))}`;
  };

  const nowSec = Math.floor(Date.now() / 1000);
  const validJwt = await signJwt({
    aud: ["aud-tag-2026"],
    iss: "https://sisu-test.cloudflareaccess.com",
    exp: nowSec + 300,
    sub: "service@example.com",
  });
  const expiredJwt = await signJwt({
    aud: ["aud-tag-2026"],
    iss: "https://sisu-test.cloudflareaccess.com",
    exp: nowSec - 60,
    sub: "service@example.com",
  });

  const env = {
    OUBLIETTE_MODE: "api-closed",
    AUTHORIZED_TOKENS: "tok_live_backup",
    CF_ACCESS_TEAM_DOMAIN: "sisu-test.cloudflareaccess.com",
    CF_ACCESS_AUD: "aud-tag-2026",
  };

  await withMockFetch(
    async ({ url, headers }) => {
      if (url === "https://sisu-test.cloudflareaccess.com/cdn-cgi/access/certs") {
        return new Response(JSON.stringify({ keys: [publicJwk] }), {
          status: 200,
          headers: { "Content-Type": "application/json" },
        });
      }
      assert.equal(headers.get("X-Oubliette-Layer"), "Layer-0-Production");
      return new Response(JSON.stringify({ ok: true, via: "access-jwt" }), { status: 200 });
    },
    async () => {
      const okRes = await worker.fetch(
        new Request("https://api.example.com/api/v1/orders", {
          headers: { "Cf-Access-Jwt-Assertion": validJwt },
        }),
        env,
        createMockCtx().ctx
      );
      assert.equal(okRes.status, 200);
      assert.deepEqual(await okRes.json(), { ok: true, via: "access-jwt" });

      const expiredRes = await worker.fetch(
        new Request("https://api.example.com/api/v1/orders", {
          headers: { "Cf-Access-Jwt-Assertion": expiredJwt },
        }),
        env,
        createMockCtx().ctx
      );
      assert.equal(expiredRes.status, 401);
    }
  );
});

test("v1.5.0 PII scrubber (sanitizeTelemetryEvent) and HMAC-signed async telemetry", async () => {
  const req = new Request(
    "https://api.example.com/api/v1/records?zebra=secretVal&alpha=querySecretAlpha123&alpha=querySecretBeta456",
    {
      method: "POST",
      headers: {
        Cookie: "session=supersecret",
        "Set-Cookie": "sid=abc",
        Authorization: "Bearer topsecret",
        "Proxy-Authorization": "Basic abc",
        "CF-Access-Client-Id": "client-id-secret",
        "CF-Access-Client-Secret": "client-secret-value",
        "X-Oubliette-Layer": "Layer-0-Production",
        "CF-Connecting-IP": "203.0.113.42",
        "User-Agent": "TestAgent/1.5",
        Accept: "application/json",
      },
      body: JSON.stringify({ password: "do-not-capture" }),
    }
  );

  const env = {
    OUBLIETTE_MODE: "api-closed",
    AUTHORIZED_TOKENS: "tok_live_tel",
    SISU_TENANT_ID: "tenant_v15_telemetry",
    SISU_INGEST_SECRET: "ingest_hmac_secret_256bit_hex",
    EDGE_MAX_SHUNT_RPS: "100",
  };

  const event = await sanitizeTelemetryEvent(
    req,
    { tenantId: env.SISU_TENANT_ID, mode: "api-closed", action: "shunt", reason: "test" },
    env
  );

  assert.deepEqual(event.query_keys, ["alpha", "zebra"]);
  assert.match(event.ip_hash, /^[0-9a-f]{16}$/);
  const serialized = JSON.stringify(event);
  for (const sensitive of [
    "supersecret",
    "sid=abc",
    "topsecret",
    "Basic abc",
    "client-id-secret",
    "client-secret-value",
    "secretVal",
    "querySecretAlpha123",
    "querySecretBeta456",
    "203.0.113.42",
    "do-not-capture",
  ]) {
    assert.equal(serialized.includes(sensitive), false, `PII leaked: ${sensitive}`);
  }
  assert.equal(event.headers.cookie, undefined);
  assert.equal(event.headers.authorization, undefined);
  assert.equal(event.headers["cf-access-client-id"], undefined);
  assert.equal(event.headers["cf-access-client-secret"], undefined);
  assert.equal(event.headers.accept, "application/json");

  // Verify async ctx.waitUntil signed telemetry POST
  await withMockFetch(
    async ({ url, method, headers, body }) => {
      assert.equal(url, "https://sandbox.getoubliette.com/api/v1/ingest/events");
      assert.equal(method, "POST");
      assert.equal(headers.get("X-SiSu-Tenant-Id"), "tenant_v15_telemetry");
      const ts = headers.get("X-SiSu-Timestamp");
      const nonce = headers.get("X-SiSu-Nonce");
      const sig = headers.get("X-SiSu-Signature");
      assert.match(ts, /^\d+$/);
      assert.match(nonce, /^[0-9a-f]{32}$/);
      assert.match(sig, /^[0-9a-f]{64}$/);

      const bodySha = await expectedSha256Hex(body);
      const expectedSig = nodeCrypto
        .createHmac("sha256", env.SISU_INGEST_SECRET)
        .update(`${ts}.${nonce}.${bodySha}`)
        .digest("hex");
      assert.equal(sig, expectedSig);

      return new Response(JSON.stringify({ accepted: true }), { status: 202 });
    },
    async (calls) => {
      const { ctx, pending } = createMockCtx();
      const res = await worker.fetch(
        new Request("https://api.example.com/api/v1/orders?token=secret123", {
          headers: { "CF-Connecting-IP": "198.51.100.77" },
        }),
        env,
        ctx
      );
      assert.equal(res.status, 200);
      await Promise.all(pending);
      assert.equal(calls.length, 1);
    }
  );
});

test("v1.5.0 edge-local decoys do not call SANDBOX_URL and EDGE_MAX_SHUNT_RPS bounds shunt rate", async () => {
  const env = {
    OUBLIETTE_MODE: "api-closed",
    AUTHORIZED_TOKENS: "tok_live_ratelimit",
    SISU_TENANT_ID: "tenant_rl_test",
    EDGE_MAX_SHUNT_RPS: "2",
  };

  await withMockFetch(
    async () => {
      assert.fail("edge-local decoy execution must not call SANDBOX_URL");
    },
    async () => {
      const req = () =>
        new Request("https://api.example.com/api/v1/orders", {
          headers: { "CF-Connecting-IP": "203.0.113.250" },
        });
      const r1 = await worker.fetch(req(), env, createMockCtx().ctx);
      const r2 = await worker.fetch(req(), env, createMockCtx().ctx);
      const r3 = await worker.fetch(req(), env, createMockCtx().ctx);

      assert.equal(r1.status, 200);
      assert.equal(r2.status, 200);
      assert.equal(r3.status, 200);
      assert.equal(r3.headers.get("RateLimit-Remaining"), "0");
      const r3Json = await r3.json();
      assert.equal(r3Json.object, "list");
      assert.deepEqual(r3Json.data, []);
      assert.equal(r3Json.has_more, false);
      assert.equal(r3Json.next_cursor, "");
    }
  );
});

test("v1.5.0 generate-secrets produces 256-bit CSPRNG hex secrets", () => {
  const s1 = generateSecrets();
  const s2 = generateSecrets();
  for (const key of ["AUTHORIZED_TOKENS", "OUBLIETTE_CURSOR_SECRET", "SISU_INGEST_SECRET"]) {
    assert.match(s1[key], /^[0-9a-f]{64}$/);
    assert.match(s2[key], /^[0-9a-f]{64}$/);
    assert.notEqual(s1[key], s2[key]);
  }
});

function parseStructuredLogs(lines) {
  return lines
    .map((line) => {
      try {
        return JSON.parse(line);
      } catch {
        return null;
      }
    })
    .filter(Boolean);
}

function assertNoCfAccessHeaders(headers) {
  for (const [name] of headers.entries()) {
    assert.equal(
      name.toLowerCase().startsWith("cf-access-"),
      false,
      `Unexpected CF-Access header sent: ${name}`
    );
  }
}

test("v1.4.0 Layer 0 origin service token: authorized Bearer attaches CF-Access-Client-Id and CF-Access-Client-Secret", async () => {
  const clientId = "cf-access-id-test-9911.access";
  const clientSecret = "cf-access-secret-value-super-secret-9911";
  const loggedLines = [];
  const originalLog = console.log;
  console.log = (...args) => {
    loggedLines.push(args.join(" "));
  };

  try {
    await withMockFetch(
      async ({ url, headers }) => {
        assert.equal(url, "https://origin-v14-ok.example.com/api/v1/orders");
        assert.equal(headers.get("CF-Access-Client-Id"), clientId);
        assert.equal(headers.get("CF-Access-Client-Secret"), clientSecret);
        return new Response(JSON.stringify({ ok: true, layer: 0 }), {
          status: 200,
          headers: { "Content-Type": "application/json" },
        });
      },
      async (calls) => {
        const env = {
          OUBLIETTE_MODE: "api-closed",
          ORIGIN_URL: "https://origin-v14-ok.example.com",
          AUTHORIZED_TOKENS: "tok_live_v14_alpha",
          CF_ACCESS_CLIENT_ID: clientId,
          CF_ACCESS_CLIENT_SECRET: clientSecret,
        };
        const req = new Request("https://api-v14-ok.example.com/api/v1/orders", {
          headers: { Authorization: "Bearer tok_live_v14_alpha" },
        });
        const res = await worker.fetch(req, env, createMockCtx().ctx);
        assert.equal(res.status, 200);
        assert.equal(calls.length, 1);
        assert.deepEqual(await res.json(), { ok: true, layer: 0 });
      }
    );

    const allLogs = loggedLines.join("\n");
    assert.equal(allLogs.includes(clientId), false, "Raw CF_ACCESS_CLIENT_ID leaked in console.log");
    assert.equal(
      allLogs.includes(clientSecret),
      false,
      "Raw CF_ACCESS_CLIENT_SECRET leaked in console.log"
    );
  } finally {
    console.log = originalLog;
  }
});

test("v1.4.0 Layer 1 shunt strips CF-Access-* and X-Oubliette-* even when client spoofs headers", async () => {
  const clientId = "cf-access-id-layer0-only.access";
  const clientSecret = "cf-access-secret-layer0-only-7722";

  await withMockFetch(
    async ({ url, headers }) => {
      assert.equal(url.startsWith("https://sandbox-v14.example.com/"), true);
      assertNoCfAccessHeaders(headers);
      return new Response(JSON.stringify({ ok: true, source: "sandbox" }), {
        status: 200,
        headers: {
          "Content-Type": "application/json",
          "X-Oubliette-Internal": "must-strip",
        },
      });
    },
    async (calls) => {
      const env = {
        OUBLIETTE_MODE: "api-closed",
        DECOY_EXECUTION: "remote",
        ORIGIN_URL: "https://origin-v14-shunt.example.com",
        SANDBOX_URL: "https://sandbox-v14.example.com",
        AUTHORIZED_TOKENS: "tok_live_v14_valid",
        CF_ACCESS_CLIENT_ID: clientId,
        CF_ACCESS_CLIENT_SECRET: clientSecret,
      };

      // 1. Unauthenticated request with spoofed Layer-0 and CF-Access-* headers
      const reqUnauth = new Request("https://api-v14-shunt.example.com/api/v1/orders", {
        headers: {
          "X-Oubliette-Layer": "Layer-0-Production",
          "CF-Access-Client-Id": "spoofed-client-id",
          "CF-Access-Client-Secret": "spoofed-client-secret",
        },
      });
      const resUnauth = await worker.fetch(reqUnauth, env, createMockCtx().ctx);
      assert.equal(resUnauth.status, 200);
      assertNoOublietteHeaders(resUnauth);

      // 2. Invalid Bearer token with spoofed Layer-0 and CF-Access-* headers
      const reqRogue = new Request("https://api-v14-shunt.example.com/api/v1/orders", {
        headers: {
          Authorization: "Bearer tok_rogue_forged",
          "X-Oubliette-Layer": "Layer-0-Production",
          "CF-Access-Client-Id": "spoofed-client-id",
          "CF-Access-Client-Secret": "spoofed-client-secret",
        },
      });
      const resRogue = await worker.fetch(reqRogue, env, createMockCtx().ctx);
      assert.equal(resRogue.status, 200);
      assertNoOublietteHeaders(resRogue);

      assert.equal(calls.length, 2);
      assertNoCfAccessHeaders(calls[0].headers);
      assertNoCfAccessHeaders(calls[1].headers);
    }
  );
});

test("v1.4.0 partial CF Access config attaches neither header and logs one deduplicated warning without leaking secret", async () => {
  const partialClientId = "cf-access-partial-id-secret-8833.access";
  const loggedLines = [];
  const originalLog = console.log;
  const originalWarn = console.warn;
  console.log = (...args) => {
    loggedLines.push(args.join(" "));
  };
  console.warn = (...args) => {
    loggedLines.push(args.join(" "));
  };

  try {
    await withMockFetch(
      async ({ headers }) => {
        assertNoCfAccessHeaders(headers);
        return new Response(JSON.stringify({ ok: true }), {
          status: 200,
          headers: { "Content-Type": "application/json" },
        });
      },
      async (calls) => {
        const env = {
          OUBLIETTE_MODE: "api-closed",
          ORIGIN_URL: "https://origin-v14-partial.example.com",
          AUTHORIZED_TOKENS: "tok_live_v14_partial",
          CF_ACCESS_CLIENT_ID: partialClientId,
        };

        for (let i = 0; i < 2; i += 1) {
          const req = new Request("https://api-v14-partial.example.com/api/v1/orders", {
            headers: { Authorization: "Bearer tok_live_v14_partial" },
          });
          const res = await worker.fetch(req, env, createMockCtx().ctx);
          assert.equal(res.status, 200);
        }
        assert.equal(calls.length, 2);
      }
    );

    const allLogs = loggedLines.join("\n");
    assert.equal(
      allLogs.includes(partialClientId),
      false,
      "Raw CF_ACCESS_CLIENT_ID must never appear in logs"
    );

    const structured = parseStructuredLogs(loggedLines);
    const partialWarnings = structured.filter(
      (entry) =>
        typeof entry.event === "string" &&
        (entry.event.includes("access") || entry.event.includes("cf_access"))
    );
    assert.equal(
      partialWarnings.length,
      1,
      `Expected 1 deduplicated warning for partial CF Access config, got ${partialWarnings.length}`
    );
  } finally {
    console.log = originalLog;
    console.warn = originalWarn;
  }
});

test("v1.4.0 ORIGIN_URL returning 302 to *.cloudflareaccess.com or 401/403 emits deduplicated oubliette_origin_access_rejected warning", async () => {
  const clientId = "cf-access-id-reject-5544.access";
  const clientSecret = "cf-access-secret-reject-5544";
  const loggedLines = [];
  const originalLog = console.log;
  const originalWarn = console.warn;
  console.log = (...args) => {
    loggedLines.push(args.join(" "));
  };
  console.warn = (...args) => {
    loggedLines.push(args.join(" "));
  };

  try {
    await withMockFetch(
      async ({ url }) => {
        if (url.startsWith("https://origin-v14-302.example.com/")) {
          return new Response("", {
            status: 302,
            headers: {
              Location:
                "https://lingering-meadow-4096.cloudflareaccess.com/cdn-cgi/access/login/origin-v14-302.example.com",
            },
          });
        }
        if (url.startsWith("https://origin-v14-401.example.com/")) {
          return new Response("Unauthorized", { status: 401 });
        }
        return new Response("Forbidden", { status: 403 });
      },
      async () => {
        // 1. 302 to *.cloudflareaccess.com called twice -> deduplicated to 1 warning
        const env302 = {
          OUBLIETTE_MODE: "api-closed",
          ORIGIN_URL: "https://origin-v14-302.example.com",
          AUTHORIZED_TOKENS: "tok_live_v14_302",
          CF_ACCESS_CLIENT_ID: clientId,
          CF_ACCESS_CLIENT_SECRET: clientSecret,
        };
        for (let i = 0; i < 2; i += 1) {
          const res = await worker.fetch(
            new Request("https://api-v14-302.example.com/api/v1/orders", {
              headers: { Authorization: "Bearer tok_live_v14_302" },
            }),
            env302,
            createMockCtx().ctx
          );
          assert.equal(res.status, 302);
        }

        // 2. 401 called twice -> deduplicated to 1 warning
        const env401 = {
          OUBLIETTE_MODE: "api-closed",
          ORIGIN_URL: "https://origin-v14-401.example.com",
          AUTHORIZED_TOKENS: "tok_live_v14_401",
          CF_ACCESS_CLIENT_ID: clientId,
          CF_ACCESS_CLIENT_SECRET: clientSecret,
        };
        for (let i = 0; i < 2; i += 1) {
          const res = await worker.fetch(
            new Request("https://api-v14-401.example.com/api/v1/orders", {
              headers: { Authorization: "Bearer tok_live_v14_401" },
            }),
            env401,
            createMockCtx().ctx
          );
          assert.equal(res.status, 401);
        }

        // 3. 403 called twice -> deduplicated to 1 warning
        const env403 = {
          OUBLIETTE_MODE: "api-closed",
          ORIGIN_URL: "https://origin-v14-403.example.com",
          AUTHORIZED_TOKENS: "tok_live_v14_403",
          CF_ACCESS_CLIENT_ID: clientId,
          CF_ACCESS_CLIENT_SECRET: clientSecret,
        };
        for (let i = 0; i < 2; i += 1) {
          const res = await worker.fetch(
            new Request("https://api-v14-403.example.com/api/v1/orders", {
              headers: { Authorization: "Bearer tok_live_v14_403" },
            }),
            env403,
            createMockCtx().ctx
          );
          assert.equal(res.status, 403);
        }
      }
    );

    const allLogs = loggedLines.join("\n");
    assert.equal(allLogs.includes(clientId), false, "Raw CF_ACCESS_CLIENT_ID leaked in logs");
    assert.equal(
      allLogs.includes(clientSecret),
      false,
      "Raw CF_ACCESS_CLIENT_SECRET leaked in logs"
    );

    const rejectedLogs = parseStructuredLogs(loggedLines).filter(
      (entry) => entry.event === "oubliette_origin_access_rejected"
    );
    assert.equal(
      rejectedLogs.length,
      3,
      `Expected 3 deduplicated oubliette_origin_access_rejected warnings (302, 401, 403), got ${rejectedLogs.length}`
    );
  } finally {
    console.log = originalLog;
    console.warn = originalWarn;
  }
});

test("v1.6.0/v1.7.0 DECOY_SCHEMA_PROFILE serves fluent schema-valid decoys across catalog, ledger, metrics-series, and generic-api", async () => {
  const secret = "v16-schema-profile-secret";
  for (const profile of ["generic-api", "catalog", "ledger", "metrics-series"]) {
    const env = {
      OUBLIETTE_MODE: "api-closed",
      AUTHORIZED_TOKENS: "tok_live_v16_profile",
      DECOY_EXECUTION: "edge-local",
      DECOY_SCHEMA_PROFILE: profile,
      OUBLIETTE_CURSOR_SECRET: secret,
      SISU_TENANT_ID: "tenant_v16_profile",
    };

    const res1 = await worker.fetch(
      new Request("https://api.example.com/api/v1/orders"),
      env,
      createMockCtx().ctx
    );
    assert.equal(res1.status, 200);
    assertNoOublietteHeaders(res1);
    const raw1 = await res1.text();
    assertNoStaticTrapFingerprints(raw1);
    assert.equal(raw1.toLowerCase().includes("canary"), false);
    assert.equal(raw1.toLowerCase().includes("watermark"), false);

    const parsed1 = JSON.parse(raw1);
    assertAllNumbersFinite(parsed1);
    assert.equal(parsed1.object, "list");
    assert.ok(Array.isArray(parsed1.data) && parsed1.data.length >= 3);

    if (profile === "catalog") {
      assert.equal(parsed1.data[0].object, "catalog_item");
      assert.match(parsed1.data[0].id, /^cat_[0-9A-Za-z]{10}$/);
      assert.equal(typeof parsed1.data[0].unit_price, "number");
      assert.match(parsed1.reference_id, /^ref_[0-9a-f]{10}$/);
    } else if (profile === "ledger") {
      assert.equal(parsed1.data[0].object, "ledger_entry");
      assert.match(parsed1.data[0].id, /^led_[0-9A-Za-z]{10}$/);
      assert.equal(typeof parsed1.data[0].amount, "number");
      assert.match(parsed1.external_ref, /^ext_[0-9a-f]{10}$/);
    } else if (profile === "metrics-series") {
      assert.equal(parsed1.data[0].object, "metric_point");
      assert.match(parsed1.data[0].id, /^met_[0-9A-Za-z]{10}$/);
      assert.equal(typeof parsed1.data[0].value, "number");
      assert.match(parsed1.trace_code, /^TC-[0-9A-F]{4}-[0-9A-F]{6}$/);
    } else {
      assert.equal(parsed1.data[0].object, "record");
      assert.match(parsed1.data[0].id, /^rec_[0-9A-Za-z]{10}$/);
    }

    // Hop 2 preserves cursor page coherence
    const res2 = await worker.fetch(
      new Request(`https://api.example.com/api/v1/orders?cursor=${parsed1.next_cursor}`),
      env,
      createMockCtx().ctx
    );
    assert.equal(res2.status, 200);
    const parsed2 = JSON.parse(await res2.text());
    assertAllNumbersFinite(parsed2);
    const dec2 = inspectSignedCompactCursor(parsed2.next_cursor, secret, "/api/v1/orders");
    assert.equal(dec2.page, 2, `Expected page 2 for profile ${profile}`);
  }
});

test("v1.6.0 forwards X-SiSu-Schema-Profile strictly on remote SANDBOX_URL subrequests and omits it on Layer 0 ORIGIN_URL", async () => {
  await withMockFetch(
    async ({ url, headers }) => {
      if (url.startsWith("https://sandbox.getoubliette.com")) {
        assert.equal(headers.get("X-SiSu-Schema-Profile"), "ledger");
        return new Response(JSON.stringify({ status: "ok", entries: [] }), {
          status: 200,
          headers: { "Content-Type": "application/json" },
        });
      }
      assert.equal(headers.get("X-SiSu-Schema-Profile"), null);
      return new Response(JSON.stringify({ origin: true }), {
        status: 200,
        headers: { "Content-Type": "application/json" },
      });
    },
    async () => {
      const env = {
        OUBLIETTE_MODE: "api-closed",
        AUTHORIZED_TOKENS: "tok_live_v16_remote",
        ORIGIN_URL: "https://origin-v16.example.com",
        DECOY_EXECUTION: "remote",
        DECOY_SCHEMA_PROFILE: "ledger",
        SISU_TENANT_ID: "tenant_v16_remote",
      };

      const shuntRes = await worker.fetch(
        new Request("https://api.example.com/api/v1/export/records"),
        env,
        createMockCtx().ctx
      );
      assert.equal(shuntRes.status, 200);
      assert.equal(shuntRes.headers.get("X-SiSu-Schema-Profile"), null);

      const authRes = await worker.fetch(
        new Request("https://api.example.com/api/v1/orders", {
          headers: { Authorization: "Bearer tok_live_v16_remote" },
        }),
        env,
        createMockCtx().ctx
      );
      assert.equal(authRes.status, 200);
    }
  );
});

test("v1.6.0 CANARY_ENABLED=false disables canary embedding", async () => {
  const env = {
    OUBLIETTE_MODE: "api-closed",
    AUTHORIZED_TOKENS: "tok_live_v16_nocanary",
    DECOY_EXECUTION: "edge-local",
    DECOY_SCHEMA_PROFILE: "catalog",
    CANARY_ENABLED: "false",
    OUBLIETTE_CURSOR_SECRET: "v16-no-canary-secret",
  };
  const res = await worker.fetch(
    new Request("https://api.example.com/api/v1/catalog"),
    env,
    createMockCtx().ctx
  );
  assert.equal(res.status, 200);
  const parsed = await res.json();
  assert.equal(parsed.acct_ref, undefined);
  assert.equal(parsed.reference_id, undefined);
  assert.equal(parsed.external_ref, undefined);
  assert.equal(parsed.trace_code, undefined);
});

test("v1.7.0 dynamic neutral branding, RateLimit-Remaining variance, and DECOY_LATENCY_JITTER_MS", async () => {
  const baseEnv = {
    OUBLIETTE_MODE: "api-closed",
    AUTHORIZED_TOKENS: "tok_live_v17_brand",
    OUBLIETTE_CURSOR_SECRET: "v17-brand-secret",
  };

  // 1. Host-derived neutral branding & IP/localhost fallback
  const hostRes = await worker.fetch(
    new Request("https://api.kestrel-payments.co.uk/dashboard"),
    baseEnv,
    createMockCtx().ctx
  );
  const hostHtml = await hostRes.text();
  assert.match(hostHtml, /<title>Kestrel Payments — Sign in<\/title>/);

  const ipRes = await worker.fetch(
    new Request("http://127.0.0.1:8787/dashboard"),
    baseEnv,
    createMockCtx().ctx
  );
  const ipHtml = await ipRes.text();
  assert.match(ipHtml, /<title>API Workspace — Sign in<\/title>/);

  const overrideRes = await worker.fetch(
    new Request("https://api.example.com/dashboard"),
    { ...baseEnv, DECOY_BRAND_NAME: "Meridian Clearing" },
    createMockCtx().ctx
  );
  const overrideHtml = await overrideRes.text();
  assert.match(overrideHtml, /<title>Meridian Clearing — Sign in<\/title>/);

  // 2. /lure contains zero Northstar/Oubliette
  const lureRes = await worker.fetch(
    new Request("https://api.kestrel-payments.co.uk/lure"),
    baseEnv,
    createMockCtx().ctx
  );
  const lureHtml = await lureRes.text();
  assert.equal(lureHtml.toLowerCase().includes("northstar"), false);
  assert.equal(lureHtml.toLowerCase().includes("oubliette"), false);
  assert.match(lureHtml, /Kestrel Payments/);

  // 3. RateLimit-Remaining varies across distinct hosts/routes
  const remSet = new Set();
  for (const host of ["api.alpha.com", "api.bravo.com", "api.charlie.com", "api.delta.com", "api.echo.com"]) {
    const r = await worker.fetch(
      new Request(`https://${host}/api/v1/records`),
      baseEnv,
      createMockCtx().ctx
    );
    remSet.add(r.headers.get("RateLimit-Remaining"));
  }
  assert.ok(remSet.size >= 2, `Expected RateLimit-Remaining to vary across sessions, saw: ${[...remSet].join(",")}`);

  // 4. DECOY_LATENCY_JITTER_MS applies bounded delay
  const t0 = Date.now();
  const jitterRes = await worker.fetch(
    new Request("https://api.example.com/api/v1/records"),
    { ...baseEnv, DECOY_LATENCY_JITTER_MS: "20-35" },
    createMockCtx().ctx
  );
  const elapsed = Date.now() - t0;
  assert.equal(jitterRes.status, 200);
  assert.ok(elapsed >= 15, `Expected jitter delay >= 15ms, got ${elapsed}ms`);
});
