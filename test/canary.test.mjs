import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { execFileSync } from "node:child_process";
import worker from "../worker.js";
import { verifyCanaryText } from "../scripts/verify-canary.mjs";

function createMockCtx() {
  return {
    waitUntil() {},
    passThroughOnException() {},
  };
}

test("v1.6.0 canary embedding and verification across all DECOY_SCHEMA_PROFILEs and /telemetry", async () => {
  const canarySecret = "canary-secret-256bit-test-key";
  const cursorSecret = "cursor-secret-256bit-test-key";
  const tenantId = "tenant_canary_v16";

  for (const profile of ["generic-api", "catalog", "ledger", "metrics-series"]) {
    const env = {
      OUBLIETTE_MODE: "api-closed",
      AUTHORIZED_TOKENS: "tok_live_canary",
      DECOY_EXECUTION: "edge-local",
      DECOY_SCHEMA_PROFILE: profile,
      CANARY_ENABLED: "true",
      CANARY_SECRET: canarySecret,
      OUBLIETTE_CURSOR_SECRET: cursorSecret,
      SISU_TENANT_ID: tenantId,
    };

    const res = await worker.fetch(
      new Request("https://api.example.com/api/v1/records"),
      env,
      createMockCtx()
    );
    assert.equal(res.status, 200);
    const bodyText = await res.text();
    const parsed = JSON.parse(bodyText);
    assert.equal("canary" in parsed, false);
    assert.equal("watermark" in parsed, false);

    const verification = verifyCanaryText(bodyText, {
      secret: canarySecret,
      tenantId,
    });
    assert.equal(
      verification.matchedCount,
      1,
      `Expected 1 canary match for profile ${profile}, got ${verification.matchedCount}`
    );
    assert.equal(verification.falsePositiveBound, "2^-40");
  }

  // Test fallback key derivation from OUBLIETTE_CURSOR_SECRET when CANARY_SECRET is unset
  const envDerived = {
    OUBLIETTE_MODE: "api-closed",
    AUTHORIZED_TOKENS: "tok_live_canary",
    DECOY_EXECUTION: "edge-local",
    DECOY_SCHEMA_PROFILE: "ledger",
    OUBLIETTE_CURSOR_SECRET: cursorSecret,
    SISU_TENANT_ID: tenantId,
  };
  const telemetryRes = await worker.fetch(
    new Request("https://api.example.com/telemetry"),
    envDerived,
    createMockCtx()
  );
  assert.equal(telemetryRes.status, 200);
  const telemetryBody = await telemetryRes.text();
  const telemetryVerification = verifyCanaryText(telemetryBody, {
    cursorSecret,
    tenantId,
  });
  assert.equal(telemetryVerification.matchedCount, 1);
  assert.equal(telemetryVerification.matches[0].kind, "trace_code");
});

test("v1.6.0 canary verification produces 0 false positives on clean JSON fixtures", () => {
  const cleanFixtures = [
    JSON.stringify({
      status: "ok",
      request_id: "req_0123456789abcdef",
      records: [{ id: "rec_1", name: "alpha" }],
    }),
    JSON.stringify({
      status: "ok",
      request_id: "req_fedcba9876543210",
      acct_ref: "ref_0123456789",
      trace_code: "TC-ABCD-123456",
      generated_at: "2026-12-21T00:00:00.000Z",
    }),
  ];

  for (const fixture of cleanFixtures) {
    const res = verifyCanaryText(fixture, {
      secret: "canary-secret-256bit-test-key",
      tenantId: "tenant_canary_v16",
    });
    assert.equal(res.matchedCount, 0);
    assert.equal(res.falsePositiveBound, "2^-40");
  }
});

test("v1.6.0 verify-canary CLI supports --file and --stdin and exits 0", async () => {
  const cursorSecret = "cli-cursor-secret-v16";
  const tenantId = "tenant_cli_v16";
  const env = {
    OUBLIETTE_MODE: "api-closed",
    AUTHORIZED_TOKENS: "tok_live_cli",
    DECOY_EXECUTION: "edge-local",
    DECOY_SCHEMA_PROFILE: "catalog",
    OUBLIETTE_CURSOR_SECRET: cursorSecret,
    SISU_TENANT_ID: tenantId,
  };
  const res = await worker.fetch(
    new Request("https://api.example.com/api/v1/catalog"),
    env,
    createMockCtx()
  );
  const body = await res.text();

  const tmpFile = path.join(os.tmpdir(), `oubliette-canary-${Date.now()}.json`);
  fs.writeFileSync(tmpFile, body, "utf8");
  try {
    const fileOut = execFileSync(
      process.execPath,
      [
        "scripts/verify-canary.mjs",
        "--secret",
        cursorSecret,
        "--tenant",
        tenantId,
        "--file",
        tmpFile,
      ],
      { encoding: "utf8" }
    );
    assert.match(fileOut, /1 match\(es\) found/);
    assert.match(fileOut, /2\^-40/);

    const stdinOut = execFileSync(
      process.execPath,
      [
        "scripts/verify-canary.mjs",
        "--secret",
        cursorSecret,
        "--tenant",
        tenantId,
        "--stdin",
      ],
      { input: body, encoding: "utf8" }
    );
    assert.match(stdinOut, /1 match\(es\) found/);
  } finally {
    fs.unlinkSync(tmpFile);
  }
});
