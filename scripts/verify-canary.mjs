#!/usr/bin/env node
/**
 * Oubliette v1.7.0 — Zero-Dependency Provenance Canary Verifier
 *
 * Verifies edge-embedded provenance identifiers (`reference_id`, `external_ref`, `acct_ref`, `trace_code`)
 * in captured JSON responses, logs, or RAG/training corpus excerpts.
 *
 * Usage:
 *   node scripts/verify-canary.mjs --secret <secret> --tenant <id> --file <path>
 *   cat response.json | node scripts/verify-canary.mjs --secret <secret> --tenant <id> --stdin
 */

import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const CANARY_DOMAIN_PREFIX = "oubliette-canary-v1:";
const ACCT_REF_RE = /\b(?:ref|ext)_([0-9a-f]{10,12})\b/gi;
const TRACE_CODE_RE = /\bTC-([0-9a-f]{4})-([0-9a-f]{6,8})\b/gi;
const ANCHOR_ID_RE = /\b(?:req|cor|trc)_[0-9a-f]{16}\b/gi;
const ISO_TS_RE = /\b\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z\b/g;

export function deriveCanaryKeyFromCursorSecret(cursorSecret) {
  return crypto
    .createHmac("sha256", String(cursorSecret))
    .update(CANARY_DOMAIN_PREFIX, "utf8")
    .digest("hex");
}

function computeCanaryHex(canaryKey, kind, tenantId, anchor) {
  return crypto
    .createHmac("sha256", String(canaryKey))
    .update(`${kind}:${tenantId || ""}:${anchor}`, "utf8")
    .digest("hex");
}

function verifyCandidate({ canaryKeys, tenantId, anchor, kind, value, hexPart }) {
  const normalizedHex = hexPart.toLowerCase();
  const bitLength = normalizedHex.length * 4;
  for (const key of canaryKeys) {
    const expected = computeCanaryHex(key, kind, tenantId, anchor).slice(0, normalizedHex.length);
    if (expected === normalizedHex) {
      return {
        kind,
        id: value,
        anchor,
        bits: bitLength,
        falsePositiveBound: `2^-${bitLength}`,
      };
    }
  }
  return null;
}

function collectObjectMatches(node, canaryKeys, tenantId, matches, seen) {
  if (!node || typeof node !== "object") {
    return;
  }
  if (Array.isArray(node)) {
    for (const item of node) {
      collectObjectMatches(item, canaryKeys, tenantId, matches, seen);
    }
    return;
  }

  const anchors = [];
  for (const key of [
    "request_id",
    "correlation_id",
    "trace_id",
    "generated_at",
    "request_timestamp",
    "timestamp",
    "captured_at",
    "checked_at",
    "completed_at",
    "created_at",
  ]) {
    if (typeof node[key] === "string" && node[key].trim()) {
      anchors.push(node[key].trim());
    }
  }

  for (const refKey of ["acct_ref", "reference_id", "external_ref"]) {
    if (typeof node[refKey] === "string") {
      const m = /^(?:ref|ext)_([0-9a-f]{10,12})$/i.exec(node[refKey].trim());
      if (m) {
        for (const anchor of anchors) {
          const hit = verifyCandidate({
            canaryKeys,
            tenantId,
            anchor,
            kind: refKey,
            value: node[refKey].trim(),
            hexPart: m[1],
          });
          if (hit && !seen.has(`${hit.kind}:${hit.id}:${hit.anchor}`)) {
            seen.add(`${hit.kind}:${hit.id}:${hit.anchor}`);
            matches.push(hit);
          }
        }
      }
    }
  }

  if (typeof node.trace_code === "string") {
    const m = /^TC-([0-9a-f]{4})-([0-9a-f]{6,8})$/i.exec(node.trace_code.trim());
    if (m) {
      for (const anchor of anchors) {
        const hit = verifyCandidate({
          canaryKeys,
          tenantId,
          anchor,
          kind: "trace_code",
          value: node.trace_code.trim(),
          hexPart: `${m[1]}${m[2]}`,
        });
        if (hit && !seen.has(`${hit.kind}:${hit.id}:${hit.anchor}`)) {
          seen.add(`${hit.kind}:${hit.id}:${hit.anchor}`);
          matches.push(hit);
        }
      }
    }
  }

  for (const val of Object.values(node)) {
    if (val && typeof val === "object") {
      collectObjectMatches(val, canaryKeys, tenantId, matches, seen);
    }
  }
}

export function verifyCanaryText(text, { secret = "", cursorSecret = "", tenantId = "" } = {}) {
  const canaryKeys = [];
  if (secret && String(secret).trim()) {
    const trimmed = String(secret).trim();
    canaryKeys.push(trimmed);
    canaryKeys.push(deriveCanaryKeyFromCursorSecret(trimmed));
  } else if (cursorSecret && String(cursorSecret).trim()) {
    canaryKeys.push(deriveCanaryKeyFromCursorSecret(String(cursorSecret).trim()));
  }

  if (canaryKeys.length === 0) {
    throw new Error(
      "Missing secret. Pass --secret <value> or set CANARY_SECRET / OUBLIETTE_CURSOR_SECRET."
    );
  }

  const matches = [];
  const seen = new Set();
  const raw = String(text || "");

  // 1. Try full JSON parse
  let parsedAnyJson = false;
  try {
    const parsed = JSON.parse(raw);
    parsedAnyJson = true;
    collectObjectMatches(parsed, canaryKeys, tenantId, matches, seen);
  } catch {
    // Try NDJSON line-by-line
    for (const line of raw.split(/\r?\n/)) {
      const trimmedLine = line.trim();
      if (!trimmedLine.startsWith("{") && !trimmedLine.startsWith("[")) {
        continue;
      }
      try {
        const parsedLine = JSON.parse(trimmedLine);
        parsedAnyJson = true;
        collectObjectMatches(parsedLine, canaryKeys, tenantId, matches, seen);
      } catch {
        // ignore non-JSON lines
      }
    }
  }

  // 2. Fallback regex scan for raw text excerpts
  if (!parsedAnyJson || matches.length === 0) {
    const anchors = [...new Set([...(raw.match(ANCHOR_ID_RE) || []), ...(raw.match(ISO_TS_RE) || [])])];
    for (const m of raw.matchAll(ACCT_REF_RE)) {
      const isExt = m[0].toLowerCase().startsWith("ext_");
      const candidateKinds = isExt ? ["external_ref"] : ["reference_id", "acct_ref"];
      for (const kind of candidateKinds) {
        for (const anchor of anchors) {
          const hit = verifyCandidate({
            canaryKeys,
            tenantId,
            anchor,
            kind,
            value: m[0],
            hexPart: m[1],
          });
          if (hit && !seen.has(`${hit.kind}:${hit.id}:${hit.anchor}`)) {
            seen.add(`${hit.kind}:${hit.id}:${hit.anchor}`);
            matches.push(hit);
          }
        }
      }
    }
    for (const m of raw.matchAll(TRACE_CODE_RE)) {
      for (const anchor of anchors) {
        const hit = verifyCandidate({
          canaryKeys,
          tenantId,
          anchor,
          kind: "trace_code",
          value: m[0],
          hexPart: `${m[1]}${m[2]}`,
        });
        if (hit && !seen.has(`${hit.kind}:${hit.id}:${hit.anchor}`)) {
          seen.add(`${hit.kind}:${hit.id}:${hit.anchor}`);
          matches.push(hit);
        }
      }
    }
  }

  const maxBits = matches.reduce((acc, m) => Math.max(acc, m.bits), 40);
  return {
    matchedCount: matches.length,
    matches,
    falsePositiveBound: `2^-${maxBits}`,
  };
}

function parseArgs(argv) {
  const opts = {
    secret: process.env.CANARY_SECRET || "",
    cursorSecret: process.env.OUBLIETTE_CURSOR_SECRET || "",
    tenantId: process.env.SISU_TENANT_ID || process.env.SISU_TENANT_KEY || "",
    file: "",
    stdin: false,
    json: false,
  };

  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === "--secret" && i + 1 < argv.length) {
      opts.secret = argv[++i];
    } else if (arg === "--tenant" && i + 1 < argv.length) {
      opts.tenantId = argv[++i];
    } else if (arg === "--file" && i + 1 < argv.length) {
      opts.file = argv[++i];
    } else if (arg === "--stdin") {
      opts.stdin = true;
    } else if (arg === "--json") {
      opts.json = true;
    } else if (arg === "--help" || arg === "-h") {
      console.log(
        "Usage: node scripts/verify-canary.mjs [--secret <secret>] [--tenant <id>] (--file <path> | --stdin) [--json]"
      );
      process.exit(0);
    }
  }
  return opts;
}

async function readStdin() {
  const chunks = [];
  for await (const chunk of process.stdin) {
    chunks.push(chunk);
  }
  return Buffer.concat(chunks).toString("utf8");
}

async function main() {
  const opts = parseArgs(process.argv.slice(2));
  let input = "";
  if (opts.file) {
    input = fs.readFileSync(path.resolve(opts.file), "utf8");
  } else if (opts.stdin || !process.stdin.isTTY) {
    input = await readStdin();
  } else {
    console.error("Provide --file <path> or --stdin.");
    process.exit(1);
  }

  const result = verifyCanaryText(input, {
    secret: opts.secret,
    cursorSecret: opts.cursorSecret,
    tenantId: opts.tenantId,
  });

  if (opts.json) {
    console.log(JSON.stringify(result, null, 2));
  } else {
    console.log(
      `Oubliette Canary Verification: ${result.matchedCount} match(es) found (false-positive bound: ${result.falsePositiveBound}, 2^-40 / 2^-48)`
    );
    for (const m of result.matches) {
      console.log(`  - ${m.kind}: ${m.id} (anchor=${m.anchor}, bound=${m.falsePositiveBound})`);
    }
  }
  process.exit(0);
}

const isEntrypoint =
  process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url);
if (isEntrypoint) {
  main().catch((err) => {
    console.error(err.message);
    process.exit(1);
  });
}
