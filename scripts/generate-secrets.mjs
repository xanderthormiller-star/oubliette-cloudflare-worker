#!/usr/bin/env node
/**
 * Generate CSPRNG 256-bit secrets for Oubliette Cloudflare Worker v1.5.0.
 * Uses Node.js crypto.randomBytes(32).toString("hex") — zero predictable defaults.
 */

import crypto from "node:crypto";
import { realpathSync } from "node:fs";
import { pathToFileURL } from "node:url";

export function generateSecrets() {
  return {
    AUTHORIZED_TOKENS: crypto.randomBytes(32).toString("hex"),
    OUBLIETTE_CURSOR_SECRET: crypto.randomBytes(32).toString("hex"),
    SISU_INGEST_SECRET: crypto.randomBytes(32).toString("hex"),
  };
}

function main() {
  const secrets = generateSecrets();
  console.log("# Oubliette Cloudflare Worker v1.5.0 — Generated CSPRNG Secrets");
  console.log("# Store in Cloudflare Workers via `npx wrangler secret put <NAME>` or in `.dev.vars` for local dev.");
  console.log("");
  console.log(`AUTHORIZED_TOKENS=${secrets.AUTHORIZED_TOKENS}`);
  console.log(`OUBLIETTE_CURSOR_SECRET=${secrets.OUBLIETTE_CURSOR_SECRET}`);
  console.log(`SISU_INGEST_SECRET=${secrets.SISU_INGEST_SECRET}`);
}

const isMain =
  process.argv[1] &&
  pathToFileURL(realpathSync(process.argv[1])).href === import.meta.url;

if (isMain) {
  main();
}
