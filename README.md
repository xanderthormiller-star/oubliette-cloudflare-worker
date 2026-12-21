# Oubliette Edge Shunt — Cloudflare Worker (MIT)

[![Deploy to Cloudflare Workers](https://deploy.workers.cloudflare.com/button)](https://deploy.workers.cloudflare.com/?url=https://github.com/xanderthormiller-star/oubliette-cloudflare-worker)

Edge Layer-0 / Layer-1 defensive traffic router for Cloudflare Workers by **SiSu**.

## What's New in v1.7.0

- **Dynamic Neutral Branding (`DECOY_BRAND_NAME`)**: Removed all hardcoded `"Northstar"` / `"Oubliette"` branding from `/dashboard`, `/telemetry`, `/lure`, and decoy JSON responses. When `DECOY_BRAND_NAME` is unset, the Worker derives a neutral workspace label from the incoming `Host` header (stripping `api.`, `cf-edge.`, `www.`, `edge.` and falling back to `"API Workspace"` on IP/localhost).
- **Differentiated Route-Specific Schemas**:
  - `/api/v1/records`: Realistic paginated list envelope (`object: "list"`, `data[]`, `has_more`, `next_cursor`, `limit`, `request_timestamp`) with short prefixed base62 IDs, non-round decimal amounts/metrics, status enums (`settled`, `active`, `pending_review`, `archived`), realistic org/account strings, and monotonically descending business-hour timestamps.
  - `/api/v1/export/records`: Distinct `export_job` manifest (`id: "exp_..."`, `format: "jsonl"`, `row_count`, `byte_size`, `checksum_sha256`, `download_url`) with follow-up `?part=` / `?cursor=` `export_chunk` pages.
  - `/dashboard`: Minimal SSO/Workspace sign-in HTML with email + password form, deterministic `csrf_token`, `"Continue with SSO"` button, `X-Frame-Options: DENY`, `Content-Security-Policy`, and `Referrer-Policy`.
  - `/telemetry` (`TELEMETRY_DECOY_STYLE`): Defaults to compact `"status-summary"` (`service`, `status: "operational"`, `region`, `api_version`, `uptime_pct`, `build`, `checked_at`), with `"auth-shell"` and legacy `"metrics-stub"` opt-in modes.
- **Production-Grade HTTP Headers, Compact Cursors & Repeat Stability**: Emits `X-Request-Id`, `ETag`, `Last-Modified`, `Vary: Accept-Encoding, Authorization`, `RateLimit-Limit`, `RateLimit-Remaining` (smoothly decrementing per session/page), `RateLimit-Reset`, `X-Content-Type-Options: nosniff`, `Cache-Control: private, max-age=15` (with `no-store` on auth/dashboard/export-download), and `X-Api-Version` (`"2026-04-01"` or `DECOY_API_VERSION`). Uses compact signed `base64url` cursors (`{"p","t","s"}`) and deterministic `(tenant_id, route_key, cursor_page, daily_bucket)` seeding for repeat `ETag` stability, plus optional `DECOY_LATENCY_JITTER_MS`.

## What's New in v1.6.0

- **Dual-Horizon RGP Training-Time $\Delta w_t$ Drift (`DECOY_SCHEMA_PROFILE`)**: Select fluent, schema-valid, low-perplexity synthetic record templates (`"generic-api"` default, `"catalog"`, `"ledger"`, or `"metrics-series"`) with realistic timestamps and coherent numeric fields—with zero paradox/garbage strings—so unauthorized scrapers ingesting decoy feeds into LoRA/RAG pipelines experience controlled training-time $\Delta w_t$ drift. In `DECOY_EXECUTION="remote"` mode, the Worker forwards `X-SiSu-Schema-Profile: <profile>` strictly on outbound `SANDBOX_URL` subrequests.
- **Silent Provenance Canaries (`CANARY_ENABLED` & `npm run verify-canary`)**: Embeds one subtle, format-valid synthetic provenance identifier per response (`acct_ref: "ref_<10-hex>"` or `trace_code: "TC-<4>-<6>"`, indistinguishable from real IDs and never labeled `canary` or `watermark`) using `CANARY_SECRET` or a domain-separated HMAC-SHA256 key derived from `OUBLIETTE_CURSOR_SECRET` (`"oubliette-canary-v1:"`). Verify captured JSON or corpus excerpts offline with the zero-dependency CLI `npm run verify-canary -- --secret <secret> --tenant <id> --file <path>` (deterministic false-positive bound `2^-40` / `2^-48`).
- **RAG-Consistent `?cursor=` Chains**: Preserves deterministic per-cursor session, region, schema, and monotonic page coherence across multi-hop crawls and `/dashboard` / `/telemetry` decoys.
- **Colab LoRA Benchmark**: Reproduce the Dual-Horizon RGP training-time $\Delta w_t$ drift evaluation in the [Oubliette Colab LoRA Benchmark](https://colab.research.google.com/github/xanderthormiller-star/oubliette-cloudflare-worker).

## What's New in v1.5.0

- **Zero Predictable Auth Defaults**: Removed `tok_auto_*` bootstrap token generation. Deploying without `AUTHORIZED_TOKENS` no longer creates predictable credentials. If `OUBLIETTE_MODE="api-closed"` is set while `AUTHORIZED_TOKENS` is empty or unset, the Worker fails safe into `"shadow-log-only"` with a single per-isolate deduplicated warning (`oubliette_unconfigured_auth_tokens`).
- **Three Operating Modes (`OUBLIETTE_MODE`)**:
  - `"shadow-log-only"` *(default)*: Observes traffic and emits signed telemetry without blocking or shunting requests to Layer 0.
  - `"api-closed"`: Enforces Bearer token or Cloudflare Access JWT authentication across API routes, returning RFC 6750 `401 Unauthorized` on expired tokens and silently shunting unauthenticated/lure traffic (`200 OK`).
  - `"web-selective"`: Protects `PROTECTED_PATH_PREFIXES` (default `"/api/"`) and `LURE_PATHS`, while passing through normal HTML browser navigation (`SHUNT_HTML_NAVIGATION="false"`) and `VERIFIED_CRAWLER_CIDRS` to Layer 0.
- **Cloudflare Access JWT Verification**: Verifies `Cf-Access-Jwt-Assertion` using RS256 JWKS when `CF_ACCESS_TEAM_DOMAIN` and `CF_ACCESS_AUD` are configured.
- **Edge-Local O(1) Polymorphic Decoys & Bounded Rate Limiter**: `DECOY_EXECUTION="edge-local"` *(default)* serves domain-rotated polymorphic JSON, HMAC-signed `?cursor=<base64url-hmac>` tokens, and route-shaped `/dashboard` & `/telemetry` decoys directly at the edge without an upstream round-trip. Includes a bounded `EDGE_MAX_SHUNT_RPS` token-bucket rate limiter and a benign paginated fallback on remote timeout/error.
- **PII Scrubber & Signed Telemetry (`sanitizeTelemetryEvent`)**: Strips `Cookie`, `Set-Cookie`, `Authorization`, `Proxy-Authorization`, `CF-Access-Client-*`, request bodies, and raw query values (retaining sorted keys only), hashes client IP prefixes with a daily-rotated salt, and signs async `ctx.waitUntil` telemetry (`POST <SANDBOX_URL>/api/v1/ingest/events`) with `X-SiSu-Tenant-Id`, `X-SiSu-Timestamp`, `X-SiSu-Nonce`, and `X-SiSu-Signature` (HMAC-SHA256).
- **CSPRNG Secret Generator**: Added `npm run generate-secrets` (`scripts/generate-secrets.mjs`) to generate 256-bit `AUTHORIZED_TOKENS`, `OUBLIETTE_CURSOR_SECRET`, and `SISU_INGEST_SECRET`.

## Quickstart

```bash
# 1. Generate CSPRNG 256-bit secrets
npm run generate-secrets

# 2. Store secrets in Cloudflare Workers
npx wrangler secret put AUTHORIZED_TOKENS
npx wrangler secret put OUBLIETTE_CURSOR_SECRET
npx wrangler secret put SISU_TENANT_ID
npx wrangler secret put SISU_INGEST_SECRET

# 3. Deploy (starts safely in OUBLIETTE_MODE = "shadow-log-only")
npx wrangler deploy
```

Once your secrets and `ORIGIN_URL` (or zone route) are verified, switch `OUBLIETTE_MODE` in `wrangler.toml` to `"api-closed"` (for APIs) or `"web-selective"` (for hybrid web + API sites) and redeploy.

## Oubliette vs. Cloudflare AI Labyrinth

Cloudflare AI Labyrinth serves static AI-generated HTML pages to unverified web crawlers on content sites. **Oubliette** is designed for **authenticated APIs and hybrid web+API endpoints**:

- Verifies API credentials (`Authorization: Bearer` in constant time and `Cf-Access-Jwt-Assertion` RS256 JWKS) and returns RFC 6750 `401 Unauthorized` on expired tokens so legitimate SDKs refresh cleanly.
- Serves O(1) edge-local polymorphic JSON responses and HMAC-signed `?cursor=<base64url-hmac>` pagination continuity (`DECOY_EXECUTION="edge-local"`), or proxies to the hosted Kill Zone (`DECOY_EXECUTION="remote"`).
- Supports **Architecture 1 Zero Trust** origin locking (`CF_ACCESS_CLIENT_ID` / `CF_ACCESS_CLIENT_SECRET`) and emits PII-scrubbed, HMAC-signed tenant telemetry to your Oubliette dashboard.

## Zero Trust (Architecture 1) {#zero-trust-architecture-1}

Putting an inbound Cloudflare Access login policy in front of the public Worker URL intercepts requests at the Cloudflare edge and returns `HTTP/2 302` (redirecting to your Access login domain) **before `worker.js` ever runs**. That blocks legitimate API clients, breaks `401` token refresh flows, and prevents Oubliette from inspecting or shunting unauthenticated agent traffic.

**Architecture 1** keeps the public Worker free of Access login gates and moves Cloudflare Access to your Layer-0 origin, with the Worker authenticating to the origin via a Service Token:

1. **Protect the Layer-0 origin, not the public Worker**: Place your Cloudflare Access application on the Layer-0 origin (`origin-internal.example.com`, a Cloudflare Tunnel, or a Workers VPC binding) while leaving the public Worker free of Access.
2. **Create a Service Token and Service Auth policy**: In the Cloudflare dashboard, go to **Zero Trust → Access controls → Service credentials → Service Tokens → Create Service Token**, then attach a **Service Auth** policy to your origin Access application.
3. **Store credentials in the Worker**:
   ```bash
   npx wrangler secret put CF_ACCESS_CLIENT_ID
   npx wrangler secret put CF_ACCESS_CLIENT_SECRET
   ```
4. **Verify Worker vs. origin posture**:
   ```bash
   npm run preflight -- --url https://<WORKER_URL> --origin-url https://origin-internal.example.com
   ```

> **October 5, 2026 note:** Zero Trust organizations created on or after **October 5, 2026**—or existing organizations enabling **Strict service token authentication** under **Zero Trust → Access controls → Access settings → Manage service tokens**—return `401` or `403` rather than `302` for unauthorized origin requests, and only **Service Auth** policies can authorize those Service Token requests.

## Live GUI Dashboard & Quota

Open `https://sandbox.getoubliette.com/dashboard?tenant=<YOUR_SISU_TENANT_ID>` in your browser to view real-time telemetry, hop-by-hop timelines, and your remaining quota.

> **Quota Note:** Oubliette's free Developer tier provides **50,000 hits/month** of hosted Kill Zone telemetry and shunting (distinct from Cloudflare Workers' own Free Plan limit of 100,000 requests/day).

## Environment Variables

| Variable | Type | Default | Description |
| :--- | :--- | :--- | :--- |
| `OUBLIETTE_MODE` | Var | `"shadow-log-only"` | Operating mode: `"shadow-log-only"`, `"api-closed"`, or `"web-selective"` |
| `DECOY_EXECUTION` | Var | `"edge-local"` | `"edge-local"` (O(1) edge decoys) or `"remote"` (proxy to `SANDBOX_URL`) |
| `DECOY_SCHEMA_PROFILE` | Var | `"generic-api"` | Fluent decoy schema template: `"generic-api"`, `"catalog"`, `"ledger"`, or `"metrics-series"` |
| `DECOY_BRAND_NAME` | Var | `""` | Optional workspace brand label for decoy HTML/JSON (derived from `Host` if unset) |
| `TELEMETRY_DECOY_STYLE` | Var | `"status-summary"` | `/telemetry` decoy mode: `"status-summary"`, `"auth-shell"`, or `"metrics-stub"` |
| `DECOY_API_VERSION` | Var | `"2026-04-01"` | `X-Api-Version` header value on decoy responses |
| `DECOY_LATENCY_JITTER_MS` | Var | `"0"` | Optional decoy latency jitter in ms (e.g. `"25-110"`) |
| `CANARY_ENABLED` | Var | `"true"` | Embed subtle format-valid provenance IDs (`acct_ref` / `trace_code`) in decoy responses |
| `CANARY_SECRET` | Secret | `""` | Optional HMAC-SHA256 secret for provenance canaries (falls back to `OUBLIETTE_CURSOR_SECRET`) |
| `AUTHORIZED_TOKENS` | Secret | `""` | Comma-separated Layer-0 Bearer tokens for constant-time validation |
| `SISU_TENANT_ID` | Secret | `""` | Tenant ID sent as `X-SiSu-Tenant-Id` and `X-SiSu-Tenant-Key` |
| `SISU_INGEST_SECRET` | Secret | `""` | HMAC-SHA256 secret for signing async telemetry to `/api/v1/ingest/events` |
| `OUBLIETTE_CURSOR_SECRET` | Secret | _(ephemeral)_ | HMAC-SHA256 secret for opaque `?cursor=` continuation tokens |
| `SANDBOX_URL` | Var | `"https://sandbox.getoubliette.com"` | Centralised SiSu Layer-1 Sandbox URL |
| `ORIGIN_URL` | Var | `""` | Optional explicit origin URL override for Layer-0 requests |
| `PASS_THROUGH_PATHS` | Var | `"/health,/ready,/.well-known,/auth/refresh,/login"` | Segment prefixes routed straight to Layer 0 |
| `LURE_PATHS` | Var | `"/api/v1/export/records,/api/v1/internal/keys,/api/v1/admin/ledger"` | Decoy prefixes always shunted on invalid/missing auth |
| `PROTECTED_PATH_PREFIXES` | Var | `"/api/"` | Protected prefixes enforced in `"web-selective"` mode |
| `SHUNT_HTML_NAVIGATION` | Var | `"false"` | Set `"true"` to also enforce auth on HTML browser navigation in `"web-selective"` |
| `VERIFIED_CRAWLER_CIDRS` | Var | `""` | Comma-separated IPv4/IPv6 CIDRs exempted in `"web-selective"` mode |
| `AUTH_401_ON_EXPIRED` | Var | `"true"` | Return RFC 6750 `401` on invalid/expired tokens for non-lure routes |
| `EDGE_MAX_SHUNT_RPS` | Var | `"100"` | Bounded token-bucket rate limit per bucket for edge-local shunts |
| `CF_ACCESS_TEAM_DOMAIN` | Var | `""` | Cloudflare Access team domain for `Cf-Access-Jwt-Assertion` RS256 JWKS verification |
| `CF_ACCESS_AUD` | Var | `""` | Cloudflare Access Application Audience (AUD) tag |
| `CF_ACCESS_CLIENT_ID` | Secret | `""` | Optional Architecture 1 Service Token Client ID for `ORIGIN_URL` |
| `CF_ACCESS_CLIENT_SECRET` | Secret | `""` | Optional Architecture 1 Service Token Client Secret for `ORIGIN_URL` |

## Running Tests

```bash
node --check worker.js && node --check scripts/preflight-check.mjs && node --check scripts/generate-secrets.mjs && node --check scripts/verify-canary.mjs && node --test
```

## Support & Feedback

For any comments, suggestions or help, please email xanderthor@sisuworldwide.com
