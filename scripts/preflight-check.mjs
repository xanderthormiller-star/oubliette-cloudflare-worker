#!/usr/bin/env node
/**
 * Oubliette Universal Pre-Flight 302 / Zero Trust Detector
 *
 * Verifies that Cloudflare Access, WAF / Bot Fight Mode, or strict Service Auth
 * policies are not intercepting unauthenticated traffic before Oubliette's
 * Layer-0 / Layer-1 edge router can return its silent 200 OK tar-pit response.
 *
 * Zero external dependencies — uses built-in Node 18+/20+ APIs only.
 */

import { realpathSync } from 'node:fs';
import { pathToFileURL } from 'node:url';

const DEFAULT_TIMEOUT_MS = 15_000;
const REDIRECT_STATUSES = new Set([301, 302, 303, 307, 308]);

/**
 * Normalize Headers, header entry tuples, or plain header objects into a
 * lowercase-keyed plain object.
 * @param {Headers|Record<string, string>|Array<[string, string]>|null|undefined} headers
 * @returns {Record<string, string>}
 */
function normalizeHeaders(headers) {
  const out = {};
  if (!headers) return out;
  if (typeof headers.entries === 'function') {
    for (const [k, v] of headers.entries()) {
      out[String(k).toLowerCase()] = String(v);
    }
    return out;
  }
  if (Array.isArray(headers)) {
    for (const entry of headers) {
      if (Array.isArray(entry) && entry.length >= 2) {
        out[String(entry[0]).toLowerCase()] = String(entry[1]);
      }
    }
    return out;
  }
  if (typeof headers === 'object') {
    for (const [k, v] of Object.entries(headers)) {
      if (v !== undefined && v !== null) {
        out[String(k).toLowerCase()] = String(v);
      }
    }
  }
  return out;
}

/**
 * @param {string} hostname
 * @returns {boolean}
 */
function isCloudflareAccessHost(hostname) {
  const host = String(hostname || '').toLowerCase();
  return host === 'cloudflareaccess.com' || host.endsWith('.cloudflareaccess.com');
}

/**
 * @param {string|null|undefined} location
 * @param {string} [baseUrl]
 * @returns {URL|null}
 */
function parseLocationUrl(location, baseUrl = 'https://placeholder.invalid') {
  if (!location) return null;
  try {
    return new URL(location, baseUrl);
  } catch {
    return null;
  }
}

/**
 * @param {Record<string, string>} normalizedHeaders
 * @returns {string[]}
 */
function findLeakedOublietteHeaders(normalizedHeaders) {
  return Object.keys(normalizedHeaders).filter((k) => k.startsWith('x-oubliette-'));
}

/**
 * @param {number} status
 * @param {Record<string, string>} normalizedHeaders
 * @param {string} body
 * @returns {boolean}
 */
function isCloudflareWafChallenge(status, normalizedHeaders, body) {
  if (normalizedHeaders['cf-mitigated']) {
    return true;
  }
  if (status !== 403 && status !== 503) {
    return false;
  }
  const text = String(body || '').toLowerCase();
  if (!text) return false;
  const markers = [
    'cf-browser-verification',
    'cf_chl_opt',
    '__cf_chl_',
    'just a moment...',
    'attention required! | cloudflare',
    'enable javascript and cookies to continue',
    'managed challenge',
    'bot fight mode',
  ];
  return markers.some((marker) => text.includes(marker));
}

/**
 * Classify an HTTP edge response for Oubliette pre-flight checks.
 *
 * @param {number} status
 * @param {Headers|Record<string, string>|Array<[string, string]>|null|undefined} headers
 * @param {string} [body='']
 */
export function classifyEdgeResponse(status, headers, body = '') {
  const normalized = normalizeHeaders(headers);
  const cfMitigated = normalized['cf-mitigated'] || null;
  const location = normalized['location'] || null;
  const leakedHeaders = findLeakedOublietteHeaders(normalized);

  if (REDIRECT_STATUSES.has(status)) {
    const parsedLocation = parseLocationUrl(location);
    if (parsedLocation && isCloudflareAccessHost(parsedLocation.hostname)) {
      const accessTeamDomain = parsedLocation.hostname;
      return {
        kind: 'access_redirect',
        ok: false,
        status,
        accessTeamDomain,
        location,
        leakedHeaders,
        cfMitigated,
        summary: `HTTP ${status} redirected to Cloudflare Access (${accessTeamDomain}) before reaching Oubliette.`,
        remediation: [
          'Option 1 (Public Worker, Previews-only Access): In Cloudflare Dashboard -> Workers & Pages -> <worker> -> Settings -> Domains & Routes / Access, disable Access on production or set "Protect all Workers" to "Previews only".',
          'Option 2 (Architecture 1 — Origin-side Zero Trust): Keep Access on ORIGIN_URL and configure CF_ACCESS_CLIENT_ID and CF_ACCESS_CLIENT_SECRET on the Worker so Oubliette handles unauthenticated traffic at the edge (see README.md#zero-trust-architecture-1).',
        ],
      };
    }

    return {
      kind: 'redirect_other',
      ok: false,
      status,
      accessTeamDomain: null,
      location,
      leakedHeaders,
      cfMitigated,
      summary: `HTTP ${status} redirected to ${location || '(missing Location header)'} instead of returning Oubliette's 200 OK.`,
      remediation: [
        'Check upstream Page Rules, Redirect Rules, or Worker routes that may be redirecting unauthenticated requests before Oubliette executes.',
      ],
    };
  }

  if (isCloudflareWafChallenge(status, normalized, body)) {
    return {
      kind: 'waf_challenge',
      ok: false,
      status,
      accessTeamDomain: null,
      location,
      leakedHeaders,
      cfMitigated,
      summary: `HTTP ${status} blocked by Cloudflare WAF / Bot Fight Mode challenge${cfMitigated ? ` (cf-mitigated: ${cfMitigated})` : ''}.`,
      remediation: [
        'Exclude public Oubliette paths (e.g. /api/v1/*) from Bot Fight Mode, Super Bot Fight Mode, and WAF Managed Challenge rules so rogue agents receive Oubliette\'s 200 OK tar pit.',
      ],
    };
  }

  if (status === 401 || status === 403) {
    return {
      kind: 'access_strict_block',
      ok: false,
      status,
      accessTeamDomain: null,
      location,
      leakedHeaders,
      cfMitigated,
      summary: `HTTP ${status} blocked unauthenticated traffic (strict Cloudflare Access Service Token Auth — post-October 5, 2026 default / Strict mode — or an upstream policy is rejecting requests before Oubliette's 200 OK trap).`,
      remediation: [
        'Ensure unauthenticated requests to the Worker route are not blocked by Strict Service Token Auth or an upstream WAF/Access policy.',
        'If using Zero Trust Architecture 1, apply Access to ORIGIN_URL rather than the public Worker route (see README.md#zero-trust-architecture-1).',
      ],
    };
  }

  if (status === 200) {
    if (leakedHeaders.length > 0) {
      return {
        kind: 'header_leak',
        ok: false,
        status,
        accessTeamDomain: null,
        location,
        leakedHeaders,
        cfMitigated,
        summary: `HTTP 200 returned, but leaked internal header(s): ${leakedHeaders.join(', ')}.`,
        remediation: [
          'Strip all x-oubliette-* headers before returning responses from the edge Worker.',
        ],
      };
    }

    return {
      kind: 'ok',
      ok: true,
      status,
      accessTeamDomain: null,
      location,
      leakedHeaders: [],
      cfMitigated,
      summary: 'HTTP 200 OK with zero x-oubliette-* headers leaked.',
      remediation: [],
    };
  }

  return {
    kind: 'unexpected',
    ok: false,
    status,
    accessTeamDomain: null,
    location,
    leakedHeaders,
    cfMitigated,
    summary: `Unexpected HTTP ${status} from edge probe.`,
    remediation: [
      'Verify the Worker URL is deployed and routing /api/v1/export/records through Oubliette.',
    ],
  };
}

/**
 * Perform a fetch with manual redirect handling and an AbortController timeout.
 * @param {typeof globalThis.fetch} fetchImpl
 * @param {string} targetUrl
 * @param {RequestInit} init
 * @param {number} timeoutMs
 */
async function timedFetch(fetchImpl, targetUrl, init = {}, timeoutMs = DEFAULT_TIMEOUT_MS) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const response = await fetchImpl(targetUrl, {
      ...init,
      redirect: 'manual',
      signal: controller.signal,
    });
    let body = '';
    try {
      if (typeof response.text === 'function') {
        body = await response.text();
      }
    } catch {
      body = '';
    }
    return {
      status: response.status,
      headers: normalizeHeaders(response.headers),
      body,
    };
  } finally {
    clearTimeout(timer);
  }
}

/**
 * Normalize a base URL by stripping trailing slashes.
 * @param {string} rawUrl
 * @returns {string}
 */
function normalizeBaseUrl(rawUrl) {
  const parsed = new URL(rawUrl);
  return parsed.toString().replace(/\/+$/, '');
}

/**
 * Run all configured Oubliette pre-flight checks.
 *
 * @param {{ url: string, originUrl?: string, token?: string, timeoutMs?: number }} options
 * @param {typeof globalThis.fetch} [fetchImpl=globalThis.fetch]
 */
export async function runPreflight(options, fetchImpl = globalThis.fetch) {
  const rawUrl = options?.url || options?.workerUrl;
  const resolvedFetch = options?.fetch || fetchImpl;
  if (!options || !rawUrl) {
    throw new Error('Missing required Worker URL (--url or WORKER_URL).');
  }
  if (typeof resolvedFetch !== 'function') {
    throw new Error('A valid fetch implementation is required.');
  }

  const workerUrl = normalizeBaseUrl(rawUrl);
  const originUrl = options.originUrl ? normalizeBaseUrl(options.originUrl) : null;
  const token = options.token || null;
  const timeoutMs = typeof options.timeoutMs === 'number' && options.timeoutMs > 0
    ? options.timeoutMs
    : DEFAULT_TIMEOUT_MS;

  const checks = [];

  // Check 1 — Inbound Worker Edge Gate
  const edgeProbeUrl = `${workerUrl}/api/v1/export/records`;
  try {
    const res = await timedFetch(resolvedFetch, edgeProbeUrl, { method: 'GET' }, timeoutMs);
    const classification = classifyEdgeResponse(res.status, res.headers, res.body);
    checks.push({
      id: 'inbound-edge-gate',
      name: 'Inbound Worker Edge Gate',
      url: edgeProbeUrl,
      status: classification.ok ? 'PASS' : 'FAIL',
      httpStatus: res.status,
      classification,
      leakedHeaders: classification.leakedHeaders,
      message: classification.summary,
      remediation: classification.remediation,
    });
  } catch (err) {
    checks.push({
      id: 'inbound-edge-gate',
      name: 'Inbound Worker Edge Gate',
      url: edgeProbeUrl,
      status: 'FAIL',
      httpStatus: null,
      classification: null,
      leakedHeaders: [],
      message: `Request failed: ${err?.name === 'AbortError' ? `timed out after ${timeoutMs}ms` : (err?.message || String(err))}`,
      remediation: [
        'Verify the Worker URL is reachable and DNS/TLS are configured.',
      ],
    });
  }

  // Check 2 — Optional Origin Lock Verification
  if (originUrl) {
    try {
      const res = await timedFetch(resolvedFetch, originUrl, { method: 'GET' }, timeoutMs);
      const location = res.headers['location'] || null;
      const parsedLocation = parseLocationUrl(location);
      const redirectsToAccess =
        REDIRECT_STATUSES.has(res.status) &&
        parsedLocation !== null &&
        isCloudflareAccessHost(parsedLocation.hostname);

      if (redirectsToAccess || res.status === 401 || res.status === 403) {
        checks.push({
          id: 'origin-lock',
          name: 'Origin Lock Verification',
          url: originUrl,
          status: 'PASS',
          httpStatus: res.status,
          leakedHeaders: [],
          message: redirectsToAccess
            ? `Origin is gated by Cloudflare Access (${parsedLocation.hostname}, HTTP ${res.status}).`
            : `Origin rejected unauthenticated probe with HTTP ${res.status}.`,
          remediation: [],
        });
      } else if (res.status >= 200 && res.status < 300) {
        checks.push({
          id: 'origin-lock',
          name: 'Origin Lock Verification',
          url: originUrl,
          status: 'WARN',
          httpStatus: res.status,
          leakedHeaders: [],
          message: `Origin returned HTTP ${res.status} to an unauthenticated probe — it is not gated by Cloudflare Access yet.`,
          remediation: [
            'Protect ORIGIN_INTERNAL_URL with Cloudflare Access (Service Auth policy) so clients cannot bypass the Worker.',
          ],
        });
      } else {
        checks.push({
          id: 'origin-lock',
          name: 'Origin Lock Verification',
          url: originUrl,
          status: 'WARN',
          httpStatus: res.status,
          leakedHeaders: [],
          message: `Origin returned unexpected HTTP ${res.status} to unauthenticated probe.`,
          remediation: [
            'Verify ORIGIN_INTERNAL_URL points to your origin and is protected by Cloudflare Access.',
          ],
        });
      }
    } catch (err) {
      checks.push({
        id: 'origin-lock',
        name: 'Origin Lock Verification',
        url: originUrl,
        status: 'FAIL',
        httpStatus: null,
        leakedHeaders: [],
        message: `Origin probe failed: ${err?.name === 'AbortError' ? `timed out after ${timeoutMs}ms` : (err?.message || String(err))}`,
        remediation: [
          'Verify --origin-url is reachable from the machine running preflight-check.',
        ],
      });
    }
  }

  // Check 3 — Optional Authorized Layer 0 Verification
  if (token) {
    const authProbeUrl = `${workerUrl}/api/v1/records`;
    try {
      const res = await timedFetch(
        resolvedFetch,
        authProbeUrl,
        {
          method: 'GET',
          headers: { Authorization: `Bearer ${token}` },
        },
        timeoutMs,
      );
      const location = res.headers['location'] || null;
      const parsedLocation = parseLocationUrl(location);
      const redirectsToAccess =
        REDIRECT_STATUSES.has(res.status) &&
        parsedLocation !== null &&
        isCloudflareAccessHost(parsedLocation.hostname);
      const leakedHeaders = findLeakedOublietteHeaders(res.headers);

      if (redirectsToAccess) {
        checks.push({
          id: 'authorized-layer0',
          name: 'Authorized Layer 0 Verification',
          url: authProbeUrl,
          status: 'FAIL',
          httpStatus: res.status,
          leakedHeaders,
          message: `Authorized request redirected to Cloudflare Access (${parsedLocation.hostname}, HTTP ${res.status}).`,
          remediation: [
            'Check CF_ACCESS_CLIENT_ID and CF_ACCESS_CLIENT_SECRET (Service Token) on the Worker and verify the origin Cloudflare Access Service Auth policy.',
          ],
        });
      } else if (res.status >= 200 && res.status < 300) {
        if (leakedHeaders.length > 0) {
          checks.push({
            id: 'authorized-layer0',
            name: 'Authorized Layer 0 Verification',
            url: authProbeUrl,
            status: 'FAIL',
            httpStatus: res.status,
            leakedHeaders,
            message: `Authorized request returned HTTP ${res.status}, but leaked internal header(s): ${leakedHeaders.join(', ')}.`,
            remediation: [
              'Ensure the Worker strips all x-oubliette-* headers on authorized responses.',
            ],
          });
        } else {
          checks.push({
            id: 'authorized-layer0',
            name: 'Authorized Layer 0 Verification',
            url: authProbeUrl,
            status: 'PASS',
            httpStatus: res.status,
            leakedHeaders: [],
            message: `Authorized request returned HTTP ${res.status} with zero x-oubliette-* headers leaked.`,
            remediation: [],
          });
        }
      } else {
        checks.push({
          id: 'authorized-layer0',
          name: 'Authorized Layer 0 Verification',
          url: authProbeUrl,
          status: 'FAIL',
          httpStatus: res.status,
          leakedHeaders,
          message: `Authorized request failed with HTTP ${res.status}.`,
          remediation: [
            'Verify the Bearer token is valid and check CF_ACCESS_CLIENT_ID / CF_ACCESS_CLIENT_SECRET if forwarding to an Access-protected origin.',
          ],
        });
      }
    } catch (err) {
      checks.push({
        id: 'authorized-layer0',
        name: 'Authorized Layer 0 Verification',
        url: authProbeUrl,
        status: 'FAIL',
        httpStatus: null,
        leakedHeaders: [],
        message: `Authorized probe failed: ${err?.name === 'AbortError' ? `timed out after ${timeoutMs}ms` : (err?.message || String(err))}`,
        remediation: [
          'Verify the Worker URL and upstream origin are reachable.',
        ],
      });
    }
  }

  const ok = checks.every((c) => c.status !== 'FAIL');
  const hasWarnings = checks.some((c) => c.status === 'WARN');

  return {
    ok,
    hasWarnings,
    target: workerUrl,
    checks,
  };
}

/**
 * Parse CLI arguments.
 * @param {string[]} argv
 */
function parseArgs(argv) {
  const opts = {
    url: process.env.WORKER_URL || '',
    originUrl: '',
    token: '',
    json: false,
    help: false,
  };

  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === '--help' || arg === '-h') {
      opts.help = true;
    } else if (arg === '--json') {
      opts.json = true;
    } else if (arg === '--url' && i + 1 < argv.length) {
      opts.url = argv[++i];
    } else if (arg.startsWith('--url=')) {
      opts.url = arg.slice('--url='.length);
    } else if (arg === '--origin-url' && i + 1 < argv.length) {
      opts.originUrl = argv[++i];
    } else if (arg.startsWith('--origin-url=')) {
      opts.originUrl = arg.slice('--origin-url='.length);
    } else if (arg === '--token' && i + 1 < argv.length) {
      opts.token = argv[++i];
    } else if (arg.startsWith('--token=')) {
      opts.token = arg.slice('--token='.length);
    } else {
      throw new Error(`Unknown or incomplete argument: ${arg}`);
    }
  }

  return opts;
}

function printUsage() {
  console.log(`Usage: node scripts/preflight-check.mjs --url <WORKER_URL> [options]

Options:
  --url <WORKER_URL>              Worker base URL (or set WORKER_URL env var)
  --origin-url <ORIGIN_URL>       Optional origin internal URL to verify Access lock
  --token <BEARER_TOKEN>          Optional Bearer token to verify authorized Layer 0 pass-through
  --json                          Output machine-readable JSON
  -h, --help                      Show this help message`);
}

function printHumanReport(report) {
  console.log(`Oubliette Pre-Flight Check: ${report.target}`);
  console.log('');
  for (const check of report.checks) {
    const statusLabel = `[${check.status}]`;
    const httpLabel = check.httpStatus !== null ? ` (HTTP ${check.httpStatus})` : '';
    console.log(`${statusLabel} ${check.name}${httpLabel}`);
    console.log(`       URL: ${check.url}`);
    console.log(`       ${check.message}`);
    if (check.remediation && check.remediation.length > 0) {
      for (const line of check.remediation) {
        console.log(`       -> ${line}`);
      }
    }
    console.log('');
  }
  console.log(report.ok ? 'Result: PASS' : 'Result: FAIL');
}

async function main() {
  let opts;
  try {
    opts = parseArgs(process.argv.slice(2));
  } catch (err) {
    console.error(`Error: ${err.message}`);
    printUsage();
    process.exit(1);
  }

  if (opts.help) {
    printUsage();
    process.exit(0);
  }

  if (!opts.url) {
    console.error('Error: --url <WORKER_URL> or WORKER_URL environment variable is required.');
    printUsage();
    process.exit(1);
  }

  try {
    const report = await runPreflight({
      url: opts.url,
      originUrl: opts.originUrl || undefined,
      token: opts.token || undefined,
    });

    if (opts.json) {
      console.log(JSON.stringify(report, null, 2));
    } else {
      printHumanReport(report);
    }

    process.exit(report.ok ? 0 : 1);
  } catch (err) {
    if (opts.json) {
      console.log(JSON.stringify({ ok: false, error: err?.message || String(err) }, null, 2));
    } else {
      console.error(`Error: ${err?.message || String(err)}`);
    }
    process.exit(1);
  }
}

function isExecutedAsCli() {
  if (!process.argv[1]) return false;
  try {
    return pathToFileURL(realpathSync(process.argv[1])).href === import.meta.url;
  } catch {
    return false;
  }
}

if (isExecutedAsCli()) {
  main();
}
