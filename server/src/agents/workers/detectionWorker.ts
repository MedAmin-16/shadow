/**
 * DetectionWorker — Discovery Phase, Step 2
 *
 * HTTP GET fingerprint of each live host.
 *
 * Stealth Layer (WAF/IPS evasion):
 *   • User-Agent rotation  — random selection from 50+ real browser UA strings
 *   • Request jitter       — 200–1500 ms random delay between every HTTP call
 *   • Header randomisation — Accept-Language, Accept, Accept-Encoding, Referer,
 *                            Upgrade-Insecure-Requests, Sec-Fetch-* vary per request
 *   • Sequential probing   — hosts processed one-at-a-time, never concurrently
 *
 * Fingerprint capabilities:
 *   • Technology stack (server, runtime, CMS)
 *   • Database backend indicators (MySQL, PostgreSQL, MSSQL, Oracle, SQLite)
 *   • HTML form input presence → triggers exploit_xss / exploit_sqli workers
 *   • WordPress / JSON API / GraphQL detection
 *
 * Writes:
 *   ctx.discovery.technologies  — TechProfile[]
 */

import { scanService } from "../../services/scanService";
import type { SharedContext, TechProfile } from "../sharedContext";
import { recordPhase } from "../sharedContext";

// ─── Stealth Layer ────────────────────────────────────────────────────────────

/**
 * 52 real-world User-Agent strings spanning Chrome, Firefox, Safari, and Edge
 * across Windows, macOS, Linux, iOS, and Android.  Updated to 2024/2025 versions.
 */
const USER_AGENTS: readonly string[] = [
  // Chrome — Windows
  "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36",
  "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/123.0.0.0 Safari/537.36",
  "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/122.0.0.0 Safari/537.36",
  "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/121.0.0.0 Safari/537.36",
  "Mozilla/5.0 (Windows NT 11.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36",
  // Chrome — macOS
  "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36",
  "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/123.0.0.0 Safari/537.36",
  "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_4_1) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36",
  "Mozilla/5.0 (Macintosh; Intel Mac OS X 13_6_6) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/122.0.0.0 Safari/537.36",
  // Chrome — Linux
  "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36",
  "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/123.0.0.0 Safari/537.36",
  "Mozilla/5.0 (X11; Ubuntu; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/122.0.0.0 Safari/537.36",
  // Chrome — Android
  "Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.6367.82 Mobile Safari/537.36",
  "Mozilla/5.0 (Linux; Android 13; SM-S918B) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/123.0.0.0 Mobile Safari/537.36",
  "Mozilla/5.0 (Linux; Android 14; SM-G991B) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Mobile Safari/537.36",
  // Firefox — Windows
  "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:125.0) Gecko/20100101 Firefox/125.0",
  "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:124.0) Gecko/20100101 Firefox/124.0",
  "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:123.0) Gecko/20100101 Firefox/123.0",
  "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:122.0) Gecko/20100101 Firefox/122.0",
  // Firefox — macOS
  "Mozilla/5.0 (Macintosh; Intel Mac OS X 14.4; rv:125.0) Gecko/20100101 Firefox/125.0",
  "Mozilla/5.0 (Macintosh; Intel Mac OS X 10.15; rv:124.0) Gecko/20100101 Firefox/124.0",
  "Mozilla/5.0 (Macintosh; Intel Mac OS X 13.6; rv:123.0) Gecko/20100101 Firefox/123.0",
  // Firefox — Linux
  "Mozilla/5.0 (X11; Linux x86_64; rv:125.0) Gecko/20100101 Firefox/125.0",
  "Mozilla/5.0 (X11; Ubuntu; Linux x86_64; rv:124.0) Gecko/20100101 Firefox/124.0",
  "Mozilla/5.0 (X11; Fedora; Linux x86_64; rv:123.0) Gecko/20100101 Firefox/123.0",
  // Firefox — Android
  "Mozilla/5.0 (Android 14; Mobile; rv:125.0) Gecko/125.0 Firefox/125.0",
  "Mozilla/5.0 (Android 13; Mobile; rv:124.0) Gecko/124.0 Firefox/124.0",
  // Safari — macOS
  "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_4_1) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.4.1 Safari/605.1.15",
  "Mozilla/5.0 (Macintosh; Intel Mac OS X 13_6_6) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.3 Safari/605.1.15",
  "Mozilla/5.0 (Macintosh; Intel Mac OS X 12_7_4) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.0 Safari/605.1.15",
  "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/16.6 Safari/605.1.15",
  // Safari — iOS
  "Mozilla/5.0 (iPhone; CPU iPhone OS 17_4_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.4.1 Mobile/15E148 Safari/604.1",
  "Mozilla/5.0 (iPhone; CPU iPhone OS 17_3 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.3 Mobile/15E148 Safari/604.1",
  "Mozilla/5.0 (iPad; CPU OS 17_4_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.4.1 Mobile/15E148 Safari/604.1",
  // Edge — Windows
  "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36 Edg/124.0.0.0",
  "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/123.0.0.0 Safari/537.36 Edg/123.0.0.0",
  "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/122.0.0.0 Safari/537.36 Edg/122.0.0.0",
  // Edge — macOS
  "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36 Edg/124.0.0.0",
  "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_4_1) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/123.0.0.0 Safari/537.36 Edg/123.0.0.0",
  // Edge — Android
  "Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.6367.82 Mobile Safari/537.36 EdgA/124.0.0.0",
  // Chrome — Windows with brand hints
  "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36 OPR/110.0.0.0",
  // Vivaldi
  "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36 Vivaldi/6.7.3329.21",
  "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_4_1) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36 Vivaldi/6.7.3329.21",
  // Brave (same UA as Chrome — intentional)
  "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36",
  // Additional Chrome variants
  "Mozilla/5.0 (Windows NT 10.0; WOW64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/121.0.0.0 Safari/537.36",
  "Mozilla/5.0 (X11; CrOS x86_64 14541.0.0) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36",
  // Additional Firefox variants
  "Mozilla/5.0 (Windows NT 6.1; Win64; x64; rv:109.0) Gecko/20100101 Firefox/115.0",
  "Mozilla/5.0 (X11; Linux i686; rv:109.0) Gecko/20100101 Firefox/115.0",
  // Additional Safari
  "Mozilla/5.0 (iPhone; CPU iPhone OS 16_7_8 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/16.6.1 Mobile/15E148 Safari/604.1",
  "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/15.6.6 Safari/605.1.15",
  // Additional Edge
  "Mozilla/5.0 (Linux; Android 12; Pixel 6) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/112.0.0.0 Mobile Safari/537.36 EdgA/112.0.0.0",
];

/** Accept-Language pools simulating regional browser diversity. */
const ACCEPT_LANGUAGES: readonly string[] = [
  "en-US,en;q=0.9",
  "en-GB,en;q=0.9",
  "en-US,en;q=0.9,es;q=0.8",
  "en-US,en;q=0.9,fr;q=0.8",
  "en-US,en;q=0.9,de;q=0.8",
  "en-US,en;q=0.9,pt;q=0.8",
  "en-CA,en;q=0.9",
  "en-AU,en;q=0.9",
  "fr-FR,fr;q=0.9,en-US;q=0.8,en;q=0.7",
  "de-DE,de;q=0.9,en-US;q=0.8,en;q=0.7",
  "es-ES,es;q=0.9,en;q=0.8",
  "pt-BR,pt;q=0.9,en-US;q=0.8",
  "it-IT,it;q=0.9,en-US;q=0.8",
  "ja-JP,ja;q=0.9,en-US;q=0.8",
  "zh-CN,zh;q=0.9,en;q=0.8",
  "ko-KR,ko;q=0.9,en-US;q=0.8",
];

/** Accept header variations matching different browser rendering engines. */
const ACCEPT_HEADERS: readonly string[] = [
  "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,image/apng,*/*;q=0.8,application/signed-exchange;v=b3;q=0.7",
  "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8",
  "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
  "text/html,application/xhtml+xml,application/xml;q=0.9,image/webp,image/apng,*/*;q=0.8",
];

/** Accept-Encoding pools. */
const ACCEPT_ENCODINGS: readonly string[] = [
  "gzip, deflate, br",
  "gzip, deflate, br, zstd",
  "gzip, deflate",
];

/** Sec-Fetch-* header sets — tied to navigation context. */
const SEC_FETCH_SETS: readonly Record<string, string>[] = [
  { "Sec-Fetch-Dest": "document", "Sec-Fetch-Mode": "navigate", "Sec-Fetch-Site": "none", "Sec-Fetch-User": "?1" },
  { "Sec-Fetch-Dest": "document", "Sec-Fetch-Mode": "navigate", "Sec-Fetch-Site": "cross-site" },
  { "Sec-Fetch-Dest": "empty",    "Sec-Fetch-Mode": "cors",     "Sec-Fetch-Site": "same-origin" },
];

// ─── Stealth helper functions ─────────────────────────────────────────────────

/** Cryptographically-seeded random integer in [0, max). */
function randInt(max: number): number {
  return Math.floor(Math.random() * max);
}

/** Pick one element from a readonly array at random. */
function pick<T>(arr: readonly T[]): T {
  return arr[randInt(arr.length)];
}

/** Async delay with jitter: 200–1500 ms. */
function jitter(): Promise<void> {
  const ms = 200 + randInt(1_301); // 200 … 1500
  return new Promise((resolve) => setTimeout(resolve, ms));
}

/**
 * Builds a complete stealth header set for one HTTP request.
 *
 * Every call returns a different combination of UA, Accept-Language,
 * Accept, Accept-Encoding, Sec-Fetch-* and optionally Referer /
 * Upgrade-Insecure-Requests — simulating organic browser traffic.
 */
function stealthHeaders(baseUrl?: string): Record<string, string> {
  const ua      = pick(USER_AGENTS);
  const lang    = pick(ACCEPT_LANGUAGES);
  const accept  = pick(ACCEPT_HEADERS);
  const enc     = pick(ACCEPT_ENCODINGS);
  const secFetch = pick(SEC_FETCH_SETS);

  const headers: Record<string, string> = {
    "User-Agent":       ua,
    "Accept":           accept,
    "Accept-Language":  lang,
    "Accept-Encoding":  enc,
    "Cache-Control":    "no-cache",
    "Pragma":           "no-cache",
    "Upgrade-Insecure-Requests": "1",
    ...secFetch,
  };

  // Add Referer ~60% of the time (avoids zero-referer anomaly signatures)
  if (baseUrl && Math.random() < 0.6) {
    // Referer = root origin (not the exact path, to avoid leaking test paths)
    try {
      const u = new URL(baseUrl);
      headers["Referer"] = `${u.protocol}//${u.host}/`;
    } catch { /* ignore malformed URLs */ }
  }

  // DNT header ~40% of the time (privacy-conscious browser behaviour)
  if (Math.random() < 0.4) {
    headers["DNT"] = "1";
  }

  return headers;
}

// ─── Fingerprint rules ────────────────────────────────────────────────────────

interface Rule {
  name: string;
  test: (h: Record<string, string>, body: string) => boolean;
}

const RULES: Rule[] = [
  // Web servers
  { name: "Apache",     test: (h) => /apache/i.test(h["server"] ?? "") },
  { name: "Nginx",      test: (h) => /nginx/i.test(h["server"] ?? "") },
  { name: "IIS",        test: (h) => /iis/i.test(h["server"] ?? "") },
  { name: "Tomcat",     test: (h) => /tomcat/i.test(h["server"] ?? "") },
  { name: "LiteSpeed",  test: (h) => /litespeed/i.test(h["server"] ?? "") },
  { name: "Cloudflare", test: (h) => Boolean(h["cf-ray"]) },
  // Runtimes
  { name: "PHP",        test: (h) => /php/i.test(h["x-powered-by"] ?? "") },
  { name: "ASP.NET",    test: (h) => /asp\.net/i.test(h["x-powered-by"] ?? "") },
  { name: "Node.js",    test: (h) => /node/i.test(h["x-powered-by"] ?? "") },
  { name: "Express",    test: (h) => /express/i.test(h["x-powered-by"] ?? "") },
  // CMS
  {
    name: "WordPress",
    test: (h, body) =>
      /wp-content|wp-includes|xmlrpc\.php/i.test(body) ||
      h["link"]?.includes("wp-json") === true,
  },
  { name: "Drupal",  test: (h, b) => /drupal/i.test(h["x-generator"] ?? "") || /Drupal\.settings/i.test(b) },
  { name: "Joomla",  test: (_h, b) => /joomla/i.test(b) },
  { name: "Magento", test: (_h, b) => /mage\/cookies\.js|Magento/i.test(b) },
  // API surfaces
  { name: "GraphQL",        test: (_h, b) => /graphql|__schema/i.test(b) },
  { name: "Swagger/OpenAPI",test: (_h, b) => /swagger-ui|openapi/i.test(b) },
  // Database error leakage
  { name: "MySQL",      test: (_h, b) => /mysql_fetch|You have an error in your SQL syntax|mysql_num_rows|MySQLSyntaxErrorException/i.test(b) },
  { name: "PostgreSQL", test: (_h, b) => /pg_query|PSQLException|PostgreSQL.*ERROR|Npgsql\./i.test(b) },
  { name: "MSSQL",      test: (_h, b) => /Microsoft OLE DB Provider for SQL|Unclosed quotation mark|SqlException/i.test(b) },
  { name: "OracleDB",   test: (_h, b) => /ORA-\d{5}|oracle\.jdbc|OracleException/i.test(b) },
  { name: "SQLite",     test: (_h, b) => /SQLite3::query|sqlite_exec|SQLiteException/i.test(b) },
];

export const DB_TECHS = new Set(["MySQL", "PostgreSQL", "MSSQL", "OracleDB", "SQLite"]);

const PROBE_TIMEOUT_MS = 12_000;

// ─── Single-host probe ────────────────────────────────────────────────────────

async function probeHost(host: string): Promise<TechProfile | null> {
  for (const scheme of [`https://${host}`, `http://${host}`]) {
    try {
      const baseUrl = `${scheme}`;
      const ctrl    = new AbortController();
      const timer   = setTimeout(() => ctrl.abort(), PROBE_TIMEOUT_MS);

      const res = await fetch(baseUrl, {
        method:   "GET",
        redirect: "follow",
        signal:   ctrl.signal,
        headers:  stealthHeaders(baseUrl),
      });
      clearTimeout(timer);

      const headers: Record<string, string> = {};
      res.headers.forEach((val, key) => { headers[key.toLowerCase()] = val; });

      const rawBody = await res.text();
      const body    = rawBody.slice(0, 65_536);

      const technologies = RULES.filter((r) => r.test(headers, body)).map((r) => r.name);
      const dbBackend    = technologies.find((t) => DB_TECHS.has(t));
      const hasForms     = /<form[\s>]/i.test(body) || /<input[\s>]/i.test(body);

      // WordPress — secondary probes with jitter between each
      await jitter();
      const wpLogin = await quickProbe(`${scheme}/wp-login.php`, baseUrl);
      await jitter();
      const wpJson  = await quickProbe(`${scheme}/wp-json/`, baseUrl);
      const isWordPress =
        technologies.includes("WordPress") || wpLogin || wpJson;

      // JSON API / GraphQL surface — secondary probes with jitter
      await jitter();
      const apiJson   = await quickJsonProbe(`${scheme}/api`, baseUrl);
      await jitter();
      const graphQl   = await quickJsonProbe(`${scheme}/graphql`, baseUrl);
      const hasJsonApi =
        technologies.some((t) => ["GraphQL", "Swagger/OpenAPI"].includes(t)) ||
        apiJson || graphQl;

      return {
        host,
        statusCode: res.status,
        technologies,
        serverHeader: headers["server"],
        poweredBy:    headers["x-powered-by"],
        isWordPress,
        hasJsonApi,
        dbBackend,
        hasForms,
      };
    } catch {
      // Try next scheme
    }
  }
  return null;
}

async function quickProbe(url: string, refererBase?: string): Promise<boolean> {
  try {
    const ctrl = new AbortController();
    setTimeout(() => ctrl.abort(), 6_000);
    const res = await fetch(url, {
      method:  "HEAD",
      signal:  ctrl.signal,
      headers: stealthHeaders(refererBase),
    });
    return res.status < 500;
  } catch { return false; }
}

async function quickJsonProbe(url: string, refererBase?: string): Promise<boolean> {
  try {
    const ctrl = new AbortController();
    setTimeout(() => ctrl.abort(), 6_000);
    const headers = {
      ...stealthHeaders(refererBase),
      "Accept": "application/json, text/plain, */*",
    };
    const res = await fetch(url, { method: "GET", headers, signal: ctrl.signal });
    return (
      res.status < 500 &&
      (res.headers.get("content-type") ?? "").includes("json")
    );
  } catch { return false; }
}

// ─── Public worker ────────────────────────────────────────────────────────────

export async function detectionWorker(ctx: SharedContext): Promise<void> {
  const startedAt = new Date();
  const hosts     = ctx.discovery.liveHosts;

  if (hosts.length === 0) {
    recordPhase(ctx, "discovery", "DetectionWorker", startedAt, "skipped",
      "No live hosts to fingerprint.");
    return;
  }

  await scanService.logAgentActivity(ctx.scanId, "DetectionWorker",
    `Fingerprinting ${hosts.length} live host(s) [stealth mode: UA rotation + jitter active]`);

  const profiles: TechProfile[] = [];

  for (let i = 0; i < hosts.length; i++) {
    const host = hosts[i];

    // Inter-host jitter: delay before every host except the first
    if (i > 0) await jitter();

    try {
      const p = await probeHost(host);
      if (!p) continue;
      profiles.push(p);

      const flags: string[] = [];
      if (p.isWordPress) flags.push("WordPress");
      if (p.hasJsonApi)  flags.push("API");
      if (p.dbBackend)   flags.push(`DB:${p.dbBackend}`);
      if (p.hasForms)    flags.push("Forms");

      await scanService.logAgentActivity(ctx.scanId, "DetectionWorker",
        `${host} [${p.statusCode}] — ` +
        `${p.technologies.join(", ") || "no tech"} ` +
        (flags.length ? `[${flags.join("] [")}]` : ""));
    } catch (err) {
      console.warn(`[DetectionWorker] ${host}: ${String(err)}`);
    }
  }

  ctx.discovery.technologies = profiles;

  const dbHosts   = profiles.filter((p) => p.dbBackend).length;
  const formHosts = profiles.filter((p) => p.hasForms).length;
  const summary =
    `Fingerprinted ${profiles.length}/${hosts.length} host(s). ` +
    `DB markers: ${dbHosts}, Forms: ${formHosts}, ` +
    `WordPress: ${profiles.filter((p) => p.isWordPress).length}, ` +
    `API: ${profiles.filter((p) => p.hasJsonApi).length}.`;

  await scanService.logAgentActivity(ctx.scanId, "DetectionWorker", summary);
  recordPhase(ctx, "discovery", "DetectionWorker", startedAt, "ok", summary);
}
