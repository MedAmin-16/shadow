/**
 * BruteWorker — Analysis Phase
 *
 * Uses ffuf to discover hidden directories and endpoints on every live host.
 * Findings are stored in ctx.discovery.discoveredPaths and reported as
 * "info" severity vulnerabilities when sensitive paths are found.
 *
 * Writes:
 *   ctx.discovery.discoveredPaths  — { host: string[] }
 */

import { spawn } from "child_process";
import { createInterface } from "readline";
import { join } from "path";
import { scanService } from "../../services/scanService";
import type { SharedContext } from "../sharedContext";
import { recordPhase } from "../sharedContext";

const FFUF_BIN      = process.env.FFUF_BIN      ?? "ffuf";
const WORDLIST_PATH = process.env.FFUF_WORDLIST  ??
  join(process.cwd(), "bin/wordlists/web-content.txt");

const PER_HOST_TIMEOUT_MS = 3 * 60 * 1_000;

/** Paths that warrant a vulnerability report (not just an info log). */
const SENSITIVE_PATHS = new Set([
  "/.git", "/.env", "/.htaccess", "/wp-config.php", "/phpinfo.php",
  "/server-status", "/phpmyadmin", "/admin", "/administrator",
  "/actuator/env", "/actuator", "/debug", "/install", "/setup", "/backup",
]);

interface FfufResult {
  url:    string;
  status: number;
  length: number;
}

// ─── Run ffuf against a single base URL ──────────────────────────────────────

async function runFfuf(
  baseUrl: string,
  ctx: SharedContext,
): Promise<string[]> {
  const discovered: string[] = [];

  const args = [
    "-u",       `${baseUrl}/FUZZ`,
    "-w",       WORDLIST_PATH,
    "-of",      "json",
    "-o",       "/dev/stdout",
    "-t",       "40",         // 40 concurrent threads
    "-timeout", "8",          // per-request timeout in seconds
    "-mc",      "200,201,204,301,302,307,401,403,405",
    "-sf",                    // stop on first error signal (avoids false-positives)
    "-r",                     // follow redirects
    "-s",                     // silent (no banner)
  ];

  await new Promise<void>((resolve) => {
    const proc = spawn(FFUF_BIN, args, {
      env: { ...process.env },
      stdio: ["ignore", "pipe", "pipe"],
    });

    let jsonBuf = "";

    proc.stdout.on("data", (chunk: Buffer) => { jsonBuf += chunk.toString(); });
    proc.stderr.on("data", () => {}); // suppress

    const t = setTimeout(() => proc.kill("SIGTERM"), PER_HOST_TIMEOUT_MS);

    proc.on("close", () => {
      clearTimeout(t);
      // ffuf -of json writes a single JSON object with a "results" array
      try {
        const parsed = JSON.parse(jsonBuf) as { results?: FfufResult[] };
        for (const r of parsed.results ?? []) {
          const path = new URL(r.url).pathname;
          discovered.push(path);
        }
      } catch {
        // If ffuf returned partial/no JSON (no results), that's fine
      }
      resolve();
    });

    proc.on("error", (err) => {
      clearTimeout(t);
      console.warn(`[BruteWorker] ffuf spawn error on ${baseUrl}: ${err.message}`);
      resolve();
    });
  });

  return discovered;
}

// ─── Public worker ────────────────────────────────────────────────────────────

export async function bruteWorker(ctx: SharedContext): Promise<void> {
  const startedAt = new Date();
  const hosts = ctx.discovery.liveHosts;

  if (hosts.length === 0) {
    recordPhase(ctx, "analysis", "BruteWorker", startedAt, "skipped",
      "No live hosts to brute-force.");
    return;
  }

  await scanService.logAgentActivity(ctx.scanId, "BruteWorker",
    `[ffuf] Starting directory discovery on ${hosts.length} host(s)`);

  let totalPaths = 0;
  let sensitiveCount = 0;

  for (const host of hosts) {
    // Prefer HTTPS; fall back gracefully if needed
    const baseUrl = host.startsWith("http") ? host : `https://${host}`;

    try {
      const paths = await runFfuf(baseUrl, ctx);
      ctx.discovery.discoveredPaths[host] = paths;
      totalPaths += paths.length;

      if (paths.length > 0) {
        await scanService.logAgentActivity(ctx.scanId, "BruteWorker",
          `[ffuf] ${host}: ${paths.length} path(s) found — ${paths.slice(0, 8).join(", ")}${paths.length > 8 ? "…" : ""}`);
      }

      // Report sensitive paths as vulnerabilities
      for (const path of paths) {
        if (SENSITIVE_PATHS.has(path)) {
          sensitiveCount++;
          await scanService.reportVulnerability(
            ctx.scanId,
            `Exposed Sensitive Path: ${path}`,
            "medium",
            `The path ${baseUrl}${path} is publicly accessible. ` +
            `This may expose configuration files, admin interfaces, or version control data.`,
            { host, path, discoveredBy: "ffuf", wordlist: WORDLIST_PATH },
            `Restrict access to ${path} via server configuration or remove if unnecessary.`,
          );
          ctx.analysis.vulnerabilitiesReported++;
        }
      }
    } catch (err) {
      console.error(`[BruteWorker] Error on ${host}: ${String(err)}`);
      await scanService.logAgentActivity(ctx.scanId, "BruteWorker",
        `[ffuf] Error on ${host}: ${String(err)}`).catch(() => {});
    }
  }

  ctx.analysis.toolsExecuted.push("brute_dirs");

  const summary =
    `Directory discovery complete — ${totalPaths} path(s) across ` +
    `${hosts.length} host(s); ${sensitiveCount} sensitive path(s) reported.`;

  await scanService.logAgentActivity(ctx.scanId, "BruteWorker", summary);
  recordPhase(ctx, "analysis", "BruteWorker", startedAt, "ok", summary);
}
