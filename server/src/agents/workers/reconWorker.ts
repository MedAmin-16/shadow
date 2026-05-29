/**
 * ReconWorker — Discovery Phase, Step 1
 *
 * subfinder  → enumerate subdomains
 * httpx      → filter live hosts (fast HTTP probe with status codes)
 *
 * Writes:
 *   ctx.discovery.subdomains
 *   ctx.discovery.liveHosts
 */

import { spawn } from "child_process";
import { createInterface } from "readline";
import { writeFileSync, unlinkSync } from "fs";
import { tmpdir } from "os";
import { join } from "path";
import { scanService } from "../../services/scanService";
import type { SharedContext } from "../sharedContext";
import { recordPhase } from "../sharedContext";

const SUBFINDER_BIN  = process.env.SUBFINDER_BIN  ?? "subfinder";
const HTTPX_BIN      = process.env.HTTPX_BIN      ?? "httpx";
const SUBFINDER_TIMEOUT_MS = 3 * 60 * 1_000;
const HTTPX_TIMEOUT_MS     = 2 * 60 * 1_000;
const MAX_LIVE_HOSTS = 25;

// ─── subfinder ───────────────────────────────────────────────────────────────

async function runSubfinder(domain: string, scanId: number): Promise<string[]> {
  const subdomains: string[] = [];

  await scanService.logAgentActivity(scanId, "ReconWorker",
    `[subfinder] Enumerating subdomains for ${domain}`);

  await new Promise<void>((resolve) => {
    const proc = spawn(SUBFINDER_BIN, ["-d", domain, "-silent", "-duc"], {
      env: { ...process.env },
      stdio: ["ignore", "pipe", "pipe"],
    });

    const lines = createInterface({ input: proc.stdout, crlfDelay: Infinity });
    lines.on("line", (line) => { const h = line.trim(); if (h) subdomains.push(h); });

    const t = setTimeout(() => proc.kill("SIGTERM"), SUBFINDER_TIMEOUT_MS);
    proc.on("close",  () => { clearTimeout(t); resolve(); });
    proc.on("error",  (err) => {
      clearTimeout(t);
      console.warn(`[ReconWorker] subfinder error: ${err.message}`);
      resolve();
    });
  });

  if (!subdomains.includes(domain)) subdomains.unshift(domain);
  return subdomains;
}

// ─── httpx probe ─────────────────────────────────────────────────────────────

async function runHttpx(hosts: string[], scanId: number): Promise<string[]> {
  const live: string[] = [];
  if (hosts.length === 0) return live;

  // Write hosts to a temp file so httpx can read from -l
  const tmpFile = join(tmpdir(), `st-httpx-${scanId}-${Date.now()}.txt`);
  writeFileSync(tmpFile, hosts.join("\n") + "\n", "utf8");

  await scanService.logAgentActivity(scanId, "ReconWorker",
    `[httpx] Probing ${hosts.length} host(s) for HTTP reachability`);

  await new Promise<void>((resolve) => {
    const proc = spawn(
      HTTPX_BIN,
      ["-l", tmpFile, "-silent", "-status-code", "-no-color",
       "-timeout", "8", "-retries", "1", "-rl", "50"],
      { env: { ...process.env }, stdio: ["ignore", "pipe", "pipe"] },
    );

    const lines = createInterface({ input: proc.stdout, crlfDelay: Infinity });
    lines.on("line", (line) => {
      // httpx output: "https://host.example.com [200]"
      const match = line.match(/^(https?:\/\/[^\s]+)/);
      if (match) live.push(match[1]);
    });

    const t = setTimeout(() => proc.kill("SIGTERM"), HTTPX_TIMEOUT_MS);
    proc.on("close",  () => { clearTimeout(t); resolve(); });
    proc.on("error",  (err) => {
      clearTimeout(t);
      console.warn(`[ReconWorker] httpx error: ${err.message} — falling back to root target`);
      resolve();
    });
  });

  try { unlinkSync(tmpFile); } catch { /* ignore */ }
  return live.slice(0, MAX_LIVE_HOSTS);
}

// ─── Public worker ────────────────────────────────────────────────────────────

export async function reconWorker(ctx: SharedContext): Promise<void> {
  const startedAt = new Date();

  let domain: string;
  try {
    domain = new URL(
      ctx.targetUrl.startsWith("http") ? ctx.targetUrl : `https://${ctx.targetUrl}`,
    ).hostname;
  } catch {
    domain = ctx.targetUrl;
  }

  let status: "ok" | "failed" = "ok";
  let summary = "";

  try {
    const subdomains = await runSubfinder(domain, ctx.scanId);
    ctx.discovery.subdomains = subdomains;

    const liveUrls = await runHttpx(subdomains, ctx.scanId);

    // Normalise to plain hostnames for the rest of the pipeline
    ctx.discovery.liveHosts = liveUrls.length > 0
      ? liveUrls.map((u) => { try { return new URL(u).hostname; } catch { return u; } })
      : [domain];

    summary =
      `${subdomains.length} subdomain(s) found; ` +
      `${ctx.discovery.liveHosts.length} live host(s) confirmed via httpx.`;

    await scanService.logAgentActivity(ctx.scanId, "ReconWorker", summary);
  } catch (err) {
    status = "failed";
    summary = `ReconWorker error: ${String(err)}`;
    console.error(`[ReconWorker] ${summary}`);
    await scanService.logAgentActivity(ctx.scanId, "ReconWorker", summary).catch(() => {});
    // Ensure pipeline can continue with at least the root target
    if (ctx.discovery.liveHosts.length === 0) ctx.discovery.liveHosts = [domain];
  }

  recordPhase(ctx, "discovery", "ReconWorker", startedAt, status, summary);
}
