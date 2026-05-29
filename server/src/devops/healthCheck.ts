/**
 * healthCheck.ts — ShadowTwin Platform Health Check Service
 *
 * Runs automated shell verifications for each security CLI binary,
 * checks database query pool responsiveness, and reports system
 * resource load. Powers the /api/devops/health endpoint and the
 * admin sidebar status bar.
 */

import { execFile } from "child_process";
import { promisify } from "util";
import os from "os";
import { logger } from "./logger";

const exec = promisify(execFile);

// ─── Types ────────────────────────────────────────────────────────────────────

export type ServiceStatus = "ok" | "degraded" | "offline";

export interface BinaryCheck {
  name:      string;
  version:   string | null;
  status:    ServiceStatus;
  latencyMs: number;
}

export interface DatabaseCheck {
  status:    ServiceStatus;
  latencyMs: number;
  message:   string;
}

export interface ResourceCheck {
  cpuLoadPercent: number;
  memUsedPercent: number;
  diskFreeGB:     number;
  uptimeSeconds:  number;
  status:         ServiceStatus;
}

export interface HealthReport {
  timestamp:  string;
  overall:    ServiceStatus;
  binaries:   BinaryCheck[];
  database:   DatabaseCheck;
  resources:  ResourceCheck;
  playwright: { status: ServiceStatus; message: string };
}

// ─── Binaries to check ────────────────────────────────────────────────────────

const BINARIES = [
  { name: "nuclei",      args: ["-version"] },
  { name: "subfinder",   args: ["-version"] },
  { name: "dalfox",      args: ["version"]  },
  { name: "sqlmap",      args: ["--version"] },
  { name: "katana",      args: ["-version"] },
  { name: "assetfinder", args: ["-h"] },
  { name: "httprobe",    args: ["-h"] },
] as const;

// ─── Binary check ─────────────────────────────────────────────────────────────

async function checkBinary(name: string, args: readonly string[]): Promise<BinaryCheck> {
  const t0 = Date.now();
  try {
    const { stdout, stderr } = await exec(name, [...args], { timeout: 5000 });
    const combined = (stdout + stderr).trim();
    const version  = combined.split("\n")[0].slice(0, 80) || null;
    return { name, version, status: "ok", latencyMs: Date.now() - t0 };
  } catch {
    return { name, version: null, status: "offline", latencyMs: Date.now() - t0 };
  }
}

// ─── Playwright check ─────────────────────────────────────────────────────────

async function checkPlaywright(): Promise<{ status: ServiceStatus; message: string }> {
  try {
    const paths = [
      process.env.PLAYWRIGHT_CHROMIUM_EXECUTABLE_PATH,
      "/usr/bin/chromium",
      "/usr/bin/google-chrome",
      "/usr/bin/chromium-browser",
    ].filter(Boolean) as string[];

    for (const p of paths) {
      try {
        await exec(p, ["--version"], { timeout: 4000 });
        return { status: "ok", message: "Chromium runtime verified" };
      } catch { /* try next */ }
    }

    const { stdout } = await exec("npx", ["playwright", "--version"], { timeout: 8000 });
    return { status: "ok", message: stdout.trim() };
  } catch {
    return { status: "degraded", message: "Chromium not found in PATH — DOM profiling limited" };
  }
}

// ─── Database check ───────────────────────────────────────────────────────────

async function checkDatabase(): Promise<DatabaseCheck> {
  const t0 = Date.now();
  try {
    const { db } = await import("../../db");
    const { sql } = await import("drizzle-orm");
    await (db as any).execute(sql`SELECT 1`);
    return { status: "ok", latencyMs: Date.now() - t0, message: "Query pool responsive" };
  } catch (err) {
    return { status: "offline", latencyMs: Date.now() - t0, message: String(err) };
  }
}

// ─── Resource check ───────────────────────────────────────────────────────────

async function checkResources(): Promise<ResourceCheck> {
  const cpus     = os.cpus();
  const totalMem = os.totalmem();
  const freeMem  = os.freemem();
  const memUsed  = ((totalMem - freeMem) / totalMem) * 100;
  const load1m   = os.loadavg()[0];
  const cpuLoad  = Math.min(100, (load1m / cpus.length) * 100);

  let diskFreeGB = 0;
  try {
    const { stdout } = await exec("df", ["-BG", "/"], { timeout: 3000 });
    const line = stdout.split("\n")[1];
    if (line) {
      const parts = line.split(/\s+/);
      diskFreeGB = parseInt(parts[3] ?? "0", 10);
    }
  } catch { /* ignore on non-Linux */ }

  const status: ServiceStatus = cpuLoad > 90 || memUsed > 95 ? "degraded" : "ok";

  return {
    cpuLoadPercent: Math.round(cpuLoad * 10) / 10,
    memUsedPercent: Math.round(memUsed * 10) / 10,
    diskFreeGB,
    uptimeSeconds:  Math.floor(os.uptime()),
    status,
  };
}

// ─── Overall status ───────────────────────────────────────────────────────────

function overallStatus(
  binaries:   BinaryCheck[],
  db:         DatabaseCheck,
  resources:  ResourceCheck,
  playwright: { status: ServiceStatus },
): ServiceStatus {
  if (db.status === "offline") return "offline";
  if (resources.status === "degraded") return "degraded";
  if (playwright.status === "degraded") return "degraded";
  const offlineBin = binaries.filter(b => b.status === "offline").length;
  if (offlineBin >= binaries.length) return "offline";
  if (offlineBin > 0) return "degraded";
  return "ok";
}

// ─── Public API ───────────────────────────────────────────────────────────────

export async function runHealthCheck(): Promise<HealthReport> {
  const [binaryResults, db, resources, playwright] = await Promise.all([
    Promise.all(BINARIES.map(b => checkBinary(b.name, b.args))),
    checkDatabase(),
    checkResources(),
    checkPlaywright(),
  ]);

  const overall = overallStatus(binaryResults, db, resources, playwright);

  const report: HealthReport = {
    timestamp: new Date().toISOString(),
    overall,
    binaries:  binaryResults,
    database:  db,
    resources,
    playwright,
  };

  if (overall !== "ok") {
    logger.warn("[HealthCheck] Degraded system state detected", { overall });
  }

  return report;
}

// ─── Cached check (60s TTL) ───────────────────────────────────────────────────

let _cachedReport: HealthReport | null = null;
let _cacheExpiry  = 0;

export async function getCachedHealthCheck(): Promise<HealthReport> {
  if (_cachedReport && Date.now() < _cacheExpiry) return _cachedReport;
  _cachedReport = await runHealthCheck();
  _cacheExpiry  = Date.now() + 60_000;
  return _cachedReport;
}
