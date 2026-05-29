/**
 * VulnWorker — Analysis Phase
 *
 * Strategy-based nuclei wrapper.  Selects template tags based on the
 * StrategyKey passed in, runs nuclei against all live hosts (or root
 * target as fallback), and persists every finding via scanService.
 *
 * Strategy → nuclei template tags:
 *   nuclei_cms     →  cms, wordpress, drupal, joomla, magento
 *   nuclei_api     →  api, graphql, swagger, rest, exposure
 *   nuclei_cves    →  cve
 *   nuclei_default →  (no tag filter — full sweep)
 */

import { spawn } from "child_process";
import { createInterface } from "readline";
import { scanService } from "../../services/scanService";
import type { SharedContext, StrategyKey } from "../sharedContext";
import { recordPhase } from "../sharedContext";

const NUCLEI_BIN = process.env.NUCLEI_BIN ?? "nuclei";
const PER_HOST_TIMEOUT_MS = 8 * 60 * 1_000;

type ScanSeverity = "critical" | "high" | "medium" | "low" | "info";
const SEVERITY_MAP: Record<string, ScanSeverity> = {
  critical: "critical", high: "high", medium: "medium", low: "low", info: "info",
};
function normSeverity(raw?: string): ScanSeverity {
  return SEVERITY_MAP[raw?.toLowerCase() ?? ""] ?? "info";
}

const STRATEGY_TAGS: Partial<Record<StrategyKey, string>> = {
  nuclei_cms:     "cms,wordpress,drupal,joomla,magento",
  nuclei_api:     "api,graphql,swagger,rest,exposure",
  nuclei_cves:    "cve",
  nuclei_default: "",
};

interface NucleiResult {
  "template-id"?: string;
  info?: { name?: string; severity?: string; description?: string;
           tags?: string[]; solution?: string; remediation?: string };
  "matched-at"?: string;
  request?: string;
  response?: string;
  "curl-command"?: string;
  "extracted-results"?: string[];
  ip?: string;
  timestamp?: string;
}

async function runNuclei(
  target: string,
  strategy: StrategyKey,
  ctx: SharedContext,
): Promise<number> {
  const tags = STRATEGY_TAGS[strategy] ?? "";
  const args = [
    "-target", target,
    "-j", "-silent", "-duc",
    "-rl", "30", "-timeout", "10", "-retries", "1",
    ...(tags ? ["-tags", tags] : []),
  ];

  let count = 0;

  await new Promise<void>((resolve) => {
    const proc = spawn(NUCLEI_BIN, args, {
      env: { ...process.env },
      stdio: ["ignore", "pipe", "pipe"],
    });

    const t = setTimeout(() => proc.kill("SIGTERM"), PER_HOST_TIMEOUT_MS);
    const lines = createInterface({ input: proc.stdout, crlfDelay: Infinity });

    lines.on("line", async (line) => {
      const trimmed = line.trim();
      if (!trimmed) return;
      let r: NucleiResult;
      try { r = JSON.parse(trimmed); } catch { return; }

      const name       = r.info?.name ?? r["template-id"] ?? "Unknown";
      const severity   = normSeverity(r.info?.severity);
      const description = r.info?.description ?? `Template: ${r["template-id"] ?? "?"}`;
      const solution   = r.info?.solution ?? r.info?.remediation
        ?? "Refer to nuclei template documentation.";
      const evidence: Record<string, unknown> = {
        "template-id":       r["template-id"],
        "matched-at":        r["matched-at"],
        tags:                r.info?.tags,
        "extracted-results": r["extracted-results"],
        ip:                  r.ip,
        timestamp:           r.timestamp,
      };
      if (r.request)          evidence["request"]      = r.request;
      if (r.response)         evidence["response"]     = r.response.slice(0, 4_096);
      if (r["curl-command"])  evidence["curl-command"] = r["curl-command"];

      try {
        await scanService.reportVulnerability(
          ctx.scanId, name, severity, description, evidence, solution,
        );
        count++;
        await scanService.logAgentActivity(ctx.scanId, "VulnWorker",
          `[nuclei/${strategy}] [${severity.toUpperCase()}] ${name} — ${r["matched-at"] ?? target}`);
      } catch (err) {
        console.error(`[VulnWorker] Persist error for "${name}": ${String(err)}`);
      }
    });

    proc.stderr.on("data", () => {});
    proc.on("close", () => { clearTimeout(t); resolve(); });
    proc.on("error", (err) => {
      clearTimeout(t);
      console.warn(`[VulnWorker] nuclei spawn error: ${err.message}`);
      resolve();
    });
  });

  return count;
}

// ─── Public worker ────────────────────────────────────────────────────────────

export async function vulnWorker(
  ctx: SharedContext,
  strategy: StrategyKey,
): Promise<void> {
  if (!(strategy in STRATEGY_TAGS)) return; // not a nuclei strategy

  const startedAt = new Date();
  const targets = ctx.discovery.liveHosts.length > 0
    ? ctx.discovery.liveHosts
    : [ctx.targetUrl];

  const tags = STRATEGY_TAGS[strategy] ?? "(full sweep)";
  await scanService.logAgentActivity(ctx.scanId, "VulnWorker",
    `[nuclei] Strategy "${strategy}" — tags: ${tags || "all"} — ${targets.length} target(s)`);

  let totalFindings = 0;
  for (const target of targets) {
    totalFindings += await runNuclei(target, strategy, ctx);
  }

  ctx.analysis.vulnerabilitiesReported += totalFindings;
  ctx.analysis.toolsExecuted.push(strategy);

  const summary =
    `[nuclei] Strategy "${strategy}" done — ${totalFindings} finding(s) across ${targets.length} target(s).`;
  await scanService.logAgentActivity(ctx.scanId, "VulnWorker", summary);
  recordPhase(ctx, "analysis", `VulnWorker:${strategy}`, startedAt, "ok", summary);
}
