/**
 * NucleiWorker — Analysis Phase
 *
 * A context-aware wrapper around the nuclei scanner.  Unlike the standalone
 * nucleiHandler, this worker reads the SharedContext to:
 *   • select the right template tags for the detected tech stack
 *   • scan all live hosts (not just the root target)
 *   • record results back into ctx.analysis
 *
 * Strategy → nuclei tag mapping:
 *   nuclei_cms     → -tags cms,wordpress,drupal,joomla
 *   nuclei_api     → -tags api,graphql,swagger,rest
 *   nuclei_cves    → -tags cve
 *   nuclei_default → no tag filter (full sweep)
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
function normaliseSeverity(raw?: string): ScanSeverity {
  return SEVERITY_MAP[raw?.toLowerCase() ?? ""] ?? "info";
}

// ─── Strategy → CLI args ──────────────────────────────────────────────────────

const STRATEGY_ARGS: Record<StrategyKey, string[]> = {
  nuclei_cms:     ["-tags", "cms,wordpress,drupal,joomla,magento"],
  nuclei_api:     ["-tags", "api,graphql,swagger,rest,exposure"],
  nuclei_cves:    ["-tags", "cve"],
  nuclei_default: [],
  dalfox_xss:     [], // handled by a separate worker; nucleiWorker skips it
};

// ─── Run nuclei against a single target ──────────────────────────────────────

interface NucleiJsonResult {
  "template-id"?: string;
  info?: {
    name?: string;
    severity?: string;
    description?: string;
    tags?: string[];
    solution?: string;
    remediation?: string;
  };
  "matched-at"?: string;
  request?: string;
  response?: string;
  "curl-command"?: string;
  "extracted-results"?: string[];
  ip?: string;
  timestamp?: string;
}

async function runNucleiOnTarget(
  target: string,
  strategyArgs: string[],
  ctx: SharedContext,
): Promise<number> {
  let findingCount = 0;
  const args = [
    "-target", target,
    "-j",
    "-silent",
    "-duc",
    "-rl", "30",
    "-timeout", "10",
    "-retries", "1",
    ...strategyArgs,
  ];

  await new Promise<void>((resolve) => {
    const proc = spawn(NUCLEI_BIN, args, {
      env: { ...process.env },
      stdio: ["ignore", "pipe", "pipe"],
    });

    const timeout = setTimeout(() => {
      proc.kill("SIGTERM");
    }, PER_HOST_TIMEOUT_MS);

    const lines = createInterface({ input: proc.stdout, crlfDelay: Infinity });

    lines.on("line", async (line) => {
      const trimmed = line.trim();
      if (!trimmed) return;

      let finding: NucleiJsonResult;
      try { finding = JSON.parse(trimmed); }
      catch { return; }

      const templateId = finding["template-id"] ?? "unknown";
      const name = finding.info?.name ?? templateId;
      const severity = normaliseSeverity(finding.info?.severity);
      const description = finding.info?.description ?? `Finding from template ${templateId}`;
      const solution =
        finding.info?.solution ??
        finding.info?.remediation ??
        "Refer to the nuclei template for remediation guidance.";
      const evidence: Record<string, unknown> = {
        "template-id": templateId,
        "matched-at": finding["matched-at"],
        tags: finding.info?.tags,
        "extracted-results": finding["extracted-results"],
        ip: finding.ip,
        timestamp: finding.timestamp,
      };
      if (finding.request) evidence["request"] = finding.request;
      if (finding.response) evidence["response"] = finding.response.slice(0, 4_096);
      if (finding["curl-command"]) evidence["curl-command"] = finding["curl-command"];

      try {
        await scanService.reportVulnerability(
          ctx.scanId, name, severity, description, evidence, solution,
        );
        findingCount++;
        await scanService.logAgentActivity(
          ctx.scanId,
          "NucleiWorker",
          `[${severity.toUpperCase()}] ${name} — ${finding["matched-at"] ?? target}`,
        );
      } catch (err) {
        console.error(`[NucleiWorker] Failed to persist finding "${name}": ${String(err)}`);
      }
    });

    proc.stderr.on("data", () => {}); // suppress stderr noise

    proc.on("close", () => { clearTimeout(timeout); resolve(); });
    proc.on("error", (err) => {
      clearTimeout(timeout);
      console.warn(`[NucleiWorker] spawn error: ${err.message}`);
      resolve();
    });
  });

  return findingCount;
}

// ─── Public worker ────────────────────────────────────────────────────────────

export async function nucleiWorker(
  ctx: SharedContext,
  strategy: StrategyKey,
): Promise<void> {
  if (strategy === "dalfox_xss") return; // delegated to dalfox worker (future)

  const startedAt = new Date();
  const strategyArgs = STRATEGY_ARGS[strategy];

  // Build target list: live hosts if available, otherwise root target
  const targets =
    ctx.discovery.liveHosts.length > 0
      ? ctx.discovery.liveHosts
      : [ctx.targetUrl];

  await scanService.logAgentActivity(
    ctx.scanId,
    "NucleiWorker",
    `Strategy "${strategy}" — scanning ${targets.length} target(s)` +
    (strategyArgs.length ? ` with args: ${strategyArgs.join(" ")}` : " (full sweep)"),
  );

  let totalFindings = 0;

  for (const target of targets) {
    const count = await runNucleiOnTarget(target, strategyArgs, ctx);
    totalFindings += count;
  }

  ctx.analysis.vulnerabilitiesReported += totalFindings;
  ctx.analysis.toolsExecuted.push(strategy);

  const summary =
    `Strategy "${strategy}" complete — ${totalFindings} finding(s) across ${targets.length} target(s).`;

  await scanService.logAgentActivity(ctx.scanId, "NucleiWorker", summary);
  recordPhase(ctx, "analysis", `NucleiWorker:${strategy}`, startedAt, "ok", summary);
}
