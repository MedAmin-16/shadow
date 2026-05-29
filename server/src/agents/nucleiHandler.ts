import { spawn } from "child_process";
import { createInterface } from "readline";
import { scanService } from "../services/scanService";
import type { ScanTask } from "../services/taskOrchestrator";

// ─── Constants ───────────────────────────────────────────────────────────────

/** Absolute path to the nuclei binary bundled in the workspace. */
const NUCLEI_BIN = process.env.NUCLEI_BIN ?? "nuclei";

/** Hard wall-clock limit per scan (10 minutes). */
const SCAN_TIMEOUT_MS = 10 * 60 * 1_000;

// ─── Nuclei output types ─────────────────────────────────────────────────────

/** Subset of fields that nuclei v3 emits in JSONL mode (`-j`). */
interface NucleiResult {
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

// ─── Severity mapping ────────────────────────────────────────────────────────

type ScanSeverity = "critical" | "high" | "medium" | "low" | "info";

const SEVERITY_MAP: Record<string, ScanSeverity> = {
  critical: "critical",
  high: "high",
  medium: "medium",
  low: "low",
  info: "info",
  unknown: "info",
};

function normaliseSeverity(raw: string | undefined): ScanSeverity {
  return SEVERITY_MAP[raw?.toLowerCase() ?? "unknown"] ?? "info";
}

// ─── Handler ─────────────────────────────────────────────────────────────────

/**
 * nucleiHandler
 *
 * Runs a nuclei scan against `task.targetUrl`, streams each JSONL finding
 * line-by-line, persists it via `scanService.reportVulnerability`, and emits
 * structured log entries throughout the run.
 *
 * Wire this into TaskOrchestrator via `new TaskOrchestrator(nucleiHandler)`.
 */
export async function nucleiHandler(task: ScanTask): Promise<void> {
  const { scanId, targetUrl } = task;

  await scanService.logAgentActivity(
    scanId,
    "NucleiAgent",
    `Starting nuclei scan against ${targetUrl}`,
  );

  const args = [
    "-target", targetUrl,
    "-j",              // JSONL output to stdout, one finding per line
    "-silent",         // suppress banner / progress bars on stdout
    "-duc",            // disable update checks
    "-rl", "50",       // rate limit: 50 req/sec (respectful default)
    "-timeout", "10",  // per-request HTTP timeout (seconds)
    "-retries", "1",
  ];

  const proc = spawn(NUCLEI_BIN, args, {
    env: { ...process.env },
    stdio: ["ignore", "pipe", "pipe"],
  });

  let findingCount = 0;
  let stderrBuffer = "";
  let timedOut = false;

  // ── Wall-clock timeout guard ────────────────────────────────────────────
  const timeoutHandle = setTimeout(() => {
    timedOut = true;
    proc.kill("SIGTERM");
    console.warn(
      `[NucleiAgent] Scan timeout reached — scanId=${scanId} target=${targetUrl}`,
    );
  }, SCAN_TIMEOUT_MS);

  // ── JSONL stdout → vulnerability rows ──────────────────────────────────
  const stdoutLines = createInterface({ input: proc.stdout, crlfDelay: Infinity });

  stdoutLines.on("line", async (line) => {
    const trimmed = line.trim();
    if (!trimmed) return;

    let finding: NucleiResult;
    try {
      finding = JSON.parse(trimmed) as NucleiResult;
    } catch {
      // Nuclei occasionally emits non-JSON progress lines even with -silent
      console.debug(`[NucleiAgent] Non-JSON stdout line (ignored): ${trimmed.slice(0, 120)}`);
      return;
    }

    const templateId = finding["template-id"] ?? "unknown-template";
    const name = finding.info?.name ?? templateId;
    const severity = normaliseSeverity(finding.info?.severity);
    const description = finding.info?.description ?? `Finding from template ${templateId}`;
    const solution =
      finding.info?.solution ??
      finding.info?.remediation ??
      "Refer to the nuclei template documentation for remediation guidance.";

    const evidence: Record<string, unknown> = {
      "template-id": templateId,
      "matched-at": finding["matched-at"],
      "tags": finding.info?.tags,
      "extracted-results": finding["extracted-results"],
      "ip": finding.ip,
      "timestamp": finding.timestamp,
    };
    if (finding.request) evidence["request"] = finding.request;
    if (finding.response) evidence["response"] = finding.response.slice(0, 4_096); // cap at 4 KB
    if (finding["curl-command"]) evidence["curl-command"] = finding["curl-command"];

    try {
      await scanService.reportVulnerability(
        scanId,
        name,
        severity,
        description,
        evidence,
        solution,
      );
      findingCount++;

      await scanService.logAgentActivity(
        scanId,
        "NucleiAgent",
        `[${severity.toUpperCase()}] ${name} — ${finding["matched-at"] ?? targetUrl}`,
      );
    } catch (err) {
      console.error(
        `[NucleiAgent] Failed to persist finding "${name}" for scanId=${scanId}: ${String(err)}`,
      );
    }
  });

  // ── stderr → structured logs ────────────────────────────────────────────
  proc.stderr.on("data", (chunk: Buffer) => {
    stderrBuffer += chunk.toString();
    // Flush complete lines
    const lines = stderrBuffer.split("\n");
    stderrBuffer = lines.pop() ?? "";

    for (const line of lines) {
      const trimmed = line.trim();
      if (!trimmed) continue;
      // Silently swallow verbose nuclei debug lines; persist meaningful ones
      if (trimmed.includes("[ERR]") || trimmed.includes("[WRN]") || trimmed.includes("[INF]")) {
        scanService
          .logAgentActivity(scanId, "NucleiAgent", trimmed.slice(0, 512))
          .catch(() => {});
      }
    }
  });

  // ── Process exit ────────────────────────────────────────────────────────
  await new Promise<void>((resolve, reject) => {
    proc.on("close", async (code, signal) => {
      clearTimeout(timeoutHandle);

      // Flush any remaining stderr
      if (stderrBuffer.trim()) {
        await scanService
          .logAgentActivity(scanId, "NucleiAgent", stderrBuffer.trim().slice(0, 512))
          .catch(() => {});
      }

      if (timedOut) {
        await scanService.logAgentActivity(
          scanId,
          "NucleiAgent",
          `Scan stopped after hitting the ${SCAN_TIMEOUT_MS / 60_000}-minute wall-clock limit. ` +
          `${findingCount} finding(s) were persisted before timeout.`,
        );
        // Resolve rather than reject — partial results are still valuable
        resolve();
        return;
      }

      if (code !== 0 && signal !== "SIGTERM") {
        const msg = `nuclei exited with code ${code} (signal=${signal ?? "none"})`;
        await scanService
          .logAgentActivity(scanId, "NucleiAgent", msg)
          .catch(() => {});
        // Non-zero exit is common when no findings are present (code 1) —
        // treat it as a normal completion rather than a hard error.
        resolve();
        return;
      }

      await scanService.logAgentActivity(
        scanId,
        "NucleiAgent",
        `Scan finished — ${findingCount} finding(s) reported for ${targetUrl}.`,
      );

      resolve();
    });

    proc.on("error", async (err) => {
      clearTimeout(timeoutHandle);
      const msg = `Failed to spawn nuclei: ${err.message}. Is the binary on PATH?`;
      console.error(`[NucleiAgent] ${msg}`);
      await scanService.logAgentActivity(scanId, "NucleiAgent", msg).catch(() => {});
      reject(new Error(msg, { cause: err }));
    });
  });
}
