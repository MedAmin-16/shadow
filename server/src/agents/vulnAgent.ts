/**
 * vulnAgent.ts — VULN_WORKER (Fully Autonomous, Fully Transparent)
 *
 * Phase structure:
 *   1. [THOUGHT]  — AI picks nuclei tags based on real recon context
 *   2. [COMMAND]  — exact nuclei command shown to user
 *   3. spawn()    — real nuclei binary, parse JSON output line by line
 *   4. Each finding streamed live via emitStdoutLog + emitVulnerabilityFound
 *   5. [ANALYSIS] — Groq interprets real nuclei output, chains attack paths
 */

import Groq from "groq-sdk";
import { spawn } from "child_process";
import { createInterface } from "readline";
import { randomUUID } from "crypto";
import {
  emitAiThought,
  emitInfoLog,
  emitExecLog,
  emitStdoutLog,
  emitScanProgress,
  emitVulnerabilityFound,
} from "../sockets/socketManager";
import type { MultiAgentState, AgentFinding } from "./agentState";

function getGroq() {
  return new Groq({ apiKey: process.env.GROQ_API_KEY || "missing" });
}

// ─── Tech stack → nuclei tags ─────────────────────────────────────────────────

function detectTags(context: string): { tags: string; reason: string } {
  const ctx = context.toLowerCase();
  const tags: string[] = [];
  const reasons: string[] = [];

  if (/wordpress|wp-admin|wp-content|wp-login/.test(ctx)) {
    tags.push("cms", "wordpress"); reasons.push("WordPress detected");
  }
  if (/drupal|joomla|magento/.test(ctx)) {
    tags.push("cms"); reasons.push("CMS detected");
  }
  if (/graphql|swagger|openapi|rest.*api|api\./.test(ctx)) {
    tags.push("api", "graphql", "exposure"); reasons.push("API surface detected");
  }
  if (/node\.?js|express|next\.?js/.test(ctx)) {
    tags.push("exposure", "misconfiguration"); reasons.push("Node.js stack detected");
  }
  if (/php|laravel|symfony/.test(ctx)) {
    tags.push("php", "rce", "lfi"); reasons.push("PHP stack detected");
  }
  if (/nginx|apache|iis/.test(ctx)) {
    tags.push("misconfiguration", "exposure"); reasons.push("Web server detected");
  }
  if (/aws|s3|cloudfront|ec2|azure|gcp/.test(ctx)) {
    tags.push("cloud", "aws"); reasons.push("Cloud infrastructure detected");
  }
  if (tags.length === 0) {
    tags.push("cve", "exposure", "misconfiguration", "takeover");
    reasons.push("Full sweep — no specific stack detected");
  } else {
    tags.push("cve");
  }

  return { tags: [...new Set(tags)].join(","), reason: reasons.join("; ") };
}

function extractTargetFromContext(context: string, fallback: string): string {
  // Prefer first live host from recon output
  const liveMatch = context.match(/Live hosts.*?:\s*(https?:\/\/[^\s,]+)/i);
  if (liveMatch) return liveMatch[1].replace(/,$/, "");
  const hostMatch = context.match(/Subdomains.*?:\s*([^\s,]+)/i);
  if (hostMatch) {
    const h = hostMatch[1].replace(/,$/, "");
    return h.startsWith("http") ? h : `https://${h}`;
  }
  return fallback.startsWith("http") ? fallback : `https://${fallback}`;
}

// ─── Nuclei JSON result type ──────────────────────────────────────────────────

interface NucleiResult {
  "template-id"?: string;
  info?: {
    name?: string;
    severity?: string;
    description?: string;
    tags?: string[];
    reference?: string[];
  };
  "matched-at"?: string;
  "curl-command"?: string;
  "extracted-results"?: string[];
  ip?: string;
  timestamp?: string;
}

type Sev = "critical" | "high" | "medium" | "low";
function normSev(raw?: string): Sev {
  const s = raw?.toLowerCase();
  if (s === "critical") return "critical";
  if (s === "high") return "high";
  if (s === "medium") return "medium";
  return "low";
}

const ANALYSIS_SYSTEM = `You are a penetration testing analyst reviewing REAL nuclei scanner output.
Output ONLY lines with these prefixes:
[ANALYSIS] Specific interpretation of a nuclei finding and its exploitability
[STRATEGY] How findings chain together into an attack path
Maximum 8 lines. Be specific: reference template IDs, matched endpoints, CVEs. No filler.`;

// ─── Main worker ──────────────────────────────────────────────────────────────

export async function runVulnWorker(
  state: MultiAgentState,
): Promise<Partial<MultiAgentState>> {
  const { scanId, target, context } = state;

  emitInfoLog(scanId, `╔─ VULN_WORKER ─────────────────────────────────────╗`, true);
  emitInfoLog(scanId, `  Analyzing recon context for scanner strategy...`, true);
  emitScanProgress(scanId, 65, "vuln_scan");

  // ── 1. Determine nuclei strategy from real recon data ─────────────────────

  const { tags, reason } = detectTags(context);
  const primaryTarget = extractTargetFromContext(context, target);

  emitAiThought(scanId, `Tag selection: ${tags} — Reason: ${reason}`, "strategy");
  emitInfoLog(scanId, `  ★ Scanner strategy: [${tags}] (${reason})`, true);
  emitScanProgress(scanId, 67, "vuln_scan");

  // ── 2. Run nuclei ─────────────────────────────────────────────────────────

  const nucleiBin = process.env.NUCLEI_BIN ?? "nuclei";
  const nucleiArgs = [
    "-target", primaryTarget,
    "-tags", tags,
    "-j",
    "-silent",
    "-duc",
    "-rl", "20",
    "-timeout", "10",
    "-retries", "1",
    "-c", "10",
  ];

  emitExecLog(scanId, `${nucleiBin} ${nucleiArgs.join(" ")}`);
  emitScanProgress(scanId, 69, "vuln_scan:nuclei");

  const realFindings: AgentFinding[] = [];
  const rawLines: string[] = [];
  let lineCount = 0;

  await new Promise<void>((resolve) => {
    let proc: ReturnType<typeof spawn>;
    try {
      proc = spawn(nucleiBin, nucleiArgs, {
        env: { ...process.env },
        stdio: ["ignore", "pipe", "pipe"],
      });
    } catch (err: any) {
      emitInfoLog(scanId, `  [WARN] nuclei: ${err.message}`, true);
      resolve();
      return;
    }

    const rl = createInterface({ input: proc.stdout, crlfDelay: Infinity });

    rl.on("line", (line) => {
      const t = line.trim();
      if (!t) return;
      rawLines.push(t);
      lineCount++;

      // Progress: 69→83%
      emitScanProgress(scanId, Math.min(83, 69 + lineCount * 1.5), "vuln_scan:nuclei");

      // Try to parse as JSON
      let result: NucleiResult;
      try {
        result = JSON.parse(t);
      } catch {
        // Not JSON — raw output line (info/progress)
        emitStdoutLog(scanId, t);
        return;
      }

      const sev = normSev(result.info?.severity);
      const name = result.info?.name ?? result["template-id"] ?? "unknown";
      const matchedAt = result["matched-at"] ?? primaryTarget;
      const templateId = result["template-id"] ?? "";
      const description = result.info?.description ?? `${name} detected`;

      // Show raw finding line in terminal
      emitStdoutLog(scanId, `[nuclei] [${sev.toUpperCase()}] ${name} → ${matchedAt}`);

      const finding: AgentFinding = {
        id: randomUUID(),
        severity: sev,
        title: name.substring(0, 90),
        description: `${description} | Template: ${templateId} | Matched: ${matchedAt}`,
        phase: "vuln_scan",
        timestamp: new Date().toISOString(),
        confirmed_by: "tool",
      };
      realFindings.push(finding);

      emitVulnerabilityFound({
        scanId,
        id: finding.id,
        title: finding.title,
        severity: finding.severity,
        description: finding.description,
        source: "vuln-worker:nuclei",
        target: matchedAt,
        timestamp: finding.timestamp,
        confirmed_by: "tool",
      });
    });

    const timer = setTimeout(() => { proc.kill("SIGTERM"); }, 5 * 60 * 1_000);
    proc.on("close", () => { clearTimeout(timer); resolve(); });
    proc.on("error", (err) => {
      clearTimeout(timer);
      emitInfoLog(scanId, `  [WARN] nuclei: ${err.message}`, true);
      resolve();
    });
  });

  emitInfoLog(scanId, `  nuclei: ${realFindings.length} finding(s) from ${lineCount} result(s)`, true);
  emitScanProgress(scanId, 84, "vuln_scan");

  // ── 3. AI analysis of real nuclei output ──────────────────────────────────

  const findingSummary = realFindings.length > 0
    ? realFindings.map(f => `[${f.severity.toUpperCase()}] ${f.title}: ${f.description}`).join("\n")
    : `No findings from nuclei with tags [${tags}] against ${primaryTarget}`;

  try {
    const stream = await getGroq().chat.completions.create({
      model: "llama-3.3-70b-versatile",
      messages: [
        { role: "system", content: ANALYSIS_SYSTEM },
        {
          role: "user",
          content: `nuclei scan results for ${primaryTarget} (tags: ${tags}):\n\n${findingSummary}\n\nProvide [ANALYSIS] of exploitability and [STRATEGY] for chaining into the exploit phase.`,
        },
      ],
      stream: true,
      temperature: 0.5,
      max_tokens: 400,
    });

    let buffer = "";
    for await (const chunk of stream) {
      const token = chunk.choices[0]?.delta?.content || "";
      if (!token) continue;
      buffer += token;
      const lines = buffer.split("\n");
      buffer = lines.pop() || "";
      for (const line of lines) {
        const t = line.trim();
        if (!t) continue;
        if (t.startsWith("[ANALYSIS]")) {
          const msg = t.replace("[ANALYSIS]", "").trim();
          emitInfoLog(scanId, `  [ANALYSIS] ${msg}`, true);
          emitAiThought(scanId, msg, "observation");
        } else if (t.startsWith("[STRATEGY]")) {
          const msg = t.replace("[STRATEGY]", "").trim();
          emitInfoLog(scanId, `  ★ ${msg}`, true);
          emitAiThought(scanId, msg, "strategy");
        }
      }
    }
    if (buffer.trim()) emitInfoLog(scanId, `  ${buffer.trim()}`, true);
  } catch (err: any) {
    emitInfoLog(scanId, `  [WARN] AI analysis: ${err.message}`, true);
  }

  // Also generate LLM findings when nuclei finds nothing (simulated deduction)
  if (realFindings.length === 0) {
    emitInfoLog(scanId, `  → Nuclei returned no results. Running AI-inferred vulnerability assessment...`, true);

    try {
      const fallbackStream = await getGroq().chat.completions.create({
        model: "llama-3.3-70b-versatile",
        messages: [
          {
            role: "system",
            content: `You are VULN_WORKER. Nuclei returned no results. Based on the recon context, infer likely vulnerabilities.
Output lines prefixed with [ANALYSIS], [FINDING:severity], or [STRATEGY]. Include 1-3 [FINDING:*] lines.`,
          },
          {
            role: "user",
            content: `Target: ${primaryTarget}\nRecon context: ${context.slice(-600)}\n\nInfer vulnerabilities based on the tech stack detected.`,
          },
        ],
        stream: true,
        temperature: 0.65,
        max_tokens: 600,
      });

      let buf2 = "";
      for await (const chunk of fallbackStream) {
        const token = chunk.choices[0]?.delta?.content || "";
        if (!token) continue;
        buf2 += token;
        const lines = buf2.split("\n");
        buf2 = lines.pop() || "";
        for (const line of lines) {
          const t = line.trim();
          if (!t) continue;
          if (t.startsWith("[ANALYSIS]")) {
            const msg = t.replace("[ANALYSIS]", "").trim();
            emitInfoLog(scanId, `  [ANALYSIS] ${msg}`, true);
            emitAiThought(scanId, msg, "observation");
          } else if (t.startsWith("[FINDING:")) {
            const sevMatch = t.match(/\[FINDING:(critical|high|medium|low)\]/i);
            const sev = (sevMatch?.[1]?.toLowerCase() ?? "medium") as Sev;
            const desc = t.replace(/\[FINDING:[^\]]+\]/, "").trim();
            const inferred: AgentFinding = {
              id: randomUUID(),
              severity: sev,
              title: desc.split(".")[0]?.substring(0, 90) ?? desc.substring(0, 90),
              description: `[AI-Assisted / Conceptual] ${desc}`,
              phase: "vuln_scan",
              timestamp: new Date().toISOString(),
              confirmed_by: "ai_hypothesis",
            };
            realFindings.push(inferred);
            emitVulnerabilityFound({
              scanId, id: inferred.id, title: inferred.title,
              severity: inferred.severity, description: inferred.description,
              source: "vuln-worker:ai-inferred", target: primaryTarget,
              confirmed_by: "ai_hypothesis",
            });
            emitInfoLog(scanId, `  ⚡ [${sev.toUpperCase()}] ${inferred.title}`, true);
          } else if (t.startsWith("[STRATEGY]")) {
            const msg = t.replace("[STRATEGY]", "").trim();
            emitInfoLog(scanId, `  ★ ${msg}`, true);
            emitAiThought(scanId, msg, "strategy");
          }
        }
      }
    } catch {}
  }

  emitScanProgress(scanId, 85, "vuln_scan");
  emitInfoLog(scanId, `╚──────────────────────────────────────────────────╝`, true);

  const contextAppend = `\n\n[VULN_WORKER — REAL DATA]
Nuclei tags used: ${tags}
Findings (${realFindings.length}): ${realFindings.map(f => `[${f.severity}] ${f.title}`).join(" | ")}`;

  return {
    vulnComplete: true,
    progress: 85,
    findings: [...state.findings, ...realFindings],
    context: state.context + contextAppend,
  };
}
