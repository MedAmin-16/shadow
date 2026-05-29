/**
 * reconAgent.ts — RECON_WORKER (Fully Autonomous, Fully Transparent)
 *
 * Phase structure per run:
 *   1. [THOUGHT]  — AI strategy preamble (Groq, ~150 tokens)
 *   2. [COMMAND]  — emitExecLog so user sees exact command
 *   3. spawn()    — real subfinder binary, stream each line via emitStdoutLog
 *   4. [ANALYSIS] — Groq interprets real subfinder output (~300 tokens)
 *   5. [COMMAND]  — httpx command shown
 *   6. spawn()    — real httpx binary, stream live hosts
 *   7. [ANALYSIS] — Groq interprets live hosts + tech stack (~350 tokens)
 */

import Groq from "groq-sdk";
import { spawn } from "child_process";
import { createInterface } from "readline";
import { writeFileSync, unlinkSync } from "fs";
import { tmpdir } from "os";
import { join } from "path";
import {
  emitAiThought,
  emitInfoLog,
  emitExecLog,
  emitStdoutLog,
  emitScanProgress,
} from "../sockets/socketManager";
import type { MultiAgentState } from "./agentState";

function getGroq() {
  return new Groq({ apiKey: process.env.GROQ_API_KEY || "missing" });
}

const ANALYSIS_SYSTEM = `You are a penetration testing analyst reviewing REAL tool output.
Output ONLY lines with these prefixes — nothing else:
[THOUGHT] Internal reasoning about what the data means tactically
[ANALYSIS] Specific interpretation of a finding in the real output
[STRATEGY] Tactical implication or next step based on what you see

Rules:
- Maximum 6 lines total
- Be specific: reference actual hostnames, status codes, technologies from the output
- No filler. No "great work". No repetition.
- If output is empty, say so and suggest why`;

const PREAMBLE_SYSTEM = `You are RECON_WORKER, an elite reconnaissance agent.
Before running your tools, output your strategy in 3-4 lines.
Output ONLY lines prefixed with [THOUGHT].
Be specific about what you expect to find and why.`;

// ─── Binary resolution ────────────────────────────────────────────────────────

function resolveBin(name: string): string {
  return process.env[`${name.toUpperCase()}_BIN`] ?? name;
}

// ─── Tool helpers ─────────────────────────────────────────────────────────────

async function spawnStream(
  scanId: string,
  bin: string,
  args: string[],
  timeoutMs: number,
  onLine: (line: string) => void,
): Promise<boolean> {
  return new Promise((resolve) => {
    let proc: ReturnType<typeof spawn>;
    try {
      proc = spawn(bin, args, { env: { ...process.env }, stdio: ["ignore", "pipe", "pipe"] });
    } catch (err: any) {
      emitInfoLog(scanId, `  [WARN] Could not spawn ${bin}: ${err.message}`, true);
      resolve(false);
      return;
    }

    const rl = createInterface({ input: proc.stdout, crlfDelay: Infinity });
    rl.on("line", (line) => { const t = line.trim(); if (t) onLine(t); });

    const timer = setTimeout(() => { proc.kill("SIGTERM"); }, timeoutMs);
    proc.on("close", () => { clearTimeout(timer); resolve(true); });
    proc.on("error", (err) => {
      clearTimeout(timer);
      emitInfoLog(scanId, `  [WARN] ${bin}: ${err.message}`, true);
      resolve(false);
    });
  });
}

async function streamGroqAnalysis(
  scanId: string,
  prompt: string,
  systemPrompt: string,
  maxTokens: number,
): Promise<string> {
  let full = "";
  try {
    const stream = await getGroq().chat.completions.create({
      model: "llama-3.3-70b-versatile",
      messages: [
        { role: "system", content: systemPrompt },
        { role: "user", content: prompt },
      ],
      stream: true,
      temperature: 0.5,
      max_tokens: maxTokens,
    });

    let buffer = "";
    for await (const chunk of stream) {
      const token = chunk.choices[0]?.delta?.content || "";
      if (!token) continue;
      buffer += token;
      full += token;

      const lines = buffer.split("\n");
      buffer = lines.pop() || "";

      for (const line of lines) {
        const t = line.trim();
        if (!t) continue;
        if (t.startsWith("[THOUGHT]")) {
          emitAiThought(scanId, t.replace("[THOUGHT]", "").trim(), "thought");
        } else if (t.startsWith("[ANALYSIS]")) {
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
    emitInfoLog(scanId, `  [WARN] AI analysis error: ${err.message}`, true);
  }
  return full;
}

// ─── Main worker ──────────────────────────────────────────────────────────────

export async function runReconWorker(
  state: MultiAgentState,
): Promise<Partial<MultiAgentState>> {
  const { scanId, target, cycleCount } = state;
  const isCycle = cycleCount > 0;

  let domain: string;
  try {
    domain = new URL(target.startsWith("http") ? target : `https://${target}`).hostname;
  } catch {
    domain = target;
  }

  emitInfoLog(scanId, `╔─ RECON_WORKER ──────────────────────────────────╗`, true);
  emitInfoLog(scanId, `  Target: ${domain}${isCycle ? ` (CYCLE ${cycleCount})` : ""}`, true);
  emitScanProgress(scanId, isCycle ? 10 : 5, "passive_recon");

  // ── 1. AI preamble ─────────────────────────────────────────────────────────

  await streamGroqAnalysis(
    scanId,
    `I am about to run passive reconnaissance on: ${domain}
${isCycle ? `This is cycle ${cycleCount}. Previous context summary: ${state.context.slice(-300)}` : ""}
State my 3-step recon strategy using [THOUGHT] lines only.`,
    PREAMBLE_SYSTEM,
    150,
  );

  // ── 2. Subfinder ───────────────────────────────────────────────────────────

  const sfBin = resolveBin("subfinder");
  const sfArgs = ["-d", domain, "-silent", "-duc"];
  emitExecLog(scanId, `${sfBin} ${sfArgs.join(" ")}`);
  emitScanProgress(scanId, 8, "passive_recon:subfinder");

  const subdomains: string[] = [domain];
  let sfLineCount = 0;

  const sfOk = await spawnStream(scanId, sfBin, sfArgs, 90_000, (line) => {
    subdomains.push(line);
    emitStdoutLog(scanId, line);
    sfLineCount++;
    emitScanProgress(scanId, Math.min(30, 8 + sfLineCount * 2), "passive_recon:subfinder");
  });

  if (!sfOk || sfLineCount === 0) {
    emitInfoLog(scanId, `  subfinder: no output or binary unavailable — using root domain only`, true);
  } else {
    emitInfoLog(scanId, `  subfinder: ${sfLineCount} subdomain(s) found`, true);
  }

  // AI analysis of subdomains
  emitScanProgress(scanId, 32, "passive_recon");
  await streamGroqAnalysis(
    scanId,
    `subfinder discovered these subdomains for ${domain}:\n${subdomains.slice(0, 30).join("\n")}\n\nProvide [ANALYSIS] of attack surface and [STRATEGY] for next step.`,
    ANALYSIS_SYSTEM,
    280,
  );

  // ── 3. httpx — probe live hosts ────────────────────────────────────────────

  emitScanProgress(scanId, 38, "active_probe");

  // Write hosts to temp file
  const uniqHosts = [...new Set(subdomains)].slice(0, 50);
  const tmpFile = join(tmpdir(), `shadow-recon-${scanId}-${Date.now()}.txt`);
  try { writeFileSync(tmpFile, uniqHosts.join("\n") + "\n", "utf8"); } catch {}

  const hxBin = resolveBin("httpx");
  const hxArgs = [
    "-l", tmpFile,
    "-silent", "-status-code", "-title", "-tech-detect", "-no-color",
    "-timeout", "8", "-retries", "1", "-rl", "30",
  ];
  emitExecLog(scanId, `${hxBin} ${hxArgs.join(" ")}`);
  emitScanProgress(scanId, 40, "active_probe:httpx");

  const liveHosts: string[] = [];
  const techLines: string[] = [];
  let hxLineCount = 0;

  const hxOk = await spawnStream(scanId, hxBin, hxArgs, 90_000, (line) => {
    liveHosts.push(line);
    techLines.push(line);
    emitStdoutLog(scanId, line);
    hxLineCount++;
    emitScanProgress(scanId, Math.min(60, 40 + hxLineCount * 3), "active_probe:httpx");
  });

  if (!hxOk || hxLineCount === 0) {
    emitInfoLog(scanId, `  httpx: no live hosts detected or binary unavailable`, true);
    liveHosts.push(domain);
  } else {
    emitInfoLog(scanId, `  httpx: ${hxLineCount} live host(s) confirmed`, true);
  }

  try { unlinkSync(tmpFile); } catch {}

  // AI analysis of live hosts + tech stack
  emitScanProgress(scanId, 62, "active_probe");
  await streamGroqAnalysis(
    scanId,
    `httpx probed ${uniqHosts.length} host(s) and returned:\n${techLines.slice(0, 20).join("\n")}\n\nProvide [ANALYSIS] of each interesting host and [STRATEGY] for vulnerability scanning priority.`,
    ANALYSIS_SYSTEM,
    350,
  );

  emitScanProgress(scanId, 65, "active_probe");
  emitInfoLog(scanId, `╚──────────────────────────────────────────────────╝`, true);

  const contextAppend = `\n\n[RECON_WORKER — REAL DATA]
Subdomains (${subdomains.length}): ${subdomains.slice(0, 20).join(", ")}
Live hosts (${liveHosts.length}): ${liveHosts.slice(0, 10).join(", ")}
Tech detected: ${techLines.slice(0, 8).join(" | ")}`;

  return {
    reconComplete: true,
    progress: 65,
    context: state.context + contextAppend,
  };
}
