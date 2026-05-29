/**
 * supervisorAgent.ts
 *
 * Master Orchestrator — The Brain of the multi-agent system.
 * Analyzes current graph state and decides which worker to activate next.
 * Can trigger cycles (route back to earlier workers) when new intelligence warrants it.
 *
 * Emits: [STRATEGY], [THOUGHT]  via emitAiThought
 */

import Groq from "groq-sdk";
import {
  emitAiThought,
  emitInfoLog,
  emitScanProgress,
} from "../sockets/socketManager";
import type { MultiAgentState } from "./agentState";

function getGroq() {
  return new Groq({ apiKey: process.env.GROQ_API_KEY || "missing" });
}

const SUPERVISOR_SYSTEM = `You are SHADOW-SUPERVISOR, the master orchestrator of a multi-agent penetration testing system.

Your job is to:
1. Analyze the current mission state and findings from your specialist workers
2. Decide which worker to activate next (or end the mission)
3. Identify if new findings warrant cycling back to an earlier phase
4. Produce high-level strategic thinking

You control three specialist workers:
- RECON_WORKER: passive/active discovery, subdomain mapping, fingerprinting
- VULN_WORKER: vulnerability scanning, CVE matching, fuzzing
- EXPLOIT_WORKER: PoC generation, exploit chaining, Blue Guard ticket creation

Output ONLY lines prefixed with:
[THOUGHT] Your internal analysis of the mission state
[STRATEGY] A high-level tactical decision or rationale
[DECISION] One of: RECON | VULN | EXPLOIT | END | CYCLE_RECON | CYCLE_VULN

Rules:
- Output exactly ONE [DECISION] line — this is your routing command
- Use CYCLE_RECON if vuln findings suggest unexplored subdomains worth rescanning
- Use CYCLE_VULN if exploit results reveal new attack surfaces to scan
- Use END when mission objectives are met or mode limits are reached
- Be concise — 4-8 lines total
- Think like a senior red team lead directing a live operation`;

export type SupervisorDecision =
  | "RECON"
  | "VULN"
  | "EXPLOIT"
  | "END"
  | "CYCLE_RECON"
  | "CYCLE_VULN";

export async function runSupervisor(
  state: MultiAgentState
): Promise<Partial<MultiAgentState>> {
  const { scanId, target, mode, findings, context, reconComplete, vulnComplete, exploitComplete, cycleCount } = state;

  // Emit supervisor activation
  emitInfoLog(scanId, `╔─ SUPERVISOR ─────────────────────────────────╗`, true);
  emitInfoLog(scanId, `  Analyzing mission state...`, true);
  emitScanProgress(scanId, state.progress, "supervisor");

  const missionBrief = `
TARGET: ${target}
MODE: ${mode}
CYCLE COUNT: ${cycleCount}

COMPLETED PHASES: ${[
    reconComplete ? "RECON" : null,
    vulnComplete  ? "VULN"  : null,
    exploitComplete ? "EXPLOIT" : null,
  ].filter(Boolean).join(", ") || "none"}

TOTAL FINDINGS: ${findings.length}
CRITICAL: ${findings.filter(f => f.severity === "critical").length}
HIGH: ${findings.filter(f => f.severity === "high").length}

CONTEXT DIGEST:
${context.slice(-800) || "No context yet — mission just started."}

MODE CONSTRAINTS:
- recon: RECON only
- probe: RECON + VULN
- scan: RECON + VULN + partial EXPLOIT (tickets only)
- full: all workers + cycles allowed
`;

  let decision: SupervisorDecision = "END";
  let fullText = "";

  try {
    const stream = await getGroq().chat.completions.create({
      model: "llama-3.3-70b-versatile",
      messages: [
        { role: "system", content: SUPERVISOR_SYSTEM },
        { role: "user", content: missionBrief },
      ],
      stream: true,
      temperature: 0.4,
      max_tokens: 400,
    });

    let buffer = "";

    for await (const chunk of stream) {
      const token = chunk.choices[0]?.delta?.content || "";
      if (!token) continue;
      buffer += token;
      fullText += token;

      const lines = buffer.split("\n");
      buffer = lines.pop() || "";

      for (const line of lines) {
        const t = line.trim();
        if (!t) continue;

        if (t.startsWith("[THOUGHT]")) {
          const msg = t.replace("[THOUGHT]", "").trim();
          emitAiThought(scanId, msg, "thought");
        } else if (t.startsWith("[STRATEGY]")) {
          const msg = t.replace("[STRATEGY]", "").trim();
          emitAiThought(scanId, msg, "strategy");
          emitInfoLog(scanId, `  ★ ${msg}`, true);
        } else if (t.startsWith("[DECISION]")) {
          const raw = t.replace("[DECISION]", "").trim().toUpperCase();
          if (["RECON", "VULN", "EXPLOIT", "END", "CYCLE_RECON", "CYCLE_VULN"].includes(raw)) {
            decision = raw as SupervisorDecision;
          }
        }
      }
    }

    // Flush remaining buffer
    if (buffer.trim().startsWith("[DECISION]")) {
      const raw = buffer.replace("[DECISION]", "").trim().toUpperCase();
      if (["RECON", "VULN", "EXPLOIT", "END", "CYCLE_RECON", "CYCLE_VULN"].includes(raw)) {
        decision = raw as SupervisorDecision;
      }
    }

  } catch (err: any) {
    // Fallback: determine decision from state
    if (!reconComplete) decision = "RECON";
    else if (!vulnComplete && mode !== "recon") decision = "VULN";
    else if (!exploitComplete && mode === "full") decision = "EXPLOIT";
    else decision = "END";

    emitInfoLog(scanId, `  [SUPERVISOR] Fallback routing: ${decision}`, true);
  }

  // Override cycles if mode doesn't allow them or we've cycled too many times
  if ((decision === "CYCLE_RECON" || decision === "CYCLE_VULN") && (mode !== "full" || cycleCount >= 1)) {
    // Degrade to normal next step
    if (!vulnComplete && mode !== "recon") decision = "VULN";
    else if (!exploitComplete && mode === "full") decision = "EXPLOIT";
    else decision = "END";
  }

  emitInfoLog(scanId, `  → Routing to: ${decision}`, true);
  emitInfoLog(scanId, `╚──────────────────────────────────────────────╝`, true);

  return { supervisorDecision: decision, context: state.context + `\n[SUPERVISOR] Decided: ${decision}` };
}
