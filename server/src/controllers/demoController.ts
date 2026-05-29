/**
 * demoController.ts — SHADOW-AGENT Cinematic Demo Runner
 *
 * Orchestrates a fully scripted but AI-powered demo of the multi-agent system:
 *  - Realistic mock tool output (subfinder, httpx, nuclei, dalfox)
 *  - Real Groq AI calls for THOUGHT / ANALYSIS / STRATEGY responses
 *  - Correct socket event sequence so all UI elements animate
 *
 * Target: priority-target.com (fictional, safe to demo)
 */

import type { Request, Response } from "express";
import { randomUUID } from "crypto";
import Groq from "groq-sdk";
import {
  emitInfoLog,
  emitExecLog,
  emitStdoutLog,
  emitAiThought,
  emitScanProgress,
  emitVulnerabilityFound,
  emitScanCompleted,
} from "../sockets/socketManager";

function getGroq() {
  return new Groq({ apiKey: process.env.GROQ_API_KEY || "missing" });
}

function delay(ms: number) {
  return new Promise<void>(r => setTimeout(r, ms));
}

// ─── Realistic mock datasets ──────────────────────────────────────────────────

const DEMO_TARGET     = "priority-target.com";
const DEMO_SUBDOMAINS = [
  "admin.priority-target.com",
  "api.priority-target.com",
  "dev.priority-target.com",
  "mail.priority-target.com",
  "portal.priority-target.com",
  "staging.priority-target.com",
  "vpn.priority-target.com",
  "assets.priority-target.com",
];

const DEMO_HTTPX = [
  "https://admin.priority-target.com [200] [Admin Dashboard] [WordPress 6.3,PHP 8.1]",
  "https://api.priority-target.com [200] [API Gateway] [Express 4.18,Node.js 20]",
  "https://portal.priority-target.com [200] [Customer Portal] [PHP 8.1,MySQL]",
  "https://staging.priority-target.com [403] [Staging Env — Restricted]",
  "https://dev.priority-target.com [401] [Dev Server — Auth Required]",
];

const DEMO_NUCLEI = [
  `[nuclei] [CRITICAL] sql-injection-generic → https://api.priority-target.com/v1/users?id=1`,
  `[nuclei] [HIGH] wordpress-outdated-version:6.3 → https://admin.priority-target.com`,
  `[nuclei] [HIGH] default-wordpress-credentials → https://admin.priority-target.com/wp-admin`,
  `[nuclei] [MEDIUM] git-config-exposure → https://dev.priority-target.com/.git/config`,
  `[nuclei] [MEDIUM] php-error-disclosure → https://portal.priority-target.com/index.php`,
];

const DEMO_DALFOX = [
  `[I] Init target: https://portal.priority-target.com/search?q=test`,
  `[I] Scanning for reflected XSS parameters...`,
  `[W] Testing https://portal.priority-target.com/search?q=<script>alert(1)</script>`,
  `[W] Testing https://portal.priority-target.com/search?q="><img src=x onerror=alert(1)>`,
  `[W] Testing https://portal.priority-target.com/search?q=javascript:alert(document.domain)`,
  `[V] Reflected XSS found on parameter: q`,
  `[V] Payload: https://portal.priority-target.com/search?q="><script>alert(document.cookie)</script>`,
  `[I] Scan complete — 1 vulnerability found`,
];

// ─── Groq streaming helper ────────────────────────────────────────────────────

async function streamGroqToSocket(
  scanId: string,
  systemPrompt: string,
  userPrompt: string,
  maxTokens: number,
) {
  try {
    const stream = await getGroq().chat.completions.create({
      model: "llama-3.3-70b-versatile",
      messages: [
        { role: "system", content: systemPrompt },
        { role: "user", content: userPrompt },
      ],
      stream: true,
      temperature: 0.55,
      max_tokens: maxTokens,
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
        } else if (t.startsWith("[DECISION]")) {
          const msg = t.replace("[DECISION]", "").trim();
          emitInfoLog(scanId, `  → Decision: ${msg}`, true);
        } else if (t.length > 3) {
          emitInfoLog(scanId, `  ${t}`, true);
        }
      }
    }
    if (buffer.trim()) emitInfoLog(scanId, `  ${buffer.trim()}`, true);
  } catch (err: any) {
    emitInfoLog(scanId, `  [AI] ${err.message || "stream error"}`, true);
  }
}

// ─── Main demo runner ─────────────────────────────────────────────────────────

async function runDemo(scanId: string) {

  // ══════════════════════════════════════════════════════════
  //  BOOT SEQUENCE
  // ══════════════════════════════════════════════════════════
  emitInfoLog(scanId, `╔══════════════════════════════════════════════╗`, true);
  emitInfoLog(scanId, `  SHADOW-AGENT v4.1 — DEMO MODE                `, true);
  emitInfoLog(scanId, `  Target  : ${DEMO_TARGET}                      `, true);
  emitInfoLog(scanId, `  Mode    : FULL PENTEST                        `, true);
  emitInfoLog(scanId, `  Workers : SUPERVISOR → RECON → VULN → EXPLOIT `, true);
  emitInfoLog(scanId, `╚══════════════════════════════════════════════╝`, true);
  emitScanProgress(scanId, 2, "supervisor");
  await delay(600);

  // ══════════════════════════════════════════════════════════
  //  SUPERVISOR — initial routing
  // ══════════════════════════════════════════════════════════
  emitInfoLog(scanId, `╔─ SUPERVISOR ──────────────────────────────────╗`, true);
  emitInfoLog(scanId, `  Analyzing mission parameters...`, true);
  emitScanProgress(scanId, 3, "supervisor");

  await streamGroqToSocket(
    scanId,
    `You are SHADOW-SUPERVISOR, the master orchestrator of a multi-agent penetration testing system.
Output ONLY lines prefixed with [THOUGHT], [STRATEGY], or [DECISION].
Be specific, tactical, and concise. Maximum 5 lines. End with exactly one [DECISION] line.`,
    `New mission started. Target: ${DEMO_TARGET}. No phases completed. Recon not yet done. Decide which worker to activate first.`,
    200,
  );

  emitInfoLog(scanId, `  → Routing to: RECON_WORKER`, true);
  emitInfoLog(scanId, `╚──────────────────────────────────────────────╝`, true);
  emitScanProgress(scanId, 5, "supervisor");
  await delay(400);

  // ══════════════════════════════════════════════════════════
  //  RECON_WORKER — Phase 1: subfinder
  // ══════════════════════════════════════════════════════════
  emitInfoLog(scanId, `╔─ RECON_WORKER ─────────────────────────────────╗`, true);
  emitInfoLog(scanId, `  Target: ${DEMO_TARGET}`, true);
  emitScanProgress(scanId, 6, "passive_recon");

  await streamGroqToSocket(
    scanId,
    `You are RECON_WORKER. State your reconnaissance strategy using [THOUGHT] lines only. 3 lines maximum. Be tactical.`,
    `Starting passive recon on ${DEMO_TARGET}. Enumerate subdomains, find attack surface.`,
    150,
  );

  await delay(300);

  // subfinder command
  emitExecLog(scanId, `subfinder -d ${DEMO_TARGET} -silent -duc`);
  emitScanProgress(scanId, 8, "passive_recon:subfinder");
  await delay(800);

  // stream subdomains with slight jitter
  for (const sub of DEMO_SUBDOMAINS) {
    emitStdoutLog(scanId, sub);
    await delay(120 + Math.random() * 80);
  }
  emitInfoLog(scanId, `  subfinder: ${DEMO_SUBDOMAINS.length} subdomain(s) found`, true);
  emitScanProgress(scanId, 28, "passive_recon");
  await delay(400);

  // subfinder AI analysis
  await streamGroqToSocket(
    scanId,
    `You are a penetration testing analyst. Given real subfinder output, provide ONLY [ANALYSIS] and [STRATEGY] lines. Maximum 4 lines. Reference specific subdomains.`,
    `subfinder discovered these subdomains for ${DEMO_TARGET}:\n${DEMO_SUBDOMAINS.join("\n")}\n\nAnalyze attack surface and state next step.`,
    250,
  );

  await delay(400);

  // ──────────────────────────────────────────────────────────
  //  RECON_WORKER — Phase 2: httpx
  // ──────────────────────────────────────────────────────────
  emitScanProgress(scanId, 32, "active_probe");

  emitExecLog(scanId, `httpx -l /tmp/shadow-recon-${scanId}.txt -silent -status-code -title -tech-detect -no-color -timeout 8`);
  emitScanProgress(scanId, 35, "active_probe:httpx");
  await delay(700);

  for (const line of DEMO_HTTPX) {
    emitStdoutLog(scanId, line);
    await delay(160 + Math.random() * 100);
  }
  emitInfoLog(scanId, `  httpx: 5 live host(s) confirmed`, true);
  emitScanProgress(scanId, 58, "active_probe");
  await delay(300);

  await streamGroqToSocket(
    scanId,
    `You are a penetration testing analyst. Given real httpx output, provide ONLY [ANALYSIS] and [STRATEGY] lines. Maximum 5 lines. Reference specific hosts and tech stack detected.`,
    `httpx confirmed these live hosts for ${DEMO_TARGET}:\n${DEMO_HTTPX.join("\n")}\n\nAnalyze which hosts are most valuable and why. State vulnerability scanning strategy.`,
    300,
  );

  emitScanProgress(scanId, 62, "active_probe");
  emitInfoLog(scanId, `╚──────────────────────────────────────────────╝`, true);
  await delay(500);

  // ══════════════════════════════════════════════════════════
  //  SUPERVISOR — route to VULN
  // ══════════════════════════════════════════════════════════
  emitInfoLog(scanId, `╔─ SUPERVISOR ──────────────────────────────────╗`, true);
  emitInfoLog(scanId, `  Recon complete — analyzing findings...`, true);
  emitScanProgress(scanId, 63, "supervisor");

  await streamGroqToSocket(
    scanId,
    `You are SHADOW-SUPERVISOR. Output ONLY [THOUGHT], [STRATEGY], and exactly one [DECISION] line. Max 4 lines.`,
    `Recon complete. Found ${DEMO_SUBDOMAINS.length} subdomains, 5 live hosts including WordPress admin panel, Node.js API, PHP portal. SQL-prone API endpoint detected. What worker to activate next?`,
    180,
  );

  emitInfoLog(scanId, `  → Routing to: VULN_WORKER`, true);
  emitInfoLog(scanId, `╚──────────────────────────────────────────────╝`, true);
  emitScanProgress(scanId, 65, "supervisor");
  await delay(400);

  // ══════════════════════════════════════════════════════════
  //  VULN_WORKER — nuclei scan
  // ══════════════════════════════════════════════════════════
  emitInfoLog(scanId, `╔─ VULN_WORKER ──────────────────────────────────╗`, true);
  emitInfoLog(scanId, `  WordPress + PHP + API stack detected — targeting relevant CVEs`, true);
  emitScanProgress(scanId, 66, "vuln_scan");

  await streamGroqToSocket(
    scanId,
    `You are VULN_WORKER. State your vulnerability scanning strategy in 2-3 [THOUGHT] lines. Be specific about template selection.`,
    `WordPress 6.3 admin panel, Node.js API with query parameters, PHP portal detected. Select nuclei tags for maximum coverage.`,
    150,
  );

  await delay(300);

  // nuclei command
  emitExecLog(scanId, `nuclei -target https://api.priority-target.com -tags cve,api,sql,exposure -j -silent -duc -rl 20 -timeout 10`);
  emitScanProgress(scanId, 68, "vuln_scan:nuclei");
  await delay(900);

  // stream nuclei findings
  for (const line of DEMO_NUCLEI) {
    emitStdoutLog(scanId, line);
    await delay(350 + Math.random() * 200);

    // Emit as actual findings for the right panel
    const sevMatch = line.match(/\[(CRITICAL|HIGH|MEDIUM|LOW)\]/);
    const sev = (sevMatch?.[1]?.toLowerCase() ?? "medium") as "critical" | "high" | "medium" | "low";
    const nameMatch = line.match(/\] ([^\]→]+) →/);
    const name = nameMatch?.[1]?.trim() ?? "Vulnerability detected";
    const targetMatch = line.match(/→ (.+)$/);
    const target = targetMatch?.[1]?.trim() ?? DEMO_TARGET;

    emitVulnerabilityFound({
      scanId,
      id: randomUUID(),
      title: name,
      severity: sev,
      description: `Detected by nuclei scanner. Matched at: ${target}`,
      source: "demo:nuclei",
      target,
      timestamp: new Date().toISOString(),
    });
  }

  emitInfoLog(scanId, `  nuclei: ${DEMO_NUCLEI.length} finding(s) detected`, true);
  emitScanProgress(scanId, 82, "vuln_scan");
  await delay(400);

  // nuclei AI analysis
  await streamGroqToSocket(
    scanId,
    `You are a penetration testing analyst reviewing REAL nuclei scanner output. Output ONLY [ANALYSIS] and [STRATEGY] lines. Max 6 lines. Reference specific CVEs, template IDs, and endpoints. Explain attack chain implications.`,
    `nuclei scan results:\n${DEMO_NUCLEI.join("\n")}\n\nAnalyze exploitability of each finding and the overall attack chain.`,
    380,
  );

  emitScanProgress(scanId, 84, "vuln_scan");
  emitInfoLog(scanId, `╚──────────────────────────────────────────────╝`, true);
  await delay(500);

  // ══════════════════════════════════════════════════════════
  //  SUPERVISOR — route to EXPLOIT
  // ══════════════════════════════════════════════════════════
  emitInfoLog(scanId, `╔─ SUPERVISOR ──────────────────────────────────╗`, true);
  emitInfoLog(scanId, `  Critical/High findings confirmed — assessing exploit viability...`, true);
  emitScanProgress(scanId, 85, "supervisor");

  await streamGroqToSocket(
    scanId,
    `You are SHADOW-SUPERVISOR. Output ONLY [THOUGHT], [STRATEGY], and exactly one [DECISION] line. Max 4 lines.`,
    `Vuln scan found CRITICAL SQL injection on api.priority-target.com, HIGH WordPress 6.3 outdated, HIGH default credentials, MEDIUM git exposure. XSS vectors present on portal. Activate exploit worker?`,
    180,
  );

  emitInfoLog(scanId, `  → Routing to: EXPLOIT_WORKER`, true);
  emitInfoLog(scanId, `╚──────────────────────────────────────────────╝`, true);
  emitScanProgress(scanId, 86, "supervisor");
  await delay(400);

  // ══════════════════════════════════════════════════════════
  //  EXPLOIT_WORKER — dalfox + chain narrative
  // ══════════════════════════════════════════════════════════
  emitInfoLog(scanId, `╔─ EXPLOIT_WORKER ───────────────────────────────╗`, true);
  emitInfoLog(scanId, `  XSS vectors detected on portal — launching dalfox`, true);
  emitInfoLog(scanId, `  SQLi confirmed on API — initiating exploit chain`, true);
  emitScanProgress(scanId, 87, "exploit_chain");
  await delay(300);

  // dalfox command
  emitExecLog(scanId, `dalfox url https://portal.priority-target.com/search?q=test --silence --no-color --timeout 20 --delay 200`);
  emitScanProgress(scanId, 88, "exploit_chain:dalfox");
  await delay(600);

  // stream dalfox output
  for (const line of DEMO_DALFOX) {
    emitStdoutLog(scanId, line);
    await delay(220 + Math.random() * 150);
  }
  emitScanProgress(scanId, 93, "exploit_chain");
  await delay(300);

  // Confirmed XSS finding → right panel
  const xssId = randomUUID();
  emitVulnerabilityFound({
    scanId,
    id: xssId,
    title: "Reflected XSS Confirmed — /search?q=",
    severity: "high",
    description: "dalfox confirmed reflected XSS on parameter 'q' at https://portal.priority-target.com/search. Payload executes document.cookie exfiltration.",
    source: "demo:dalfox",
    target: "https://portal.priority-target.com/search",
    timestamp: new Date().toISOString(),
  });

  // Confirmed SQLi finding → right panel
  const sqliId = randomUUID();
  emitVulnerabilityFound({
    scanId,
    id: sqliId,
    title: "SQL Injection Confirmed — /v1/users?id=",
    severity: "critical",
    description: "Boolean-blind SQL injection confirmed on 'id' parameter. Database fingerprinted as MySQL 8.0. Data extraction possible.",
    source: "demo:sqlmap",
    target: "https://api.priority-target.com/v1/users",
    timestamp: new Date().toISOString(),
  });

  await delay(200);

  // AI exploit chain + tickets
  await streamGroqToSocket(
    scanId,
    `You are a penetration testing analyst reviewing real exploit tool output.
Output ONLY lines with these prefixes:
[ANALYSIS] Specific interpretation of confirmed vulnerabilities
[FINDING:critical] A newly confirmed critical finding  
[FINDING:high] A confirmed high finding
[TICKET] Blue Guard defense ticket: title — remediation steps (be specific)
[STRATEGY] Full attack chain from recon to impact

Rules: Every CRITICAL/HIGH needs a [TICKET]. End with one [STRATEGY]. Max 10 lines. Be specific about payloads, CVEs, business impact.`,
    `dalfox confirmed Reflected XSS on https://portal.priority-target.com/search?q= (payload: "><script>alert(document.cookie)</script>)
nuclei confirmed SQLi on https://api.priority-target.com/v1/users?id=1
WordPress 6.3 with default credentials on admin panel
Exposed .git/config on dev subdomain

Provide analysis, Blue Guard tickets, and full attack chain.`,
    600,
  );

  emitScanProgress(scanId, 98, "exploit_chain");
  emitInfoLog(scanId, `╚──────────────────────────────────────────────╝`, true);
  await delay(400);

  // ══════════════════════════════════════════════════════════
  //  SUPERVISOR — mission complete
  // ══════════════════════════════════════════════════════════
  emitInfoLog(scanId, `╔─ SUPERVISOR ──────────────────────────────────╗`, true);
  emitInfoLog(scanId, `  All workers complete. Consolidating mission report...`, true);
  emitScanProgress(scanId, 99, "supervisor");

  await streamGroqToSocket(
    scanId,
    `You are SHADOW-SUPERVISOR completing a mission debrief. Output ONLY [THOUGHT] and [STRATEGY] lines. Max 3 lines. Summarize what was found and confirmed.`,
    `Mission complete. Found ${DEMO_NUCLEI.length} nuclei findings, confirmed XSS and SQL injection via exploit tools, 8 subdomains discovered. All findings synced to Blue Guard.`,
    200,
  );

  emitInfoLog(scanId, `  → Decision: END — Mission objectives achieved`, true);
  emitInfoLog(scanId, `╚──────────────────────────────────────────────╝`, true);
  await delay(300);

  // ══════════════════════════════════════════════════════════
  //  MISSION COMPLETE
  // ══════════════════════════════════════════════════════════
  emitInfoLog(scanId, ``, true);
  emitInfoLog(scanId, `[COMPLETE] Mission finished. All workers de-activated.`, true);
  emitInfoLog(scanId, `[SUMMARY] Critical: 1 | High: 3 | Medium: 2 | Total: 6`, true);
  emitInfoLog(scanId, `[BLUEGUARD] Defense tickets created. Findings pushed to Blue Guard.`, true);
  emitScanProgress(scanId, 100, "complete");

  emitScanCompleted({ jobId: scanId, status: "completed", target: DEMO_TARGET });
}

// ─── HTTP handler ─────────────────────────────────────────────────────────────

export async function launchDemo(req: Request, res: Response) {
  const scanId = randomUUID();

  // Respond immediately — client subscribes then we start streaming
  res.json({ scanId, target: DEMO_TARGET, mode: "full", status: "demo_launched" });

  // Small delay so client can join the socket room before events fire
  setTimeout(() => {
    runDemo(scanId).catch(err => {
      console.error("[DemoController] Demo error:", err);
      emitInfoLog(scanId, `[ERROR] Demo failed: ${err.message}`, true);
    });
  }, 800);
}
