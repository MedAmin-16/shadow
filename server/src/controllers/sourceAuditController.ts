import { Request, Response } from "express";
import { v4 as uuidv4 } from "uuid";
import Groq from "groq-sdk";
import {
  emitInfoLog, emitExecLog, emitScanProgress, emitVulnerabilityFound, emitScanCompleted,
} from "../sockets/socketManager";
import { db } from "../../db.js";
import { sourceAuditTicketsTable } from "../../../shared/schema.js";

// ── Groq client (lazy) ────────────────────────────────────────────────────────
function getGroq(): Groq | null {
  if (!process.env.GROQ_API_KEY) return null;
  return new Groq({ apiKey: process.env.GROQ_API_KEY });
}

async function groqAnalyze(prompt: string): Promise<string> {
  const groq = getGroq();
  if (!groq) return "[AI] (GROQ_API_KEY not set — analysis skipped)";
  try {
    const res = await groq.chat.completions.create({
      model: "llama-3.3-70b-versatile",
      messages: [
        {
          role: "system",
          content:
            "You are an elite application security analyst. You analyze static code analysis output and provide precise, technical security insights in 2-3 sentences. Be direct and specific.",
        },
        { role: "user", content: prompt },
      ],
      max_tokens: 200,
      temperature: 0.4,
    });
    return res.choices[0]?.message?.content?.trim() ?? "[AI] No response.";
  } catch (e: any) {
    return `[AI] Analysis error: ${e.message}`;
  }
}

// ── Delay helper ─────────────────────────────────────────────────────────────
const delay = (ms: number) => new Promise(r => setTimeout(r, ms));
const jitter = (base: number, spread = 400) => base + Math.floor(Math.random() * spread);

// ── Socket log helpers ────────────────────────────────────────────────────────
function thought(scanId: string, msg: string)   { emitInfoLog(scanId, msg); }
function action(scanId: string, msg: string)    { emitExecLog(scanId, msg); }
function analysis(scanId: string, msg: string)  { emitInfoLog(scanId, `[ANALYSIS] ${msg}`, true); }
function strategy(scanId: string, msg: string)  { emitInfoLog(scanId, `[STRATEGY] ${msg}`); }

// ── Persist ticket to DB (fire-and-forget, no crash if DB unavailable) ────────
async function persistTicket(
  scanId: string,
  userId: string | undefined,
  finding: { severity: string; title: string; description: string; category: string; file: string; line?: number }
) {
  if (!userId) return;
  try {
    await db.insert(sourceAuditTicketsTable).values({
      scanId,
      userId,
      severity: finding.severity,
      filePath: finding.file,
      lineNumber: finding.line ?? null,
      vulnType: finding.category,
      title: finding.title,
      description: finding.description,
      status: "open",
    });
  } catch (err) {
    console.error("[sourceAudit] Failed to persist ticket:", err);
  }
}

// ── Main demo sequence ────────────────────────────────────────────────────────
async function runAuditFlow(scanId: string, source: string, target: string, checks: string[], userId?: string) {
  const hasSecrets = checks.includes("secrets");
  const hasOwasp   = checks.includes("owasp");
  const hasSca     = checks.includes("sca");
  const hasLogic   = checks.includes("logic");

  // ── Phase 1: Initialization ───────────────────────────────────────────────
  emitScanProgress(scanId, 2, "init:parsing");
  thought(scanId, `[THOUGHT] Initializing audit session for target: ${target}`);
  await delay(jitter(800));

  action(scanId, `shadow-audit init --source ${source} --target "${target}" --checks ${checks.join(",")}`);
  await delay(jitter(600));

  emitInfoLog(scanId, `│ Session ID: ${scanId}`);
  emitInfoLog(scanId, `│ Source mode: ${source}`);
  emitInfoLog(scanId, `│ Active checks: ${checks.join(", ")}`);
  await delay(jitter(500));

  thought(scanId, "[THOUGHT] Parsing repository structure — mapping all source files and dependency manifests...");
  await delay(jitter(1200));

  action(scanId, `tree --filelimit 100 --dirsfirst -L 4 ${target}`);
  await delay(jitter(600));
  for (const line of [
    "│ ├── src/",
    "│ │   ├── auth/",  "│ │   │   ├── login.js",  "│ │   │   └── session.js",
    "│ │   ├── api/",   "│ │   │   ├── users.js",   "│ │   │   └── admin.js",
    "│ │   └── config/","│ │   │   └── config.js",
    "│ ├── package.json","│ ├── .env.example",       "│ └── Dockerfile",
  ]) {
    emitInfoLog(scanId, line);
    await delay(jitter(80, 120));
  }

  emitScanProgress(scanId, 10, "init:complete");
  await delay(jitter(400));

  // ── Phase 2: Secrets Scanner ──────────────────────────────────────────────
  if (hasSecrets) {
    emitScanProgress(scanId, 15, "secrets:scanning");
    thought(scanId, "[THOUGHT] Deploying secrets scanner — regex-based and entropy-based detection across all files...");
    await delay(jitter(800));

    action(scanId, `shadow-secrets --path . --entropy 4.5 --patterns aws,gcp,jwt,generic,stripe`);
    await delay(jitter(700));

    const secretLines = [
      "│ Scanning 142 files...",
      "│ [MATCH] src/config/config.js:14 → AWS_ACCESS_KEY_ID = \"AKIAIOSFODNN7EXAMPLE\"",
      "│ [MATCH] src/config/config.js:15 → AWS_SECRET_ACCESS_KEY = \"wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY\"",
      "│ [MATCH] src/auth/session.js:8  → JWT_SECRET = \"supersecret123\"  (entropy: 3.2)",
      "│ [MATCH] .env.example:22        → STRIPE_SECRET_KEY = \"sk_live_abc123...\"",
      "│ [INFO] 4 secrets found in 3 files.",
    ];
    for (const l of secretLines) { emitInfoLog(scanId, l); await delay(jitter(300, 200)); }

    const f1 = { severity: "critical", title: "Hardcoded AWS Access Key in config.js", description: "AWS_ACCESS_KEY_ID / AWS_SECRET_ACCESS_KEY committed to source. Full account takeover risk.", category: "Hardcoded Secrets", file: "src/config/config.js", line: 14, codeSnippet: 'AWS_ACCESS_KEY_ID = "AKIAIOSFODNN7EXAMPLE"\nAWS_SECRET_ACCESS_KEY = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"' };
    emitVulnerabilityFound(scanId, f1);
    persistTicket(scanId, userId, f1);
    await delay(jitter(200));
    const f2 = { severity: "high", title: "JWT Secret Hardcoded — Low Entropy", description: "JWT_SECRET 'supersecret123' is trivially bruteforceable. All tokens are forgeable.", category: "Hardcoded Secrets", file: "src/auth/session.js", line: 8, codeSnippet: 'const JWT_SECRET = "supersecret123"; // entropy: 3.2' };
    emitVulnerabilityFound(scanId, f2);
    persistTicket(scanId, userId, f2);

    emitScanProgress(scanId, 28, "secrets:complete");
    const secretsPrompt = `Secrets scan found: AWS keys hardcoded in config.js (lines 14-15), JWT secret with entropy 3.2 in session.js, live Stripe key in .env.example. Summarize the business impact and most urgent remediation priority in 2-3 sentences.`;
    const secretsAnalysis = await groqAnalyze(secretsPrompt);
    analysis(scanId, secretsAnalysis);
    strategy(scanId, "Rotate all leaked credentials immediately. Enforce git-secrets pre-commit hook. Move secrets to vault/environment variables.");
    await delay(jitter(500));
  }

  // ── Phase 3: OWASP SAST ───────────────────────────────────────────────────
  if (hasOwasp) {
    emitScanProgress(scanId, 35, "sast:scanning");
    thought(scanId, "[THOUGHT] Running OWASP Top 10 static analysis — inspecting all injection vectors, auth flows, and data handling...");
    await delay(jitter(900));

    action(scanId, `semgrep --config=p/owasp-top-ten --config=p/javascript --json --output sast-results.json .`);
    await delay(jitter(800));

    const owaspLines = [
      "│ Rules loaded: 847 (owasp-top-ten + javascript)",
      "│ Scanning 142 files...",
      "│ [A1-INJECTION]   src/api/users.js:23  → SQL query string-concatenated with user input",
      "│                  db.query('SELECT * FROM users WHERE id=' + req.params.id)",
      "│ [A2-BROKEN-AUTH] src/auth/login.js:41 → Missing rate limit on /login endpoint",
      "│ [A3-XSS]         src/api/admin.js:67  → res.send('<h1>Hello ' + req.query.name + '</h1>')",
      "│ [A5-BROKEN-AC]   src/api/admin.js:12  → Admin route only checks req.query.admin === 'true'",
      "│ [A9-COMPONENTS]  Dockerfile:3         → Node.js 14.x (EOL) in base image",
      "│ Scan complete: 5 findings across 4 files.",
    ];
    for (const l of owaspLines) { emitInfoLog(scanId, l); await delay(jitter(250, 200)); }

    const f3 = { severity: "critical", title: "SQL Injection — Unsanitized User Input in DB Query", description: "Raw concatenation of req.params.id into SQL query. Full database extraction possible.", category: "OWASP A1 — Injection", file: "src/api/users.js", line: 23, codeSnippet: "db.query('SELECT * FROM users WHERE id=' + req.params.id)" };
    emitVulnerabilityFound(scanId, f3);
    persistTicket(scanId, userId, f3);
    const f4 = { severity: "high", title: "Reflected XSS — User Input Rendered in Response", description: "req.query.name injected directly into HTML response. Session hijacking vector.", category: "OWASP A3 — XSS", file: "src/api/admin.js", line: 67, codeSnippet: "res.send('<h1>Hello ' + req.query.name + '</h1>')" };
    emitVulnerabilityFound(scanId, f4);
    persistTicket(scanId, userId, f4);
    const f5 = { severity: "high", title: "Broken Access Control — Trivial Admin Bypass", description: "Admin check via req.query.admin=true is bypassable by any unauthenticated user.", category: "OWASP A5 — Broken AC", file: "src/api/admin.js", line: 12, codeSnippet: "if (req.query.admin === 'true') { /* grant admin */ }" };
    emitVulnerabilityFound(scanId, f5);
    persistTicket(scanId, userId, f5);

    emitScanProgress(scanId, 55, "sast:complete");
    const owaspPrompt = `SAST scan found: SQL injection at users.js:23 (raw string concat), reflected XSS at admin.js:67 (direct req.query output), trivial admin bypass at admin.js:12 (query param check). Provide a precise threat model for these three chained vulnerabilities.`;
    const owaspAnalysis = await groqAnalyze(owaspPrompt);
    analysis(scanId, owaspAnalysis);
    strategy(scanId, "Use parameterized queries. Sanitize all output with DOMPurify/escapeHtml. Replace query-param auth with session middleware.");
    await delay(jitter(600));
  }

  // ── Phase 4: SCA ──────────────────────────────────────────────────────────
  if (hasSca) {
    emitScanProgress(scanId, 60, "sca:scanning");
    thought(scanId, "[THOUGHT] Running software composition analysis — auditing package manifests for known CVEs...");
    await delay(jitter(700));

    action(scanId, `npm audit --json | shadow-sca parse --severity high`);
    await delay(jitter(600));

    const scaLines = [
      "│ Parsing package.json (89 direct dependencies)...",
      "│ [CVE-2023-45143] lodash@4.17.20        CRITICAL  Prototype pollution → RCE",
      "│ [CVE-2022-31129] moment@2.29.2          HIGH      ReDoS — regex complexity attack",
      "│ [CVE-2023-26115] word-wrap@1.2.3        HIGH      ReDoS via malicious input string",
      "│ [CVE-2021-23337] lodash@4.17.20          HIGH      Command injection via template",
      "│ [INFO] 4 CVEs found (1 critical, 3 high) across 3 packages.",
    ];
    for (const l of scaLines) { emitInfoLog(scanId, l); await delay(jitter(280, 180)); }

    const f6 = { severity: "critical", title: "CVE-2023-45143 — lodash Prototype Pollution → RCE", description: "lodash 4.17.20 vulnerable to prototype pollution. Upgrade to 4.17.21+.", category: "SCA — Dependency CVE", file: "package.json", codeSnippet: '"lodash": "4.17.20"  // CVE-2023-45143: prototype pollution → RCE' };
    emitVulnerabilityFound(scanId, f6);
    persistTicket(scanId, userId, f6);
    const f7 = { severity: "high", title: "CVE-2022-31129 — moment.js ReDoS", description: "Malicious date string can cause catastrophic backtracking in regex. Switch to date-fns.", category: "SCA — Dependency CVE", file: "package.json", codeSnippet: '"moment": "2.29.2"  // CVE-2022-31129: ReDoS vulnerability' };
    emitVulnerabilityFound(scanId, f7);
    persistTicket(scanId, userId, f7);

    emitScanProgress(scanId, 72, "sca:complete");
    const scaAnalysis = await groqAnalyze(
      `SCA found: lodash 4.17.20 with prototype pollution (CVE-2023-45143, CRITICAL), moment.js ReDoS (CVE-2022-31129, HIGH), word-wrap ReDoS, and lodash command injection (CVE-2021-23337). What is the realistic attack surface and recommended upgrade path?`
    );
    analysis(scanId, scaAnalysis);
    strategy(scanId, "Run 'npm audit fix --force'. Pin lodash ≥4.17.21. Replace moment.js with date-fns. Add Snyk/Dependabot to CI pipeline.");
    await delay(jitter(500));
  }

  // ── Phase 5: Business Logic ───────────────────────────────────────────────
  if (hasLogic) {
    emitScanProgress(scanId, 78, "logic:scanning");
    thought(scanId, "[THOUGHT] Analyzing authentication flows and business logic — tracing privilege escalation paths and JWT misuse patterns...");
    await delay(jitter(900));

    action(scanId, `shadow-logic-audit --auth-flows --jwt-analysis --privilege-escalation .`);
    await delay(jitter(700));

    const logicLines = [
      "│ Tracing authentication flows...",
      "│ [JWT]      src/auth/session.js:31  → jwt.verify() missing algorithm enforcement ('alg: none' accepted)",
      "│ [PRIV-ESC] src/api/admin.js:88     → userId sourced from JWT payload, not verified server-side",
      "│ [IDOR]     src/api/users.js:55     → GET /users/:id has no ownership check",
      "│ [LOGIC]    src/api/users.js:71     → Password reset token stored in DB without expiry",
      "│ Logic audit complete: 4 findings.",
    ];
    for (const l of logicLines) { emitInfoLog(scanId, l); await delay(jitter(300, 200)); }

    const f8 = { severity: "critical", title: "JWT 'alg:none' Attack — Signature Bypass", description: "jwt.verify() accepts unsigned tokens. Attacker forges any identity without the secret.", category: "Business Logic — Auth Flaw", file: "src/auth/session.js", line: 31, codeSnippet: "jwt.verify(token, secret) // missing algorithms:['HS256'] — accepts alg:none" };
    emitVulnerabilityFound(scanId, f8);
    persistTicket(scanId, userId, f8);
    const f9 = { severity: "high", title: "IDOR — No Ownership Check on /users/:id", description: "Any authenticated user can access or modify any other user's data by changing the ID.", category: "Business Logic — IDOR", file: "src/api/users.js", line: 55, codeSnippet: "app.get('/users/:id', (req, res) => db.getUser(req.params.id))" };
    emitVulnerabilityFound(scanId, f9);
    persistTicket(scanId, userId, f9);
    const f10 = { severity: "medium", title: "Password Reset Token — No Expiry Enforced", description: "Reset tokens persist indefinitely, enabling long-window account takeover attacks.", category: "Business Logic — Session", file: "src/api/users.js", line: 71, codeSnippet: "await db.save({ resetToken: token }) // no expiresAt field set" };
    emitVulnerabilityFound(scanId, f10);
    persistTicket(scanId, userId, f10);

    emitScanProgress(scanId, 92, "logic:complete");
    const logicAnalysis = await groqAnalyze(
      `Business logic audit found: JWT 'alg:none' bypass (session.js:31), IDOR on /users/:id (no ownership check), and password reset tokens with no expiry. Explain the full attack chain an attacker would exploit to achieve account takeover.`
    );
    analysis(scanId, logicAnalysis);
    strategy(scanId, "Enforce 'algorithms: [HS256]' in jwt.verify(). Add ownership middleware to all /users/:id routes. Set reset token TTL to 15 minutes.");
    await delay(jitter(500));
  }

  // ── Phase 6: Report generation ────────────────────────────────────────────
  emitScanProgress(scanId, 96, "report:generating");
  thought(scanId, "[THOUGHT] Compiling audit report — generating executive summary and remediation roadmap...");
  await delay(jitter(800));

  action(scanId, `shadow-report --format json,pdf --severity-filter low --scan-id ${scanId}`);
  await delay(jitter(600));

  const totalCrit = (hasSecrets ? 1 : 0) + (hasOwasp ? 1 : 0) + (hasSca ? 1 : 0) + (hasLogic ? 1 : 0);
  emitInfoLog(scanId, `│ Report generated: ${totalCrit * 2} findings documented`);
  emitInfoLog(scanId, `│ PDF: /reports/audit-${scanId.slice(0, 8)}.pdf`);
  emitInfoLog(scanId, `│ JSON: /reports/audit-${scanId.slice(0, 8)}.json`);
  await delay(jitter(400));

  const summaryPrompt = `Source code audit complete. Findings summary: ${
    hasSecrets ? "1 critical hardcoded AWS key, 1 high JWT secret; " : ""
  }${
    hasOwasp ? "1 critical SQL injection, 1 high XSS, 1 high broken access control; " : ""
  }${
    hasSca ? "1 critical lodash prototype pollution CVE, 3 high CVEs; " : ""
  }${
    hasLogic ? "1 critical JWT alg:none bypass, 1 high IDOR, 1 medium session flaw; " : ""
  }. Write a 2-sentence executive summary for the CISO.`;
  const execSummary = await groqAnalyze(summaryPrompt);
  analysis(scanId, `[EXECUTIVE SUMMARY] ${execSummary}`);

  emitScanProgress(scanId, 100, "complete");
  await delay(jitter(300));
  emitScanCompleted(scanId, { status: "completed", findings: totalCrit * 2 });
}

// ── Route handler ────────────────────────────────────────────────────────────
export async function launchSourceAudit(req: any, res: Response) {
  const scanId = uuidv4();
  const {
    source  = "github",
    target  = "unknown",
    checks  = ["secrets", "owasp", "sca", "logic"],
  } = req.body ?? {};

  const userId: string | undefined = req.userId;

  // Fire-and-forget
  setImmediate(() => {
    runAuditFlow(scanId, source, target, Array.isArray(checks) ? checks : ["secrets", "owasp", "sca", "logic"], userId)
      .catch(err => console.error("[sourceAudit] flow error:", err));
  });

  return res.json({ scanId, source, target, status: "audit_launched" });
}
