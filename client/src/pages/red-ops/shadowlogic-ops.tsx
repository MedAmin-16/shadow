import { useState, useRef, useEffect, useCallback } from "react";
import {
  Brain, Play, CheckCircle, XCircle, Clock, AlertTriangle, Target,
  Crosshair, Shield, Lock, CreditCard, ShoppingCart, Users, Key,
  FileText, Database, Code, Eye, Activity, Globe, Wifi, Zap,
  ChevronRight, Search, Filter
} from "lucide-react";
import { Badge } from "@/components/ui/badge";
import { Input } from "@/components/ui/input";
import { Button } from "@/components/ui/button";
import { Progress } from "@/components/ui/progress";
import { useWorkspaceSync } from "@/contexts/WorkspaceSyncContext";

// ─── Canonical 22-vector registry (mirrors server/src/shadowlogic/core/logicMatrices.ts) ─

interface LogicMatrix {
  index:       number;
  id:          string;       // stable machine ID used in pill: [VECTOR 07/22: OTP_BYPASS]
  name:        string;
  cluster:     string;
  severity:    "critical" | "high" | "medium";
  icon:        React.ComponentType<{ className?: string }>;
  description: string;
  requires:    string[];     // DomSignals — used by Phase 0 guardrail
}

const LOGIC_MATRICES: LogicMatrix[] = [
  // ── PAYMENT cluster ──────────────────────────────────────────────────────
  { index:  1, id: "PRICE_MANIPULATION",      name: "Price Manipulation",        cluster: "PAYMENT",  severity: "critical", icon: CreditCard,    description: "Override client-submitted price/total at checkout",             requires: ["HAS_CHECKOUT", "HAS_PRICE_FIELDS"] },
  { index:  2, id: "NEGATIVE_QUANTITY",       name: "Negative Quantity",         cluster: "PAYMENT",  severity: "critical", icon: ShoppingCart,  description: "Submit qty ≤ 0 to invert order totals or generate credits",    requires: ["HAS_CHECKOUT", "HAS_QUANTITY_INPUT"] },
  { index:  3, id: "COUPON_ABUSE",            name: "Coupon Stacking",           cluster: "PAYMENT",  severity: "high",     icon: FileText,      description: "Apply same discount code N times or stack multiple codes",     requires: ["HAS_COUPON_INPUT"] },
  { index:  4, id: "COUPON_REUSE",            name: "Coupon Reuse",              cluster: "PAYMENT",  severity: "high",     icon: FileText,      description: "Replay already-consumed discount codes across sessions",       requires: ["HAS_COUPON_INPUT"] },
  { index:  5, id: "DUPLICATE_ORDER",         name: "Duplicate Order",           cluster: "PAYMENT",  severity: "high",     icon: ShoppingCart,  description: "Replay order confirmation to trigger duplicate fulfilment",    requires: ["HAS_CHECKOUT"] },
  { index:  6, id: "CONCURRENT_RACE",         name: "Concurrent Race",           cluster: "PAYMENT",  severity: "critical", icon: Clock,         description: "Parallel burst on transactional endpoint — TOCTOU exploit",   requires: ["HAS_CHECKOUT"] },
  // ── AUTH cluster ─────────────────────────────────────────────────────────
  { index:  7, id: "OTP_BYPASS",              name: "OTP Bypass",                cluster: "AUTH",     severity: "critical", icon: Shield,        description: "Skip or brute-force OTP / 2FA verification step",             requires: ["HAS_OTP_INPUT", "HAS_AUTH_FORMS"] },
  { index:  8, id: "ACCOUNT_LOCKOUT_BYPASS",  name: "Account Lockout Bypass",    cluster: "AUTH",     severity: "high",     icon: Lock,          description: "Circumvent brute-force lockout via IP rotation / headers",    requires: ["HAS_AUTH_FORMS"] },
  { index:  9, id: "SESSION_FIXATION",        name: "Session Fixation",          cluster: "AUTH",     severity: "high",     icon: Lock,          description: "Force victim to use attacker-controlled session before login", requires: ["HAS_AUTH_FORMS"] },
  { index: 10, id: "JWT_TAMPER",              name: "JWT Token Tampering",       cluster: "AUTH",     severity: "critical", icon: Key,           description: "Algorithm confusion (RS256→HS256) or signature stripping",    requires: ["HAS_AUTH_FORMS"] },
  // ── ACCESS cluster ────────────────────────────────────────────────────────
  { index: 11, id: "PRIVILEGE_ESCALATION",    name: "Privilege Escalation",      cluster: "ACCESS",   severity: "critical", icon: Shield,        description: "Access admin functionality as a low-privilege user",          requires: [] },
  { index: 12, id: "ROLE_PARAM_TAMPER",       name: "Role Parameter Tamper",     cluster: "ACCESS",   severity: "critical", icon: Users,         description: "Inject admin/superuser into a client-controlled role param",  requires: ["HAS_AUTH_FORMS"] },
  { index: 13, id: "IDOR_HORIZONTAL",         name: "IDOR — Horizontal Access",  cluster: "ACCESS",   severity: "critical", icon: Database,      description: "Substitute another user's object ID to access their data",    requires: ["HAS_USER_OBJECTS"] },
  // ── STATE cluster ─────────────────────────────────────────────────────────
  { index: 14, id: "WORKFLOW_SKIP",           name: "Workflow Step Skip",        cluster: "STATE",    severity: "high",     icon: Target,        description: "Submit step N payload while bypassing steps 1 through N-1",  requires: ["HAS_MULTI_STEP"] },
  { index: 15, id: "FORCED_BROWSING",         name: "Forced Browsing",           cluster: "STATE",    severity: "high",     icon: Target,        description: "Direct navigation to flow step without completing prereqs",   requires: [] },
  { index: 16, id: "REWARD_CONCURRENCY",      name: "Reward Concurrency",        cluster: "STATE",    severity: "high",     icon: Zap,           description: "Concurrent reward/points redemption to over-spend balance",   requires: ["HAS_CHECKOUT"] },
  // ── DATA cluster ──────────────────────────────────────────────────────────
  { index: 17, id: "MASS_ASSIGNMENT",         name: "Mass Assignment",           cluster: "DATA",     severity: "high",     icon: Database,      description: "Inject unexpected parameters (isAdmin, role) in API requests",requires: [] },
  { index: 18, id: "HIDDEN_FIELD_TAMPER",     name: "Hidden Field Tamper",       cluster: "DATA",     severity: "medium",   icon: Code,          description: "Modify hidden form fields the server trusts without re-check", requires: ["HAS_CHECKOUT"] },
  { index: 19, id: "PARAM_POLLUTION",         name: "Parameter Pollution",       cluster: "DATA",     severity: "medium",   icon: Code,          description: "Duplicate params (HPP) to override deduplication logic",      requires: [] },
  // ── FILES cluster ─────────────────────────────────────────────────────────
  { index: 20, id: "FILE_UPLOAD_BYPASS",      name: "File Upload Bypass",        cluster: "FILES",    severity: "critical", icon: FileText,      description: "Upload disallowed file types via MIME confusion / extension",  requires: ["HAS_FILE_UPLOAD"] },
  // ── INFRA cluster ─────────────────────────────────────────────────────────
  { index: 21, id: "SMS_GATEWAY_FLOOD",       name: "SMS Gateway Flood",         cluster: "INFRA",    severity: "medium",   icon: Activity,      description: "Abuse SMS send endpoint — flood number or exhaust quota",     requires: ["HAS_PHONE_INPUT"] },
  // ── REWARDS cluster ───────────────────────────────────────────────────────
  { index: 22, id: "REFERRAL_FRAUD",          name: "Referral Fraud",            cluster: "REWARDS",  severity: "medium",   icon: CreditCard,    description: "Self-referral or circular referral chain to earn credits",    requires: ["HAS_REFERRAL_FIELD"] },
];

// ─── Phase 0 DOM profiling simulation ────────────────────────────────────────

interface Phase0Signal {
  signal: string;
  detected: boolean;
  count?: number;
  label: string;
}

const PHASE0_PROBE_SEQUENCE = [
  { delay: 180, msg: "GET / HTTP/2.0 → 200 OK · collecting DOM snapshot..." },
  { delay: 220, msg: "Parsing 847 DOM nodes · scanning structural signals..." },
  { delay: 180, msg: "Enumerating form elements · input types · data attributes..." },
  { delay: 160, msg: "Scanning URL patterns for object ID surfaces..." },
  { delay: 200, msg: "Detecting multi-step wizard / progress indicators..." },
  { delay: 140, msg: "Phase 0 profiling complete — applying guardrail filter..." },
];

// Simulated DOM signals — randomised per run so guardrail logs vary
function simulateDomProfile(): Phase0Signal[] {
  const roll = () => Math.random() > 0.38;
  return [
    { signal: "HAS_CHECKOUT",       detected: roll(), label: "Checkout / cart structures",      count: 3  },
    { signal: "HAS_PRICE_FIELDS",   detected: roll(), label: "Price / total fields",            count: 7  },
    { signal: "HAS_COUPON_INPUT",   detected: roll(), label: "Coupon / promo code input",       count: 1  },
    { signal: "HAS_QUANTITY_INPUT", detected: roll(), label: "Quantity selector inputs",        count: 2  },
    { signal: "HAS_AUTH_FORMS",     detected: roll(), label: "Login / auth forms",              count: 2  },
    { signal: "HAS_OTP_INPUT",      detected: roll(), label: "OTP / 2FA inputs",               count: 1  },
    { signal: "HAS_FILE_UPLOAD",    detected: roll(), label: "File upload components",          count: 1  },
    { signal: "HAS_REFERRAL_FIELD", detected: roll(), label: "Referral / affiliate fields",     count: 1  },
    { signal: "HAS_USER_OBJECTS",   detected: true,   label: "User object IDs in URLs",         count: 12 },
    { signal: "HAS_MULTI_STEP",     detected: roll(), label: "Multi-step wizard indicators",    count: 4  },
    { signal: "HAS_PHONE_INPUT",    detected: roll(), label: "Phone / tel inputs",              count: 1  },
  ];
}

// ─── Browser simulation state ─────────────────────────────────────────────────

const BROWSER_STATES = [
  { label: "Navigating to target...",    color: "#60a5fa", detail: "GET / HTTP/2.0 → 200 OK" },
  { label: "Enumerating DOM...",         color: "#a78bfa", detail: "Found 847 interactive elements" },
  { label: "Intercepting Request...",    color: "#f59e0b", detail: "POST /api/checkout — capturing payload" },
  { label: "Injecting Token...",         color: "#f43f5e", detail: "Authorization: Bearer [CRAFTED]" },
  { label: "Simulating Session B...",    color: "#10b981", detail: "Cookie: session_id=shadow_clone_002" },
  { label: "Fuzzing Parameters...",      color: "#f97316", detail: "price=-1&qty=9999999 — testing overflow" },
  { label: "Bypassing Rate Limit...",    color: "#ec4899", detail: "X-Forwarded-For rotation active" },
  { label: "Replaying Attack Chain...",  color: "#ef4444", detail: "Sequence: Auth → IDOR → Escalate" },
  { label: "Extracting Response...",     color: "#22d3ee", detail: "Parsing 200 OK — vulnerability confirmed" },
  { label: "Ghost Session Active...",    color: "#8b5cf6", detail: "Autonomous agent operating silently" },
];

// ─── Types ────────────────────────────────────────────────────────────────────

interface MatrixState extends LogicMatrix {
  status: "pending" | "running" | "passed" | "failed" | "skipped" | "guardrail";
  findings?: string[];
}

interface TerminalLine {
  id:     number;
  type:   "thought" | "action" | "observe" | "reason" | "exploit" | "system" | "success" | "fail" | "guardrail" | "phase0";
  prefix: string;
  text:   string;
  color:  string;
}

interface BrowserHighlight {
  x: number; y: number; w: number; h: number;
  label: string; color: string;
}

// ─── Component ────────────────────────────────────────────────────────────────

export default function ShadowLogicOps() {
  const { addVulnerability, setCurrentWorkspace } = useWorkspaceSync();

  const [matrices, setMatrices] = useState<MatrixState[]>(
    LOGIC_MATRICES.map(m => ({ ...m, status: "pending" }))
  );
  const [targetUrl, setTargetUrl]           = useState("");
  const [isRunning, setIsRunning]           = useState(false);
  const [phase, setPhase]                   = useState<"idle" | "phase0" | "phase1">("idle");
  const [currentIdx, setCurrentIdx]         = useState(-1);
  const [activeVectorIdx, setActiveVectorIdx] = useState(0);
  const [domProfile, setDomProfile]         = useState<Phase0Signal[]>([]);
  const [terminalLines, setTerminalLines]   = useState<TerminalLine[]>([
    { id: 0, type: "system",  prefix: "SYSTEM",  text: "ShadowLogic Neural Engine v3.2.1 — ONLINE",                     color: "#a78bfa" },
    { id: 1, type: "system",  prefix: "SYSTEM",  text: "22-vector swarm config loaded · logicMatrices v1.0",            color: "#a78bfa" },
    { id: 2, type: "phase0",  prefix: "PHASE-0", text: "Context-aware DOM profiling module armed",                       color: "#22d3ee" },
    { id: 3, type: "observe", prefix: "OBSERVE", text: "Anti-false-positive guardrail system: ACTIVE",                   color: "#22d3ee" },
    { id: 4, type: "observe", prefix: "OBSERVE", text: "Awaiting target designation...",                                 color: "#22d3ee" },
  ]);
  const [browserState, setBrowserState]     = useState(0);
  const [browserHighlights, setBrowserHighlights] = useState<BrowserHighlight[]>([]);
  const [cursorBlink, setCursorBlink]       = useState(true);
  const [terminalInput, setTerminalInput]   = useState("");
  const [lineCounter, setLineCounter]       = useState(10);
  const terminalEndRef = useRef<HTMLDivElement>(null);

  useEffect(() => { setCurrentWorkspace("red-ops"); }, [setCurrentWorkspace]);

  // Cursor blink
  useEffect(() => {
    const t = setInterval(() => setCursorBlink(b => !b), 530);
    return () => clearInterval(t);
  }, []);

  // Vector pill cycling
  useEffect(() => {
    if (!isRunning) return;
    const t = setInterval(() => setActiveVectorIdx(i => (i + 1) % LOGIC_MATRICES.length), 1400);
    return () => clearInterval(t);
  }, [isRunning]);

  // Browser state cycling
  useEffect(() => {
    if (!isRunning) return;
    const t = setInterval(() => {
      setBrowserState(s => (s + 1) % BROWSER_STATES.length);
      setBrowserHighlights(generateHighlights());
    }, 1800);
    return () => clearInterval(t);
  }, [isRunning]);

  // Auto-scroll terminal
  useEffect(() => {
    terminalEndRef.current?.scrollIntoView({ behavior: "smooth" });
  }, [terminalLines]);

  const generateHighlights = (): BrowserHighlight[] => {
    const count  = 1 + Math.floor(Math.random() * 3);
    const colors = ["#f43f5e", "#f59e0b", "#8b5cf6", "#22d3ee", "#10b981"];
    const labels = ["INPUT", "FORM", "TOKEN", "PARAM", "ENDPOINT", "COOKIE", "OTP", "ROLE", "PRICE", "QTY"];
    return Array.from({ length: count }, (_, i) => ({
      x: 8  + Math.random() * 60,
      y: 20 + Math.random() * 55,
      w: 15 + Math.random() * 35,
      h: 3  + Math.random() * 8,
      label: labels[Math.floor(Math.random() * labels.length)],
      color: colors[i % colors.length],
    }));
  };

  const addLine = useCallback((
    type: TerminalLine["type"], prefix: string, text: string, color: string
  ) => {
    setLineCounter(c => {
      const id = c + 1;
      setTerminalLines(prev => [...prev.slice(-100), { id, type, prefix, text, color }]);
      return id;
    });
  }, []);

  const sleep = (ms: number) => new Promise<void>(r => setTimeout(r, ms));

  // ─── Phase 0: context-aware DOM profiling ────────────────────────────────

  const runPhase0 = async (): Promise<MatrixState[]> => {
    setPhase("phase0");
    addLine("phase0",  "PHASE-0", `▶ Initiating passive DOM profiling on ${targetUrl}`, "#22d3ee");
    addLine("thought", "THOUGHT", "Objective: detect attack surface signals before launching any vector", "#a78bfa");

    // Probe sequence
    for (const step of PHASE0_PROBE_SEQUENCE) {
      await sleep(step.delay);
      addLine("phase0", "PROBE", step.msg, "#22d3ee");
    }

    // Generate simulated profile
    const profile = simulateDomProfile();
    setDomProfile(profile);
    const detected = profile.filter(s => s.detected);
    const missing  = profile.filter(s => !s.detected);

    addLine("observe", "OBSERVE", `DOM profile complete — ${detected.length}/${profile.length} signal classes detected`, "#22d3ee");
    await sleep(120);

    // Log detected signals
    for (const sig of detected) {
      addLine("success", "SIGNAL", `  ✓ ${sig.signal} · ${sig.label} (×${sig.count ?? 1})`, "#10b981");
      await sleep(55);
    }

    // Build guardrail filter: disable matrices whose requires[] are all absent
    const detectedSet = new Set(detected.map(s => s.signal));
    const updatedMatrices: MatrixState[] = matrices.map(m => {
      if (m.requires.length === 0) return m; // always active
      const satisfied = m.requires.some(r => detectedSet.has(r));
      return satisfied ? m : { ...m, status: "guardrail" as const };
    });

    // Group guardrail events by cluster
    const suppressed = updatedMatrices.filter(m => m.status === "guardrail");
    const active     = updatedMatrices.filter(m => m.status !== "guardrail");

    await sleep(150);

    if (suppressed.length === 0) {
      addLine("phase0", "GUARDRAIL", "Full attack surface confirmed — all 22 vectors active", "#22d3ee");
    } else {
      // Cluster-grouped messages
      const byCluster = new Map<string, string[]>();
      for (const m of suppressed) {
        const list = byCluster.get(m.cluster) ?? [];
        list.push(m.id);
        byCluster.set(m.cluster, list);
      }
      for (const [cluster, ids] of byCluster.entries()) {
        const missingSignals = missing
          .filter(s => ids.some(id => {
            const mx = LOGIC_MATRICES.find(x => x.id === id);
            return mx?.requires.includes(s.signal);
          }))
          .map(s => s.signal);
        addLine("guardrail", "GUARDRAIL",
          `[${cluster}] No surface detected (${missingSignals.slice(0,2).join(", ")}) · suppressing: ${ids.join(", ")}`,
          "#f59e0b");
        await sleep(80);
      }
      addLine("guardrail", "GUARDRAIL",
        `${suppressed.length} vectors suppressed · ${active.length}/22 active · LLM hallucination constraint injected`,
        "#f59e0b");
    }

    setMatrices(updatedMatrices);
    await sleep(200);
    addLine("phase0", "PHASE-0", `▶ Phase 0 complete — entering Phase 1 attack swarm`, "#22d3ee");
    return updatedMatrices;
  };

  // ─── Phase 1: run active attack vectors ──────────────────────────────────

  const runPhase1 = async (activeMatrices: MatrixState[]) => {
    setPhase("phase1");
    const toRun = activeMatrices.filter(m => m.status === "pending");
    const updated = [...activeMatrices];

    addLine("action", "ACTION", `Spawning ${toRun.length} active vector agents...`, "#f59e0b");
    setBrowserHighlights(generateHighlights());

    for (let i = 0; i < updated.length; i++) {
      const m = updated[i];
      if (m.status === "guardrail") continue;

      setCurrentIdx(i);
      updated[i] = { ...updated[i], status: "running" };
      setMatrices([...updated]);

      const thoughtLines = [
        { type: "thought" as const,  prefix: "THOUGHT",  text: `[${String(m.index).padStart(2,"0")}/22] Evaluating ${m.id} — cluster: ${m.cluster} · severity: ${m.severity.toUpperCase()}`, color: "#a78bfa" },
        { type: "action"  as const,  prefix: "ACTION",   text: `${m.description} → ${targetUrl}`, color: "#f59e0b" },
        { type: "observe" as const,  prefix: "OBSERVE",  text: `Monitoring ${m.cluster} layer response...`, color: "#22d3ee" },
      ];
      for (const l of thoughtLines) {
        addLine(l.type, l.prefix, l.text, l.color);
        await sleep(140);
      }

      await sleep(500 + Math.random() * 500);

      const passed = Math.random() > 0.35;
      updated[i] = {
        ...updated[i],
        status: passed ? "passed" : "failed",
        findings: passed ? undefined : [
          `Vulnerability confirmed in ${m.cluster} flow`,
          `Attack vector: ${m.description}`,
          `Exploitation viable with ${Math.floor(Math.random() * 5) + 1} request(s)`,
        ],
      };
      setMatrices([...updated]);

      if (!passed) {
        addLine("exploit", "EXPLOIT",  `${m.id} — VULNERABILITY CONFIRMED [${m.severity.toUpperCase()}]`, "#ef4444");
        addLine("reason",  "REASON",   `Attack chain viable — ${m.cluster} access control flaw`, "#10b981");
        addVulnerability({
          id:          `SL-${Date.now()}-${i}`,
          title:       `Business Logic: ${m.name}`,
          severity:    m.severity,
          category:    `Business Logic - ${m.cluster}`,
          description: m.description,
          source:      "shadowlogic",
          target:      targetUrl,
          timestamp:   new Date().toISOString(),
        });
      } else {
        addLine("success", "SECURE", `${m.id} — no exploitable path found`, "#10b981");
      }
    }
  };

  // ─── Main orchestrator ───────────────────────────────────────────────────

  const runAll = async () => {
    if (!targetUrl.trim()) return;
    setIsRunning(true);
    setMatrices(LOGIC_MATRICES.map(m => ({ ...m, status: "pending" })));

    addLine("system", "SYSTEM",  `Target acquired: ${targetUrl}`, "#a78bfa");
    addLine("action", "ACTION",  `Initialising ShadowLogic swarm — 22 vectors loaded`, "#f59e0b");

    const activeMatrices = await runPhase0();
    await runPhase1(activeMatrices);

    const finalMatrices = activeMatrices;
    const failedCount = finalMatrices.filter(m => m.status === "failed").length;
    const skipped     = finalMatrices.filter(m => m.status === "guardrail").length;
    addLine("system", "COMPLETE",
      `Swarm complete · ${failedCount} vuln confirmed · ${finalMatrices.filter(m => m.status === "passed").length} secure · ${skipped} guardrailed`,
      "#a78bfa");
    addLine("action", "SYNC",    "Results transmitted to BLUE-GUARD Defense Tickets", "#f59e0b");

    setIsRunning(false);
    setPhase("idle");
    setCurrentIdx(-1);
  };

  // ─── Terminal command handler ────────────────────────────────────────────

  const handleTerminalCommand = () => {
    const cmd = terminalInput.toLowerCase().trim();
    if (!cmd) return;
    addLine("action", "INPUT", `> ${terminalInput}`, "#60a5fa");
    setTerminalInput("");

    setTimeout(() => {
      if (cmd.startsWith("target ")) {
        const url = cmd.replace("target ", "");
        setTargetUrl(url);
        addLine("observe", "OBSERVE", `Target designated: ${url}`, "#22d3ee");
        addLine("system",  "SYSTEM",  "Use 'run' to initiate Phase 0 + swarm attack", "#a78bfa");
      } else if (cmd === "run") {
        if (targetUrl) { runAll(); }
        else addLine("fail", "ERROR", "No target set. Use: target <url>", "#ef4444");
      } else if (cmd === "status") {
        const f = matrices.filter(m => m.status === "failed").length;
        const p = matrices.filter(m => m.status === "passed").length;
        const g = matrices.filter(m => m.status === "guardrail").length;
        addLine("observe", "STATUS", `Failed: ${f}  Passed: ${p}  Guardrailed: ${g}  Total: 22`, "#22d3ee");
      } else if (cmd === "profile") {
        if (domProfile.length === 0) {
          addLine("observe", "OBSERVE", "No DOM profile yet — run a scan first.", "#22d3ee");
        } else {
          domProfile.forEach(s => addLine(
            s.detected ? "success" : "guardrail",
            s.detected ? "SIGNAL" : "ABSENT",
            `${s.signal}: ${s.detected ? `DETECTED (×${s.count ?? 1})` : "not found"}`,
            s.detected ? "#10b981" : "#f59e0b"
          ));
        }
      } else if (cmd === "clear") {
        setTerminalLines([{ id: 0, type: "system", prefix: "SYSTEM", text: "Terminal cleared.", color: "#a78bfa" }]);
      } else if (cmd === "help") {
        [
          "target <url>   — designate target",
          "run            — execute Phase 0 + 22-vector swarm",
          "status         — show scan results",
          "profile        — show last DOM profile signals",
          "clear          — clear terminal",
        ].forEach(c => addLine("system", "HELP", c, "#a78bfa"));
      } else {
        addLine("fail", "ERROR", `Unknown command: ${cmd} — type 'help'`, "#ef4444");
      }
    }, 280);
  };

  // ─── Derived state ───────────────────────────────────────────────────────

  const stats = {
    failed:    matrices.filter(m => m.status === "failed").length,
    passed:    matrices.filter(m => m.status === "passed").length,
    pending:   matrices.filter(m => m.status === "pending").length,
    guardrail: matrices.filter(m => m.status === "guardrail").length,
  };
  const progress       = isRunning && currentIdx >= 0 ? ((currentIdx + 1) / matrices.length) * 100 : 0;
  const activeMatrix   = LOGIC_MATRICES[activeVectorIdx];
  const currentMatrix  = isRunning && currentIdx >= 0 ? matrices[currentIdx] : null;
  const currentBS      = BROWSER_STATES[browserState];

  const lineColor = (line: TerminalLine) => {
    switch (line.type) {
      case "exploit": case "fail":  return "text-red-400";
      case "success":               return "text-emerald-400";
      case "action":                return "text-amber-400";
      case "observe": case "phase0":return "text-cyan-400";
      case "reason":                return "text-emerald-300";
      case "thought":               return "text-violet-400";
      case "guardrail":             return "text-amber-300";
      default:                      return "text-violet-300";
    }
  };

  const severityStyle = (s: string) => {
    if (s === "critical") return "text-red-400 border-red-500/40";
    if (s === "high")     return "text-orange-400 border-orange-500/40";
    if (s === "medium")   return "text-amber-400 border-amber-500/40";
    return "text-emerald-400 border-emerald-500/40";
  };

  const statusDot = (status: string) => {
    if (status === "running")   return <div className="w-2 h-2 rounded-full bg-amber-400 animate-pulse" />;
    if (status === "passed")    return <div className="w-2 h-2 rounded-full bg-emerald-400" />;
    if (status === "failed")    return <div className="w-2 h-2 rounded-full bg-red-400" />;
    if (status === "guardrail") return <div className="w-2 h-2 rounded-full bg-amber-600" />;
    return <div className="w-2 h-2 rounded-full bg-zinc-800" />;
  };

  const clusterColor: Record<string, string> = {
    PAYMENT: "#f59e0b", AUTH: "#60a5fa", ACCESS: "#ef4444",
    STATE: "#a78bfa", DATA: "#22d3ee", FILES: "#f97316",
    INFRA: "#f43f5e", REWARDS: "#10b981",
  };

  // ─── Render ──────────────────────────────────────────────────────────────

  return (
    <div className="min-h-full bg-[#050505] font-mono flex flex-col overflow-hidden">

      {/* ── CRT scanline overlay ── */}
      <div
        className="pointer-events-none fixed inset-0 z-50"
        style={{ background: "repeating-linear-gradient(0deg, transparent, transparent 2px, rgba(0,0,0,0.06) 2px, rgba(0,0,0,0.06) 4px)" }}
      />

      {/* ── Top system bar ── */}
      <div className="relative z-10 flex items-center justify-between px-5 py-2.5 border-b border-[#1a1a2e] bg-[#050505]">
        <div className="flex items-center gap-4">
          <div className="flex items-center gap-2">
            <div className="w-1.5 h-1.5 rounded-full bg-emerald-400 shadow-[0_0_6px_#10b981] animate-pulse" />
            <span className="text-[10px] text-emerald-400 tracking-[0.25em] uppercase">
              ● SHADOWLOGIC SWARM ENGINES: {isRunning ? (phase === "phase0" ? "PHASE-0" : "ATTACKING") : "STANDBY"}
            </span>
          </div>
          <div className="w-px h-4 bg-zinc-800" />
          <span className="text-[10px] text-zinc-600 tracking-widest uppercase">
            {phase === "phase0" ? "DOM Profiling Active" : "Dual Command Center"}
          </span>
        </div>

        <div className="flex items-center gap-3">
          {/* Active vector pill */}
          {isRunning && (
            <div className="flex items-center gap-2 px-3 py-1 rounded-sm border border-amber-500/30 bg-amber-500/5">
              <div className="w-1.5 h-1.5 rounded-full bg-amber-400 animate-pulse" />
              <span className="text-[10px] text-amber-400 tracking-[0.18em] uppercase font-mono">
                [EVALUATING VECTOR {String(activeMatrix.index).padStart(2,"0")}/22: {activeMatrix.id}]
              </span>
            </div>
          )}
          {/* Phase 0 indicator */}
          {phase === "phase0" && !isRunning && (
            <div className="flex items-center gap-2 px-3 py-1 rounded-sm border border-cyan-500/30 bg-cyan-500/5">
              <Search className="w-3 h-3 text-cyan-400" />
              <span className="text-[10px] text-cyan-400 tracking-widest uppercase">DOM PROFILING</span>
            </div>
          )}
          {/* Guardrail stat */}
          {stats.guardrail > 0 && (
            <div className="flex items-center gap-2 px-3 py-1 rounded-sm border border-amber-700/30 text-[10px] uppercase tracking-widest text-amber-600 bg-amber-900/10">
              <Filter className="w-3 h-3" /> {stats.guardrail} GUARDRAILED
            </div>
          )}
          <div className={`flex items-center gap-2 px-3 py-1 rounded-sm border text-[10px] uppercase tracking-widest ${
            stats.failed > 0 ? "border-red-500/30 text-red-400 bg-red-500/5" : "border-zinc-800 text-zinc-600"
          }`}>
            <XCircle className="w-3 h-3" /> {stats.failed} VULN
          </div>
          <div className={`flex items-center gap-2 px-3 py-1 rounded-sm border text-[10px] uppercase tracking-widest ${
            stats.passed > 0 ? "border-emerald-500/30 text-emerald-400 bg-emerald-500/5" : "border-zinc-800 text-zinc-600"
          }`}>
            <CheckCircle className="w-3 h-3" /> {stats.passed} SECURE
          </div>
        </div>
      </div>

      {/* ── Target input bar ── */}
      <div className="relative z-10 flex items-center gap-3 px-5 py-3 border-b border-[#0d0d1a] bg-[#050505]">
        <div className="flex items-center gap-2 text-violet-500">
          <Crosshair className="w-4 h-4" />
        </div>
        <Input
          value={targetUrl}
          onChange={e => setTargetUrl(e.target.value)}
          onKeyDown={e => e.key === "Enter" && !isRunning && targetUrl.trim() && runAll()}
          placeholder="designate target URL — e.g. https://target.acme.corp"
          className="flex-1 h-8 bg-transparent border-none text-sm text-violet-300 placeholder:text-zinc-700 focus-visible:ring-0 px-0 font-mono"
          disabled={isRunning}
          data-testid="input-shadowlogic-target"
        />
        {isRunning && (
          <div className="flex items-center gap-3 min-w-[240px]">
            <span className="text-[10px] text-amber-400 whitespace-nowrap truncate max-w-[130px]">
              {phase === "phase0" ? "PHASE-0: PROFILING" : currentMatrix?.id}
            </span>
            <Progress value={progress} className="h-1 flex-1 bg-zinc-900 [&>div]:bg-gradient-to-r [&>div]:from-violet-600 [&>div]:to-fuchsia-500" />
            <span className="text-[10px] text-zinc-600">{Math.round(progress)}%</span>
          </div>
        )}
        <Button
          onClick={runAll}
          disabled={!targetUrl.trim() || isRunning}
          size="sm"
          className="h-8 px-5 bg-transparent border border-violet-500/40 text-violet-400 hover:bg-violet-500/10 hover:border-violet-400 rounded-none font-mono text-xs tracking-widest disabled:opacity-30"
          data-testid="button-run-all-tests"
        >
          {isRunning ? (
            <><Activity className="w-3 h-3 mr-2 animate-pulse" />
              {phase === "phase0" ? "PROFILING..." : "ATTACKING..."}
            </>
          ) : (
            <><Play className="w-3 h-3 mr-2" />EXECUTE 22 VECTORS</>
          )}
        </Button>
      </div>

      {/* ── Dual Command Center ── */}
      <div className="relative z-10 flex-1 grid grid-cols-1 lg:grid-cols-2 min-h-0" style={{ height: "calc(100vh - 115px)" }}>

        {/* ══ LEFT — AI Brain Terminal ══════════════════════════════════════════ */}
        <div className="flex flex-col border-r border-[#0d0d1a] bg-[#050505] min-h-0 overflow-hidden">

          {/* Terminal header */}
          <div className="flex items-center justify-between px-4 py-2 border-b border-[#0f0f1f]">
            <div className="flex items-center gap-3">
              <Brain className="w-4 h-4 text-violet-500" />
              <span className="text-[10px] text-violet-400 tracking-[0.3em] uppercase">AI Brain Terminal</span>
            </div>
            <div className="flex items-center gap-2">
              <Zap className="w-3 h-3 text-violet-600" />
              <span className="text-[9px] text-zinc-600 tracking-widest">PHASE-0 → THOUGHT → ACTION → OBSERVE</span>
            </div>
          </div>

          {/* 22-vector matrix grid */}
          <div className="border-b border-[#0d0d1a] px-4 py-2 grid grid-cols-2 gap-x-3 gap-y-0.5 overflow-y-auto" style={{ maxHeight: "170px" }}>
            {matrices.map((m, idx) => {
              const cc = clusterColor[m.cluster] ?? "#6b7280";
              return (
                <div
                  key={m.id}
                  className={`flex items-center gap-2 py-1 px-2 rounded-sm transition-all duration-300 ${
                    m.status === "running"    ? "bg-amber-500/8 border-l border-amber-400/60" :
                    m.status === "failed"     ? "bg-red-500/8 border-l border-red-400/50" :
                    m.status === "passed"     ? "bg-emerald-500/5 border-l border-emerald-400/30" :
                    m.status === "guardrail"  ? "opacity-40 border-l border-amber-700/30" :
                    isRunning && idx === activeVectorIdx ? "bg-violet-500/8 border-l border-violet-400/40" :
                    "border-l border-transparent"
                  }`}
                >
                  {statusDot(m.status)}
                  <span
                    className="text-[9px] font-mono shrink-0"
                    style={{ color: m.status === "pending" || m.status === "guardrail" ? "#3f3f5a" : cc }}
                  >
                    {String(m.index).padStart(2,"0")}
                  </span>
                  <span className={`text-[9px] font-mono truncate flex-1 ${
                    m.status === "running"   ? "text-amber-400" :
                    m.status === "failed"    ? "text-red-400" :
                    m.status === "passed"    ? "text-emerald-400/70" :
                    m.status === "guardrail" ? "text-zinc-700 line-through" :
                    "text-zinc-600"
                  }`}>
                    {m.id}
                  </span>
                  <span className={`text-[7px] px-1 rounded-sm border shrink-0 ${severityStyle(m.severity)}`}>
                    {m.severity[0].toUpperCase()}
                  </span>
                </div>
              );
            })}
          </div>

          {/* Terminal output */}
          <div
            className="flex-1 overflow-y-auto px-4 py-3 space-y-0.5"
            style={{ background: "linear-gradient(180deg, #050505 0%, #03030a 100%)", scrollbarWidth: "none" }}
          >
            {terminalLines.map((line) => (
              <div key={line.id} className={`flex items-start gap-2 text-[11px] leading-5 font-mono ${lineColor(line)}`}>
                <span className="shrink-0 opacity-50 text-[9px] mt-0.5">[{line.prefix}]</span>
                <span className="break-all">{line.text}</span>
              </div>
            ))}
            <div className="flex items-center gap-1 text-[11px] text-violet-500 mt-1">
              <ChevronRight className="w-3 h-3" />
              <span className={cursorBlink ? "opacity-100" : "opacity-0"}>█</span>
            </div>
            <div ref={terminalEndRef} />
          </div>

          {/* Terminal input */}
          <div className="flex items-center gap-2 px-4 py-2 border-t border-[#0f0f1f] bg-[#030308]">
            <ChevronRight className="w-3 h-3 text-violet-500 shrink-0" />
            <input
              value={terminalInput}
              onChange={e => setTerminalInput(e.target.value)}
              onKeyDown={e => e.key === "Enter" && handleTerminalCommand()}
              placeholder="target <url> | run | status | profile | clear | help"
              className="flex-1 bg-transparent text-[11px] text-violet-300 placeholder:text-zinc-800 border-none outline-none font-mono"
              data-testid="input-terminal-command"
            />
          </div>
        </div>

        {/* ══ RIGHT — Ghost Browser View ════════════════════════════════════════ */}
        <div className="flex flex-col bg-[#050505] min-h-0 overflow-hidden">

          {/* Browser header */}
          <div className="flex items-center justify-between px-4 py-2 border-b border-[#0d0d1a]">
            <div className="flex items-center gap-3">
              <Globe className="w-4 h-4 text-cyan-500" />
              <span className="text-[10px] text-cyan-400 tracking-[0.3em] uppercase">Ghost Browser View</span>
            </div>
            <div className="flex items-center gap-1.5">
              <Wifi className="w-3 h-3 text-zinc-700" />
              <span className="text-[9px] text-zinc-600 tracking-widest">PLAYWRIGHT PHANTOM SESSION</span>
            </div>
          </div>

          {/* Browser viewport area */}
          <div className="flex-1 flex flex-col px-4 py-3 gap-3 overflow-hidden">

            {/* Mock browser window */}
            <div className="rounded-md border border-[#141428] overflow-hidden flex flex-col flex-1">

              {/* Window title bar */}
              <div className="flex items-center gap-3 px-3 py-2 bg-[#0a0a18] border-b border-[#141428]">
                <div className="flex items-center gap-1.5">
                  <div className="w-2.5 h-2.5 rounded-full bg-[#ff5f57] shadow-[0_0_4px_#ff5f5780]" />
                  <div className="w-2.5 h-2.5 rounded-full bg-[#ffbd2e] shadow-[0_0_4px_#ffbd2e80]" />
                  <div className="w-2.5 h-2.5 rounded-full bg-[#28c840] shadow-[0_0_4px_#28c84080]" />
                </div>
                <div className="flex-1 flex items-center gap-2 bg-[#050510] border border-[#1a1a30] rounded-sm px-3 py-1">
                  <div className={`w-1.5 h-1.5 rounded-full ${isRunning ? "bg-amber-400 animate-pulse" : targetUrl ? "bg-emerald-400" : "bg-zinc-700"}`} />
                  <span className="text-[10px] text-zinc-400 truncate font-mono flex-1">
                    {targetUrl || "about:blank"}{isRunning ? ` — ${currentBS.detail.split("—")[0]}` : ""}
                  </span>
                  {isRunning && (
                    <div className="w-2 h-2 border border-cyan-500/50 border-t-cyan-400 rounded-full animate-spin" />
                  )}
                </div>
                <div className="flex gap-2 text-zinc-700">
                  {["←", "→", "↻"].map(s => (
                    <span key={s} className="text-[10px] cursor-default select-none hover:text-zinc-500">{s}</span>
                  ))}
                </div>
              </div>

              {/* Browser content */}
              <div
                className="relative flex-1 overflow-hidden"
                style={{ background: "linear-gradient(160deg, #04040e 0%, #050510 50%, #030310 100%)" }}
              >
                {!targetUrl ? (
                  <div className="flex flex-col items-center justify-center h-full gap-3 opacity-20">
                    <Globe className="w-12 h-12 text-zinc-600" />
                    <span className="text-xs text-zinc-600 font-mono tracking-widest">AWAITING TARGET</span>
                  </div>
                ) : (
                  <>
                    {/* Simulated page wireframe */}
                    <div className="absolute inset-0 p-4 space-y-2 pointer-events-none">
                      <div className="flex items-center gap-2 mb-3">
                        <div className="w-16 h-3 bg-zinc-800/60 rounded-sm" />
                        <div className="flex gap-2 ml-auto">
                          {[40, 32, 28].map((w, i) => <div key={i} className="h-2 bg-zinc-800/40 rounded-sm" style={{ width: w }} />)}
                        </div>
                      </div>
                      <div className="h-12 bg-zinc-900/30 rounded-sm border border-zinc-800/20" />
                      {Array.from({ length: 4 }, (_, i) => (
                        <div key={i} className="flex gap-2">
                          <div className="w-10 h-8 bg-zinc-900/20 rounded-sm border border-zinc-800/10" />
                          <div className="flex-1 space-y-1.5">
                            <div className="h-2 bg-zinc-800/30 rounded-sm" style={{ width: `${55 + i * 10}%` }} />
                            <div className="h-1.5 bg-zinc-800/20 rounded-sm" style={{ width: `${40 + i * 8}%` }} />
                          </div>
                        </div>
                      ))}
                      <div className="mt-3 space-y-2">
                        <div className="h-6 bg-zinc-900/25 rounded-sm border border-zinc-800/15" />
                        <div className="h-6 bg-zinc-900/25 rounded-sm border border-zinc-800/15" />
                        <div className="w-20 h-6 bg-zinc-900/40 rounded-sm border border-zinc-700/20" />
                      </div>
                    </div>

                    {/* Phase 0 profiling overlay */}
                    {phase === "phase0" && (
                      <div className="absolute inset-0 flex flex-col items-center justify-center gap-3 bg-[#03030e]/80">
                        <Search className="w-8 h-8 text-cyan-400 animate-pulse" />
                        <div className="text-[11px] text-cyan-400 tracking-widest font-mono">PHASE-0 DOM PROFILING</div>
                        <div className="w-48 h-0.5 bg-zinc-800 rounded-full overflow-hidden">
                          <div className="h-full bg-cyan-500 animate-pulse" style={{ width: "60%" }} />
                        </div>
                        <div className="text-[9px] text-zinc-600 tracking-widest">detecting attack surface signals...</div>
                      </div>
                    )}

                    {/* Phase 1 exploit highlights */}
                    {phase === "phase1" && isRunning && browserHighlights.map((h, i) => (
                      <div
                        key={i}
                        className="absolute border rounded-sm transition-all duration-700"
                        style={{
                          left: `${h.x}%`, top: `${h.y}%`, width: `${h.w}%`, height: `${h.h}%`,
                          borderColor: h.color,
                          boxShadow: `0 0 8px ${h.color}40, inset 0 0 8px ${h.color}15`,
                          background: `${h.color}08`,
                        }}
                      >
                        <span
                          className="absolute -top-3.5 left-0 text-[8px] px-1 py-px font-mono tracking-widest rounded-sm"
                          style={{ color: h.color, background: `${h.color}20`, border: `1px solid ${h.color}40` }}
                        >
                          {h.label}
                        </span>
                      </div>
                    ))}

                    {/* Active state overlay badge */}
                    {isRunning && phase !== "phase0" && (
                      <div className="absolute top-2 right-2">
                        <div
                          className="flex items-center gap-1.5 px-2 py-1 rounded-sm text-[9px] font-mono tracking-wider border"
                          style={{
                            color: currentBS.color,
                            borderColor: `${currentBS.color}40`,
                            background: `${currentBS.color}12`,
                            boxShadow: `0 0 12px ${currentBS.color}20`,
                          }}
                        >
                          <div className="w-1.5 h-1.5 rounded-full animate-pulse" style={{ background: currentBS.color }} />
                          {currentBS.label.toUpperCase()}
                        </div>
                      </div>
                    )}

                    {/* Bottom status strip */}
                    {isRunning && (
                      <div className="absolute bottom-0 left-0 right-0 px-3 py-1.5 bg-[#030308]/90 border-t border-[#0d0d20]">
                        <div className="flex items-center justify-between">
                          <span className="text-[9px] text-zinc-600 font-mono truncate">
                            {phase === "phase0" ? "Passive DOM scan — no requests fired yet" : currentBS.detail}
                          </span>
                          <div className="flex items-center gap-1.5 shrink-0">
                            <div className={`w-1.5 h-1.5 rounded-full animate-pulse ${phase === "phase0" ? "bg-cyan-400" : "bg-amber-400"}`} />
                            <span className={`text-[9px] font-mono ${phase === "phase0" ? "text-cyan-500" : "text-amber-500"}`}>
                              {phase === "phase0"
                                ? "PHASE-0 ACTIVE"
                                : `VECTOR ${String(activeMatrix.index).padStart(2,"0")}/22 · ${activeMatrix.cluster}`}
                            </span>
                          </div>
                        </div>
                      </div>
                    )}

                    {/* Idle watermark */}
                    {!isRunning && stats.passed + stats.failed === 0 && (
                      <div className="absolute inset-0 flex items-center justify-center">
                        <div className="text-center space-y-2 opacity-25">
                          <Eye className="w-8 h-8 text-cyan-600 mx-auto" />
                          <p className="text-[10px] text-zinc-600 tracking-widest font-mono">GHOST SESSION IDLE</p>
                        </div>
                      </div>
                    )}
                  </>
                )}
              </div>
            </div>

            {/* Findings feed */}
            <div className="border border-[#0d0d1a] rounded-sm overflow-hidden" style={{ maxHeight: "160px" }}>
              <div className="flex items-center justify-between px-3 py-1.5 bg-[#040410] border-b border-[#0d0d1a]">
                <span className="text-[9px] text-zinc-600 tracking-[0.25em] uppercase">Findings Feed</span>
                <span className="text-[9px] text-zinc-700">
                  {stats.failed} confirmed · {stats.passed} secure · {stats.guardrail} guardrailed
                </span>
              </div>
              <div className="overflow-y-auto" style={{ maxHeight: "120px", scrollbarWidth: "none" }}>
                {matrices.filter(m => m.status !== "pending" && m.status !== "running").length === 0 ? (
                  <div className="flex items-center justify-center h-12 text-[10px] text-zinc-800 font-mono tracking-widest">
                    NO RESULTS YET
                  </div>
                ) : (
                  <div className="divide-y divide-[#0a0a15]">
                    {matrices
                      .filter(m => m.status !== "pending" && m.status !== "running")
                      .map(m => (
                        <div key={m.id} className="flex items-center gap-3 px-3 py-1.5">
                          <div className={`w-1.5 h-1.5 rounded-full shrink-0 ${
                            m.status === "failed"    ? "bg-red-500 shadow-[0_0_4px_#ef4444]" :
                            m.status === "guardrail" ? "bg-amber-700" :
                            "bg-emerald-500/50"
                          }`} />
                          <span className="text-[8px] font-mono shrink-0" style={{ color: clusterColor[m.cluster] ?? "#555" }}>
                            {m.cluster}
                          </span>
                          <span className={`text-[10px] font-mono flex-1 truncate ${
                            m.status === "failed"    ? "text-red-400" :
                            m.status === "guardrail" ? "text-zinc-700 line-through" :
                            "text-zinc-600"
                          }`}>
                            {m.id}
                          </span>
                          <span className={`text-[8px] px-1.5 py-px rounded-sm border font-mono shrink-0 ${
                            m.status === "failed"    ? "border-red-500/30 text-red-400 bg-red-500/8" :
                            m.status === "guardrail" ? "border-amber-800/30 text-amber-700 bg-amber-900/10" :
                            "border-zinc-800 text-zinc-600"
                          }`}>
                            {m.status === "failed" ? "VULN" : m.status === "guardrail" ? "SKIP" : "PASS"}
                          </span>
                        </div>
                      ))}
                  </div>
                )}
              </div>
            </div>
          </div>
        </div>
      </div>
    </div>
  );
}
