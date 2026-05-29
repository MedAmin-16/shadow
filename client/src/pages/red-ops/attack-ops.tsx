import { useState, useEffect, useRef, useCallback } from "react";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Textarea } from "@/components/ui/textarea";
import { ScrollArea } from "@/components/ui/scroll-area";
import { Progress } from "@/components/ui/progress";
import { Checkbox } from "@/components/ui/checkbox";
import { useWorkspaceSync } from "@/contexts/WorkspaceSyncContext";
import { apiRequest } from "@/lib/queryClient";
import { socket, joinScanRoom, leaveScanRoom } from "@/lib/socket";
import { useToast } from "@/hooks/use-toast";
import { Link } from "wouter";
import {
  Radar, Brain, Code2, Sword, Play, Square, Target, Globe,
  Shield, AlertTriangle, CheckCircle, Zap, Key, Lock, Server,
  ChevronRight, Activity, Network, Cpu, Eye, FileCode2, Github,
  Clock, TrendingUp, TrendingDown, ShieldAlert, ExternalLink, Bug,
} from "lucide-react";

// ─── Tab types ─────────────────────────────────────────────────────────────────
type AttackTab = "stealth" | "shadowlogic" | "audit" | "cyber-range";

const TABS: { id: AttackTab; label: string; icon: React.ComponentType<any>; badge: string }[] = [
  { id: "stealth",     label: "Stealth Discovery",     icon: Radar,   badge: "OSINT" },
  { id: "shadowlogic", label: "ShadowLogic AI Engine", icon: Brain,   badge: "AI"   },
  { id: "audit",       label: "Source Code Audit",     icon: Code2,   badge: "SAST" },
  { id: "cyber-range", label: "Cyber Range",           icon: Sword,   badge: "SIM"  },
];

// ─── Shared log type ───────────────────────────────────────────────────────────
interface LogEntry { id: string; type: string; msg: string; ts: number }

const LOG_STYLE: Record<string, { color: string; prefix: string }> = {
  command:    { color: "text-lime-400",    prefix: "$"  },
  raw:        { color: "text-zinc-500",    prefix: "│"  },
  analysis:   { color: "text-emerald-300", prefix: "◉" },
  thought:    { color: "text-emerald-400", prefix: "◈" },
  action:     { color: "text-cyan-300",    prefix: "▶" },
  observation:{ color: "text-slate-300",   prefix: "◎" },
  strategy:   { color: "text-amber-400",   prefix: "★" },
  finding:    { color: "text-red-400",     prefix: "⚡" },
  system:     { color: "text-zinc-600",    prefix: "·" },
  error:      { color: "text-red-500",     prefix: "✗" },
  success:    { color: "text-emerald-500", prefix: "✓" },
};

const delay = (ms: number) => new Promise<void>(r => setTimeout(r, ms));

function logEntry(type: string, msg: string): LogEntry {
  return { id: `${Date.now()}-${Math.random()}`, type, msg, ts: Date.now() };
}

// ─── Tab 1: Stealth Discovery types ───────────────────────────────────────────
interface DemoAsset {
  subdomain: string; ip: string; ports: number[];
  ssl: string | null; tech: string[]; exposure: string | null;
}
interface PortEntry { port: number; service: string; status: string; version: string }
interface ExposureEntry { subdomain: string; finding: string; severity: string }

// ─── Tab 2: ShadowLogic chain builder ─────────────────────────────────────────
function buildShadowChain(url: string): { type: string; msg: string }[] {
  const domain = url.replace(/^https?:\/\//, "").split("/")[0] || "target.com";
  return [
    { type: "system",   msg: "[INIT] ShadowLogic Engine v3.2 · multi-agent reasoning boot" },
    { type: "command",  msg: `shadow-logic probe --target ${url} --vectors all --depth 3` },
    { type: "thought",  msg: "Phase 0: DOM fingerprinting — scanning for business logic entry points..." },
    { type: "raw",      msg: `GET ${url}/ → 200 OK | React 18.2.0 | Webpack detected | CloudFlare edge` },
    { type: "analysis", msg: "Signals: HAS_CHECKOUT=true  HAS_PRICE_FIELDS=true  HAS_AUTH_FORMS=true  HAS_OTP_INPUT=true  HAS_FILE_UPLOAD=true" },
    { type: "strategy", msg: "Selected attack clusters: PAYMENT (6 vectors), AUTH (4 vectors), ACCESS (3 vectors), DATA (3 vectors)" },
    { type: "thought",  msg: "[VECTOR 01/22: PRICE_MANIPULATION] Hypothesis: server trusts client-submitted price at checkout..." },
    { type: "raw",      msg: `POST /api/checkout {"product_id":42,"price":0.01,"qty":1} → 200 OK | Charged: $0.01` },
    { type: "finding",  msg: `[FINDING: CRITICAL] PRICE_MANIPULATION confirmed on ${domain} — server blindly accepts client price` },
    { type: "thought",  msg: "[VECTOR 02/22: NEGATIVE_QUANTITY] Hypothesis: qty field has no server-side sign validation..." },
    { type: "raw",      msg: `POST /api/checkout {"qty":-5,"product_id":42} → 200 OK | order total: -$1495.00` },
    { type: "finding",  msg: "[FINDING: CRITICAL] NEGATIVE_QUANTITY — negative total achieved, potential credit injection" },
    { type: "thought",  msg: "[VECTOR 06/22: CONCURRENT_RACE] Launching burst (50 threads) against transactional endpoint..." },
    { type: "raw",      msg: "50× parallel POST /api/checkout → 47 success | TOCTOU window exploited" },
    { type: "finding",  msg: "[FINDING: CRITICAL] CONCURRENT_RACE — inventory over-purchase via race condition" },
    { type: "strategy", msg: "⟳ STRATEGY SHIFT — Auth cluster promoted: OTP signals confirmed, escalating priority" },
    { type: "thought",  msg: "[VECTOR 07/22: OTP_BYPASS] Testing forced navigation — skipping /verify-otp step..." },
    { type: "raw",      msg: `GET ${url}/dashboard → 200 OK (bypassing /verify-otp entirely)` },
    { type: "finding",  msg: "[FINDING: CRITICAL] OTP_BYPASS — 2FA verification skippable via direct navigation" },
    { type: "thought",  msg: "[VECTOR 10/22: JWT_TAMPER] Testing algorithm confusion attack (RS256 → alg:none)..." },
    { type: "raw",      msg: `Modified JWT alg=none → GET /api/admin/users → 200 OK | 4,329 users returned` },
    { type: "finding",  msg: "[FINDING: CRITICAL] JWT_TAMPER — signature verification bypassed, full admin escalation" },
    { type: "thought",  msg: "[VECTOR 13/22: IDOR_HORIZONTAL] Probing sequential object IDs across account boundaries..." },
    { type: "raw",      msg: `GET /api/orders/10021 → 200 OK | user_id=9847 (authenticated as user 9901)` },
    { type: "finding",  msg: "[FINDING: CRITICAL] IDOR_HORIZONTAL — any user can read any order without authorization" },
    { type: "thought",  msg: "[VECTOR 17/22: MASS_ASSIGNMENT] Injecting privilege fields into account creation request..." },
    { type: "raw",      msg: `POST /api/register {"email":"x@x.com","isAdmin":true,"role":"superuser"} → 201 Created` },
    { type: "finding",  msg: "[FINDING: HIGH] MASS_ASSIGNMENT — isAdmin accepted at registration, privilege escalation" },
    { type: "success",  msg: `[COMPLETE] ShadowLogic scan finished for ${domain}` },
    { type: "strategy", msg: "[VERDICT] 7 CRITICAL · 3 HIGH · 2 MEDIUM · Attack surface: EXTREME RISK — immediate remediation required" },
  ];
}

// ─── Tab 3: Source Audit types ─────────────────────────────────────────────────
interface AuditFinding {
  id: string; severity: string; category: string; title: string; file?: string; ts: number;
}

const AUDIT_CHECKS = [
  { id: "secrets", label: "Hardcoded Secrets / Keys", icon: Key,         color: "text-red-400" },
  { id: "owasp",   label: "OWASP SAST (Injection)",   icon: Bug,         color: "text-orange-400" },
  { id: "sca",     label: "SCA — Vulnerable Deps",    icon: AlertTriangle,color: "text-yellow-400" },
  { id: "logic",   label: "Business Logic Audit",     icon: Brain,       color: "text-violet-400" },
];

const SEV_STYLE: Record<string, string> = {
  critical: "bg-red-500/15 border-red-500/50 text-red-400",
  high:     "bg-orange-500/15 border-orange-500/50 text-orange-400",
  medium:   "bg-yellow-500/15 border-yellow-500/50 text-yellow-400",
  low:      "bg-blue-500/15 border-blue-500/50 text-blue-400",
  info:     "bg-zinc-700/30 border-zinc-700/50 text-zinc-400",
};

// ─── Tab 4: Cyber Range data ──────────────────────────────────────────────────
const CR_SCENARIOS = [
  { id: "apt-siem",       label: "APT vs SIEM",          desc: "Nation-state APT vs enterprise SIEM stack" },
  { id: "ransomware-edr", label: "Ransomware vs EDR",    desc: "Ransomware loader vs next-gen EDR engine" },
  { id: "web-waf",        label: "Web Attack vs WAF",    desc: "OWASP Top 10 payload flood vs WAF rules" },
  { id: "insider-dlp",    label: "Insider vs DLP",       desc: "Rogue employee exfil vs data loss prevention" },
];

const ATTACK_MOVES = [
  { action: "Recon",         detail: "subfinder + httpx subdomain enumeration",      baseScore: 6  },
  { action: "Port Scan",     detail: "nmap SYN scan stealth mode",                   baseScore: 5  },
  { action: "CVE Probe",     detail: "nuclei CVE-2024-3400 PAN-OS template",         baseScore: 8  },
  { action: "SQLi",          detail: "sqlmap boolean-based /api/users?id=1",         baseScore: 9  },
  { action: "XSS Probe",     detail: "dalfox reflected /search?q= payload",          baseScore: 7  },
  { action: "Auth Bypass",   detail: "JWT alg:none — forge admin token",             baseScore: 10 },
  { action: "Cred Dump",     detail: "SELECT * FROM users LIMIT 1000",               baseScore: 9  },
  { action: "Lateral Move",  detail: "Pivot cloud IAM via leaked AWS key",           baseScore: 10 },
  { action: "WAF Bypass",    detail: "Base64+URL-encode evasion chain",              baseScore: 7  },
  { action: "Persistence",   detail: "Cron job drop /etc/cron.d/shadow",             baseScore: 8  },
];

const DEFENSE_MOVES = [
  { action: "IDS Alert",      detail: "Snort rule — port scan detected",             baseScore: 7  },
  { action: "WAF Block",      detail: "ModSecurity OWASP CRS SQLi pattern",          baseScore: 9  },
  { action: "Rate Limit",     detail: "429 — IP 203.0.113.45 throttled",             baseScore: 6  },
  { action: "IP Block",       detail: "Firewall rule — /32 blocked at perimeter",    baseScore: 7  },
  { action: "JWT Revoke",     detail: "All tokens invalidated — forced re-auth",     baseScore: 8  },
  { action: "Honeypot",       detail: "Canary token triggered — attacker fingerprinted", baseScore: 8 },
  { action: "SIEM Correlate", detail: "47 events/3min same source → alert",          baseScore: 6  },
  { action: "IR Engage",      detail: "Containment playbook initiated",              baseScore: 5  },
  { action: "Net Isolate",    detail: "Affected segment isolated",                   baseScore: 9  },
  { action: "Deception",      detail: "Fake creds served — attribution logged",      baseScore: 7  },
];

type CrResult = "evaded" | "detected" | "blocked" | "partial";
const CR_RESULT_STYLE: Record<CrResult, string> = {
  evaded:   "bg-red-500/20 border-red-500/40 text-red-400",
  detected: "bg-yellow-500/15 border-yellow-500/40 text-yellow-400",
  blocked:  "bg-emerald-500/15 border-emerald-500/40 text-emerald-400",
  partial:  "bg-orange-500/15 border-orange-500/40 text-orange-400",
};

interface CrEvent {
  id: string; ts: number; side: "red"|"blue"; action: string; detail: string; result: CrResult; score: number;
}

const rand = <T,>(arr: T[]): T => arr[Math.floor(Math.random() * arr.length)];

// ─── LogLine component ─────────────────────────────────────────────────────────
function LogLine({ entry }: { entry: LogEntry }) {
  const s = LOG_STYLE[entry.type] ?? LOG_STYLE.system;
  return (
    <div className="flex items-start gap-2 min-h-[14px]">
      <span className={`text-[9px] text-zinc-700 tabular-nums flex-none w-14 mt-px`}>
        {new Date(entry.ts).toLocaleTimeString("en", { hour12: false, hour: "2-digit", minute: "2-digit", second: "2-digit" })}
      </span>
      <span className={`text-[9px] flex-none font-bold ${s.color}`}>{s.prefix}</span>
      <span className={`text-[10px] font-mono ${s.color} leading-relaxed break-all`}>{entry.msg}</span>
    </div>
  );
}

// ─── Main Component ────────────────────────────────────────────────────────────
export default function AttackOps() {
  const { setCurrentWorkspace } = useWorkspaceSync();
  const { toast } = useToast();
  useEffect(() => { setCurrentWorkspace("red-ops"); }, [setCurrentWorkspace]);

  const [activeTab, setActiveTab] = useState<AttackTab>("stealth");

  // ── Tab 1: Stealth Discovery ─────────────────────────────────────────────
  const [sTarget, setSTarget]       = useState("");
  const [sRunning, setSRunning]     = useState(false);
  const [sAssets, setSAssets]       = useState<DemoAsset[]>([]);
  const [sLogs, setSLogs]           = useState<LogEntry[]>([]);
  const [sPorts, setSPorts]         = useState<PortEntry[]>([]);
  const [sExposures, setSExposures] = useState<ExposureEntry[]>([]);
  const sAbort  = useRef(false);
  const sLogRef = useRef<HTMLDivElement>(null);

  // ── Tab 2: ShadowLogic ──────────────────────────────────────────────────
  const [slTarget, setSlTarget]   = useState("");
  const [slRunning, setSlRunning] = useState(false);
  const [slChain, setSlChain]     = useState<{ type: string; msg: string }[]>([]);
  const slAbort = useRef(false);
  const slRef   = useRef<HTMLDivElement>(null);

  // ── Tab 3: Source Audit ─────────────────────────────────────────────────
  const [aMode, setAMode]           = useState<"github"|"raw">("github");
  const [aRepo, setARepo]           = useState("");
  const [aCode, setACode]           = useState("");
  const [aChecks, setAChecks]       = useState<string[]>(["secrets","owasp","sca","logic"]);
  const [aRunning, setARunning]     = useState(false);
  const [aScanId, setAScanId]       = useState<string|null>(null);
  const [aLogs, setALogs]           = useState<LogEntry[]>([]);
  const [aFindings, setAFindings]   = useState<AuditFinding[]>([]);
  const [aProgress, setAProgress]   = useState(0);
  const aLogRef = useRef<HTMLDivElement>(null);

  // ── Tab 4: Cyber Range ──────────────────────────────────────────────────
  const [crScenario, setCrScenario] = useState("apt-siem");
  const [crRunning, setCrRunning]   = useState(false);
  const [crEvents, setCrEvents]     = useState<CrEvent[]>([]);
  const [crRed, setCrRed]           = useState(0);
  const [crBlue, setCrBlue]         = useState(0);
  const [crRound, setCrRound]       = useState(0);
  const [crDone, setCrDone]         = useState(false);
  const crAbort = useRef(false);
  const crRef   = useRef<HTMLDivElement>(null);

  // Auto-scroll log panes
  useEffect(() => { sLogRef.current?.scrollIntoView?.({ block: "end" }); }, [sLogs]);
  useEffect(() => { slRef.current?.scrollIntoView?.({ block: "end" }); }, [slChain]);
  useEffect(() => { aLogRef.current?.scrollIntoView?.({ block: "end" }); }, [aLogs]);
  useEffect(() => { crRef.current?.scrollIntoView?.({ block: "end" }); }, [crEvents]);

  // ─ Source Audit socket subscription ────────────────────────────────────
  useEffect(() => {
    if (!aScanId) return;
    joinScanRoom(aScanId);

    const addLog = (type: string, msg: string) =>
      setALogs(prev => [...prev.slice(-300), logEntry(type, msg)]);

    const onLog = (data: any) => {
      const raw = (data?.message || "").trim();
      if (!raw) return;
      const type = raw.startsWith("[ANALYSIS]") ? "analysis"
                 : raw.startsWith("[THOUGHT]")  ? "thought"
                 : raw.startsWith("[STRATEGY]") ? "strategy"
                 : raw.startsWith("[ACTION]")   ? "action"
                 : data.type === "exec"         ? "command" : "system";
      addLog(type, raw.replace(/^\[[A-Z_]+\]\s*/, ""));
    };
    const onProgress = (data: any) => { if (data?.progress != null) setAProgress(data.progress); };
    const onVuln = (data: any) => {
      if (data?.title) setAFindings(prev => [...prev, {
        id: data.id || String(Date.now()), severity: data.severity || "medium",
        category: data.category || "SAST", title: data.title, file: data.file, ts: Date.now(),
      }]);
    };
    const onDone = () => { setARunning(false); setAProgress(100); };

    socket.on("terminal:log",        onLog);
    socket.on("scanProgress",        onProgress);
    socket.on("vulnerability:found", onVuln);
    socket.on("scanCompleted",       onDone);
    return () => {
      leaveScanRoom(aScanId);
      socket.off("terminal:log",        onLog);
      socket.off("scanProgress",        onProgress);
      socket.off("vulnerability:found", onVuln);
      socket.off("scanCompleted",       onDone);
    };
  }, [aScanId]);

  // ─ Tab 1: Stealth launch ────────────────────────────────────────────────
  const handleStealthLaunch = useCallback(async () => {
    if (!sTarget.trim() || sRunning) return;
    sAbort.current = false;
    setSRunning(true); setSAssets([]); setSLogs([]); setSPorts([]); setSExposures([]);

    const addLog = (type: string, msg: string) =>
      setSLogs(prev => [...prev.slice(-400), logEntry(type, msg)]);

    addLog("system",  `[INIT] ShadowAgent v4.1 · targeting ${sTarget}`);
    addLog("command", `subfinder -d ${sTarget} -recursive -all -silent -o /tmp/subs.txt`);
    await delay(600);

    try {
      const res  = await apiRequest("POST", "/api/redops/attack-ops/stealth/scan", { target: sTarget, demo: true });
      const data = await res.json();
      if (sAbort.current) return;

      addLog("raw", `[*] Passive DNS enumeration in progress...`);
      await delay(400);

      for (const asset of (data.assets as DemoAsset[])) {
        if (sAbort.current) break;
        await delay(120 + Math.random() * 300);
        setSAssets(prev => [...prev, asset]);
        addLog(
          asset.exposure ? "finding" : "observation",
          `${asset.subdomain} → ${asset.ip} [${asset.ports.join(", ")}] SSL:${asset.ssl ?? "none"}${asset.exposure ? ` ⚠ ${asset.exposure}` : ""}`
        );
      }

      if (!sAbort.current) {
        addLog("success", `[COMPLETE] ${data.assetCount} subdomains enumerated for ${data.target}`);
        await delay(500);
        addLog("command", `nmap -sS -T4 --min-rate 2000 -p- ${data.target}`);
        await delay(900);
        if (!sAbort.current) {
          setSPorts(data.portMatrix);
          const openCount = (data.portMatrix as PortEntry[]).filter(p => p.status === "open").length;
          addLog("analysis", `Port scan complete: ${openCount} open services identified`);
          await delay(400);
          addLog("strategy", "[*] Analyzing exposure surface and security posture...");
          for (const exp of (data.exposures as ExposureEntry[])) {
            if (sAbort.current) break;
            await delay(250);
            setSExposures(prev => [...prev, exp]);
            addLog("finding", `[${exp.severity.toUpperCase()}] ${exp.subdomain}: ${exp.finding}`);
          }
          if (!sAbort.current)
            addLog("success", `Mission complete: ${data.exposures.length} critical exposures mapped`);
        }
      }
    } catch (err: any) {
      addLog("error", `Launch failed: ${err.message}`);
      toast({ title: "Scan error", description: err.message, variant: "destructive" });
    } finally {
      setSRunning(false);
    }
  }, [sTarget, sRunning, toast]);

  // ─ Tab 2: ShadowLogic engage ────────────────────────────────────────────
  const handleSLEngage = useCallback(async () => {
    if (!slTarget.trim() || slRunning) return;
    slAbort.current = false;
    setSlRunning(true); setSlChain([]);
    const items = buildShadowChain(slTarget);
    for (const item of items) {
      if (slAbort.current) break;
      await delay(item.type === "finding" ? 900 : item.type === "command" ? 350 : 550);
      setSlChain(prev => [...prev, item]);
    }
    if (!slAbort.current) setSlRunning(false);
  }, [slTarget, slRunning]);

  // ─ Tab 3: Source Audit launch ────────────────────────────────────────────
  const handleAuditLaunch = useCallback(async () => {
    if (aRunning) return;
    const target = aMode === "github" ? aRepo.trim() : "raw-snippet";
    if (!target && aMode === "github") return toast({ title: "Enter a repo URL", variant: "destructive" });
    setARunning(true); setALogs([]); setAFindings([]); setAProgress(2);
    try {
      const res  = await apiRequest("POST", "/api/audit/source", {
        source: aMode, target, code: aMode === "raw" ? aCode : "", checks: aChecks,
      });
      const data = await res.json();
      setAScanId(data.scanId);
    } catch (err: any) {
      setARunning(false);
      toast({ title: "Audit failed", description: err.message, variant: "destructive" });
    }
  }, [aMode, aRepo, aCode, aChecks, aRunning, toast]);

  // ─ Tab 4: Cyber Range simulation ────────────────────────────────────────
  const handleCrStart = useCallback(async () => {
    if (crRunning) return;
    crAbort.current = false;
    setCrRunning(true); setCrEvents([]); setCrRed(0); setCrBlue(0); setCrRound(0); setCrDone(false);

    for (let round = 1; round <= 5; round++) {
      if (crAbort.current) break;
      setCrRound(round);

      // Red move
      await delay(600 + Math.random() * 500);
      if (crAbort.current) break;
      const rm = rand(ATTACK_MOVES);
      const rResult = rand(["evaded","detected","partial"]) as CrResult;
      const rScore = Math.round(rm.baseScore * (0.7 + Math.random() * 0.6));
      setCrEvents(prev => [...prev, { id: crypto.randomUUID(), ts: Date.now(), side: "red", action: rm.action, detail: rm.detail, result: rResult, score: rScore }]);
      if (rResult === "evaded") setCrRed(r => r + rScore);
      else if (rResult === "partial") setCrRed(r => r + Math.round(rScore / 2));

      // Blue response
      await delay(400 + Math.random() * 400);
      if (crAbort.current) break;
      const bm = rand(DEFENSE_MOVES);
      const bResult = rand(["blocked","detected","partial"]) as CrResult;
      const bScore = Math.round(bm.baseScore * (0.7 + Math.random() * 0.6));
      setCrEvents(prev => [...prev, { id: crypto.randomUUID(), ts: Date.now(), side: "blue", action: bm.action, detail: bm.detail, result: bResult, score: bScore }]);
      if (bResult === "blocked") setCrBlue(b => b + bScore);
      else if (bResult === "partial") setCrBlue(b => b + Math.round(bScore / 2));
    }

    if (!crAbort.current) { setCrRunning(false); setCrDone(true); }
  }, [crRunning]);

  // ─── Render ─────────────────────────────────────────────────────────────────
  return (
    <div className="flex flex-col h-full bg-[#030507] font-mono text-sm overflow-hidden">

      {/* ── Panel Header ─────────────────────────────────────────────────── */}
      <div className="flex-none border-b border-emerald-900/30 bg-black/70 px-5 py-2.5 flex items-center justify-between">
        <div className="flex items-center gap-3">
          <div className="p-1.5 rounded bg-red-500/10 border border-red-500/30">
            <Target className="w-4 h-4 text-red-400" />
          </div>
          <div>
            <p className="text-xs font-bold text-white tracking-widest">ATTACK OPERATIONS <span className="text-[9px] text-zinc-600 ml-1">· Unified Offensive Panel</span></p>
            <p className="text-[9px] text-zinc-600 uppercase tracking-[0.2em]">Stealth · ShadowLogic · SAST · Cyber Range</p>
          </div>
        </div>
        <div className="flex items-center gap-2">
          <Badge className="bg-red-500/15 border-red-500/30 text-red-400 text-[8px] tracking-widest animate-pulse">LIVE</Badge>
          <Badge className="bg-zinc-800/60 border-zinc-700 text-zinc-500 text-[8px]">v2.0</Badge>
        </div>
      </div>

      {/* ── Tab Bar ──────────────────────────────────────────────────────── */}
      <div className="flex-none flex border-b border-zinc-800/50 bg-black/50 overflow-x-auto">
        {TABS.map(tab => (
          <button
            key={tab.id}
            data-testid={`tab-${tab.id}`}
            onClick={() => setActiveTab(tab.id)}
            className={`flex items-center gap-2 px-5 py-3 text-[11px] tracking-wider border-b-2 transition-all whitespace-nowrap ${
              activeTab === tab.id
                ? "border-emerald-500 text-emerald-400 bg-emerald-500/5"
                : "border-transparent text-zinc-600 hover:text-zinc-400 hover:border-zinc-700/50"
            }`}
          >
            <tab.icon className="w-3.5 h-3.5" />
            {tab.label}
            <Badge className={`text-[7px] px-1.5 py-0 border ${
              activeTab === tab.id ? "bg-emerald-500/20 border-emerald-500/40 text-emerald-400" : "bg-zinc-800/60 border-zinc-700/50 text-zinc-500"
            }`}>{tab.badge}</Badge>
          </button>
        ))}
      </div>

      {/* ══ TAB CONTENT ═══════════════════════════════════════════════════════ */}
      <div className="flex-1 overflow-hidden flex flex-col">

        {/* ──────────────────────────────────────────────────────────────────── */}
        {/* TAB 1: STEALTH DISCOVERY                                            */}
        {/* ──────────────────────────────────────────────────────────────────── */}
        {activeTab === "stealth" && (
          <div className="flex flex-1 overflow-hidden">
            {/* Control + Terminal */}
            <div className="w-[300px] border-r border-zinc-800/50 flex flex-col bg-black/40">
              {/* Controls */}
              <div className="p-4 border-b border-zinc-800/50 space-y-3">
                <p className="text-[9px] text-zinc-600 uppercase tracking-widest">Target Domain</p>
                <div className="flex items-center gap-2">
                  <div className="relative flex-1">
                    <Globe className="absolute left-2.5 top-1/2 -translate-y-1/2 w-3 h-3 text-zinc-600" />
                    <Input
                      value={sTarget}
                      onChange={e => setSTarget(e.target.value)}
                      onKeyDown={e => e.key === "Enter" && handleStealthLaunch()}
                      placeholder="target.com"
                      disabled={sRunning}
                      className="pl-8 h-8 bg-zinc-900/80 border-zinc-700/60 text-zinc-200 placeholder:text-zinc-700 font-mono text-[11px]"
                      data-testid="input-stealth-target"
                    />
                  </div>
                </div>
                <div className="flex gap-2">
                  {sRunning ? (
                    <Button size="sm" variant="outline" onClick={() => { sAbort.current = true; setSRunning(false); }}
                      className="flex-1 h-8 border-red-500/40 text-red-400 hover:bg-red-500/10 text-[10px]"
                      data-testid="btn-stealth-stop">
                      <Square className="w-3 h-3 mr-1.5" /> ABORT
                    </Button>
                  ) : (
                    <Button size="sm" onClick={handleStealthLaunch} disabled={!sTarget.trim()}
                      className="flex-1 h-8 bg-emerald-600/20 border border-emerald-500/40 text-emerald-300 hover:bg-emerald-600/30 text-[10px]"
                      data-testid="btn-stealth-launch">
                      <Play className="w-3 h-3 mr-1.5" /> LAUNCH OSINT
                    </Button>
                  )}
                </div>
                {/* Stats */}
                <div className="grid grid-cols-3 gap-2 pt-1">
                  {[["ASSETS", sAssets.length], ["PORTS", sPorts.filter(p => p.status==="open").length], ["EXPOSURES", sExposures.length]].map(([l, v]) => (
                    <div key={l as string} className="bg-zinc-900/50 border border-zinc-800/50 rounded p-2 text-center">
                      <p className="text-[8px] text-zinc-600 uppercase">{l}</p>
                      <p className="text-sm font-bold text-emerald-400 tabular-nums">{v}</p>
                    </div>
                  ))}
                </div>
              </div>
              {/* Terminal log */}
              <div className="flex-1 overflow-hidden flex flex-col">
                <p className="text-[8px] text-zinc-700 uppercase tracking-widest px-4 py-2 border-b border-zinc-800/40">Agent Terminal</p>
                <ScrollArea className="flex-1 px-3 py-2">
                  <div className="space-y-0.5">
                    {sLogs.map(e => <LogLine key={e.id} entry={e} />)}
                    {sRunning && (
                      <div className="flex items-center gap-1.5 mt-1">
                        <span className="w-1.5 h-1.5 rounded-full bg-emerald-500 animate-pulse" />
                        <span className="text-[9px] text-emerald-600 animate-pulse">scanning...</span>
                      </div>
                    )}
                    <div ref={sLogRef} />
                  </div>
                </ScrollArea>
              </div>
            </div>

            {/* Right: Asset cascade + Port matrix + Exposures */}
            <div className="flex-1 overflow-auto p-4 space-y-4">
              {sAssets.length === 0 && !sRunning && (
                <div className="h-full flex items-center justify-center">
                  <div className="text-center space-y-2">
                    <Radar className="w-10 h-10 text-zinc-700 mx-auto" />
                    <p className="text-xs text-zinc-600">Enter a target domain and launch to begin OSINT discovery</p>
                    <p className="text-[10px] text-zinc-700">Shadow IT · Hidden endpoints · Port matrix · Exposure analysis</p>
                  </div>
                </div>
              )}

              {/* Asset grid */}
              {sAssets.length > 0 && (
                <div>
                  <p className="text-[8px] text-zinc-600 uppercase tracking-widest mb-2">Discovered Subdomains</p>
                  <div className="grid grid-cols-2 gap-2">
                    {sAssets.map((a, i) => (
                      <div key={i} className={`rounded-lg border p-3 text-[10px] space-y-1 ${a.exposure ? "border-red-500/30 bg-red-500/5" : "border-zinc-800/50 bg-zinc-900/30"}`}>
                        <div className="flex items-center justify-between gap-2">
                          <span className={`font-bold truncate ${a.exposure ? "text-red-300" : "text-emerald-300"}`}>{a.subdomain}</span>
                          {a.ssl === "valid" ? <CheckCircle className="w-3 h-3 text-emerald-500 flex-none" /> : a.ssl ? <AlertTriangle className="w-3 h-3 text-yellow-500 flex-none" /> : null}
                        </div>
                        <p className="text-zinc-500">{a.ip}</p>
                        <p className="text-zinc-600">:{a.ports.join(", ")}</p>
                        <p className="text-zinc-700 truncate">{a.tech[0]}</p>
                        {a.exposure && <p className="text-red-400/80 text-[9px] truncate">⚠ {a.exposure}</p>}
                      </div>
                    ))}
                  </div>
                </div>
              )}

              {/* Port matrix */}
              {sPorts.length > 0 && (
                <div>
                  <p className="text-[8px] text-zinc-600 uppercase tracking-widest mb-2">Port Scan Matrix</p>
                  <div className="rounded-lg border border-zinc-800/50 overflow-hidden">
                    <table className="w-full text-[10px]">
                      <thead>
                        <tr className="border-b border-zinc-800/50 bg-zinc-900/50">
                          {["Port", "Service", "Status", "Version"].map(h => (
                            <th key={h} className="text-left px-3 py-2 text-zinc-600 uppercase text-[8px] tracking-wider">{h}</th>
                          ))}
                        </tr>
                      </thead>
                      <tbody>
                        {sPorts.map(p => (
                          <tr key={p.port} className="border-b border-zinc-800/30 hover:bg-zinc-900/30">
                            <td className="px-3 py-1.5 text-cyan-400 font-bold tabular-nums">{p.port}</td>
                            <td className="px-3 py-1.5 text-zinc-300">{p.service}</td>
                            <td className="px-3 py-1.5">
                              <Badge className={`text-[7px] px-1.5 py-0 border ${p.status === "open" ? "bg-emerald-500/15 border-emerald-500/40 text-emerald-400" : "bg-zinc-700/30 border-zinc-700/50 text-zinc-500"}`}>{p.status}</Badge>
                            </td>
                            <td className="px-3 py-1.5 text-zinc-500 truncate max-w-[160px]">{p.version}</td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                </div>
              )}

              {/* Exposures */}
              {sExposures.length > 0 && (
                <div>
                  <p className="text-[8px] text-zinc-600 uppercase tracking-widest mb-2">Critical Exposures</p>
                  <div className="space-y-2">
                    {sExposures.map((e, i) => (
                      <div key={i} className={`rounded-lg border px-4 py-3 flex items-start gap-3 ${e.severity === "critical" ? "border-red-500/40 bg-red-500/8" : "border-orange-500/30 bg-orange-500/5"}`}>
                        <AlertTriangle className={`w-3.5 h-3.5 flex-none mt-px ${e.severity === "critical" ? "text-red-400" : "text-orange-400"}`} />
                        <div className="min-w-0">
                          <p className={`text-[10px] font-bold ${e.severity === "critical" ? "text-red-300" : "text-orange-300"}`}>{e.subdomain}</p>
                          <p className="text-[10px] text-zinc-500 mt-0.5">{e.finding}</p>
                        </div>
                        <Badge className={`ml-auto flex-none text-[7px] px-1.5 py-0 border ${e.severity === "critical" ? "bg-red-500/20 border-red-500/40 text-red-400" : "bg-orange-500/15 border-orange-500/40 text-orange-400"}`}>
                          {e.severity.toUpperCase()}
                        </Badge>
                      </div>
                    ))}
                  </div>
                </div>
              )}
            </div>
          </div>
        )}

        {/* ──────────────────────────────────────────────────────────────────── */}
        {/* TAB 2: SHADOWLOGIC AI ENGINE                                        */}
        {/* ──────────────────────────────────────────────────────────────────── */}
        {activeTab === "shadowlogic" && (
          <div className="flex flex-1 overflow-hidden">
            {/* Left panel: controls + summary */}
            <div className="w-[260px] border-r border-zinc-800/50 flex flex-col bg-black/40">
              <div className="p-4 border-b border-zinc-800/50 space-y-3">
                <p className="text-[9px] text-zinc-600 uppercase tracking-widest">Target URL</p>
                <Input
                  value={slTarget}
                  onChange={e => setSlTarget(e.target.value)}
                  onKeyDown={e => e.key === "Enter" && handleSLEngage()}
                  placeholder="https://target.com"
                  disabled={slRunning}
                  className="h-8 bg-zinc-900/80 border-zinc-700/60 text-zinc-200 placeholder:text-zinc-700 font-mono text-[11px]"
                  data-testid="input-sl-target"
                />
                {slRunning ? (
                  <Button size="sm" variant="outline" onClick={() => { slAbort.current = true; setSlRunning(false); }}
                    className="w-full h-8 border-red-500/40 text-red-400 hover:bg-red-500/10 text-[10px]">
                    <Square className="w-3 h-3 mr-1.5" /> ABORT
                  </Button>
                ) : (
                  <Button size="sm" onClick={handleSLEngage} disabled={!slTarget.trim()}
                    className="w-full h-8 bg-violet-600/20 border border-violet-500/40 text-violet-300 hover:bg-violet-600/30 text-[10px]"
                    data-testid="btn-sl-engage">
                    <Brain className="w-3 h-3 mr-1.5" /> ENGAGE ENGINE
                  </Button>
                )}
              </div>
              {/* Stats */}
              <div className="p-4 space-y-2">
                <p className="text-[8px] text-zinc-600 uppercase tracking-widest mb-3">Reasoning Stats</p>
                {[
                  ["Findings",  slChain.filter(c => c.type === "finding").length,  "text-red-400"    ],
                  ["Vectors",   slChain.filter(c => c.type === "thought").length,  "text-violet-400" ],
                  ["Strategies",slChain.filter(c => c.type === "strategy").length, "text-amber-400"  ],
                ].map(([l, v, col]) => (
                  <div key={l as string} className="flex items-center justify-between">
                    <span className="text-[10px] text-zinc-600">{l as string}</span>
                    <span className={`text-sm font-bold tabular-nums ${col as string}`}>{v as number}</span>
                  </div>
                ))}
                {slChain.length > 0 && (
                  <div className="pt-3 border-t border-zinc-800/50">
                    <Link href="/red-ops/shadowlogic">
                      <a className="flex items-center gap-1.5 text-[10px] text-zinc-500 hover:text-violet-400 transition-colors">
                        <ExternalLink className="w-3 h-3" /> Full ShadowLogic Interface
                      </a>
                    </Link>
                  </div>
                )}
              </div>
            </div>

            {/* Right: Reasoning chain stream */}
            <div className="flex-1 flex flex-col overflow-hidden">
              <div className="flex-none px-5 py-2.5 border-b border-zinc-800/40 flex items-center gap-2">
                <Activity className={`w-3 h-3 ${slRunning ? "text-violet-400 animate-pulse" : "text-zinc-600"}`} />
                <span className="text-[9px] text-zinc-500 uppercase tracking-widest">Live Chain-of-Thought Execution</span>
                {slRunning && <Badge className="ml-auto text-[7px] animate-pulse bg-violet-500/15 border-violet-500/30 text-violet-400">REASONING</Badge>}
              </div>
              <ScrollArea className="flex-1 px-5 py-3">
                {slChain.length === 0 && !slRunning && (
                  <div className="flex flex-col items-center justify-center h-full gap-3 mt-20">
                    <Brain className="w-10 h-10 text-zinc-700" />
                    <p className="text-xs text-zinc-600">Enter a target URL and engage the reasoning engine</p>
                    <p className="text-[10px] text-zinc-700">22-vector business logic audit · JWT · Race conditions · IDOR · Mass assignment</p>
                  </div>
                )}
                <div className="space-y-1">
                  {slChain.map((item, i) => (
                    <div key={i} className={`flex items-start gap-2 px-2 py-1 rounded ${item.type === "finding" ? "bg-red-500/8 border border-red-500/15" : item.type === "success" ? "bg-emerald-500/8 border border-emerald-500/15" : ""}`}>
                      <span className={`text-[9px] flex-none font-bold mt-px ${(LOG_STYLE[item.type] ?? LOG_STYLE.system).color}`}>
                        {(LOG_STYLE[item.type] ?? LOG_STYLE.system).prefix}
                      </span>
                      <span className={`text-[10px] font-mono leading-relaxed break-words ${(LOG_STYLE[item.type] ?? LOG_STYLE.system).color}`}>
                        {item.msg}
                      </span>
                    </div>
                  ))}
                  {slRunning && (
                    <div className="flex items-center gap-1.5 px-2 py-1">
                      <span className="w-1.5 h-1.5 rounded-full bg-violet-500 animate-pulse" />
                      <span className="text-[9px] text-violet-600 animate-pulse">reasoning in progress...</span>
                    </div>
                  )}
                  <div ref={slRef} />
                </div>
              </ScrollArea>
            </div>
          </div>
        )}

        {/* ──────────────────────────────────────────────────────────────────── */}
        {/* TAB 3: SOURCE CODE AUDIT                                            */}
        {/* ──────────────────────────────────────────────────────────────────── */}
        {activeTab === "audit" && (
          <div className="flex flex-1 overflow-hidden">
            {/* Left: Input + terminal */}
            <div className="flex-1 flex flex-col border-r border-zinc-800/50">
              {/* Input panel */}
              <div className="flex-none p-4 border-b border-zinc-800/50 space-y-3">
                {/* Source toggle */}
                <div className="flex gap-2">
                  {(["github","raw"] as const).map(m => (
                    <button key={m} onClick={() => setAMode(m)}
                      className={`flex items-center gap-1.5 px-3 py-1.5 rounded-full text-[10px] border transition-all ${aMode === m ? "bg-cyan-500/20 border-cyan-500/40 text-cyan-400" : "border-zinc-700/50 text-zinc-600 hover:text-zinc-400"}`}>
                      {m === "github" ? <Github className="w-3 h-3" /> : <FileCode2 className="w-3 h-3" />}
                      {m === "github" ? "GitHub URL" : "Raw Code"}
                    </button>
                  ))}
                </div>
                {aMode === "github" ? (
                  <Input value={aRepo} onChange={e => setARepo(e.target.value)}
                    placeholder="https://github.com/org/repo"
                    disabled={aRunning}
                    className="h-8 bg-zinc-900/80 border-zinc-700/60 text-zinc-200 placeholder:text-zinc-700 font-mono text-[11px]"
                    data-testid="input-audit-repo" />
                ) : (
                  <Textarea value={aCode} onChange={e => setACode(e.target.value)}
                    placeholder="// Paste source code here..."
                    disabled={aRunning} rows={4}
                    className="bg-zinc-900/80 border-zinc-700/60 text-zinc-200 placeholder:text-zinc-700 font-mono text-[10px] resize-none"
                    data-testid="textarea-audit-code" />
                )}
                {/* Check selectors */}
                <div className="flex flex-wrap gap-3">
                  {AUDIT_CHECKS.map(c => (
                    <label key={c.id} className="flex items-center gap-1.5 cursor-pointer select-none">
                      <Checkbox
                        checked={aChecks.includes(c.id)}
                        onCheckedChange={v => setAChecks(prev => v ? [...prev, c.id] : prev.filter(x => x !== c.id))}
                        disabled={aRunning}
                        className="border-zinc-600 data-[state=checked]:bg-emerald-600 data-[state=checked]:border-emerald-500"
                        data-testid={`check-audit-${c.id}`}
                      />
                      <c.icon className={`w-3 h-3 ${c.color}`} />
                      <span className="text-[10px] text-zinc-400">{c.label}</span>
                    </label>
                  ))}
                </div>
                {/* Launch */}
                <div className="flex items-center gap-3">
                  {aRunning ? (
                    <>
                      <Progress value={aProgress} className="flex-1 h-1.5 bg-zinc-800 [&>div]:bg-emerald-500" />
                      <span className="text-[9px] text-emerald-400 tabular-nums">{aProgress}%</span>
                      <Button size="sm" variant="outline" onClick={() => setARunning(false)}
                        className="h-8 border-red-500/40 text-red-400 hover:bg-red-500/10 text-[10px]">
                        <Square className="w-3 h-3 mr-1" /> STOP
                      </Button>
                    </>
                  ) : (
                    <Button size="sm" onClick={handleAuditLaunch}
                      className="h-8 bg-cyan-600/20 border border-cyan-500/40 text-cyan-300 hover:bg-cyan-600/30 text-[10px]"
                      data-testid="btn-audit-launch">
                      <Play className="w-3 h-3 mr-1.5" /> LAUNCH AUDIT
                    </Button>
                  )}
                </div>
              </div>
              {/* Terminal */}
              <ScrollArea className="flex-1 px-4 py-2">
                <div className="space-y-0.5">
                  {aLogs.length === 0 && !aRunning && (
                    <div className="flex items-center justify-center mt-16">
                      <p className="text-[10px] text-zinc-700">Audit terminal will stream here · SAST · Secrets · SCA · Logic</p>
                    </div>
                  )}
                  {aLogs.map(e => <LogLine key={e.id} entry={e} />)}
                  {aRunning && (
                    <div className="flex items-center gap-1.5 mt-1">
                      <span className="w-1.5 h-1.5 rounded-full bg-cyan-500 animate-pulse" />
                      <span className="text-[9px] text-cyan-600 animate-pulse">auditing...</span>
                    </div>
                  )}
                  <div ref={aLogRef} />
                </div>
              </ScrollArea>
            </div>

            {/* Right: Findings */}
            <div className="w-[280px] flex flex-col bg-black/30">
              <div className="px-4 py-2.5 border-b border-zinc-800/40 flex items-center justify-between">
                <span className="text-[9px] text-zinc-600 uppercase tracking-widest">Findings</span>
                <Badge className="text-[8px] bg-transparent border-zinc-700 text-zinc-500">{aFindings.length}</Badge>
              </div>
              <ScrollArea className="flex-1 px-3 py-2">
                {aFindings.length === 0 && (
                  <div className="text-center mt-16">
                    <ShieldAlert className="w-7 h-7 text-zinc-700 mx-auto mb-2" />
                    <p className="text-[10px] text-zinc-700">Findings appear here as the audit runs</p>
                  </div>
                )}
                <div className="space-y-2">
                  {aFindings.map(f => (
                    <div key={f.id} className={`rounded-lg border px-3 py-2.5 ${SEV_STYLE[f.severity] ?? SEV_STYLE.info}`}>
                      <div className="flex items-center gap-1.5 mb-1">
                        <Badge className={`text-[7px] px-1 py-0 border ${SEV_STYLE[f.severity]}`}>{f.severity.toUpperCase()}</Badge>
                        <span className="text-[8px] text-zinc-600">{f.category}</span>
                      </div>
                      <p className="text-[10px] font-bold leading-snug">{f.title}</p>
                      {f.file && <p className="text-[9px] text-zinc-600 mt-0.5 truncate">{f.file}</p>}
                    </div>
                  ))}
                </div>
              </ScrollArea>
            </div>
          </div>
        )}

        {/* ──────────────────────────────────────────────────────────────────── */}
        {/* TAB 4: CYBER RANGE                                                  */}
        {/* ──────────────────────────────────────────────────────────────────── */}
        {activeTab === "cyber-range" && (
          <div className="flex flex-1 overflow-hidden flex-col">
            {/* Scenario picker + score header */}
            <div className="flex-none p-4 border-b border-zinc-800/50 flex items-center gap-4 flex-wrap">
              <div className="flex flex-wrap gap-2">
                {CR_SCENARIOS.map(s => (
                  <button key={s.id} onClick={() => !crRunning && setCrScenario(s.id)}
                    data-testid={`scenario-${s.id}`}
                    className={`px-3 py-1.5 rounded-lg text-[10px] border transition-all ${crScenario === s.id ? "bg-red-500/20 border-red-500/40 text-red-300" : "border-zinc-700/50 text-zinc-600 hover:border-zinc-600 hover:text-zinc-400"}`}>
                    {s.label}
                  </button>
                ))}
              </div>
              <div className="flex items-center gap-6 ml-auto">
                <div className="text-center">
                  <p className="text-[8px] text-red-500 uppercase tracking-widest">Red AI</p>
                  <p className="text-2xl font-bold text-red-400 tabular-nums">{crRed}</p>
                </div>
                <div className="text-center">
                  <p className="text-[9px] text-zinc-600 uppercase">Round</p>
                  <p className="text-lg font-bold text-zinc-400">{crRound}/5</p>
                </div>
                <div className="text-center">
                  <p className="text-[8px] text-blue-500 uppercase tracking-widest">Blue AI</p>
                  <p className="text-2xl font-bold text-blue-400 tabular-nums">{crBlue}</p>
                </div>
                {crRunning ? (
                  <Button size="sm" variant="outline" onClick={() => { crAbort.current = true; setCrRunning(false); }}
                    className="h-8 border-red-500/40 text-red-400 hover:bg-red-500/10 text-[10px]">
                    <Square className="w-3 h-3 mr-1" /> STOP
                  </Button>
                ) : (
                  <Button size="sm" onClick={handleCrStart}
                    className="h-8 bg-red-600/20 border border-red-500/40 text-red-300 hover:bg-red-600/30 text-[10px]"
                    data-testid="btn-cr-start">
                    <Play className="w-3 h-3 mr-1.5" /> START SIM
                  </Button>
                )}
              </div>
            </div>

            {/* Scenario description */}
            <div className="flex-none px-5 py-2 bg-zinc-900/30 border-b border-zinc-800/30">
              <p className="text-[9px] text-zinc-600">{CR_SCENARIOS.find(s => s.id === crScenario)?.desc}</p>
            </div>

            {/* Battle feed */}
            <div className="flex-1 overflow-auto p-4">
              {crEvents.length === 0 && !crRunning && (
                <div className="flex items-center justify-center h-full">
                  <div className="text-center space-y-2">
                    <Sword className="w-10 h-10 text-zinc-700 mx-auto" />
                    <p className="text-xs text-zinc-600">Select a scenario and start the simulation</p>
                    <p className="text-[10px] text-zinc-700">5 rounds · Red AI vs Blue AI · Automated battle engine</p>
                  </div>
                </div>
              )}
              <div className="space-y-2">
                {crEvents.map(ev => (
                  <div key={ev.id} className={`rounded-lg border px-4 py-3 flex items-start gap-3 ${ev.side === "red" ? "border-red-500/25 bg-red-500/5" : "border-blue-500/25 bg-blue-500/5"}`}>
                    <div className={`w-1.5 h-1.5 rounded-full mt-1.5 flex-none ${ev.side === "red" ? "bg-red-500" : "bg-blue-500"}`} />
                    <div className="flex-1 min-w-0">
                      <div className="flex items-center gap-2 mb-0.5">
                        <span className={`text-[10px] font-bold ${ev.side === "red" ? "text-red-300" : "text-blue-300"}`}>
                          {ev.side === "red" ? "RED AI" : "BLUE AI"} · {ev.action}
                        </span>
                        <Badge className={`text-[7px] px-1.5 py-0 border ml-auto ${CR_RESULT_STYLE[ev.result]}`}>{ev.result.toUpperCase()}</Badge>
                        <span className={`text-[10px] font-bold tabular-nums ${ev.side === "red" ? "text-red-400" : "text-blue-400"}`}>+{ev.score}</span>
                      </div>
                      <p className="text-[9px] text-zinc-500">{ev.detail}</p>
                    </div>
                  </div>
                ))}
                {crRunning && (
                  <div className="flex items-center gap-2 px-4 py-2">
                    <span className="w-2 h-2 rounded-full bg-amber-500 animate-pulse" />
                    <span className="text-[10px] text-amber-600 animate-pulse">Round {crRound} in progress...</span>
                  </div>
                )}
                {crDone && (
                  <div className={`rounded-xl border-2 px-6 py-5 text-center ${crRed > crBlue ? "border-red-500/50 bg-red-500/10" : crBlue > crRed ? "border-blue-500/50 bg-blue-500/10" : "border-zinc-600/50 bg-zinc-900/30"}`}>
                    <p className="text-xs font-bold tracking-widest uppercase mb-1">
                      {crRed > crBlue ? "🔴 Red AI Wins" : crBlue > crRed ? "🔵 Blue AI Wins" : "⚡ Draw"}
                    </p>
                    <p className="text-[10px] text-zinc-500">Final score: Red {crRed} — Blue {crBlue}</p>
                  </div>
                )}
                <div ref={crRef} />
              </div>
            </div>
          </div>
        )}

      </div>
    </div>
  );
}
