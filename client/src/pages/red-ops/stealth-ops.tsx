import { useState, useEffect, useRef, useCallback } from "react";
import { useQuery } from "@tanstack/react-query";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { ScrollArea } from "@/components/ui/scroll-area";
import { Progress } from "@/components/ui/progress";
import { useWorkspaceSync } from "@/contexts/WorkspaceSyncContext";
import { apiRequest } from "@/lib/queryClient";
import { socket, joinScanRoom, leaveScanRoom } from "@/lib/socket";
import { useToast } from "@/hooks/use-toast";
import {
  Brain, Play, Square, Search, Zap, Bug, AlertTriangle,
  CheckCircle, Clock, Activity, Shield, Cpu, Globe, Eye,
  Target, ChevronRight, Network, Terminal, Clapperboard,
} from "lucide-react";

// ─── Types ───────────────────────────────────────────────────────────────────

type WorkerName = "supervisor" | "recon_worker" | "vuln_worker" | "exploit_worker";
type Phase = "passive_recon" | "active_probe" | "vuln_scan" | "exploit_chain";
type PhaseStatus = "pending" | "running" | "done" | "skipped";
type LogType =
  | "thought" | "action" | "observation" | "strategy"
  | "finding" | "ticket" | "system" | "error" | "success"
  | "command" | "raw" | "analysis" | "strategy_shift";

interface AgentLog {
  id: string;
  type: LogType;
  message: string;
  ts: number;
  worker?: WorkerName;
}

interface Finding {
  id: string;
  severity: "critical" | "high" | "medium" | "low";
  title: string;
  phase: string;
  ts: number;
  blueguard: boolean;
}

// ─── Constants ────────────────────────────────────────────────────────────────

const PHASES: { id: Phase; label: string; icon: React.ComponentType<any>; desc: string; worker: WorkerName }[] = [
  { id: "passive_recon", label: "Passive Recon",  icon: Globe,   desc: "subfinder · DNS · OSINT",      worker: "recon_worker" },
  { id: "active_probe",  label: "Active Probe",   icon: Eye,     desc: "httpx · WAF · Tech Stack",     worker: "recon_worker" },
  { id: "vuln_scan",     label: "Vuln Scan",      icon: Search,  desc: "nuclei · CVEs · Templates",    worker: "vuln_worker" },
  { id: "exploit_chain", label: "Exploit Chain",  icon: Zap,     desc: "dalfox · sqlmap · PoC",        worker: "exploit_worker" },
];

const WORKERS: { id: WorkerName; label: string; color: string; border: string; bg: string }[] = [
  { id: "supervisor",     label: "SUPERVISOR",     color: "text-amber-400",   border: "border-amber-500/50",   bg: "bg-amber-500/10" },
  { id: "recon_worker",   label: "RECON_WORKER",   color: "text-cyan-400",    border: "border-cyan-500/50",    bg: "bg-cyan-500/8" },
  { id: "vuln_worker",    label: "VULN_WORKER",    color: "text-orange-400",  border: "border-orange-500/50",  bg: "bg-orange-500/8" },
  { id: "exploit_worker", label: "EXPLOIT_WORKER", color: "text-red-400",     border: "border-red-500/50",     bg: "bg-red-500/8" },
];

const MODES = [
  { value: "full",  label: "Full Pentest" },
  { value: "scan",  label: "Vuln Scan" },
  { value: "probe", label: "Active Probe" },
  { value: "recon", label: "Passive Recon" },
];

const LOG_STYLE: Record<LogType, { color: string; prefix: string; mono?: boolean; dim?: boolean }> = {
  command:        { color: "text-lime-400",     prefix: "$",                    mono: true },
  raw:            { color: "text-zinc-500",     prefix: "│",                    mono: true, dim: true },
  analysis:       { color: "text-emerald-300",  prefix: "◉ ANALYSIS" },
  thought:        { color: "text-emerald-400",  prefix: "◈ THINK" },
  action:         { color: "text-cyan-300",     prefix: "▶ ACT" },
  observation:    { color: "text-slate-300",    prefix: "◎ OBS" },
  strategy:       { color: "text-amber-400",    prefix: "★ PLAN" },
  strategy_shift: { color: "text-orange-300",   prefix: "⟳ STRATEGY SHIFT" },
  finding:        { color: "text-red-400",      prefix: "⚡ FIND" },
  ticket:         { color: "text-violet-400",   prefix: "🎫" },
  system:         { color: "text-zinc-600",     prefix: "·",                    dim: true },
  error:          { color: "text-red-500",      prefix: "✗" },
  success:        { color: "text-emerald-500",  prefix: "✓" },
};

// ─── Phase 5: OPSEC modes ────────────────────────────────────────────────────
const OPSEC_MODES = [
  { value: "aggressive",     label: "Aggressive",      desc: "Max speed · No jitter · Full threads" },
  { value: "balanced",       label: "Balanced",         desc: "Moderate pace · Light jitter" },
  { value: "stealth",        label: "Stealth",          desc: "Slow scan · High jitter · UA rotation" },
  { value: "ultra_low_noise",label: "Ultra Low Noise",  desc: "Minimal footprint · Deep sleep intervals" },
];

// ─── Phase 6: Adversary personalities ───────────────────────────────────────
const ADVERSARY_PROFILES = [
  { value: "default",        label: "Default",          desc: "Standard pentest behavior" },
  { value: "apt",            label: "APT Mode",         desc: "Nation-state TTPs · Long dwell · OPSEC priority" },
  { value: "ransomware",     label: "Ransomware",       desc: "Fast lateral movement · Encryption focus" },
  { value: "insider",        label: "Insider Threat",   desc: "Auth abuse · Low-noise exfil · Trusted access" },
  { value: "stealth_recon",  label: "Stealth Recon",    desc: "Passive only · No exploitation · Fingerprint only" },
  { value: "fast_strike",    label: "Fast Strike",      desc: "Max aggression · Rapid exploit chaining" },
];

const SEV_STYLE: Record<string, string> = {
  critical: "bg-red-500/15 border-red-500/50 text-red-400",
  high:     "bg-orange-500/15 border-orange-500/50 text-orange-400",
  medium:   "bg-yellow-500/15 border-yellow-500/50 text-yellow-400",
  low:      "bg-blue-500/15 border-blue-500/50 text-blue-400",
};

// ─── Helpers ─────────────────────────────────────────────────────────────────

// Maps terminal:log socket `type` field → our LogType
function socketTypeToLogType(socketType?: string): LogType | null {
  if (socketType === "exec")    return "command";
  if (socketType === "stdout")  return "raw";
  if (socketType === "error")   return "error";
  if (socketType === "warning") return "strategy";
  return null;
}

function parseLogLine(raw: string): { type: LogType; message: string } {
  const r = raw.trim();
  if (r.startsWith("[COMMAND]"))    return { type: "command",     message: r.replace("[COMMAND]", "").trim() };
  if (r.startsWith("[ANALYSIS]"))   return { type: "analysis",    message: r.replace("[ANALYSIS]", "").trim() };
  if (r.startsWith("[THOUGHT]"))    return { type: "thought",     message: r.replace("[THOUGHT]", "").trim() };
  if (r.startsWith("[ACTION]"))     return { type: "action",      message: r.replace("[ACTION]", "").trim() };
  if (r.startsWith("[OBSERVATION]"))return { type: "observation", message: r.replace("[OBSERVATION]", "").trim() };
  if (r.startsWith("[STRATEGY]"))   return { type: "strategy",    message: r.replace("[STRATEGY]", "").trim() };
  if (r.match(/\[FINDING:/))       return { type: "finding",     message: r.replace(/\[FINDING:[^\]]+\]/, "").trim() };
  if (r.startsWith("[TICKET]"))     return { type: "ticket",      message: r.replace("[TICKET]", "").trim() };
  if (r.startsWith("[COMPLETE]") || r.startsWith("[SUMMARY]") || r.startsWith("[BLUEGUARD]"))
    return { type: "success", message: r };
  return { type: "system", message: r };
}

function progressToPhases(pct: number, phaseHint?: string): Phase | null {
  if (!phaseHint) return null;
  const base = phaseHint.split(":")[0] as Phase;
  const valid: Phase[] = ["passive_recon", "active_probe", "vuln_scan", "exploit_chain"];
  return valid.includes(base) ? base : null;
}

function phaseToWorker(phase: Phase): WorkerName {
  if (phase === "passive_recon" || phase === "active_probe") return "recon_worker";
  if (phase === "vuln_scan") return "vuln_worker";
  return "exploit_worker";
}

// ─── Demo simulation data ────────────────────────────────────────────────────

const DEMO_SEQUENCE: { delay: number; type: LogType; msg: string; worker: WorkerName; tool?: string; phase?: Phase; progress?: number; finding?: Omit<Finding, "id" | "ts"> }[] = [
  { delay: 200,  type: "system",      msg: "Initializing Shadow-Agent v4.1 multi-worker system...",                               worker: "supervisor",     phase: "passive_recon", progress: 2 },
  { delay: 600,  type: "thought",     msg: "SUPERVISOR: Target analysis complete. Dispatching RECON_WORKER for passive phase.",   worker: "supervisor" },
  { delay: 900,  type: "command",     msg: "subfinder -d demo-target.shadowtwin.io -silent -o subdomains.txt",                   worker: "recon_worker",   tool: "subfinder", progress: 8 },
  { delay: 1400, type: "raw",         msg: "api.demo-target.shadowtwin.io",                                                       worker: "recon_worker" },
  { delay: 1550, type: "raw",         msg: "admin.demo-target.shadowtwin.io",                                                     worker: "recon_worker" },
  { delay: 1700, type: "raw",         msg: "staging.demo-target.shadowtwin.io",                                                   worker: "recon_worker" },
  { delay: 1850, type: "raw",         msg: "vpn.demo-target.shadowtwin.io",                                                       worker: "recon_worker" },
  { delay: 2000, type: "raw",         msg: "mail.demo-target.shadowtwin.io",                                                      worker: "recon_worker" },
  { delay: 2200, type: "observation", msg: "RECON_WORKER: 5 subdomains discovered. Enriching with DNS + WHOIS data.",            worker: "recon_worker",   progress: 14 },
  { delay: 2600, type: "command",     msg: "assetfinder --subs-only demo-target.shadowtwin.io",                                   worker: "recon_worker",   tool: "assetfinder" },
  { delay: 3000, type: "analysis",    msg: "RECON_WORKER: ASN block 104.21.0.0/16 identified. Cloudflare CDN detected on apex.", worker: "recon_worker",   progress: 19 },
  { delay: 3400, type: "strategy",    msg: "SUPERVISOR: Passive recon complete. Advancing to active probing phase.",              worker: "supervisor",     phase: "active_probe", progress: 25 },
  { delay: 3700, type: "command",     msg: "httpx -l subdomains.txt -status-code -title -tech-detect -json",                     worker: "recon_worker",   tool: "httpx", progress: 28 },
  { delay: 4100, type: "raw",         msg: "[200] admin.demo-target.shadowtwin.io — \"Admin Panel\" [Apache/2.4.49]",             worker: "recon_worker" },
  { delay: 4250, type: "raw",         msg: "[200] api.demo-target.shadowtwin.io — \"API Gateway\" [nginx/1.18.0, Express]",      worker: "recon_worker" },
  { delay: 4400, type: "raw",         msg: "[301] staging.demo-target.shadowtwin.io → https://staging.demo-target.shadowtwin.io", worker: "recon_worker" },
  { delay: 4700, type: "finding",     msg: "RECON_WORKER: Admin panel exposed at admin.demo-target.shadowtwin.io — no auth wall detected.", worker: "recon_worker",
    finding: { severity: "high", title: "Admin Panel Exposed Without Authentication Gate", phase: "active_probe", blueguard: true } },
  { delay: 5100, type: "analysis",    msg: "RECON_WORKER: Apache/2.4.49 detected — matches CVE-2021-41773 (path traversal + RCE).", worker: "recon_worker", progress: 36 },
  { delay: 5500, type: "finding",     msg: "RECON_WORKER: Outdated Apache version confirmed. CVE-2021-41773 path traversal PoC available.", worker: "recon_worker",
    finding: { severity: "critical", title: "Apache 2.4.49 Path Traversal — CVE-2021-41773 (RCE)", phase: "active_probe", blueguard: true } },
  { delay: 5900, type: "strategy",    msg: "SUPERVISOR: Attack surface mapped. Handing off to VULN_WORKER for deep scanning.",   worker: "supervisor",     phase: "vuln_scan", progress: 42 },
  { delay: 6300, type: "command",     msg: "nuclei -l urls.txt -t cves/ -t exposures/ -t misconfiguration/ -severity critical,high,medium -json", worker: "vuln_worker", tool: "nuclei", progress: 46 },
  { delay: 7000, type: "raw",         msg: "[critical] [CVE-2021-41773] admin.demo-target.shadowtwin.io — path traversal confirmed", worker: "vuln_worker" },
  { delay: 7200, type: "raw",         msg: "[high] [exposure:api-keys] api.demo-target.shadowtwin.io/config — AWS_SECRET_ACCESS_KEY exposed", worker: "vuln_worker" },
  { delay: 7400, type: "raw",         msg: "[medium] [misconfig:cors] api.demo-target.shadowtwin.io — wildcard CORS origin (*)", worker: "vuln_worker" },
  { delay: 7600, type: "raw",         msg: "[medium] [http:missing-hsts] demo-target.shadowtwin.io — HSTS header absent",       worker: "vuln_worker" },
  { delay: 7900, type: "finding",     msg: "VULN_WORKER: AWS secret key exposed in /config endpoint. Immediate credential rotation required.", worker: "vuln_worker",
    finding: { severity: "critical", title: "AWS Secret Access Key Leaked via Public /config Endpoint", phase: "vuln_scan", blueguard: true } },
  { delay: 8300, type: "finding",     msg: "VULN_WORKER: Wildcard CORS allows any origin to read credentialed API responses.",   worker: "vuln_worker",
    finding: { severity: "medium", title: "Wildcard CORS Policy — Cross-Origin Data Exfiltration Risk", phase: "vuln_scan", blueguard: false } },
  { delay: 8700, type: "command",     msg: "nuclei -u api.demo-target.shadowtwin.io -t sqli/ -t xss/",                           worker: "vuln_worker",    tool: "nuclei", progress: 58 },
  { delay: 9300, type: "raw",         msg: "[high] [sqli:error-based] api.demo-target.shadowtwin.io/api/users?id=1' — SQL error triggered", worker: "vuln_worker" },
  { delay: 9600, type: "finding",     msg: "VULN_WORKER: Error-based SQL injection confirmed on /api/users parameter `id`.",     worker: "vuln_worker",
    finding: { severity: "high", title: "SQL Injection (Error-Based) in /api/users — Parameter: id", phase: "vuln_scan", blueguard: true } },
  { delay: 10000, type: "strategy",   msg: "SUPERVISOR: 5 findings logged. Advancing to exploit chain phase — dalfox + sqlmap.", worker: "supervisor",    phase: "exploit_chain", progress: 65 },
  { delay: 10400, type: "command",    msg: "dalfox url \"api.demo-target.shadowtwin.io/search?q=FUZZ\" --skip-bav",              worker: "exploit_worker", tool: "dalfox" },
  { delay: 11000, type: "raw",        msg: "[POC] <script>alert(document.domain)</script> — reflected, no CSP blocking",        worker: "exploit_worker" },
  { delay: 11300, type: "finding",    msg: "EXPLOIT_WORKER: Reflected XSS confirmed in search parameter. PoC payload executes in context of demo-target.shadowtwin.io.", worker: "exploit_worker",
    finding: { severity: "high", title: "Reflected XSS in /search?q= — PoC Confirmed (No CSP)", phase: "exploit_chain", blueguard: true } },
  { delay: 11800, type: "command",    msg: "sqlmap -u \"api.demo-target.shadowtwin.io/api/users?id=1\" --batch --level=3 --risk=2 --dump-schema", worker: "exploit_worker", tool: "sqlmap", progress: 78 },
  { delay: 12400, type: "raw",        msg: "database: shadowtwin_prod  tables: users(12843 rows), sessions(4201 rows), api_keys(89 rows)", worker: "exploit_worker" },
  { delay: 12700, type: "finding",    msg: "EXPLOIT_WORKER: Full DB schema dumped via SQLi. 12,843 user records accessible without auth.", worker: "exploit_worker",
    finding: { severity: "critical", title: "SQL Injection — Full DB Dump: 12,843 User Records Exposed", phase: "exploit_chain", blueguard: true } },
  { delay: 13100, type: "analysis",   msg: "EXPLOIT_WORKER: Attack chain complete. CVE-2021-41773 → /config leak → SQLi → full DB compromise.", worker: "exploit_worker", progress: 91 },
  { delay: 13500, type: "finding",    msg: "EXPLOIT_WORKER: Missing HSTS enables SSL-strip downgrade attack on login flow.",    worker: "exploit_worker",
    finding: { severity: "low", title: "Missing HSTS Header — SSL-Strip Downgrade Vector", phase: "exploit_chain", blueguard: false } },
  { delay: 13900, type: "success",    msg: "[COMPLETE] Mission finished. 8 findings · 3 critical · 3 high · 1 medium · 1 low. Synced to Blue-Guard.", worker: "supervisor", progress: 100 },
];

// ─── Component ────────────────────────────────────────────────────────────────

export default function StealthOps() {
  const { setCurrentWorkspace } = useWorkspaceSync();
  const { toast } = useToast();

  const [target, setTarget]           = useState("");
  const [mode, setMode]               = useState("full");
  const [opsecMode, setOpsecMode]     = useState("balanced");
  const [adversary, setAdversary]     = useState("default");
  const [scanId, setScanId]         = useState<string | null>(null);
  const [isRunning, setIsRunning]   = useState(false);
  const [isDemoActive, setIsDemoActive] = useState(false);
  const [progress, setProgress]     = useState(0);
  const [activeWorker, setActiveWorker] = useState<WorkerName | null>(null);
  const [currentTool, setCurrentTool]   = useState<string | null>(null);
  const [logs, setLogs]             = useState<AgentLog[]>([]);
  const [findings, setFindings]     = useState<Finding[]>([]);
  const [phaseStatus, setPhaseStatus] = useState<Record<Phase, PhaseStatus>>({
    passive_recon: "pending", active_probe: "pending",
    vuln_scan: "pending",     exploit_chain: "pending",
  });
  const demoTimersRef = useRef<ReturnType<typeof setTimeout>[]>([]);

  const termRef       = useRef<HTMLDivElement>(null);
  const workerRef     = useRef<WorkerName | null>(null);
  const logBatchRef   = useRef<AgentLog[]>([]);
  const flushTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null);

  useEffect(() => { setCurrentWorkspace("red-ops"); }, [setCurrentWorkspace]);
  useEffect(() => { if (termRef.current) termRef.current.scrollTop = termRef.current.scrollHeight; }, [logs]);
  useEffect(() => { workerRef.current = activeWorker; }, [activeWorker]);

  const flushLogBatch = useCallback(() => {
    if (logBatchRef.current.length === 0) return;
    const batch = logBatchRef.current;
    logBatchRef.current = [];
    setLogs(prev => [...prev.slice(-(500 - batch.length)), ...batch]);
  }, []);

  const pushLog = useCallback((type: LogType, message: string, worker?: WorkerName) => {
    if (!message || message.length < 2) return;
    logBatchRef.current.push({
      id: `${Date.now()}-${Math.random()}`, type, message, ts: Date.now(), worker,
    });
    if (flushTimerRef.current) clearTimeout(flushTimerRef.current);
    flushTimerRef.current = setTimeout(flushLogBatch, 80);
  }, [flushLogBatch]);

  const addLog = useCallback((raw: string, worker?: WorkerName, forcedType?: LogType) => {
    const { type, message } = parseLogLine(raw);
    const finalType = forcedType ?? type;
    if (!message || message.length < 2) return;
    pushLog(finalType, message, worker);

    if (raw.includes("[COMPLETE]") || raw.includes("mission finished")) {
      setIsRunning(false);
      setActiveWorker(null);
      setCurrentTool(null);
      setPhaseStatus(prev => {
        const next = { ...prev };
        (Object.keys(next) as Phase[]).forEach(k => { if (next[k] !== "skipped") next[k] = "done"; });
        return next;
      });
    }
  }, [pushLog]);

  // ── Socket subscription ─────────────────────────────────────────────────────
  useEffect(() => {
    if (!scanId) return;
    joinScanRoom(scanId);

    const detectWorker = (msg: string): WorkerName | undefined => {
      if (msg.includes("SUPERVISOR"))      return "supervisor";
      if (msg.includes("RECON_WORKER"))    return "recon_worker";
      if (msg.includes("VULN_WORKER"))     return "vuln_worker";
      if (msg.includes("EXPLOIT_WORKER"))  return "exploit_worker";
      return undefined;
    };

    const onTerminalLog = (data: any) => {
      const msg = (data?.message || data?.output || "").replace(/^\s+/, "");
      if (!msg) return;

      // Check if socket already tagged a type (exec/stdout)
      const forcedType = socketTypeToLogType(data?.type);

      // Detect worker banner changes
      const newWorker = detectWorker(msg);
      if (newWorker) {
        setActiveWorker(newWorker);
        workerRef.current = newWorker;
      }

      // Detect tool from command lines
      if (forcedType === "command" || data?.type === "exec") {
        const toolMatch = msg.match(/^(subfinder|httpx|nuclei|dalfox|sqlmap|ffuf|gau)\b/i);
        if (toolMatch) setCurrentTool(toolMatch[1].toLowerCase());
      }

      addLog(msg, newWorker || workerRef.current || undefined, forcedType || undefined);
    };

    const onAiThought = (data: any) => {
      if (!data?.thought) return;
      const raw = data.thought.replace(/^\[AI THOUGHT\]:\s*/i, "");
      const type = data?.type === "observation" ? "analysis" :
                   data?.type === "strategy" ? "strategy" :
                   data?.type === "ticket" ? "ticket" :
                   data?.type === "action" ? "action" : "thought";
      pushLog(type as LogType, raw, workerRef.current || undefined);
    };

    const onProgress = (data: any) => {
      if (data?.progress !== undefined) setProgress(data.progress);

      const phaseHint = data?.phase as string | undefined;
      if (!phaseHint) return;

      // Update current tool display from phase hint
      const toolPart = phaseHint.split(":")[1];
      if (toolPart) setCurrentTool(toolPart);

      // Worker detection from phase
      const runningPhase = progressToPhases(data?.progress ?? 0, phaseHint);
      if (runningPhase) {
        const worker = phaseToWorker(runningPhase);
        setActiveWorker(worker);
        workerRef.current = worker;

        setPhaseStatus(prev => {
          const next = { ...prev };
          const idx = PHASES.findIndex(p => p.id === runningPhase);
          PHASES.forEach((p, i) => {
            if (i < idx && next[p.id] !== "skipped") next[p.id] = "done";
            if (i === idx) next[p.id] = "running";
          });
          return next;
        });
      } else if (phaseHint === "supervisor") {
        setActiveWorker("supervisor");
        setCurrentTool(null);
      } else if (phaseHint === "complete") {
        setActiveWorker(null);
        setCurrentTool(null);
      }
    };

    const onVulnFound = (data: any) => {
      if (!data?.title) return;
      setFindings(prev => {
        if (prev.find(f => f.id === data.id)) return prev;
        return [...prev, {
          id: data.id || String(Date.now()),
          severity: data.severity || "medium",
          title: data.title,
          phase: data.source || "unknown",
          ts: Date.now(),
          blueguard: data.severity === "critical" || data.severity === "high",
        }];
      });
    };

    const onCompleted = () => {
      setIsRunning(false);
      setActiveWorker(null);
      setCurrentTool(null);
      setProgress(100);
      setPhaseStatus(prev => {
        const next = { ...prev };
        (Object.keys(next) as Phase[]).forEach(k => { if (next[k] !== "skipped") next[k] = "done"; });
        return next;
      });
      pushLog("success", "Multi-agent mission complete. All findings synced to Blue-Guard.");
    };

    socket.on("terminal:log",        onTerminalLog);
    socket.on("aiThought",           onAiThought);
    socket.on("scanProgress",        onProgress);
    socket.on("scan:progress",       onProgress);
    socket.on("vulnerability:found", onVulnFound);
    socket.on("scanCompleted",       onCompleted);

    return () => {
      leaveScanRoom(scanId);
      socket.off("terminal:log",        onTerminalLog);
      socket.off("aiThought",           onAiThought);
      socket.off("scanProgress",        onProgress);
      socket.off("scan:progress",       onProgress);
      socket.off("vulnerability:found", onVulnFound);
      socket.off("scanCompleted",       onCompleted);
    };
  }, [scanId, addLog, pushLog]);

  const { data: history = [] } = useQuery<any[]>({
    queryKey: ["/api/scans"],
    refetchInterval: isRunning ? 10000 : false,
  });

  const handleLaunch = async () => {
    if (!target.trim() || isRunning) return;

    setLogs([]); setFindings([]);
    setProgress(0); setActiveWorker(null); setCurrentTool(null);

    const activeCount = mode === "full" ? 4 : mode === "scan" ? 3 : mode === "probe" ? 2 : 1;
    setPhaseStatus({
      passive_recon: "pending",
      active_probe:  activeCount >= 2 ? "pending" : "skipped",
      vuln_scan:     activeCount >= 3 ? "pending" : "skipped",
      exploit_chain: activeCount >= 4 ? "pending" : "skipped",
    });
    setIsRunning(true);

    try {
      const res = await apiRequest("POST", "/api/agent/pentest", { target: target.trim(), mode });
      const data = await res.json();
      setScanId(data.scanId);
    } catch (err: any) {
      setIsRunning(false);
      toast({ title: "Launch failed", description: err.message, variant: "destructive" });
    }
  };

  const handleStop = () => {
    demoTimersRef.current.forEach(t => clearTimeout(t));
    demoTimersRef.current = [];
    setIsRunning(false); setIsDemoActive(false); setActiveWorker(null); setCurrentTool(null);
    pushLog("error", "[STOPPED] Operator aborted mission.", "supervisor");
    if (scanId) leaveScanRoom(scanId);
    setScanId(null);
  };

  const handleDemo = () => {
    if (isRunning) return;

    const DEMO_TARGET = "demo-target.shadowtwin.io";
    setTarget(DEMO_TARGET);
    setLogs([]); setFindings([]);
    setProgress(0); setActiveWorker(null); setCurrentTool(null);
    setIsDemoActive(true);
    setPhaseStatus({
      passive_recon: "pending", active_probe: "pending",
      vuln_scan: "pending",     exploit_chain: "pending",
    });
    setIsRunning(true);
    setScanId(`demo-${Date.now()}`);
    toast({ title: "Demo mode active", description: "Simulating full autonomous scan — no real traffic." });

    demoTimersRef.current.forEach(t => clearTimeout(t));
    demoTimersRef.current = [];

    const PHASE_ORDER: Phase[] = ["passive_recon", "active_probe", "vuln_scan", "exploit_chain"];

    DEMO_SEQUENCE.forEach(step => {
      const t = setTimeout(() => {
        // Update phase status
        if (step.phase) {
          const idx = PHASE_ORDER.indexOf(step.phase);
          setPhaseStatus(prev => {
            const next = { ...prev };
            PHASE_ORDER.forEach((p, i) => {
              if (i < idx && next[p] !== "skipped") next[p] = "done";
              if (i === idx) next[p] = "running";
            });
            return next;
          });
          setActiveWorker(step.worker);
          workerRef.current = step.worker;
        }
        // Update active tool
        if (step.tool !== undefined) setCurrentTool(step.tool);
        // Update progress
        if (step.progress !== undefined) setProgress(step.progress);
        // Update worker tracking
        if (step.worker && !step.phase) {
          setActiveWorker(step.worker);
          workerRef.current = step.worker;
        }
        // Push log
        pushLog(step.type, step.msg, step.worker);
        // Add finding
        if (step.finding) {
          setFindings(prev => [...prev, {
            id: `demo-${Date.now()}-${Math.random()}`,
            ts: Date.now(),
            ...step.finding!,
          }]);
        }
        // Handle completion
        if (step.type === "success" && step.msg.includes("[COMPLETE]")) {
          setPhaseStatus({ passive_recon: "done", active_probe: "done", vuln_scan: "done", exploit_chain: "done" });
          setIsRunning(false);
          setIsDemoActive(false);
          setActiveWorker(null);
          setCurrentTool(null);
          setProgress(100);
        }
      }, step.delay);
      demoTimersRef.current.push(t);
    });
  };

  const critCount = findings.filter(f => f.severity === "critical").length;
  const highCount  = findings.filter(f => f.severity === "high").length;
  const activeWorkerMeta = WORKERS.find(w => w.id === activeWorker);

  return (
    <div className="min-h-full bg-[#030507] flex flex-col font-mono text-sm overflow-hidden">

      {/* ── Top Bar ─────────────────────────────────────────────── */}
      <div className="border-b border-emerald-900/40 bg-black/60 px-5 py-2.5 flex items-center justify-between shrink-0">
        <div className="flex items-center gap-3">
          <div className="relative p-1.5 rounded bg-emerald-500/10 border border-emerald-500/30">
            <Brain className="w-4 h-4 text-emerald-400" />
            {isRunning && <span className="absolute -top-0.5 -right-0.5 w-2 h-2 rounded-full bg-emerald-400 animate-pulse" />}
          </div>
          <div>
            <p className="text-xs font-bold text-white tracking-widest">
              SHADOW-AGENT <span className="text-[9px] text-zinc-600 ml-1">v4.1 · Real Execution</span>
            </p>
            <p className="text-[9px] text-zinc-600 uppercase tracking-[0.2em]">
              Supervisor + 3 Workers · subfinder · httpx · nuclei · dalfox · sqlmap
            </p>
          </div>
        </div>

        <div className="flex items-center gap-3">
          {/* Demo mode badge */}
          {isDemoActive && (
            <div className="flex items-center gap-1.5 px-2.5 py-1 rounded border border-violet-500/50 bg-violet-500/10">
              <Clapperboard className="w-3 h-3 text-violet-400 animate-pulse" />
              <span className="text-[10px] font-bold text-violet-300 tracking-wider">DEMO MODE</span>
            </div>
          )}
          {/* Active tool pill */}
          {currentTool && (
            <div className="flex items-center gap-1.5 px-2 py-0.5 rounded border border-lime-500/40 bg-lime-500/8">
              <Terminal className="w-3 h-3 text-lime-400 animate-pulse" />
              <span className="text-[10px] font-bold text-lime-400 tracking-wider">{currentTool}</span>
              <span className="text-[8px] text-lime-600">RUNNING</span>
            </div>
          )}
          {/* Active worker pill */}
          {activeWorkerMeta && !currentTool && (
            <div className={`flex items-center gap-1.5 px-2.5 py-1 rounded border ${activeWorkerMeta.border} ${activeWorkerMeta.bg}`}>
              <Activity className={`w-3 h-3 ${activeWorkerMeta.color} animate-pulse`} />
              <span className={`text-[10px] font-bold tracking-wider ${activeWorkerMeta.color}`}>
                {activeWorkerMeta.label}
              </span>
            </div>
          )}
          {findings.length > 0 && (
            <div className="flex items-center gap-2 text-[10px]">
              {critCount > 0 && <span className="text-red-400 font-bold">{critCount} CRIT</span>}
              {highCount > 0  && <span className="text-orange-400 font-bold">{highCount} HIGH</span>}
              <span className="text-zinc-600">{findings.length} total</span>
            </div>
          )}
          <Badge variant="outline" className={`text-[10px] tracking-widest px-3 ${
            isRunning ? "border-emerald-500/50 text-emerald-400 animate-pulse bg-emerald-500/5"
            : findings.length > 0 ? "border-zinc-700 text-zinc-400" : "border-zinc-800 text-zinc-600"
          }`}>
            {isRunning ? "ACTIVE" : findings.length > 0 ? "COMPLETE" : "STANDBY"}
          </Badge>
        </div>
      </div>

      {/* ── Mission Control ─────────────────────────────────────── */}
      <div className="border-b border-zinc-800/60 bg-black/40 px-5 py-2.5 shrink-0">
        {/* Row 1: target + mode + launch */}
        <div className="flex gap-2.5 items-center">
          <div className="relative flex-1">
            <Target className="absolute left-3 top-1/2 -translate-y-1/2 w-3.5 h-3.5 text-zinc-600" />
            <Input
              value={target}
              onChange={e => setTarget(e.target.value)}
              onKeyDown={e => e.key === "Enter" && !isRunning && handleLaunch()}
              placeholder="target.com"
              disabled={isRunning}
              className="pl-9 h-9 bg-zinc-900/80 border-zinc-700/60 text-zinc-200 placeholder:text-zinc-700 font-mono text-xs focus-visible:ring-emerald-500/30 focus-visible:border-emerald-500/40"
              data-testid="input-agent-target"
            />
          </div>
          <Select value={mode} onValueChange={setMode} disabled={isRunning}>
            <SelectTrigger className="h-9 w-36 bg-zinc-900/80 border-zinc-700/60 text-zinc-300 text-xs font-mono" data-testid="select-agent-mode">
              <SelectValue />
            </SelectTrigger>
            <SelectContent className="bg-zinc-900 border-zinc-700 font-mono">
              {MODES.map(m => (
                <SelectItem key={m.value} value={m.value} className="text-zinc-300 text-xs focus:bg-zinc-800">
                  {m.label}
                </SelectItem>
              ))}
            </SelectContent>
          </Select>

          {isRunning ? (
            <Button onClick={handleStop} size="sm" variant="outline"
              className="h-9 px-4 border-red-500/40 text-red-400 hover:bg-red-500/10"
              data-testid="button-stop-agent">
              <Square className="w-3 h-3 mr-1.5" /> ABORT
            </Button>
          ) : (
            <>
              <Button onClick={handleDemo} size="sm" variant="outline"
                className="h-9 px-4 border-violet-500/50 text-violet-300 hover:bg-violet-500/10 hover:border-violet-400/60 font-bold tracking-wider"
                data-testid="button-run-demo">
                <Clapperboard className="w-3 h-3 mr-1.5" /> RUN DEMO
              </Button>
              <Button onClick={handleLaunch} size="sm" disabled={!target.trim()}
                className="h-9 px-5 bg-emerald-600 hover:bg-emerald-500 text-black font-bold tracking-wider disabled:opacity-30"
                data-testid="button-launch-agent">
                <Play className="w-3 h-3 mr-1.5" /> INITIALIZE
              </Button>
            </>
          )}
        </div>

        {/* Row 2: OPSEC mode + adversary profile (Phase 5+6) */}
        <div className="flex gap-2.5 items-center mt-2">
          {/* OPSEC label */}
          <div className="flex items-center gap-1.5 flex-none">
            <Shield className="w-3 h-3 text-zinc-600" />
            <span className="text-[8px] text-zinc-600 uppercase tracking-[0.2em]">OPSEC</span>
          </div>
          <Select value={opsecMode} onValueChange={setOpsecMode} disabled={isRunning}>
            <SelectTrigger
              className={`h-7 w-40 bg-zinc-900/60 border-zinc-800/60 text-xs font-mono text-zinc-400 ${
                opsecMode === "aggressive"      ? "border-red-500/40 text-red-300"     :
                opsecMode === "stealth"         ? "border-violet-500/40 text-violet-300" :
                opsecMode === "ultra_low_noise" ? "border-blue-500/40 text-blue-300"   :
                "border-zinc-700/50 text-zinc-400"
              }`}
              data-testid="select-opsec-mode">
              <SelectValue />
            </SelectTrigger>
            <SelectContent className="bg-zinc-900 border-zinc-700 font-mono">
              {OPSEC_MODES.map(o => (
                <SelectItem key={o.value} value={o.value} className="text-zinc-300 text-xs focus:bg-zinc-800">
                  <div>
                    <span>{o.label}</span>
                    <span className="ml-2 text-[8px] text-zinc-600">{o.desc}</span>
                  </div>
                </SelectItem>
              ))}
            </SelectContent>
          </Select>

          <div className="h-4 w-px bg-zinc-800/60 flex-none" />

          {/* Adversary profile label */}
          <div className="flex items-center gap-1.5 flex-none">
            <Cpu className="w-3 h-3 text-zinc-600" />
            <span className="text-[8px] text-zinc-600 uppercase tracking-[0.2em]">Profile</span>
          </div>
          <Select value={adversary} onValueChange={setAdversary} disabled={isRunning}>
            <SelectTrigger
              className={`h-7 w-44 bg-zinc-900/60 border-zinc-800/60 text-xs font-mono ${
                adversary === "apt"          ? "border-red-500/40 text-red-300"      :
                adversary === "ransomware"   ? "border-orange-500/40 text-orange-300":
                adversary === "fast_strike"  ? "border-yellow-500/40 text-yellow-300":
                adversary === "insider"      ? "border-violet-500/40 text-violet-300":
                adversary === "stealth_recon"? "border-blue-500/40 text-blue-300"   :
                "border-zinc-700/50 text-zinc-400"
              }`}
              data-testid="select-adversary-profile">
              <SelectValue />
            </SelectTrigger>
            <SelectContent className="bg-zinc-900 border-zinc-700 font-mono">
              {ADVERSARY_PROFILES.map(p => (
                <SelectItem key={p.value} value={p.value} className="text-zinc-300 text-xs focus:bg-zinc-800">
                  <div>
                    <span>{p.label}</span>
                    <span className="ml-2 text-[8px] text-zinc-600">{p.desc}</span>
                  </div>
                </SelectItem>
              ))}
            </SelectContent>
          </Select>

          {/* Active indicators */}
          {adversary !== "default" && (
            <div className={`flex items-center gap-1 px-2 py-0.5 rounded border text-[8px] font-bold uppercase tracking-wider ${
              adversary === "apt"          ? "border-red-500/40 bg-red-500/10 text-red-400"       :
              adversary === "ransomware"   ? "border-orange-500/40 bg-orange-500/10 text-orange-400":
              adversary === "fast_strike"  ? "border-yellow-500/40 bg-yellow-500/10 text-yellow-400":
              adversary === "insider"      ? "border-violet-500/40 bg-violet-500/10 text-violet-400":
              "border-blue-500/40 bg-blue-500/10 text-blue-400"
            }`}>
              <div className="w-1.5 h-1.5 rounded-full bg-current animate-pulse" />
              {ADVERSARY_PROFILES.find(p => p.value === adversary)?.label} Active
            </div>
          )}
          {opsecMode !== "balanced" && (
            <div className={`flex items-center gap-1 px-2 py-0.5 rounded border text-[8px] font-bold uppercase tracking-wider ${
              opsecMode === "aggressive"      ? "border-red-500/40 bg-red-500/10 text-red-400"      :
              opsecMode === "stealth"         ? "border-violet-500/40 bg-violet-500/10 text-violet-400":
              "border-blue-500/40 bg-blue-500/10 text-blue-400"
            }`}>
              <div className="w-1.5 h-1.5 rounded-full bg-current animate-pulse" />
              {OPSEC_MODES.find(o => o.value === opsecMode)?.label}
            </div>
          )}
        </div>

        {(isRunning || progress > 0) && (
          <div className="mt-2 space-y-0.5">
            <Progress value={progress}
              className="h-[3px] bg-zinc-800 [&>div]:bg-gradient-to-r [&>div]:from-cyan-500 [&>div]:to-emerald-500 [&>div]:transition-all [&>div]:duration-500" />
            {isRunning && currentTool && (
              <p className="text-[9px] text-lime-500 tracking-wider px-0.5">
                ▶ {currentTool} executing...
              </p>
            )}
          </div>
        )}
      </div>

      {/* ── Main 3-column Layout ─────────────────────────────────── */}
      <div className="flex flex-1 overflow-hidden">

        {/* Left: Worker + Phase Map */}
        <div className="w-56 shrink-0 border-r border-zinc-800/50 bg-black/30 flex flex-col overflow-y-auto">

          <p className="text-[9px] text-zinc-600 uppercase tracking-[0.3em] px-4 pt-4 pb-1.5">Workers</p>
          <div className="px-3 space-y-1">
            {WORKERS.map(w => {
              const isActive = activeWorker === w.id;
              return (
                <div key={w.id}
                  className={`flex items-center justify-between px-2.5 py-1.5 rounded border transition-all duration-300 ${
                    isActive ? `${w.border} ${w.bg}` : "border-zinc-800/40"
                  }`}
                  data-testid={`worker-${w.id}`}
                >
                  <div className="flex items-center gap-1.5">
                    <div className={`w-1.5 h-1.5 rounded-full ${isActive ? "animate-pulse" : "opacity-20"} ${
                      w.id === "supervisor"     ? "bg-amber-400" :
                      w.id === "recon_worker"   ? "bg-cyan-400" :
                      w.id === "vuln_worker"    ? "bg-orange-400" : "bg-red-400"
                    }`} />
                    <span className={`text-[9px] font-bold tracking-wide ${isActive ? w.color : "text-zinc-600"}`}>
                      {w.label}
                    </span>
                  </div>
                  {isActive && <ChevronRight className={`w-3 h-3 ${w.color}`} />}
                </div>
              );
            })}
          </div>

          <div className="px-4 pt-4 pb-1.5">
            <p className="text-[9px] text-zinc-600 uppercase tracking-[0.3em]">Execution Map</p>
          </div>
          <div className="flex-1 px-3 space-y-1.5 pb-3">
            {PHASES.map(ph => {
              const status = phaseStatus[ph.id];
              const workerMeta = WORKERS.find(w => w.id === ph.worker);
              const isActivePhase = status === "running";
              const toolHint = isActivePhase && currentTool ? currentTool : null;
              return (
                <div key={ph.id}
                  className={`rounded-md p-2.5 border transition-all duration-500 ${
                    isActivePhase ? `${workerMeta?.border ?? "border-emerald-500/40"} shadow-[0_0_10px_rgba(16,185,129,0.1)]`
                    : status === "done"    ? "border-zinc-700/50 bg-zinc-900/30"
                    : status === "skipped" ? "border-zinc-800/20 opacity-25"
                    : "border-zinc-800/40"
                  }`}
                  data-testid={`phase-${ph.id}`}
                >
                  <div className="flex items-center justify-between mb-1">
                    <div className="flex items-center gap-1.5">
                      <ph.icon className={`w-3 h-3 ${
                        isActivePhase ? (workerMeta?.color ?? "text-emerald-400") + " animate-pulse"
                        : status === "done" ? "text-zinc-500"
                        : status === "skipped" ? "text-zinc-700" : "text-zinc-600"
                      }`} />
                      <span className={`text-[9px] font-bold tracking-wide ${
                        isActivePhase ? (workerMeta?.color ?? "text-emerald-300")
                        : status === "done" ? "text-zinc-500"
                        : status === "skipped" ? "text-zinc-700" : "text-zinc-600"
                      }`}>{ph.label}</span>
                    </div>
                    <div>
                      {status === "running"  && <Activity className={`w-2.5 h-2.5 ${workerMeta?.color ?? "text-emerald-400"} animate-spin`} />}
                      {status === "done"     && <CheckCircle className="w-2.5 h-2.5 text-emerald-700" />}
                      {status === "pending"  && <Clock className="w-2.5 h-2.5 text-zinc-700" />}
                    </div>
                  </div>
                  <p className={`text-[8px] tracking-wide ${isActivePhase ? "text-zinc-500" : "text-zinc-700"}`}>{ph.desc}</p>
                  {toolHint && (
                    <div className="flex items-center gap-1 mt-1">
                      <Terminal className="w-2 h-2 text-lime-500" />
                      <p className="text-[8px] text-lime-500 font-bold">{toolHint}</p>
                    </div>
                  )}
                  {isActivePhase && !toolHint && workerMeta && (
                    <p className={`text-[8px] mt-0.5 font-bold ${workerMeta.color}`}>← {workerMeta.label}</p>
                  )}
                </div>
              );
            })}
          </div>

          <div className="p-3 border-t border-zinc-800/50 space-y-2 shrink-0">
            <div className="grid grid-cols-2 gap-1.5">
              <div className="bg-zinc-900/60 rounded p-2 text-center border border-zinc-800/50">
                <p className="text-base font-black text-red-400">{critCount}</p>
                <p className="text-[8px] text-zinc-700 uppercase tracking-wider">Critical</p>
              </div>
              <div className="bg-zinc-900/60 rounded p-2 text-center border border-zinc-800/50">
                <p className="text-base font-black text-orange-400">{highCount}</p>
                <p className="text-[8px] text-zinc-700 uppercase tracking-wider">High</p>
              </div>
            </div>
            {findings.length > 0 && (
              <div className="flex items-center gap-1.5 px-1">
                <Shield className="w-3 h-3 text-violet-400" />
                <span className="text-[9px] text-violet-400">Blue-Guard synced</span>
              </div>
            )}
          </div>
        </div>

        {/* Center: Neural Execution Log */}
        <div className="flex-1 flex flex-col min-w-0 border-r border-zinc-800/50">
          <div className="border-b border-zinc-800/50 px-4 py-2 flex items-center justify-between bg-black/20 shrink-0">
            <div className="flex items-center gap-2">
              <Cpu className="w-3.5 h-3.5 text-emerald-600" />
              <span className="text-[10px] text-zinc-500 uppercase tracking-widest">Neural Execution Log</span>
              {activeWorkerMeta && (
                <span className={`text-[9px] px-1.5 py-0.5 rounded border ${activeWorkerMeta.border} ${activeWorkerMeta.color} ${activeWorkerMeta.bg}`}>
                  {activeWorkerMeta.label}
                </span>
              )}
              {currentTool && (
                <span className="text-[9px] px-1.5 py-0.5 rounded border border-lime-500/40 text-lime-400 bg-lime-500/8">
                  $ {currentTool}
                </span>
              )}
            </div>
            <div className="flex items-center gap-1.5">
              <div className={`w-1.5 h-1.5 rounded-full ${isRunning ? "bg-emerald-500 animate-pulse" : "bg-zinc-700"}`} />
              <span className="text-[9px] text-zinc-600">{isRunning ? "STREAMING" : "IDLE"}</span>
            </div>
          </div>

          <div ref={termRef} className="flex-1 overflow-y-auto p-4 space-y-px bg-[#030507]/80">
            {logs.length === 0 ? (
              <div className="flex flex-col items-center justify-center h-full gap-3 text-zinc-700">
                <Network className="w-8 h-8 opacity-20" />
                <p className="text-xs uppercase tracking-widest">Multi-agent system dormant</p>
                <p className="text-[10px] text-zinc-800">Real tools: subfinder · httpx · nuclei · dalfox · sqlmap</p>
              </div>
            ) : (
              logs.map(log => {
                const style = LOG_STYLE[log.type] ?? LOG_STYLE.system;
                const workerMeta = log.worker ? WORKERS.find(w => w.id === log.worker) : undefined;
                const isCmd = log.type === "command";
                const isRaw = log.type === "raw";
                return (
                  <div key={log.id}
                    className={`flex gap-1.5 group hover:bg-white/[0.012] px-1 rounded leading-[1.4] ${
                      isCmd ? "my-1.5 bg-zinc-900/40 border-l-2 border-lime-500/40 pl-2" :
                      isRaw ? "opacity-70" : ""
                    }`}
                  >
                    {/* Worker badge */}
                    {workerMeta && !isRaw && (
                      <span className={`text-[7px] shrink-0 mt-0.5 opacity-30 w-8 text-right ${workerMeta.color}`}>
                        {workerMeta.id === "recon_worker" ? "RCN" :
                         workerMeta.id === "vuln_worker"  ? "VLN" :
                         workerMeta.id === "exploit_worker" ? "EXP" : "SUP"}
                      </span>
                    )}
                    {/* Prefix */}
                    <span className={`text-[9px] shrink-0 mt-0.5 opacity-60 tracking-wider ${style.color} ${isRaw ? "w-3" : ""}`}>
                      {style.prefix}
                    </span>
                    {/* Message */}
                    <span className={`text-xs break-all ${style.color} ${
                      isCmd  ? "font-bold tracking-wide" :
                      isRaw  ? "opacity-60 text-[10px]" :
                      log.type === "thought"  ? "italic opacity-80" :
                      log.type === "analysis" ? "font-medium" :
                      log.type === "system"   ? "opacity-30 text-[10px]" : ""
                    } ${style.mono ? "font-mono" : ""}`}>
                      {log.message}
                    </span>
                  </div>
                );
              })
            )}
            {isRunning && (
              <div className="flex items-center gap-1.5 px-1 mt-1">
                {currentTool ? (
                  <span className="text-[9px] text-lime-500 opacity-60">$ {currentTool}</span>
                ) : activeWorkerMeta ? (
                  <span className={`text-[9px] ${activeWorkerMeta.color} opacity-60`}>{activeWorkerMeta.label}</span>
                ) : null}
                <span className="inline-block w-1.5 h-3 bg-emerald-500 animate-pulse rounded-sm" />
              </div>
            )}
          </div>
        </div>

        {/* Right: Findings + History */}
        <div className="w-72 shrink-0 flex flex-col bg-black/20">
          <div className="border-b border-zinc-800/50 px-4 py-2 flex items-center justify-between bg-black/20 shrink-0">
            <div className="flex items-center gap-2">
              <Bug className="w-3.5 h-3.5 text-red-500" />
              <span className="text-[10px] text-zinc-500 uppercase tracking-widest">Findings</span>
            </div>
            {findings.length > 0 && (
              <Badge className="bg-red-600/20 text-red-400 border-red-500/40 text-[9px] px-2">{findings.length}</Badge>
            )}
          </div>

          <ScrollArea className="flex-1">
            {findings.length === 0 ? (
              <div className="flex flex-col items-center justify-center h-40 gap-2 text-zinc-700">
                <AlertTriangle className="w-5 h-5 opacity-30" />
                <p className="text-[10px] uppercase tracking-wider">No findings yet</p>
              </div>
            ) : (
              <div className="p-3 space-y-2">
                {findings.map(f => (
                  <div key={f.id}
                    className={`p-2.5 rounded border text-xs space-y-1.5 ${SEV_STYLE[f.severity] ?? SEV_STYLE.low}`}
                    data-testid={`finding-${f.id}`}
                  >
                    <div className="flex items-start justify-between gap-1">
                      <span className="font-semibold leading-tight flex-1 text-[10px]">{f.title}</span>
                      <Badge variant="outline" className={`text-[7px] px-1 shrink-0 ${SEV_STYLE[f.severity]}`}>
                        {f.severity.slice(0,4).toUpperCase()}
                      </Badge>
                    </div>
                    <div className="flex items-center justify-between">
                      <span className="text-[8px] opacity-50">{f.phase.replace(/[-_]/g, " ")}</span>
                      {f.blueguard && (
                        <span className="text-[8px] text-violet-400 flex items-center gap-0.5">
                          <Shield className="w-2 h-2" /> BG
                        </span>
                      )}
                    </div>
                  </div>
                ))}
              </div>
            )}
          </ScrollArea>

          {history.length > 0 && (
            <div className="border-t border-zinc-800/50 shrink-0">
              <p className="text-[9px] text-zinc-600 uppercase tracking-widest px-4 pt-2.5 pb-1">History</p>
              <div className="divide-y divide-zinc-800/40 max-h-32 overflow-y-auto">
                {history.slice(0, 5).map((s: any) => (
                  <div key={s.id} className="flex items-center justify-between px-4 py-1.5" data-testid={`history-${s.id}`}>
                    <span className="text-[10px] text-zinc-500 truncate max-w-[110px]">{s.target}</span>
                    <Badge variant="outline" className={`text-[8px] px-1.5 ${
                      s.status === "completed" ? "border-emerald-600/40 text-emerald-500" :
                      s.status === "running"   ? "border-yellow-500/40 text-yellow-400 animate-pulse" :
                      "border-zinc-700 text-zinc-500"
                    }`}>{s.status}</Badge>
                  </div>
                ))}
              </div>
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
