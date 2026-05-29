import { useState, useRef, useCallback, useEffect } from "react";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Textarea } from "@/components/ui/textarea";
import { Checkbox } from "@/components/ui/checkbox";
import { ScrollArea } from "@/components/ui/scroll-area";
import { Progress } from "@/components/ui/progress";
import { apiRequest } from "@/lib/queryClient";
import { socket } from "@/lib/socket";
import { useToast } from "@/hooks/use-toast";
import {
  ShieldCheck, Github, Upload, Code2, Play, Square,
  FileCode2, AlertTriangle, CheckCircle, Clock, Lock,
  Key, Bug, Layers, Brain, ChevronRight, X, FileArchive,
  Globe, Cpu, Zap, Eye, Terminal,
} from "lucide-react";

// ─── Types ──────────────────────────────────────────────────────────────────

type SourceTab = "github" | "upload" | "raw";

type LogType =
  | "thought" | "action" | "observation" | "strategy"
  | "finding" | "system" | "error" | "success" | "command" | "raw" | "analysis";

interface AuditLog {
  id: string;
  type: LogType;
  message: string;
  ts: number;
}

interface AuditFinding {
  id: string;
  severity: "critical" | "high" | "medium" | "low" | "info";
  category: string;
  title: string;
  file?: string;
  line?: number;
  ts: number;
}

interface ScanCheck {
  id: string;
  label: string;
  description: string;
  icon: React.ComponentType<{ className?: string }>;
  color: string;
}

// ─── Constants ───────────────────────────────────────────────────────────────

const SCAN_CHECKS: ScanCheck[] = [
  {
    id: "secrets",
    label: "Hardcoded Secrets & API Keys",
    description: "Detect leaked credentials, tokens, and private keys in source",
    icon: Key,
    color: "text-red-400",
  },
  {
    id: "owasp",
    label: "OWASP Top 10 Static Analysis (SAST)",
    description: "XSS, SQLi, SSRF, Path Traversal, Insecure Deserialization",
    icon: Bug,
    color: "text-orange-400",
  },
  {
    id: "sca",
    label: "Dependency Vulnerability Check (SCA)",
    description: "CVE scan of package.json, requirements.txt, go.mod, composer.json",
    icon: Layers,
    color: "text-yellow-400",
  },
  {
    id: "logic",
    label: "Business Logic & Authentication Flaws",
    description: "Broken access control, JWT misuse, auth bypass patterns",
    icon: Lock,
    color: "text-violet-400",
  },
];

const LOG_STYLE: Record<LogType, { color: string; prefix: string; mono?: boolean; dim?: boolean }> = {
  command:     { color: "text-lime-400",    prefix: "$",           mono: true },
  raw:         { color: "text-zinc-500",    prefix: "│",           mono: true, dim: true },
  analysis:    { color: "text-emerald-300", prefix: "◉ ANALYSIS" },
  thought:     { color: "text-emerald-400", prefix: "◈ THOUGHT" },
  action:      { color: "text-cyan-300",    prefix: "▶ ACTION" },
  observation: { color: "text-slate-300",   prefix: "◎ OBS" },
  strategy:    { color: "text-amber-400",   prefix: "★ STRATEGY" },
  finding:     { color: "text-red-400",     prefix: "⚡ FINDING" },
  system:      { color: "text-zinc-600",    prefix: "·",           dim: true },
  error:       { color: "text-red-500",     prefix: "✗ ERROR" },
  success:     { color: "text-emerald-500", prefix: "✓" },
};

const SEV_STYLE: Record<string, string> = {
  critical: "bg-red-500/15 border-red-500/50 text-red-400",
  high:     "bg-orange-500/15 border-orange-500/50 text-orange-400",
  medium:   "bg-yellow-500/15 border-yellow-500/50 text-yellow-400",
  low:      "bg-blue-500/15 border-blue-500/50 text-blue-400",
  info:     "bg-zinc-700/30 border-zinc-600/50 text-zinc-400",
};

const ACCEPTED_EXTS = [".js", ".ts", ".jsx", ".tsx", ".py", ".go", ".php",
                       ".java", ".rb", ".cs", ".rs", ".cpp", ".c", ".zip"];

// ─── Component ───────────────────────────────────────────────────────────────

export default function SourceCodeAudit() {
  const { toast } = useToast();

  // Source selection
  const [activeTab, setActiveTab]       = useState<SourceTab>("github");
  const [repoUrl, setRepoUrl]           = useState("");
  const [branch, setBranch]             = useState("main");
  const [pat, setPat]                   = useState("");
  const [rawCode, setRawCode]           = useState("");
  const [rawUrl, setRawUrl]             = useState("");
  const [uploadedFiles, setUploadedFiles] = useState<File[]>([]);
  const [isDragOver, setIsDragOver]     = useState(false);

  // Scan config
  const [checks, setChecks]             = useState<Record<string, boolean>>({
    secrets: true, owasp: true, sca: true, logic: true,
  });

  // Execution state
  const [isRunning, setIsRunning]       = useState(false);
  const [progress, setProgress]         = useState(0);
  const [phase, setPhase]               = useState("");
  const [logs, setLogs]                 = useState<AuditLog[]>([]);
  const [findings, setFindings]         = useState<AuditFinding[]>([]);
  const [scanId, setScanId]             = useState<string | null>(null);
  const [isDone, setIsDone]             = useState(false);

  const logEndRef  = useRef<HTMLDivElement>(null);
  const fileInputRef = useRef<HTMLInputElement>(null);

  // Auto-scroll log
  useEffect(() => {
    logEndRef.current?.scrollIntoView({ behavior: "smooth" });
  }, [logs]);

  // Socket listener
  useEffect(() => {
    if (!scanId) return;
    socket.emit("join-scan", scanId);

    const onLog = (data: any) => {
      if (data.scanId !== scanId) return;
      let type: LogType = "system";
      if (data.type === "thought")     type = "thought";
      else if (data.type === "action") type = "action";
      else if (data.type === "analysis") type = "analysis";
      else if (data.type === "finding") type = "finding";
      else if (data.type === "exec")   type = "command";
      else if (data.type === "stdout") type = "raw";
      else if (data.type === "success") type = "success";
      else if (data.type === "error")  type = "error";
      else if (data.type === "strategy") type = "strategy";
      addLog(type, data.message || data.log || "");
    };

    const onProgress = (data: any) => {
      if (data.scanId !== scanId) return;
      setProgress(data.progress ?? 0);
      if (data.phase) setPhase(data.phase);
    };

    const onFinding = (data: any) => {
      if (data.scanId !== scanId) return;
      setFindings(prev => [...prev, {
        id: crypto.randomUUID(),
        severity: data.severity ?? "medium",
        category: data.category ?? "SAST",
        title: data.title ?? data.message ?? "Finding",
        file: data.file,
        line: data.line,
        ts: Date.now(),
      }]);
    };

    const onDone = (data: any) => {
      if (data.scanId !== scanId) return;
      setIsRunning(false);
      setIsDone(true);
      setProgress(100);
      addLog("success", "[AUDIT COMPLETE] All agents finished. Report ready.");
    };

    socket.on("terminal:log", onLog);
    socket.on("scan:progress", onProgress);
    socket.on("vulnerability:found", onFinding);
    socket.on("scan:completed", onDone);

    return () => {
      socket.off("terminal:log", onLog);
      socket.off("scan:progress", onProgress);
      socket.off("vulnerability:found", onFinding);
      socket.off("scan:completed", onDone);
    };
  }, [scanId]);

  const addLog = useCallback((type: LogType, message: string) => {
    setLogs(prev => [...prev, { id: crypto.randomUUID(), type, message, ts: Date.now() }]);
  }, []);

  // ── Drag & Drop ────────────────────────────────────────────────────────────
  const handleDrop = (e: React.DragEvent) => {
    e.preventDefault(); setIsDragOver(false);
    const dropped = Array.from(e.dataTransfer.files).filter(f =>
      ACCEPTED_EXTS.some(ext => f.name.endsWith(ext))
    );
    setUploadedFiles(prev => [...prev, ...dropped]);
  };

  const handleFileInput = (e: React.ChangeEvent<HTMLInputElement>) => {
    const selected = Array.from(e.target.files ?? []);
    setUploadedFiles(prev => [...prev, ...selected]);
  };

  const removeFile = (name: string) =>
    setUploadedFiles(prev => prev.filter(f => f.name !== name));

  // ── Launch ─────────────────────────────────────────────────────────────────
  const handleLaunch = async () => {
    const enabledChecks = Object.entries(checks)
      .filter(([, v]) => v).map(([k]) => k);
    if (!enabledChecks.length) {
      toast({ title: "No checks selected", description: "Enable at least one scan type.", variant: "destructive" });
      return;
    }

    let target = "";
    if (activeTab === "github" && !repoUrl.trim()) {
      toast({ title: "Repository URL required", variant: "destructive" }); return;
    }
    if (activeTab === "upload" && !uploadedFiles.length) {
      toast({ title: "No files uploaded", variant: "destructive" }); return;
    }
    if (activeTab === "raw" && !rawCode.trim() && !rawUrl.trim()) {
      toast({ title: "Provide raw code or a URL", variant: "destructive" }); return;
    }
    if (activeTab === "github") target = repoUrl.trim();
    if (activeTab === "upload") target = uploadedFiles.map(f => f.name).join(", ");
    if (activeTab === "raw")    target = rawUrl.trim() || "inline-code";

    setLogs([]); setFindings([]); setProgress(0);
    setPhase(""); setIsDone(false); setIsRunning(true);

    try {
      const res = await apiRequest("POST", "/api/audit/source", {
        source: activeTab,
        target,
        branch: branch || "main",
        pat: pat || undefined,
        rawCode: rawCode || undefined,
        checks: enabledChecks,
      });
      const data = await res.json();
      setScanId(data.scanId);
      addLog("system", `[INIT] Audit session ${data.scanId} opened · target: ${target}`);
      toast({ title: "Audit initialized", description: "Neural execution log is now streaming." });
    } catch (err: any) {
      setIsRunning(false);
      toast({ title: "Launch failed", description: err.message, variant: "destructive" });
    }
  };

  const handleStop = () => {
    setIsRunning(false);
    addLog("error", "[ABORTED] Operator terminated the audit session.");
    if (scanId) socket.emit("leave-scan", scanId);
    setScanId(null);
  };

  // ── Counts ─────────────────────────────────────────────────────────────────
  const critCount = findings.filter(f => f.severity === "critical").length;
  const highCount = findings.filter(f => f.severity === "high").length;

  // ─────────────────────────────────────────────────────────────────────────
  return (
    <div className="flex flex-col h-screen bg-[#030507] text-zinc-100 font-mono overflow-hidden">

      {/* ── Top Bar ──────────────────────────────────────────────────────────── */}
      <div className="flex-none border-b border-emerald-500/20 bg-black/60 px-6 py-3 flex items-center justify-between">
        <div className="flex items-center gap-3">
          <div className="p-1.5 rounded bg-emerald-500/10 border border-emerald-500/30">
            <ShieldCheck className="w-5 h-5 text-emerald-400" />
          </div>
          <div>
            <h1 className="text-[13px] font-bold text-emerald-300 tracking-[0.25em] uppercase">
              Red Ops · Source Code Audit
            </h1>
            <p className="text-[9px] text-zinc-600 tracking-[0.3em] uppercase">
              Enterprise Static Analysis · SAST · SCA · Secrets · Logic
            </p>
          </div>
        </div>
        <div className="flex items-center gap-3">
          {isRunning && (
            <div className="flex items-center gap-2">
              <span className="text-[9px] text-zinc-500 uppercase tracking-widest">{phase}</span>
              <div className="w-28">
                <Progress value={progress}
                  className="h-1 bg-zinc-800 [&>div]:bg-emerald-500 [&>div]:transition-all" />
              </div>
              <span className="text-[9px] text-emerald-400">{progress}%</span>
            </div>
          )}
          {isDone && !isRunning && (
            <Badge className="bg-emerald-500/20 text-emerald-400 border-emerald-500/40 text-[9px] tracking-widest">
              AUDIT COMPLETE
            </Badge>
          )}
          {critCount > 0 && (
            <Badge className="bg-red-500/20 text-red-400 border-red-500/40 text-[9px] animate-pulse">
              {critCount} CRITICAL
            </Badge>
          )}
          {highCount > 0 && (
            <Badge className="bg-orange-500/20 text-orange-400 border-orange-500/40 text-[9px]">
              {highCount} HIGH
            </Badge>
          )}
        </div>
      </div>

      {/* ── Main Three-Column Layout ──────────────────────────────────────────── */}
      <div className="flex flex-1 overflow-hidden">

        {/* ── LEFT PANEL: Config ──────────────────────────────────────────────── */}
        <div className="w-[340px] flex-none flex flex-col border-r border-zinc-800/60 bg-black/40 overflow-y-auto">

          {/* Source Tabs */}
          <div className="p-4 border-b border-zinc-800/60">
            <p className="text-[9px] text-zinc-500 uppercase tracking-[0.25em] mb-3">Code Source</p>
            <div className="grid grid-cols-3 gap-1 bg-zinc-900/80 rounded-lg p-1">
              {([ ["github", Github, "GitHub"], ["upload", Upload, "Upload"], ["raw", Code2, "Raw / URL"] ] as const).map(
                ([id, Icon, label]) => (
                  <button
                    key={id}
                    onClick={() => setActiveTab(id)}
                    data-testid={`tab-source-${id}`}
                    className={`flex flex-col items-center gap-1 py-2 px-1 rounded-md text-[9px] uppercase tracking-wider transition-all
                      ${activeTab === id
                        ? "bg-emerald-500/20 border border-emerald-500/40 text-emerald-300"
                        : "text-zinc-500 hover:text-zinc-300 hover:bg-zinc-800/50"}`}
                  >
                    <Icon className="w-3.5 h-3.5" />
                    {label}
                  </button>
                )
              )}
            </div>
          </div>

          {/* Tab Content */}
          <div className="p-4 border-b border-zinc-800/60 space-y-3">
            {activeTab === "github" && (
              <>
                <div>
                  <label className="text-[9px] text-zinc-500 uppercase tracking-widest block mb-1.5">
                    Repository URL
                  </label>
                  <div className="relative">
                    <Github className="absolute left-2.5 top-1/2 -translate-y-1/2 w-3 h-3 text-zinc-500" />
                    <Input
                      value={repoUrl}
                      onChange={e => setRepoUrl(e.target.value)}
                      placeholder="https://github.com/org/repo"
                      data-testid="input-repo-url"
                      className="pl-8 h-8 text-xs bg-zinc-900/80 border-zinc-700/50 text-zinc-200 placeholder:text-zinc-600 focus:border-emerald-500/50 focus:ring-0"
                    />
                  </div>
                </div>
                <div className="grid grid-cols-2 gap-2">
                  <div>
                    <label className="text-[9px] text-zinc-500 uppercase tracking-widest block mb-1.5">
                      Branch
                    </label>
                    <Input
                      value={branch}
                      onChange={e => setBranch(e.target.value)}
                      placeholder="main"
                      data-testid="input-branch"
                      className="h-8 text-xs bg-zinc-900/80 border-zinc-700/50 text-zinc-200 placeholder:text-zinc-600 focus:border-emerald-500/50 focus:ring-0"
                    />
                  </div>
                  <div>
                    <label className="text-[9px] text-zinc-500 uppercase tracking-widest block mb-1.5">
                      PAT (optional)
                    </label>
                    <Input
                      value={pat}
                      onChange={e => setPat(e.target.value)}
                      type="password"
                      placeholder="ghp_..."
                      data-testid="input-pat"
                      className="h-8 text-xs bg-zinc-900/80 border-zinc-700/50 text-zinc-200 placeholder:text-zinc-600 focus:border-emerald-500/50 focus:ring-0"
                    />
                  </div>
                </div>
              </>
            )}

            {activeTab === "upload" && (
              <>
                <div
                  onDrop={handleDrop}
                  onDragOver={e => { e.preventDefault(); setIsDragOver(true); }}
                  onDragLeave={() => setIsDragOver(false)}
                  onClick={() => fileInputRef.current?.click()}
                  data-testid="dropzone-upload"
                  className={`cursor-pointer border-2 border-dashed rounded-lg p-5 text-center transition-all
                    ${isDragOver
                      ? "border-emerald-500/70 bg-emerald-500/10"
                      : "border-zinc-700/50 hover:border-zinc-600/70 hover:bg-zinc-900/40"}`}
                >
                  <FileArchive className="w-6 h-6 text-zinc-500 mx-auto mb-2" />
                  <p className="text-[10px] text-zinc-400 leading-relaxed">
                    Drop files or <span className="text-emerald-400">click to browse</span>
                  </p>
                  <p className="text-[9px] text-zinc-600 mt-1">
                    .js .ts .py .go .php .java .rb .cs .zip
                  </p>
                  <input
                    ref={fileInputRef}
                    type="file"
                    multiple
                    accept={ACCEPTED_EXTS.join(",")}
                    onChange={handleFileInput}
                    className="hidden"
                    data-testid="input-file-upload"
                  />
                </div>

                {uploadedFiles.length > 0 && (
                  <div className="space-y-1 max-h-32 overflow-y-auto">
                    {uploadedFiles.map(f => (
                      <div key={f.name} className="flex items-center justify-between py-1 px-2 bg-zinc-900/60 rounded border border-zinc-800/50 text-[10px]">
                        <div className="flex items-center gap-2 min-w-0">
                          <FileCode2 className="w-3 h-3 text-emerald-500/70 flex-none" />
                          <span className="text-zinc-300 truncate">{f.name}</span>
                        </div>
                        <div className="flex items-center gap-2 flex-none ml-2">
                          <span className="text-zinc-600">{(f.size / 1024).toFixed(1)}kb</span>
                          <button onClick={() => removeFile(f.name)}
                            data-testid={`btn-remove-file-${f.name}`}
                            className="text-zinc-600 hover:text-red-400 transition-colors">
                            <X className="w-3 h-3" />
                          </button>
                        </div>
                      </div>
                    ))}
                  </div>
                )}
              </>
            )}

            {activeTab === "raw" && (
              <>
                <div>
                  <label className="text-[9px] text-zinc-500 uppercase tracking-widest block mb-1.5">
                    Public Archive URL (optional)
                  </label>
                  <div className="relative">
                    <Globe className="absolute left-2.5 top-1/2 -translate-y-1/2 w-3 h-3 text-zinc-500" />
                    <Input
                      value={rawUrl}
                      onChange={e => setRawUrl(e.target.value)}
                      placeholder="https://example.com/archive.zip"
                      data-testid="input-raw-url"
                      className="pl-8 h-8 text-xs bg-zinc-900/80 border-zinc-700/50 text-zinc-200 placeholder:text-zinc-600 focus:border-emerald-500/50 focus:ring-0"
                    />
                  </div>
                </div>
                <div>
                  <label className="text-[9px] text-zinc-500 uppercase tracking-widest block mb-1.5">
                    Paste Raw Code
                  </label>
                  <Textarea
                    value={rawCode}
                    onChange={e => setRawCode(e.target.value)}
                    placeholder={"// Paste your code here...\nconst apiKey = 'AKIA...'"}
                    data-testid="textarea-raw-code"
                    rows={7}
                    className="text-xs bg-zinc-900/80 border-zinc-700/50 text-zinc-200 placeholder:text-zinc-600 focus:border-emerald-500/50 focus:ring-0 font-mono resize-none"
                  />
                </div>
              </>
            )}
          </div>

          {/* Scan Checks */}
          <div className="p-4 border-b border-zinc-800/60">
            <p className="text-[9px] text-zinc-500 uppercase tracking-[0.25em] mb-3">Scan Scope</p>
            <div className="space-y-3">
              {SCAN_CHECKS.map(check => (
                <div key={check.id} className="flex items-start gap-2.5">
                  <Checkbox
                    id={`check-${check.id}`}
                    checked={checks[check.id]}
                    onCheckedChange={v => setChecks(prev => ({ ...prev, [check.id]: !!v }))}
                    data-testid={`checkbox-${check.id}`}
                    className="mt-0.5 border-zinc-600 data-[state=checked]:bg-emerald-600 data-[state=checked]:border-emerald-600 w-3.5 h-3.5"
                  />
                  <label htmlFor={`check-${check.id}`} className="flex-1 cursor-pointer">
                    <div className="flex items-center gap-1.5 mb-0.5">
                      <check.icon className={`w-3 h-3 ${check.color}`} />
                      <span className={`text-[10px] font-semibold uppercase tracking-wider ${check.color}`}>
                        {check.label}
                      </span>
                    </div>
                    <p className="text-[9px] text-zinc-600 leading-relaxed">{check.description}</p>
                  </label>
                </div>
              ))}
            </div>
          </div>

          {/* Launch Button */}
          <div className="p-4">
            {isRunning ? (
              <Button onClick={handleStop} className="w-full h-10 bg-red-600/20 hover:bg-red-600/30 border border-red-500/40 text-red-400 font-bold tracking-widest text-xs uppercase"
                data-testid="button-stop-audit">
                <Square className="w-3 h-3 mr-2" /> ABORT AUDIT
              </Button>
            ) : (
              <Button onClick={handleLaunch}
                className="w-full h-10 bg-emerald-600 hover:bg-emerald-500 text-black font-bold tracking-widest text-xs uppercase shadow-[0_0_20px_rgba(16,185,129,0.25)] hover:shadow-[0_0_30px_rgba(16,185,129,0.4)] transition-all"
                data-testid="button-launch-audit">
                <Play className="w-3 h-3 mr-2" />
                INITIALIZE SOURCE AUDIT
              </Button>
            )}
          </div>
        </div>

        {/* ── CENTER PANEL: Neural Execution Log ───────────────────────────────── */}
        <div className="flex-1 flex flex-col min-w-0 border-r border-zinc-800/60">
          <div className="flex-none px-4 py-2.5 border-b border-zinc-800/60 bg-black/30 flex items-center justify-between">
            <div className="flex items-center gap-2">
              <Terminal className="w-3.5 h-3.5 text-emerald-500/70" />
              <span className="text-[9px] uppercase tracking-[0.3em] text-zinc-500">Neural Execution Log</span>
            </div>
            <div className="flex items-center gap-1.5">
              <div className={`w-1.5 h-1.5 rounded-full ${isRunning ? "bg-emerald-500 animate-pulse" : "bg-zinc-700"}`} />
              <span className="text-[9px] text-zinc-600 uppercase tracking-widest">
                {isRunning ? "STREAMING" : isDone ? "COMPLETE" : "IDLE"}
              </span>
            </div>
          </div>

          <ScrollArea className="flex-1">
            {logs.length === 0 ? (
              <div className="flex flex-col items-center justify-center h-64 text-center px-6">
                <div className="p-4 rounded-full bg-zinc-900/50 border border-zinc-800/50 mb-4">
                  <ShieldCheck className="w-8 h-8 text-zinc-700" />
                </div>
                <p className="text-zinc-600 text-[11px] uppercase tracking-[0.3em] mb-1">Audit Engine Dormant</p>
                <p className="text-zinc-700 text-[9px] leading-relaxed max-w-xs">
                  Configure source and scope, then initialize the audit to stream real-time static analysis.
                </p>
              </div>
            ) : (
              <div className="p-4 space-y-0.5 font-mono">
                {logs.map(log => {
                  const style = LOG_STYLE[log.type] ?? LOG_STYLE.system;
                  return (
                    <div key={log.id} className={`flex gap-2 text-[10px] leading-relaxed ${style.dim ? "opacity-50" : ""}`}>
                      <span className="flex-none text-zinc-700 select-none w-14 text-right">
                        {new Date(log.ts).toLocaleTimeString("en", { hour12: false, hour: "2-digit", minute: "2-digit", second: "2-digit" })}
                      </span>
                      <span className={`flex-none font-bold ${style.color} w-24 text-right`}>{style.prefix}</span>
                      <span className={`flex-1 ${style.color} ${style.mono ? "font-mono" : ""} break-all`}>
                        {log.message}
                      </span>
                    </div>
                  );
                })}
                <div ref={logEndRef} />
              </div>
            )}
          </ScrollArea>
        </div>

        {/* ── RIGHT PANEL: Findings ─────────────────────────────────────────────── */}
        <div className="w-[280px] flex-none flex flex-col bg-black/30">
          <div className="flex-none px-4 py-2.5 border-b border-zinc-800/60 bg-black/30 flex items-center justify-between">
            <div className="flex items-center gap-2">
              <AlertTriangle className="w-3.5 h-3.5 text-red-500/70" />
              <span className="text-[9px] uppercase tracking-[0.3em] text-zinc-500">Findings</span>
            </div>
            {findings.length > 0 && (
              <Badge className="bg-red-500/20 text-red-400 border-red-500/40 text-[9px] tabular-nums">
                {findings.length}
              </Badge>
            )}
          </div>

          <ScrollArea className="flex-1">
            {findings.length === 0 ? (
              <div className="flex flex-col items-center justify-center h-48 text-center px-4">
                <CheckCircle className="w-6 h-6 text-zinc-800 mb-2" />
                <p className="text-zinc-700 text-[9px] uppercase tracking-widest">No Findings Yet</p>
              </div>
            ) : (
              <div className="p-3 space-y-2">
                {findings.map(f => (
                  <div key={f.id}
                    data-testid={`finding-card-${f.id}`}
                    className={`rounded-lg border p-3 ${SEV_STYLE[f.severity]}`}>
                    <div className="flex items-start justify-between gap-1 mb-1">
                      <Badge className={`text-[8px] uppercase tracking-wider px-1.5 py-0 border ${SEV_STYLE[f.severity]}`}>
                        {f.severity}
                      </Badge>
                      <span className="text-[8px] text-zinc-600 tabular-nums">
                        {new Date(f.ts).toLocaleTimeString("en", { hour12: false, hour: "2-digit", minute: "2-digit", second: "2-digit" })}
                      </span>
                    </div>
                    <p className="text-[10px] font-semibold leading-snug mt-1">{f.title}</p>
                    {f.file && (
                      <div className="mt-1.5 flex items-center gap-1 text-zinc-600">
                        <FileCode2 className="w-2.5 h-2.5" />
                        <span className="text-[8px] font-mono truncate">{f.file}{f.line ? `:${f.line}` : ""}</span>
                      </div>
                    )}
                    <div className="mt-1.5">
                      <span className="text-[8px] text-zinc-600 uppercase tracking-wider">{f.category}</span>
                    </div>
                  </div>
                ))}
              </div>
            )}
          </ScrollArea>

          {/* Summary strip at bottom */}
          {findings.length > 0 && (
            <div className="flex-none border-t border-zinc-800/60 p-3 grid grid-cols-2 gap-2">
              {(["critical","high","medium","low"] as const).map(sev => {
                const count = findings.filter(f => f.severity === sev).length;
                if (!count) return null;
                return (
                  <div key={sev} className={`rounded px-2 py-1.5 border text-center ${SEV_STYLE[sev]}`}>
                    <div className="text-sm font-bold tabular-nums">{count}</div>
                    <div className="text-[8px] uppercase tracking-wider">{sev}</div>
                  </div>
                );
              })}
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
