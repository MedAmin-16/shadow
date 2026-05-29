import { useState, useEffect } from "react";
import { useQuery } from "@tanstack/react-query";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { ScrollArea } from "@/components/ui/scroll-area";
import { Progress } from "@/components/ui/progress";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { useWorkspaceSync } from "@/contexts/WorkspaceSyncContext";
import { apiRequest } from "@/lib/queryClient";
import { useToast } from "@/hooks/use-toast";
import {
  FileText, Download, Brain, Shield, AlertTriangle, CheckCircle,
  Clock, Target, Zap, Activity, TrendingUp, TrendingDown, Globe,
  Eye, Bug, Lock, Key, Cpu, ChevronRight, Loader2, RefreshCw,
  Crosshair, BarChart3, Terminal, ShieldAlert, Skull, CircleDot,
} from "lucide-react";

// ─── Types ────────────────────────────────────────────────────────────────────

interface DbScan {
  id: string;
  target: string;
  scanType: string;
  status: string;
  progress: number;
  startedAt: string;
  completedAt?: string;
  results?: any;
}

// ─── Severity helpers ─────────────────────────────────────────────────────────

const SEV_COLOR: Record<string, string> = {
  critical: "text-red-400",
  high:     "text-orange-400",
  medium:   "text-yellow-400",
  low:      "text-blue-400",
  info:     "text-zinc-400",
};
const SEV_BG: Record<string, string> = {
  critical: "bg-red-500/15 border-red-500/40",
  high:     "bg-orange-500/15 border-orange-500/40",
  medium:   "bg-yellow-500/15 border-yellow-500/40",
  low:      "bg-blue-500/15 border-blue-500/40",
  info:     "bg-zinc-700/20 border-zinc-600/40",
};
const SEV_BAR: Record<string, string> = {
  critical: "[&>div]:bg-red-500",
  high:     "[&>div]:bg-orange-500",
  medium:   "[&>div]:bg-yellow-400",
  low:      "[&>div]:bg-blue-400",
};

function sevOrder(s: string) {
  return { critical: 0, high: 1, medium: 2, low: 3, info: 4 }[s] ?? 5;
}

function fmtTs(iso: string) {
  const d = new Date(iso);
  return d.toLocaleString("en", { month: "short", day: "numeric", hour: "2-digit", minute: "2-digit", hour12: false });
}

function riskLabel(score: number) {
  if (score >= 80) return { text: "LOW RISK",      color: "text-emerald-400", bar: "[&>div]:bg-emerald-500" };
  if (score >= 55) return { text: "MODERATE",      color: "text-yellow-400",  bar: "[&>div]:bg-yellow-400" };
  if (score >= 30) return { text: "HIGH RISK",     color: "text-orange-400",  bar: "[&>div]:bg-orange-500" };
  return              { text: "CRITICAL RISK",  color: "text-red-400",    bar: "[&>div]:bg-red-500" };
}

// ─── Stat card ────────────────────────────────────────────────────────────────

function StatCard({
  label, value, sub, icon: Icon, color, border, glow,
}: { label: string; value: string | number; sub?: string; icon: any; color: string; border: string; glow?: string }) {
  return (
    <div className={`rounded-xl border ${border} bg-black/50 p-4 flex flex-col gap-2 ${glow ?? ""}`}>
      <div className="flex items-center justify-between">
        <span className="text-[9px] text-zinc-500 uppercase tracking-[0.25em]">{label}</span>
        <Icon className={`w-4 h-4 ${color} opacity-70`} />
      </div>
      <div className={`text-3xl font-bold tabular-nums font-mono ${color}`}>{value}</div>
      {sub && <div className="text-[9px] text-zinc-600 uppercase tracking-wider">{sub}</div>}
    </div>
  );
}

// ─── Main Component ───────────────────────────────────────────────────────────

export default function RedOpsReport() {
  const { toast } = useToast();
  const {
    vulnerabilities = [],
    liveVulnerabilities = [],
    metrics,
    activeScans = [],
    handleGlobalExport,
    setCurrentWorkspace,
  } = useWorkspaceSync();

  useEffect(() => { setCurrentWorkspace?.("red-ops"); }, [setCurrentWorkspace]);

  const allVulns = [
    ...vulnerabilities,
    ...liveVulnerabilities.filter(lv => !vulnerabilities.find((v: any) => v.id === lv.id)),
  ].sort((a, b) => sevOrder((a as any).severity) - sevOrder((b as any).severity));

  const { data: scans = [] } = useQuery<DbScan[]>({ queryKey: ["/api/scans"] });

  // AI executive narrative
  const [narrative, setNarrative]       = useState("");
  const [loadingAI, setLoadingAI]       = useState(false);
  const [narrativeGenerated, setGenerated] = useState(false);

  const [sevFilter, setSevFilter]       = useState<string>("all");
  const [tab, setTab]                   = useState("overview");

  const risk = riskLabel(metrics.securityScore ?? 0);

  const completedScans = scans.filter(s => s.status === "completed");
  const failedScans    = scans.filter(s => s.status === "failed");
  const totalTargets   = new Set(scans.map(s => s.target)).size;

  const critVulns   = allVulns.filter(v => (v as any).severity === "critical");
  const highVulns   = allVulns.filter(v => (v as any).severity === "high");
  const medVulns    = allVulns.filter(v => (v as any).severity === "medium");
  const lowVulns    = allVulns.filter(v => (v as any).severity === "low");

  const topFindings = [...critVulns, ...highVulns].slice(0, 10);

  const filteredVulns = sevFilter === "all"
    ? allVulns
    : allVulns.filter(v => (v as any).severity === sevFilter);

  // Category breakdown
  const categoryMap: Record<string, number> = {};
  allVulns.forEach(v => {
    const cat = (v as any).category ?? (v as any).type ?? "Uncategorized";
    categoryMap[cat] = (categoryMap[cat] ?? 0) + 1;
  });
  const topCategories = Object.entries(categoryMap)
    .sort((a, b) => b[1] - a[1]).slice(0, 6);

  // Scan type breakdown
  const scanTypeMap: Record<string, number> = {};
  scans.forEach(s => { scanTypeMap[s.scanType] = (scanTypeMap[s.scanType] ?? 0) + 1; });

  const generateNarrative = async () => {
    setLoadingAI(true);
    try {
      const res = await apiRequest("POST", "/api/executive-reports/explain", {
        title: "Red Ops Intelligence Report",
        severity: metrics.criticalCount > 0 ? "critical" : metrics.highCount > 0 ? "high" : "medium",
        description: `Red Ops platform has performed ${scans.length} scans across ${totalTargets} unique targets. ` +
          `Found ${allVulns.length} total vulnerabilities: ${metrics.criticalCount} critical, ${metrics.highCount} high, ` +
          `${metrics.mediumCount} medium, ${metrics.lowCount} low. Security score: ${metrics.securityScore ?? 0}/100. ` +
          `Estimated risk exposure: $${(metrics.riskExposure ?? 0).toLocaleString()}. ` +
          `Top critical finding: ${critVulns[0] ? (critVulns[0] as any).title : "None"}. ` +
          `Active operations: ${activeScans.length}. Completed scans: ${completedScans.length}. ` +
          `Write a sharp executive briefing in 4-5 sentences for the CISO. Focus on the actual threat posture and immediate priorities.`,
        vector: "SAST/DAST/Recon",
      });
      const data = await res.json();
      setNarrative(data.explanation ?? data.message ?? "AI analysis complete.");
      setGenerated(true);
    } catch {
      toast({ title: "AI narrative failed", description: "Check GROQ_API_KEY.", variant: "destructive" });
    } finally {
      setLoadingAI(false);
    }
  };

  const now = new Date();
  const reportDate = now.toLocaleDateString("en", { weekday: "long", year: "numeric", month: "long", day: "numeric" });
  const reportTime = now.toLocaleTimeString("en", { hour: "2-digit", minute: "2-digit", second: "2-digit", hour12: false });

  // ────────────────────────────────────────────────────────────────────────────
  return (
    <div className="flex flex-col h-screen bg-[#030507] text-zinc-100 font-mono overflow-hidden">

      {/* ── HEADER ──────────────────────────────────────────────────────────── */}
      <div className="flex-none border-b border-red-500/20 bg-black/70 px-6 py-3 flex items-center justify-between">
        <div className="flex items-center gap-4">
          <div className="p-1.5 rounded bg-red-500/10 border border-red-500/30">
            <Skull className="w-5 h-5 text-red-500" />
          </div>
          <div>
            <div className="flex items-center gap-2.5">
              <h1 className="text-[13px] font-bold text-red-300 tracking-[0.25em] uppercase">
                RED OPS · INTELLIGENCE REPORT
              </h1>
              <Badge className="bg-red-500/20 text-red-400 border-red-500/40 text-[8px] tracking-widest uppercase px-2">
                CLASSIFIED
              </Badge>
            </div>
            <p className="text-[9px] text-zinc-600 tracking-[0.2em] uppercase mt-0.5">
              {reportDate} · {reportTime} UTC · ShadowTwin v4.1
            </p>
          </div>
        </div>
        <div className="flex items-center gap-2">
          <Button
            onClick={handleGlobalExport}
            size="sm" variant="outline"
            className="h-8 px-3 text-[10px] border-zinc-700/60 text-zinc-400 hover:text-white hover:border-zinc-500 uppercase tracking-widest"
            data-testid="button-export-report"
          >
            <Download className="w-3 h-3 mr-1.5" /> Export PDF
          </Button>
          <Button
            onClick={generateNarrative}
            disabled={loadingAI}
            size="sm"
            className="h-8 px-3 text-[10px] bg-red-600/20 border border-red-500/40 text-red-300 hover:bg-red-500/30 uppercase tracking-widest"
            data-testid="button-generate-ai"
          >
            {loadingAI
              ? <><Loader2 className="w-3 h-3 mr-1.5 animate-spin" />Generating…</>
              : <><Brain className="w-3 h-3 mr-1.5" />AI Briefing</>
            }
          </Button>
        </div>
      </div>

      {/* ── AI NARRATIVE BANNER ─────────────────────────────────────────────── */}
      {narrativeGenerated && narrative && (
        <div className="flex-none mx-6 mt-4 rounded-xl border border-emerald-500/30 bg-emerald-500/5 p-4 flex gap-3">
          <Brain className="w-4 h-4 text-emerald-400 flex-none mt-0.5" />
          <div>
            <p className="text-[9px] text-emerald-500/70 uppercase tracking-widest mb-1.5">AI CISO Briefing · Groq LLaMA 3.3 70B</p>
            <p className="text-[11px] text-emerald-200 leading-relaxed">{narrative}</p>
          </div>
        </div>
      )}

      {/* ── KPI STRIP ───────────────────────────────────────────────────────── */}
      <div className="flex-none px-6 py-4 grid grid-cols-6 gap-3">
        <StatCard label="Security Score" value={`${metrics.securityScore ?? 0}`}
          sub={risk.text} icon={ShieldAlert}
          color={risk.color} border={risk.color.replace("text-","border-").replace("-400","-500/40").replace("-300","-500/40")}
          glow={metrics.securityScore < 40 ? "shadow-[0_0_20px_rgba(239,68,68,0.1)]" : undefined}
        />
        <StatCard label="Critical" value={metrics.criticalCount ?? 0}
          sub="immediate action" icon={Zap}
          color="text-red-400" border="border-red-500/30"
          glow={(metrics.criticalCount ?? 0) > 0 ? "shadow-[0_0_15px_rgba(239,68,68,0.1)]" : undefined}
        />
        <StatCard label="High Severity" value={metrics.highCount ?? 0}
          sub="24-hr window" icon={AlertTriangle}
          color="text-orange-400" border="border-orange-500/30"
        />
        <StatCard label="Total Findings" value={allVulns.length}
          sub={`${metrics.mediumCount ?? 0} med · ${metrics.lowCount ?? 0} low`}
          icon={Bug} color="text-yellow-400" border="border-yellow-500/30"
        />
        <StatCard label="Scans Run" value={scans.length}
          sub={`${completedScans.length} completed`} icon={Terminal}
          color="text-cyan-400" border="border-cyan-500/30"
        />
        <StatCard label="Risk Exposure" value={`$${((metrics.riskExposure ?? 0) / 1000).toFixed(0)}K`}
          sub="estimated financial" icon={TrendingUp}
          color="text-violet-400" border="border-violet-500/30"
        />
      </div>

      {/* ── TABS ────────────────────────────────────────────────────────────── */}
      <div className="flex-1 overflow-hidden px-6 pb-4">
        <Tabs value={tab} onValueChange={setTab} className="flex flex-col h-full">
          <TabsList className="flex-none bg-zinc-900/80 border border-zinc-800/60 rounded-lg p-1 w-fit mb-4 gap-1">
            {([
              ["overview",  BarChart3,   "Overview"],
              ["findings",  Bug,         "Findings"],
              ["operations",Terminal,    "Operations"],
              ["targets",   Globe,       "Targets"],
            ] as const).map(([v, Icon, label]) => (
              <TabsTrigger key={v} value={v}
                className="text-[10px] uppercase tracking-widest px-4 py-1.5 rounded-md data-[state=active]:bg-red-500/20 data-[state=active]:text-red-300 data-[state=active]:border data-[state=active]:border-red-500/30 text-zinc-500 hover:text-zinc-300"
                data-testid={`tab-report-${v}`}>
                <Icon className="w-3 h-3 mr-1.5" />
                {label}
              </TabsTrigger>
            ))}
          </TabsList>

          {/* ── OVERVIEW TAB ──────────────────────────────────────────────── */}
          <TabsContent value="overview" className="flex-1 overflow-hidden mt-0">
            <div className="grid grid-cols-3 gap-4 h-full">

              {/* Risk distribution */}
              <div className="rounded-xl border border-zinc-800/60 bg-black/40 p-4 flex flex-col">
                <p className="text-[9px] text-zinc-500 uppercase tracking-[0.25em] mb-4">Severity Distribution</p>
                <div className="flex-1 flex flex-col justify-center gap-4">
                  {([
                    ["critical", critVulns.length,  "text-red-400",    "[&>div]:bg-red-500"],
                    ["high",     highVulns.length,   "text-orange-400", "[&>div]:bg-orange-500"],
                    ["medium",   medVulns.length,    "text-yellow-400", "[&>div]:bg-yellow-400"],
                    ["low",      lowVulns.length,    "text-blue-400",   "[&>div]:bg-blue-500"],
                  ] as const).map(([sev, count, col, bar]) => (
                    <div key={sev}>
                      <div className="flex justify-between mb-1.5">
                        <span className={`text-[9px] uppercase tracking-wider ${col}`}>{sev}</span>
                        <span className={`text-[11px] font-bold tabular-nums font-mono ${col}`}>{count}</span>
                      </div>
                      <Progress
                        value={allVulns.length ? (count / allVulns.length) * 100 : 0}
                        className={`h-1.5 bg-zinc-800 ${bar} [&>div]:transition-all`}
                      />
                    </div>
                  ))}
                </div>
                <div className="mt-4 pt-3 border-t border-zinc-800/60">
                  <p className="text-[9px] text-zinc-600 uppercase tracking-wider">Total findings</p>
                  <p className="text-2xl font-bold font-mono text-zinc-200 tabular-nums mt-0.5">{allVulns.length}</p>
                </div>
              </div>

              {/* Top Findings */}
              <div className="rounded-xl border border-zinc-800/60 bg-black/40 p-4 flex flex-col col-span-2">
                <p className="text-[9px] text-zinc-500 uppercase tracking-[0.25em] mb-3">
                  Priority Findings — Critical &amp; High
                </p>
                <ScrollArea className="flex-1">
                  {topFindings.length === 0 ? (
                    <div className="flex flex-col items-center justify-center h-40 text-center">
                      <CheckCircle className="w-8 h-8 text-emerald-800 mb-2" />
                      <p className="text-zinc-600 text-[10px] uppercase tracking-widest">No critical or high findings</p>
                    </div>
                  ) : (
                    <div className="space-y-2">
                      {topFindings.map((v: any, i) => (
                        <div key={v.id ?? i}
                          className={`rounded-lg border p-3 flex items-start gap-3 ${SEV_BG[v.severity] ?? "bg-zinc-900/40 border-zinc-800/50"}`}
                          data-testid={`finding-row-${v.id ?? i}`}>
                          <div className="flex-none mt-0.5">
                            <span className={`text-[8px] font-bold uppercase tracking-wider ${SEV_COLOR[v.severity]}`}>
                              {v.severity?.toUpperCase()}
                            </span>
                          </div>
                          <div className="flex-1 min-w-0">
                            <p className={`text-[11px] font-semibold leading-snug ${SEV_COLOR[v.severity]}`}>{v.title}</p>
                            {v.description && (
                              <p className="text-[9px] text-zinc-500 mt-0.5 line-clamp-1">{v.description}</p>
                            )}
                            <div className="flex items-center gap-3 mt-1.5">
                              {v.url && (
                                <span className="text-[8px] text-zinc-600 font-mono truncate max-w-[180px]">{v.url}</span>
                              )}
                              {v.category && (
                                <Badge className="bg-zinc-800/60 text-zinc-500 border-zinc-700/50 text-[8px] px-1.5 py-0">
                                  {v.category}
                                </Badge>
                              )}
                            </div>
                          </div>
                        </div>
                      ))}
                    </div>
                  )}
                </ScrollArea>
              </div>

              {/* Category breakdown */}
              <div className="rounded-xl border border-zinc-800/60 bg-black/40 p-4 flex flex-col">
                <p className="text-[9px] text-zinc-500 uppercase tracking-[0.25em] mb-3">Category Breakdown</p>
                <div className="flex-1 space-y-2.5">
                  {topCategories.length === 0 ? (
                    <p className="text-zinc-700 text-[9px] uppercase tracking-widest mt-8 text-center">No data</p>
                  ) : topCategories.map(([cat, count]) => (
                    <div key={cat}>
                      <div className="flex justify-between mb-1">
                        <span className="text-[9px] text-zinc-400 truncate max-w-[150px]">{cat}</span>
                        <span className="text-[9px] font-bold text-zinc-300 tabular-nums">{count}</span>
                      </div>
                      <Progress
                        value={allVulns.length ? (count / allVulns.length) * 100 : 0}
                        className="h-1 bg-zinc-800 [&>div]:bg-violet-500 [&>div]:transition-all"
                      />
                    </div>
                  ))}
                </div>
              </div>

              {/* Scan statistics */}
              <div className="rounded-xl border border-zinc-800/60 bg-black/40 p-4 flex flex-col col-span-2">
                <p className="text-[9px] text-zinc-500 uppercase tracking-[0.25em] mb-3">Operation Statistics</p>
                <div className="grid grid-cols-4 gap-3 flex-1">
                  {([
                    ["Total Ops",       scans.length,            "text-zinc-200",   CircleDot],
                    ["Completed",       completedScans.length,   "text-emerald-400", CheckCircle],
                    ["Active Now",      activeScans.length,      "text-cyan-400",   Activity],
                    ["Failed",          failedScans.length,      "text-red-400",    AlertTriangle],
                    ["Unique Targets",  totalTargets,            "text-violet-400", Target],
                    ["Patched",         metrics.patchedCount ?? 0, "text-emerald-400", Shield],
                    ["Scan Types",      Object.keys(scanTypeMap).length, "text-blue-400", Cpu],
                    ["Avg Progress",
                      scans.length
                        ? Math.round(scans.reduce((a,s) => a + (s.progress ?? 0), 0) / scans.length)
                        : 0,
                      "text-yellow-400", TrendingUp],
                  ] as const).map(([label, val, col, Icon]) => (
                    <div key={label}
                      className="rounded-lg border border-zinc-800/50 bg-zinc-900/40 p-3 flex flex-col gap-1">
                      <Icon className={`w-4 h-4 ${col} opacity-70`} />
                      <div className={`text-xl font-bold font-mono tabular-nums ${col}`}>{val}</div>
                      <div className="text-[8px] text-zinc-600 uppercase tracking-wider">{label}</div>
                    </div>
                  ))}
                </div>
              </div>
            </div>
          </TabsContent>

          {/* ── FINDINGS TAB ──────────────────────────────────────────────── */}
          <TabsContent value="findings" className="flex-1 overflow-hidden mt-0">
            <div className="h-full flex flex-col">
              {/* Severity filter */}
              <div className="flex items-center gap-2 mb-3">
                <span className="text-[9px] text-zinc-600 uppercase tracking-widest">Filter:</span>
                {(["all","critical","high","medium","low"] as const).map(s => (
                  <button key={s} onClick={() => setSevFilter(s)}
                    data-testid={`filter-sev-${s}`}
                    className={`px-3 py-1 rounded-md text-[9px] uppercase tracking-widest border transition-all
                      ${sevFilter === s
                        ? s === "all"
                          ? "bg-zinc-700/60 border-zinc-600/60 text-zinc-200"
                          : `${SEV_BG[s]} ${SEV_COLOR[s]}`
                        : "bg-transparent border-zinc-800/40 text-zinc-600 hover:text-zinc-400"
                      }`}>
                    {s === "all" ? `All (${allVulns.length})` : `${s} (${allVulns.filter(v => (v as any).severity === s).length})`}
                  </button>
                ))}
              </div>

              {/* Table header */}
              <div className="grid grid-cols-[80px_1fr_160px_110px_90px] gap-3 px-3 py-2 border-b border-zinc-800/60 text-[8px] text-zinc-600 uppercase tracking-[0.2em]">
                <span>Severity</span><span>Title / Description</span>
                <span>Category</span><span>URL / Target</span><span>Status</span>
              </div>

              <ScrollArea className="flex-1">
                {filteredVulns.length === 0 ? (
                  <div className="flex flex-col items-center justify-center h-48 text-center">
                    <CheckCircle className="w-8 h-8 text-emerald-800 mb-2" />
                    <p className="text-zinc-600 text-[10px] uppercase tracking-widest">No findings for this filter</p>
                  </div>
                ) : filteredVulns.map((v: any, i) => (
                  <div key={v.id ?? i}
                    className="grid grid-cols-[80px_1fr_160px_110px_90px] gap-3 px-3 py-2.5 border-b border-zinc-900/60 hover:bg-zinc-900/30 transition-colors items-start"
                    data-testid={`findings-table-row-${v.id ?? i}`}>
                    <div>
                      <Badge className={`text-[8px] uppercase tracking-wider border px-1.5 py-0 ${SEV_BG[v.severity] ?? ""} ${SEV_COLOR[v.severity] ?? ""}`}>
                        {v.severity ?? "info"}
                      </Badge>
                    </div>
                    <div className="min-w-0">
                      <p className="text-[10px] font-semibold text-zinc-200 leading-snug truncate">{v.title}</p>
                      {v.description && (
                        <p className="text-[9px] text-zinc-600 mt-0.5 line-clamp-1">{v.description}</p>
                      )}
                    </div>
                    <div className="text-[9px] text-zinc-500 truncate">{v.category ?? v.type ?? "—"}</div>
                    <div className="text-[8px] text-zinc-600 font-mono truncate">{v.url ?? v.target ?? "—"}</div>
                    <div>
                      <Badge className={`text-[8px] border px-1.5 py-0 ${
                        v.status === "patched"
                          ? "bg-emerald-500/15 border-emerald-500/40 text-emerald-400"
                          : "bg-zinc-800/40 border-zinc-700/40 text-zinc-500"
                      }`}>
                        {v.status ?? "open"}
                      </Badge>
                    </div>
                  </div>
                ))}
              </ScrollArea>
            </div>
          </TabsContent>

          {/* ── OPERATIONS TAB ────────────────────────────────────────────── */}
          <TabsContent value="operations" className="flex-1 overflow-hidden mt-0">
            <div className="grid grid-cols-2 gap-4 h-full">

              {/* Scan history */}
              <div className="rounded-xl border border-zinc-800/60 bg-black/40 p-4 flex flex-col">
                <p className="text-[9px] text-zinc-500 uppercase tracking-[0.25em] mb-3">Scan Operation Log</p>
                <ScrollArea className="flex-1">
                  {scans.length === 0 ? (
                    <div className="flex flex-col items-center justify-center h-48 text-center">
                      <Terminal className="w-8 h-8 text-zinc-800 mb-2" />
                      <p className="text-zinc-600 text-[10px] uppercase tracking-widest">No scans recorded</p>
                    </div>
                  ) : [...scans].reverse().map((s, i) => (
                    <div key={s.id}
                      className="flex items-start gap-3 py-2.5 border-b border-zinc-900/60 last:border-0"
                      data-testid={`op-scan-row-${s.id}`}>
                      <div className="flex-none mt-1">
                        {s.status === "completed"
                          ? <CheckCircle className="w-3.5 h-3.5 text-emerald-500" />
                          : s.status === "in_progress"
                          ? <Activity className="w-3.5 h-3.5 text-cyan-400 animate-pulse" />
                          : s.status === "failed"
                          ? <AlertTriangle className="w-3.5 h-3.5 text-red-500" />
                          : <Clock className="w-3.5 h-3.5 text-zinc-600" />
                        }
                      </div>
                      <div className="flex-1 min-w-0">
                        <div className="flex items-center justify-between gap-2">
                          <span className="text-[10px] font-semibold text-zinc-300 truncate">{s.target}</span>
                          <Badge className={`flex-none text-[8px] border px-1.5 py-0 ${
                            s.status === "completed"  ? "bg-emerald-500/15 border-emerald-500/40 text-emerald-400" :
                            s.status === "in_progress"? "bg-cyan-500/15 border-cyan-500/40 text-cyan-400" :
                            s.status === "failed"     ? "bg-red-500/15 border-red-500/40 text-red-400" :
                                                        "bg-zinc-700/20 border-zinc-700/40 text-zinc-500"
                          }`}>{s.status}</Badge>
                        </div>
                        <div className="flex items-center gap-3 mt-0.5">
                          <span className="text-[8px] text-zinc-600 font-mono">{s.scanType}</span>
                          <span className="text-[8px] text-zinc-700">{fmtTs(s.startedAt)}</span>
                        </div>
                        {s.status === "in_progress" && (
                          <Progress value={s.progress ?? 0}
                            className="h-0.5 bg-zinc-800 [&>div]:bg-cyan-500 mt-1.5 [&>div]:transition-all" />
                        )}
                      </div>
                    </div>
                  ))}
                </ScrollArea>
              </div>

              {/* Scan type + active */}
              <div className="flex flex-col gap-4">
                <div className="rounded-xl border border-zinc-800/60 bg-black/40 p-4">
                  <p className="text-[9px] text-zinc-500 uppercase tracking-[0.25em] mb-3">Scan Type Breakdown</p>
                  <div className="space-y-2.5">
                    {Object.entries(scanTypeMap).length === 0 ? (
                      <p className="text-zinc-700 text-[9px] uppercase tracking-widest text-center py-4">No scan data</p>
                    ) : Object.entries(scanTypeMap).sort((a,b) => b[1]-a[1]).map(([type, count]) => (
                      <div key={type}>
                        <div className="flex justify-between mb-1">
                          <span className="text-[9px] text-zinc-400 capitalize">{type.replace(/_/g," ")}</span>
                          <span className="text-[9px] font-bold text-zinc-300 tabular-nums">{count}</span>
                        </div>
                        <Progress
                          value={(count / scans.length) * 100}
                          className="h-1 bg-zinc-800 [&>div]:bg-red-500/70 [&>div]:transition-all"
                        />
                      </div>
                    ))}
                  </div>
                </div>

                <div className="rounded-xl border border-cyan-500/20 bg-black/40 p-4 flex-1">
                  <div className="flex items-center justify-between mb-3">
                    <p className="text-[9px] text-zinc-500 uppercase tracking-[0.25em]">Live Operations</p>
                    {activeScans.length > 0 && (
                      <div className="flex items-center gap-1.5">
                        <div className="w-1.5 h-1.5 bg-cyan-400 rounded-full animate-pulse" />
                        <span className="text-[9px] text-cyan-400 uppercase tracking-widest">{activeScans.length} active</span>
                      </div>
                    )}
                  </div>
                  {activeScans.length === 0 ? (
                    <div className="flex flex-col items-center justify-center h-32 text-center">
                      <Eye className="w-6 h-6 text-zinc-800 mb-2" />
                      <p className="text-zinc-700 text-[9px] uppercase tracking-widest">No active operations</p>
                    </div>
                  ) : activeScans.map((s: any) => (
                    <div key={s.id} className="mb-3 p-3 rounded-lg border border-cyan-500/20 bg-cyan-500/5">
                      <div className="flex items-center justify-between">
                        <span className="text-[10px] text-cyan-300 font-semibold truncate">{s.target}</span>
                        <Activity className="w-3 h-3 text-cyan-400 animate-pulse flex-none" />
                      </div>
                      <Progress value={s.progress ?? 0}
                        className="mt-2 h-1 bg-zinc-800 [&>div]:bg-cyan-400 [&>div]:transition-all" />
                      <span className="text-[8px] text-zinc-600 mt-1 block">{s.progress ?? 0}% · {s.scanType}</span>
                    </div>
                  ))}
                </div>
              </div>
            </div>
          </TabsContent>

          {/* ── TARGETS TAB ───────────────────────────────────────────────── */}
          <TabsContent value="targets" className="flex-1 overflow-hidden mt-0">
            <div className="grid grid-cols-3 gap-4 h-full">
              <div className="col-span-2 rounded-xl border border-zinc-800/60 bg-black/40 p-4 flex flex-col">
                <p className="text-[9px] text-zinc-500 uppercase tracking-[0.25em] mb-3">Target Intelligence Map</p>
                <ScrollArea className="flex-1">
                  {[...new Set(scans.map(s => s.target))].length === 0 ? (
                    <div className="flex flex-col items-center justify-center h-48 text-center">
                      <Globe className="w-8 h-8 text-zinc-800 mb-2" />
                      <p className="text-zinc-600 text-[10px] uppercase tracking-widest">No targets scanned</p>
                    </div>
                  ) : [...new Set(scans.map(s => s.target))].map((target, i) => {
                    const targetScans = scans.filter(s => s.target === target);
                    const lastScan    = [...targetScans].sort((a,b) => new Date(b.startedAt).getTime() - new Date(a.startedAt).getTime())[0];
                    const targetVulns = allVulns.filter((v: any) => (v.url ?? v.target ?? "").includes(target));
                    const tCrit = targetVulns.filter((v: any) => v.severity === "critical").length;
                    const tHigh = targetVulns.filter((v: any) => v.severity === "high").length;
                    return (
                      <div key={target}
                        className="flex items-center gap-4 py-3 border-b border-zinc-900/60 last:border-0"
                        data-testid={`target-row-${i}`}>
                        <div className="flex-none p-2 rounded bg-zinc-900/60 border border-zinc-800/50">
                          <Globe className="w-4 h-4 text-zinc-500" />
                        </div>
                        <div className="flex-1 min-w-0">
                          <p className="text-[11px] font-semibold text-zinc-200 font-mono truncate">{target}</p>
                          <div className="flex items-center gap-3 mt-0.5">
                            <span className="text-[8px] text-zinc-600">{targetScans.length} scan{targetScans.length !== 1 ? "s" : ""}</span>
                            {lastScan && <span className="text-[8px] text-zinc-700">last: {fmtTs(lastScan.startedAt)}</span>}
                          </div>
                        </div>
                        <div className="flex items-center gap-2 flex-none">
                          {tCrit > 0 && (
                            <Badge className="bg-red-500/15 border-red-500/40 text-red-400 text-[8px] px-1.5">{tCrit} crit</Badge>
                          )}
                          {tHigh > 0 && (
                            <Badge className="bg-orange-500/15 border-orange-500/40 text-orange-400 text-[8px] px-1.5">{tHigh} high</Badge>
                          )}
                          {tCrit === 0 && tHigh === 0 && (
                            <Badge className="bg-emerald-500/15 border-emerald-500/40 text-emerald-400 text-[8px] px-1.5">clean</Badge>
                          )}
                        </div>
                        <div className="flex-none">
                          <Badge className={`text-[8px] border px-1.5 ${
                            lastScan?.status === "completed"
                              ? "bg-emerald-500/15 border-emerald-500/40 text-emerald-400"
                              : "bg-zinc-800/40 border-zinc-700/40 text-zinc-500"
                          }`}>
                            {lastScan?.status ?? "unknown"}
                          </Badge>
                        </div>
                      </div>
                    );
                  })}
                </ScrollArea>
              </div>

              {/* Right column */}
              <div className="flex flex-col gap-4">
                {/* Security posture */}
                <div className="rounded-xl border border-zinc-800/60 bg-black/40 p-4">
                  <p className="text-[9px] text-zinc-500 uppercase tracking-[0.25em] mb-4">Security Posture</p>
                  <div className="flex flex-col items-center gap-3">
                    <div className="relative">
                      <svg viewBox="0 0 120 120" className="w-28 h-28 -rotate-90">
                        <circle cx="60" cy="60" r="50" fill="none" stroke="#1a1a2e" strokeWidth="10" />
                        <circle cx="60" cy="60" r="50" fill="none"
                          stroke={metrics.securityScore >= 70 ? "#10b981" : metrics.securityScore >= 40 ? "#f59e0b" : "#ef4444"}
                          strokeWidth="10"
                          strokeDasharray={`${(metrics.securityScore ?? 0) * 3.14} 314`}
                          strokeLinecap="round"
                        />
                      </svg>
                      <div className="absolute inset-0 flex flex-col items-center justify-center">
                        <span className={`text-2xl font-bold font-mono tabular-nums ${risk.color}`}>
                          {metrics.securityScore ?? 0}
                        </span>
                        <span className="text-[8px] text-zinc-600 uppercase tracking-wider">/100</span>
                      </div>
                    </div>
                    <div className={`text-[10px] font-bold uppercase tracking-widest ${risk.color}`}>{risk.text}</div>
                  </div>
                </div>

                {/* Financial exposure */}
                <div className="rounded-xl border border-violet-500/20 bg-black/40 p-4 flex-1">
                  <p className="text-[9px] text-zinc-500 uppercase tracking-[0.25em] mb-3">Financial Exposure</p>
                  <div className="space-y-2.5">
                    {([
                      ["Critical × 50K", critVulns.length * 50000,  "text-red-400"],
                      ["High × 15K",     highVulns.length * 15000,  "text-orange-400"],
                      ["Medium × 5K",    medVulns.length * 5000,    "text-yellow-400"],
                      ["Low × 500",      lowVulns.length * 500,     "text-blue-400"],
                    ] as const).map(([label, val, col]) => (
                      <div key={label} className="flex justify-between items-center">
                        <span className="text-[9px] text-zinc-600">{label}</span>
                        <span className={`text-[10px] font-bold font-mono tabular-nums ${col}`}>
                          ${val.toLocaleString()}
                        </span>
                      </div>
                    ))}
                    <div className="border-t border-zinc-800/60 pt-2 mt-2 flex justify-between items-center">
                      <span className="text-[9px] text-zinc-500 uppercase tracking-wider">Total Exposure</span>
                      <span className="text-[13px] font-bold font-mono tabular-nums text-violet-400">
                        ${(metrics.riskExposure ?? 0).toLocaleString()}
                      </span>
                    </div>
                  </div>
                </div>
              </div>
            </div>
          </TabsContent>
        </Tabs>
      </div>
    </div>
  );
}
