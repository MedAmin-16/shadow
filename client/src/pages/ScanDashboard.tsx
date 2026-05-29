import { useEffect, useRef } from "react";
import { useParams, Link } from "wouter";
import { useQuery } from "@tanstack/react-query";
import { Badge } from "@/components/ui/badge";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Progress } from "@/components/ui/progress";
import { Button } from "@/components/ui/button";
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table";
import {
  AlertTriangle,
  ArrowLeft,
  CheckCircle2,
  Clock,
  Loader2,
  Shield,
  Terminal,
  XCircle,
  Zap,
} from "lucide-react";
import type { EngineScan, ScanLog, ScanResult } from "@shared/schema";

// ─── Constants ────────────────────────────────────────────────────────────────

const POLL_MS = 2_000;

/** Agents in pipeline order — used to estimate progress when status is "running". */
const PIPELINE_AGENTS = [
  "SequentialPipeline",
  "ReconWorker",
  "DetectionWorker",
  "DecisionEngine",
  "BruteWorker",
  "VulnWorker",
  "ExploitWorker",
];

// ─── Progress estimation ──────────────────────────────────────────────────────

function estimateProgress(
  status: EngineScan["status"],
  logs: ScanLog[],
): number {
  if (status === "pending")   return 0;
  if (status === "completed") return 100;
  if (status === "failed")    return 100;

  // "running" — derive from which pipeline agents have appeared in logs
  const seenAgents = new Set(logs.map((l) => l.agentName));
  const matchCount = PIPELINE_AGENTS.filter((a) => seenAgents.has(a)).length;

  // Give at least 5% once any activity appears, cap at 95 until completed
  const pct = Math.round((matchCount / PIPELINE_AGENTS.length) * 90) + 5;
  return Math.min(pct, 95);
}

// ─── Severity colour mapping ──────────────────────────────────────────────────

type Severity = ScanResult["severity"];

const SEVERITY_CONFIG: Record<
  Severity,
  { label: string; rowClass: string; badgeClass: string }
> = {
  critical: {
    label: "Critical",
    rowClass: "border-l-4 border-l-red-600 bg-red-950/20",
    badgeClass: "bg-red-600 text-white hover:bg-red-600",
  },
  high: {
    label: "High",
    rowClass: "border-l-4 border-l-orange-500 bg-orange-950/20",
    badgeClass: "bg-orange-500 text-white hover:bg-orange-500",
  },
  medium: {
    label: "Medium",
    rowClass: "border-l-4 border-l-yellow-500 bg-yellow-950/10",
    badgeClass: "bg-yellow-500 text-black hover:bg-yellow-500",
  },
  low: {
    label: "Low",
    rowClass: "border-l-4 border-l-blue-500 bg-blue-950/20",
    badgeClass: "bg-blue-500 text-white hover:bg-blue-500",
  },
  info: {
    label: "Info",
    rowClass: "border-l-4 border-l-slate-500 bg-slate-800/30",
    badgeClass: "bg-slate-600 text-white hover:bg-slate-600",
  },
};

const SEVERITY_ORDER: Severity[] = ["critical", "high", "medium", "low", "info"];

// ─── Status badge ─────────────────────────────────────────────────────────────

function StatusChip({ status }: { status: EngineScan["status"] }) {
  const map: Record<
    EngineScan["status"],
    { icon: JSX.Element; label: string; cls: string }
  > = {
    pending: {
      icon: <Clock className="h-3 w-3" />,
      label: "Pending",
      cls: "bg-slate-700 text-slate-200",
    },
    running: {
      icon: <Loader2 className="h-3 w-3 animate-spin" />,
      label: "Running",
      cls: "bg-emerald-700 text-emerald-100",
    },
    completed: {
      icon: <CheckCircle2 className="h-3 w-3" />,
      label: "Completed",
      cls: "bg-emerald-600 text-white",
    },
    failed: {
      icon: <XCircle className="h-3 w-3" />,
      label: "Failed",
      cls: "bg-red-700 text-red-100",
    },
  };

  const { icon, label, cls } = map[status];
  return (
    <span
      data-testid={`status-chip-${status}`}
      className={`inline-flex items-center gap-1.5 px-3 py-1 rounded-full text-xs font-bold uppercase tracking-wider ${cls}`}
    >
      {icon}
      {label}
    </span>
  );
}

// ─── Log line coloring ────────────────────────────────────────────────────────

function logLineClass(msg: string): string {
  if (/\[critical\]/i.test(msg)) return "text-red-400";
  if (/\[high\]/i.test(msg))     return "text-orange-400";
  if (/\[medium\]/i.test(msg))   return "text-yellow-400";
  if (/\[error\]|error/i.test(msg)) return "text-red-400";
  if (/\[warn\]/i.test(msg))     return "text-yellow-300";
  if (/▶ phase/i.test(msg))      return "text-cyan-400 font-semibold";
  if (/pipeline (started|complete)/i.test(msg)) return "text-emerald-400 font-semibold";
  if (/decision.*engine/i.test(msg)) return "text-purple-400";
  return "text-slate-300";
}

// ─── Main component ───────────────────────────────────────────────────────────

export default function ScanDashboard() {
  const { id } = useParams<{ id: string }>();
  const scanId = parseInt(id ?? "", 10);
  const logEndRef = useRef<HTMLDivElement>(null);

  // ── Queries ────────────────────────────────────────────────────────────────

  const { data: scan, isLoading: scanLoading } = useQuery<EngineScan>({
    queryKey: ["/api/engine/scans", scanId],
    queryFn: () =>
      fetch(`/api/engine/scans/${scanId}`).then((r) => {
        if (!r.ok) throw new Error(`${r.status}`);
        return r.json();
      }),
    refetchInterval: (q) =>
      q.state.data?.status === "running" ||
      q.state.data?.status === "pending"
        ? POLL_MS
        : false,
    enabled: !isNaN(scanId),
  });

  const { data: logs = [] } = useQuery<ScanLog[]>({
    queryKey: ["/api/engine/scans", scanId, "logs"],
    queryFn: () =>
      fetch(`/api/engine/scans/${scanId}/logs`).then((r) => r.json()),
    refetchInterval: (q) => {
      // Keep polling while actively running
      const status = scan?.status;
      return status === "running" || status === "pending" ? POLL_MS : false;
    },
    enabled: !isNaN(scanId),
  });

  const { data: results = [] } = useQuery<ScanResult[]>({
    queryKey: ["/api/engine/scans", scanId, "results"],
    queryFn: () =>
      fetch(`/api/engine/scans/${scanId}/results`).then((r) => r.json()),
    refetchInterval: (q) => {
      const status = scan?.status;
      return status === "running" || status === "pending" ? POLL_MS : false;
    },
    enabled: !isNaN(scanId),
  });

  // Auto-scroll log window to bottom whenever new logs arrive
  useEffect(() => {
    logEndRef.current?.scrollIntoView({ behavior: "smooth" });
  }, [logs.length]);

  // ── Derived values ─────────────────────────────────────────────────────────

  const progress = scan
    ? estimateProgress(scan.status, logs)
    : 0;

  const sortedResults = [...results].sort(
    (a, b) =>
      SEVERITY_ORDER.indexOf(a.severity) - SEVERITY_ORDER.indexOf(b.severity),
  );

  const countsBySeverity = SEVERITY_ORDER.reduce<Record<Severity, number>>(
    (acc, s) => {
      acc[s] = results.filter((r) => r.severity === s).length;
      return acc;
    },
    {} as Record<Severity, number>,
  );

  // ── Loading / not found ────────────────────────────────────────────────────

  if (isNaN(scanId)) {
    return (
      <div className="flex items-center justify-center h-full text-slate-400">
        Invalid scan ID.
      </div>
    );
  }

  if (scanLoading) {
    return (
      <div className="flex items-center justify-center h-full gap-3 text-slate-400">
        <Loader2 className="h-5 w-5 animate-spin" />
        Loading scan…
      </div>
    );
  }

  if (!scan) {
    return (
      <div className="flex flex-col items-center justify-center h-full gap-4 text-slate-400">
        <Shield className="h-12 w-12 text-slate-600" />
        <p className="text-lg">Scan not found.</p>
        <Button variant="outline" asChild>
          <Link href="/scans">Back to Scans</Link>
        </Button>
      </div>
    );
  }

  // ── Render ─────────────────────────────────────────────────────────────────

  const isFailed    = scan.status === "failed";
  const isCompleted = scan.status === "completed";
  const isActive    = scan.status === "running" || scan.status === "pending";

  return (
    <div className="flex flex-col h-full overflow-y-auto bg-slate-950 text-slate-100">
      {/* ── Header ──────────────────────────────────────────────────────── */}
      <div className="sticky top-0 z-10 bg-slate-950/90 backdrop-blur border-b border-slate-800 px-6 py-4 flex items-center justify-between gap-4">
        <div className="flex items-center gap-3 min-w-0">
          <Button
            variant="ghost"
            size="icon"
            asChild
            data-testid="button-back-to-scans"
            className="shrink-0 text-slate-400 hover:text-slate-100"
          >
            <Link href="/scans">
              <ArrowLeft className="h-4 w-4" />
            </Link>
          </Button>

          <div className="min-w-0">
            <div className="flex items-center gap-2 flex-wrap">
              <Zap className="h-4 w-4 text-cyan-400 shrink-0" />
              <span className="text-xs text-slate-500 font-mono">
                Scan #{scan.id}
              </span>
              <StatusChip status={scan.status} />
            </div>
            <p
              data-testid="text-target-url"
              className="text-sm text-slate-300 font-mono truncate mt-0.5"
            >
              {scan.targetUrl}
            </p>
          </div>
        </div>

        <div className="flex items-center gap-4 text-xs text-slate-500 shrink-0">
          {scan.startedAt && (
            <span>
              Started:{" "}
              <span className="text-slate-300">
                {new Date(scan.startedAt).toLocaleTimeString()}
              </span>
            </span>
          )}
          {scan.completedAt && (
            <span>
              Finished:{" "}
              <span className="text-slate-300">
                {new Date(scan.completedAt).toLocaleTimeString()}
              </span>
            </span>
          )}
        </div>
      </div>

      <div className="flex flex-col gap-6 p-6">
        {/* ── Progress bar ─────────────────────────────────────────────── */}
        <Card
          data-testid="card-scan-progress"
          className="bg-slate-900 border-slate-800"
        >
          <CardHeader className="pb-3">
            <CardTitle className="text-sm font-semibold text-slate-300 flex items-center justify-between">
              <span>Pipeline Progress</span>
              <span
                data-testid="text-progress-pct"
                className={`text-lg font-bold tabular-nums ${
                  isFailed ? "text-red-400" : "text-cyan-400"
                }`}
              >
                {isFailed ? "—" : `${progress}%`}
              </span>
            </CardTitle>
          </CardHeader>
          <CardContent className="space-y-3">
            <Progress
              value={progress}
              data-testid="progress-bar-pipeline"
              className={`h-2 ${isFailed ? "[&>div]:bg-red-600" : "[&>div]:bg-cyan-500"}`}
            />

            {/* Phase legend */}
            <div className="flex flex-wrap gap-2 pt-1">
              {PIPELINE_AGENTS.map((agent) => {
                const seen = logs.some((l) => l.agentName === agent);
                return (
                  <span
                    key={agent}
                    data-testid={`phase-chip-${agent}`}
                    className={`text-[10px] px-2 py-0.5 rounded font-mono transition-colors ${
                      seen
                        ? "bg-cyan-900/60 text-cyan-300 border border-cyan-700/50"
                        : "bg-slate-800 text-slate-600 border border-slate-700"
                    }`}
                  >
                    {agent}
                  </span>
                );
              })}
            </div>

            {/* Failure banner */}
            {isFailed && (
              <div
                data-testid="banner-scan-failed"
                className="flex items-center gap-2 mt-2 p-3 rounded-md bg-red-950/40 border border-red-700/50 text-red-300 text-sm"
              >
                <XCircle className="h-4 w-4 shrink-0" />
                This scan encountered a fatal error. Check the log stream below for details.
              </div>
            )}

            {/* Completed banner */}
            {isCompleted && (
              <div
                data-testid="banner-scan-completed"
                className="flex items-center gap-2 mt-2 p-3 rounded-md bg-emerald-950/40 border border-emerald-700/50 text-emerald-300 text-sm"
              >
                <CheckCircle2 className="h-4 w-4 shrink-0" />
                Scan completed —{" "}
                <strong>{results.length}</strong> finding
                {results.length !== 1 ? "s" : ""} reported.
              </div>
            )}
          </CardContent>
        </Card>

        {/* ── Severity summary chips ────────────────────────────────────── */}
        {results.length > 0 && (
          <div
            data-testid="row-severity-summary"
            className="flex flex-wrap gap-3"
          >
            {SEVERITY_ORDER.map((sev) => {
              const count = countsBySeverity[sev];
              if (count === 0) return null;
              const { label, badgeClass } = SEVERITY_CONFIG[sev];
              return (
                <span
                  key={sev}
                  data-testid={`chip-severity-${sev}`}
                  className={`inline-flex items-center gap-1.5 px-3 py-1 rounded-full text-xs font-bold ${badgeClass}`}
                >
                  {label}: {count}
                </span>
              );
            })}
          </div>
        )}

        {/* ── Two-column layout: log + results ─────────────────────────── */}
        <div className="grid grid-cols-1 xl:grid-cols-2 gap-6">
          {/* Log stream */}
          <Card
            data-testid="card-log-stream"
            className="bg-slate-900 border-slate-800 flex flex-col"
          >
            <CardHeader className="pb-2 shrink-0">
              <CardTitle className="text-sm font-semibold text-slate-300 flex items-center gap-2">
                <Terminal className="h-4 w-4 text-emerald-400" />
                Live Agent Log
                {isActive && (
                  <span className="ml-auto flex items-center gap-1.5 text-[10px] text-emerald-400 font-normal">
                    <span className="w-1.5 h-1.5 rounded-full bg-emerald-400 animate-pulse" />
                    LIVE
                  </span>
                )}
                <span
                  data-testid="text-log-count"
                  className="ml-auto text-slate-500 font-mono text-[10px]"
                >
                  {logs.length} entries
                </span>
              </CardTitle>
            </CardHeader>
            <CardContent className="p-0 flex-1">
              <div
                data-testid="div-log-window"
                className="h-96 xl:h-[28rem] overflow-y-auto font-mono text-[11px] leading-relaxed bg-slate-950 rounded-b-lg p-4 space-y-0.5"
              >
                {logs.length === 0 ? (
                  <span className="text-slate-600 italic">
                    {scan.status === "pending"
                      ? "Waiting for pipeline to start…"
                      : "No log entries yet."}
                  </span>
                ) : (
                  logs.map((log) => (
                    <div
                      key={log.id}
                      data-testid={`log-entry-${log.id}`}
                      className="flex gap-2 items-start"
                    >
                      <span className="text-slate-600 shrink-0 tabular-nums w-[5.5rem]">
                        {new Date(log.timestamp).toLocaleTimeString("en-GB", {
                          hour12: false,
                          hour: "2-digit",
                          minute: "2-digit",
                          second: "2-digit",
                        })}
                      </span>
                      <span className="text-purple-400 shrink-0 max-w-[7rem] truncate">
                        [{log.agentName}]
                      </span>
                      <span className={`break-all ${logLineClass(log.logMessage)}`}>
                        {log.logMessage}
                      </span>
                    </div>
                  ))
                )}
                <div ref={logEndRef} />
              </div>
            </CardContent>
          </Card>

          {/* Vulnerability table */}
          <Card
            data-testid="card-vuln-results"
            className="bg-slate-900 border-slate-800 flex flex-col"
          >
            <CardHeader className="pb-2 shrink-0">
              <CardTitle className="text-sm font-semibold text-slate-300 flex items-center gap-2">
                <AlertTriangle className="h-4 w-4 text-orange-400" />
                Vulnerability Findings
                <span
                  data-testid="text-vuln-count"
                  className="ml-auto text-slate-500 font-mono text-[10px]"
                >
                  {results.length} total
                </span>
              </CardTitle>
            </CardHeader>
            <CardContent className="p-0 flex-1">
              <div
                data-testid="div-vuln-table-scroll"
                className="h-96 xl:h-[28rem] overflow-y-auto rounded-b-lg"
              >
                {sortedResults.length === 0 ? (
                  <div className="flex flex-col items-center justify-center h-full gap-3 text-slate-600">
                    <Shield className="h-8 w-8" />
                    <p className="text-sm">
                      {isActive
                        ? "Results appear as the scan progresses…"
                        : "No vulnerabilities found."}
                    </p>
                  </div>
                ) : (
                  <Table>
                    <TableHeader>
                      <TableRow className="border-slate-800 hover:bg-transparent">
                        <TableHead className="text-slate-500 text-[11px] uppercase tracking-wider w-24">
                          Severity
                        </TableHead>
                        <TableHead className="text-slate-500 text-[11px] uppercase tracking-wider">
                          Vulnerability
                        </TableHead>
                        <TableHead className="text-slate-500 text-[11px] uppercase tracking-wider hidden lg:table-cell">
                          Remediation
                        </TableHead>
                      </TableRow>
                    </TableHeader>
                    <TableBody>
                      {sortedResults.map((r) => {
                        const { rowClass, badgeClass, label } =
                          SEVERITY_CONFIG[r.severity];
                        return (
                          <TableRow
                            key={r.id}
                            data-testid={`row-vuln-${r.id}`}
                            className={`border-slate-800 ${rowClass}`}
                          >
                            <TableCell className="py-2">
                              <Badge
                                data-testid={`badge-severity-${r.severity}-${r.id}`}
                                className={`text-[10px] font-bold uppercase tracking-wider ${badgeClass}`}
                              >
                                {label}
                              </Badge>
                            </TableCell>
                            <TableCell className="py-2">
                              <p
                                data-testid={`text-vuln-name-${r.id}`}
                                className="text-sm text-slate-200 font-medium leading-tight"
                              >
                                {r.vulnerabilityName}
                              </p>
                              {r.description && (
                                <p className="text-[11px] text-slate-500 mt-0.5 line-clamp-2">
                                  {r.description}
                                </p>
                              )}
                            </TableCell>
                            <TableCell className="py-2 hidden lg:table-cell">
                              <p className="text-[11px] text-slate-400 line-clamp-3">
                                {r.solution ?? "—"}
                              </p>
                            </TableCell>
                          </TableRow>
                        );
                      })}
                    </TableBody>
                  </Table>
                )}
              </div>
            </CardContent>
          </Card>
        </div>
      </div>
    </div>
  );
}
