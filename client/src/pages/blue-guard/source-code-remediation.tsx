import { useState } from "react";
import { useQuery, useMutation, useQueryClient } from "@tanstack/react-query";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Collapsible, CollapsibleContent, CollapsibleTrigger } from "@/components/ui/collapsible";
import { useToast } from "@/hooks/use-toast";
import {
  GitPullRequest, AlertTriangle, Shield, FileCode, ChevronDown,
  ChevronRight, Cpu, CheckCircle2, Clock, GitCommit, ExternalLink,
  RefreshCw, Zap, Info, Loader2, ArrowRightLeft,
} from "lucide-react";

// ─── Types ─────────────────────────────────────────────────────────────────

interface SourceAuditTicket {
  id: string;
  scanId: string;
  severity: string;
  filePath: string;
  lineNumber: number | null;
  codeSnippet: string | null;
  vulnType: string;
  title: string;
  description: string | null;
  aiExplanation: string | null;
  aiSteps: string[] | null;
  originalCode: string | null;
  patchedCode: string | null;
  githubRepo: string | null;
  githubBranch: string | null;
  githubPrUrl: string | null;
  githubCommitSha: string | null;
  status: string;
  createdAt: string;
  resolvedAt: string | null;
}

// ─── Severity helpers ──────────────────────────────────────────────────────

const SEVERITY_CONFIG: Record<string, { color: string; bg: string; border: string; icon: string }> = {
  critical: {
    color: "text-red-400",
    bg: "bg-red-500/10",
    border: "border-red-500/40",
    icon: "🔴",
  },
  high: {
    color: "text-orange-400",
    bg: "bg-orange-500/10",
    border: "border-orange-500/40",
    icon: "🟠",
  },
  medium: {
    color: "text-yellow-400",
    bg: "bg-yellow-500/10",
    border: "border-yellow-500/40",
    icon: "🟡",
  },
  low: {
    color: "text-blue-400",
    bg: "bg-blue-500/10",
    border: "border-blue-500/40",
    icon: "🔵",
  },
};

function getSeverityConfig(sev: string) {
  return SEVERITY_CONFIG[sev.toLowerCase()] ?? SEVERITY_CONFIG["low"];
}

function SeverityBadge({ severity }: { severity: string }) {
  const cfg = getSeverityConfig(severity);
  return (
    <span className={`inline-flex items-center gap-1 px-2 py-0.5 rounded text-[10px] font-bold uppercase tracking-widest border ${cfg.color} ${cfg.bg} ${cfg.border}`}>
      {cfg.icon} {severity}
    </span>
  );
}

// ─── Status badge ──────────────────────────────────────────────────────────

function StatusBadge({ status }: { status: string }) {
  const map: Record<string, { label: string; color: string }> = {
    open:       { label: "OPEN",        color: "text-slate-400 bg-slate-800/60 border-slate-600/40" },
    ai_patched: { label: "AI PATCHED",  color: "text-purple-400 bg-purple-500/10 border-purple-500/40" },
    pushed:     { label: "PUSHED",      color: "text-cyan-400 bg-cyan-500/10 border-cyan-500/40" },
    resolved:   { label: "RESOLVED",    color: "text-emerald-400 bg-emerald-500/10 border-emerald-500/40" },
  };
  const cfg = map[status] ?? map["open"];
  return (
    <span className={`inline-flex items-center px-2 py-0.5 rounded text-[10px] font-bold uppercase tracking-widest border ${cfg.color}`}>
      {status === "resolved" && <CheckCircle2 className="w-3 h-3 mr-1" />}
      {status === "ai_patched" && <Cpu className="w-3 h-3 mr-1" />}
      {status === "pushed" && <GitCommit className="w-3 h-3 mr-1" />}
      {status === "open" && <Clock className="w-3 h-3 mr-1" />}
      {cfg.label}
    </span>
  );
}

// ─── Code block ────────────────────────────────────────────────────────────

function CodeBlock({ code, label, color = "slate" }: { code: string; label: string; color?: "slate" | "red" | "green" }) {
  const borderMap = { slate: "border-slate-700/50", red: "border-red-500/30", green: "border-emerald-500/30" };
  const headerMap = { slate: "bg-slate-800/80 text-slate-400", red: "bg-red-900/20 text-red-400", green: "bg-emerald-900/20 text-emerald-400" };
  return (
    <div className={`rounded-lg border ${borderMap[color]} overflow-hidden`}>
      <div className={`px-3 py-1.5 text-[10px] font-bold uppercase tracking-widest ${headerMap[color]}`}>
        {label}
      </div>
      <pre className="p-3 text-[11px] font-mono text-slate-300 bg-slate-950/80 overflow-x-auto leading-relaxed whitespace-pre-wrap break-words">
        {code || "(no code available)"}
      </pre>
    </div>
  );
}

// ─── Ticket card ───────────────────────────────────────────────────────────

function TicketCard({ ticket }: { ticket: SourceAuditTicket }) {
  const [open, setOpen] = useState(false);
  const [tab, setTab] = useState<"ai" | "diff">("ai");
  const { toast } = useToast();
  const queryClient = useQueryClient();
  const sevCfg = getSeverityConfig(ticket.severity);

  const aiPatchMut = useMutation({
    mutationFn: async () => {
      const res = await fetch(`/api/blue-guard/source-audit-tickets/${ticket.id}/ai-patch`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
      });
      if (!res.ok) {
        const body = await res.json();
        throw new Error(body.error || "AI patch generation failed");
      }
      return res.json();
    },
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ["/api/blue-guard/source-audit-tickets"] });
      toast({ title: "AI patch generated", description: "Review the diff and push when ready." });
      setTab("diff");
    },
    onError: (e: Error) => toast({ title: "AI patch failed", description: e.message, variant: "destructive" }),
  });

  const githubMut = useMutation({
    mutationFn: async () => {
      const res = await fetch(`/api/blue-guard/source-audit-tickets/${ticket.id}/github-push`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
      });
      if (!res.ok) {
        const body = await res.json();
        throw new Error(body.error || "GitHub push failed");
      }
      return res.json();
    },
    onSuccess: (data) => {
      queryClient.invalidateQueries({ queryKey: ["/api/blue-guard/source-audit-tickets"] });
      toast({
        title: "Fix pushed to GitHub",
        description: data.prUrl ? "Pull Request opened successfully." : `Committed to branch: ${data.branch}`,
      });
    },
    onError: (e: Error) => toast({ title: "GitHub push failed", description: e.message, variant: "destructive" }),
  });

  const hasAiPatch = !!ticket.aiExplanation;
  const isResolved = ticket.status === "resolved";

  return (
    <Collapsible open={open} onOpenChange={setOpen}>
      <div className={`rounded-xl border ${sevCfg.border} bg-slate-900/60 overflow-hidden transition-all`}>
        <CollapsibleTrigger className="w-full text-left">
          <div className="flex items-start gap-3 p-4 hover:bg-slate-800/30 transition-colors">
            <div className={`mt-0.5 p-1.5 rounded-lg ${sevCfg.bg} flex-none`}>
              <AlertTriangle className={`w-3.5 h-3.5 ${sevCfg.color}`} />
            </div>
            <div className="flex-1 min-w-0">
              <div className="flex flex-wrap items-center gap-2 mb-1">
                <SeverityBadge severity={ticket.severity} />
                <StatusBadge status={ticket.status} />
                <span className="text-[10px] text-slate-500 uppercase tracking-wider">{ticket.vulnType}</span>
              </div>
              <p className="text-[13px] font-semibold text-slate-200 leading-snug">{ticket.title}</p>
              <p className="text-[11px] text-slate-500 mt-1 font-mono">
                {ticket.filePath}{ticket.lineNumber ? `:${ticket.lineNumber}` : ""}
              </p>
            </div>
            <div className="flex-none text-slate-600 mt-1">
              {open ? <ChevronDown className="w-4 h-4" /> : <ChevronRight className="w-4 h-4" />}
            </div>
          </div>
        </CollapsibleTrigger>

        <CollapsibleContent>
          <div className="border-t border-slate-700/40 p-4 space-y-4">
            {ticket.description && (
              <div className="flex gap-2 p-3 rounded-lg bg-slate-800/40 border border-slate-700/30">
                <Info className="w-3.5 h-3.5 text-slate-400 flex-none mt-0.5" />
                <p className="text-[12px] text-slate-300 leading-relaxed">{ticket.description}</p>
              </div>
            )}

            {ticket.codeSnippet && !hasAiPatch && (
              <CodeBlock code={ticket.codeSnippet} label="Detected Code Snippet" />
            )}

            {hasAiPatch && (
              <>
                <div className="flex gap-2 border-b border-slate-700/40 pb-2">
                  {(["ai", "diff"] as const).map(t => (
                    <button
                      key={t}
                      onClick={() => setTab(t)}
                      className={`px-3 py-1 rounded text-[11px] font-semibold uppercase tracking-wider transition-colors ${
                        tab === t
                          ? "bg-blue-500/20 text-blue-400 border border-blue-500/40"
                          : "text-slate-500 hover:text-slate-300"
                      }`}
                    >
                      {t === "ai" ? "AI Explanation" : "Code Diff"}
                    </button>
                  ))}
                </div>

                {tab === "ai" && (
                  <div className="space-y-3">
                    {ticket.aiExplanation && (
                      <div className="p-3 rounded-lg bg-purple-900/10 border border-purple-500/20">
                        <div className="flex items-center gap-1.5 mb-2">
                          <Cpu className="w-3.5 h-3.5 text-purple-400" />
                          <span className="text-[10px] font-bold uppercase tracking-widest text-purple-400">AI Analysis</span>
                        </div>
                        <p className="text-[12px] text-slate-300 leading-relaxed">{ticket.aiExplanation}</p>
                      </div>
                    )}
                    {ticket.aiSteps && ticket.aiSteps.length > 0 && (
                      <div className="space-y-2">
                        <p className="text-[10px] font-bold uppercase tracking-widest text-slate-500">Remediation Steps</p>
                        {ticket.aiSteps.map((step, i) => (
                          <div key={i} className="flex gap-2.5 items-start">
                            <span className="flex-none w-5 h-5 rounded-full bg-blue-500/20 border border-blue-500/40 text-blue-400 text-[10px] font-bold flex items-center justify-center mt-0.5">
                              {i + 1}
                            </span>
                            <p className="text-[12px] text-slate-300 leading-relaxed">{step.replace(/^Step \d+:\s*/i, "")}</p>
                          </div>
                        ))}
                      </div>
                    )}
                  </div>
                )}

                {tab === "diff" && (
                  <div className="grid grid-cols-1 lg:grid-cols-2 gap-3">
                    <CodeBlock code={ticket.originalCode ?? ""} label="⚠ Original (Vulnerable)" color="red" />
                    <CodeBlock code={ticket.patchedCode ?? ""} label="✓ AI-Patched (Fixed)" color="green" />
                  </div>
                )}
              </>
            )}

            {isResolved && ticket.githubPrUrl && (
              <a
                href={ticket.githubPrUrl}
                target="_blank"
                rel="noopener noreferrer"
                className="inline-flex items-center gap-2 px-3 py-2 rounded-lg bg-emerald-500/10 border border-emerald-500/30 text-emerald-400 text-[12px] font-semibold hover:bg-emerald-500/20 transition-colors"
              >
                <ExternalLink className="w-3.5 h-3.5" />
                View Pull Request on GitHub
              </a>
            )}

            {isResolved && ticket.githubCommitSha && !ticket.githubPrUrl && (
              <div className="flex items-center gap-2 px-3 py-2 rounded-lg bg-emerald-500/10 border border-emerald-500/30 text-emerald-400 text-[12px]">
                <GitCommit className="w-3.5 h-3.5" />
                Committed: <span className="font-mono">{ticket.githubCommitSha.slice(0, 12)}</span> on branch <span className="font-semibold">{ticket.githubBranch}</span>
              </div>
            )}

            <div className="flex flex-wrap gap-2 pt-1">
              {!hasAiPatch && !isResolved && (
                <Button
                  size="sm"
                  variant="outline"
                  onClick={() => aiPatchMut.mutate()}
                  disabled={aiPatchMut.isPending}
                  className="h-8 text-[11px] border-purple-500/40 text-purple-400 hover:bg-purple-500/10"
                >
                  {aiPatchMut.isPending
                    ? <><Loader2 className="w-3 h-3 mr-1.5 animate-spin" />Generating…</>
                    : <><Cpu className="w-3 h-3 mr-1.5" />Generate AI Patch</>
                  }
                </Button>
              )}
              {hasAiPatch && !isResolved && (
                <>
                  <Button
                    size="sm"
                    variant="outline"
                    onClick={() => aiPatchMut.mutate()}
                    disabled={aiPatchMut.isPending}
                    className="h-8 text-[11px] border-slate-600/40 text-slate-400 hover:bg-slate-700/30"
                  >
                    {aiPatchMut.isPending
                      ? <><Loader2 className="w-3 h-3 mr-1.5 animate-spin" />Regenerating…</>
                      : <><RefreshCw className="w-3 h-3 mr-1.5" />Regenerate Patch</>
                    }
                  </Button>
                  <Button
                    size="sm"
                    onClick={() => githubMut.mutate()}
                    disabled={githubMut.isPending}
                    className="h-8 text-[11px] bg-emerald-600 hover:bg-emerald-700 text-white border-0"
                  >
                    {githubMut.isPending
                      ? <><Loader2 className="w-3 h-3 mr-1.5 animate-spin" />Pushing…</>
                      : <><GitPullRequest className="w-3 h-3 mr-1.5" />Apply Fix & Push to GitHub</>
                    }
                  </Button>
                </>
              )}
            </div>
          </div>
        </CollapsibleContent>
      </div>
    </Collapsible>
  );
}

// ─── Main page ─────────────────────────────────────────────────────────────

export default function SourceCodeRemediation() {
  const { data: tickets = [], isLoading, error } = useQuery<SourceAuditTicket[]>({
    queryKey: ["/api/blue-guard/source-audit-tickets"],
    refetchInterval: 5000,
  });

  const critCount = tickets.filter(t => t.severity === "critical").length;
  const highCount = tickets.filter(t => t.severity === "high").length;
  const resolvedCount = tickets.filter(t => t.status === "resolved").length;
  const openCount = tickets.filter(t => t.status === "open").length;
  const patchedCount = tickets.filter(t => t.status === "ai_patched").length;

  return (
    <div className="min-h-screen bg-slate-950 text-slate-100">
      <div className="max-w-5xl mx-auto px-6 py-8 space-y-8">

        {/* Header */}
        <div>
          <div className="flex items-center gap-3 mb-2">
            <div className="p-2 bg-gradient-to-br from-blue-500/30 to-cyan-500/20 rounded-xl border border-blue-500/30">
              <GitPullRequest className="w-5 h-5 text-blue-400" />
            </div>
            <div>
              <h1 className="text-xl font-bold text-slate-100 tracking-tight">Source Code Remediation</h1>
              <p className="text-[11px] text-slate-500 uppercase tracking-widest">Blue Guard · DevSecOps Pipeline</p>
            </div>
          </div>
          <p className="text-[12px] text-slate-400 mt-3 max-w-2xl leading-relaxed">
            Vulnerabilities detected by Red Ops Source Code Audit automatically flow here as structured action tickets.
            Generate AI patches, review diffs, and push fixes directly to GitHub.
          </p>
        </div>

        {/* Stats row */}
        <div className="grid grid-cols-2 sm:grid-cols-5 gap-3">
          {[
            { label: "Total Tickets", value: tickets.length, color: "text-slate-300" },
            { label: "Critical", value: critCount, color: "text-red-400" },
            { label: "High", value: highCount, color: "text-orange-400" },
            { label: "AI Patched", value: patchedCount, color: "text-purple-400" },
            { label: "Resolved", value: resolvedCount, color: "text-emerald-400" },
          ].map(stat => (
            <div key={stat.label} className="bg-slate-900/60 border border-slate-700/40 rounded-xl p-3 text-center">
              <div className={`text-2xl font-bold ${stat.color}`}>{stat.value}</div>
              <div className="text-[10px] text-slate-500 uppercase tracking-widest mt-0.5">{stat.label}</div>
            </div>
          ))}
        </div>

        {/* Pipeline info banner */}
        <div className="flex items-start gap-3 p-4 rounded-xl bg-blue-900/10 border border-blue-500/20">
          <Zap className="w-4 h-4 text-blue-400 flex-none mt-0.5" />
          <div className="text-[12px] text-slate-300 leading-relaxed">
            <span className="font-semibold text-blue-400">How the pipeline works:</span> Run a scan in{" "}
            <span className="font-semibold text-slate-200">Red Ops → Source Code Audit</span> while logged in.
            Each detected vulnerability creates a ticket here automatically. Click a ticket to expand it, then{" "}
            <span className="font-semibold text-slate-200">Generate AI Patch</span> to get an explanation and code diff.
            Finally, <span className="font-semibold text-slate-200">Apply Fix & Push to GitHub</span> to commit the fix directly to your repo on a new branch and open a PR.
            Configure your GitHub token and repository in <span className="font-semibold text-slate-200">Settings → GitHub Integration</span>.
          </div>
        </div>

        {/* Ticket list */}
        {isLoading && (
          <div className="flex items-center justify-center py-16 text-slate-500">
            <Loader2 className="w-5 h-5 animate-spin mr-2" />
            Loading tickets…
          </div>
        )}

        {!isLoading && error && (
          <div className="flex items-center justify-center py-16 text-red-400 text-[13px]">
            <AlertTriangle className="w-4 h-4 mr-2" />
            Failed to load tickets. Make sure you are logged in.
          </div>
        )}

        {!isLoading && !error && tickets.length === 0 && (
          <div className="flex flex-col items-center justify-center py-20 text-center space-y-3">
            <div className="p-4 bg-slate-800/40 rounded-full border border-slate-700/40">
              <Shield className="w-8 h-8 text-slate-600" />
            </div>
            <p className="text-[14px] text-slate-400 font-medium">No tickets yet</p>
            <p className="text-[12px] text-slate-600 max-w-sm">
              Run a scan in <span className="text-slate-400">Red Ops → Source Code Audit</span> while logged in.
              Detected vulnerabilities will automatically appear here.
            </p>
          </div>
        )}

        {!isLoading && tickets.length > 0 && (
          <div className="space-y-3">
            {["critical", "high", "medium", "low"].map(sev => {
              const group = tickets.filter(t => t.severity === sev);
              if (group.length === 0) return null;
              return (
                <div key={sev} className="space-y-2">
                  <div className="flex items-center gap-2 px-1">
                    <SeverityBadge severity={sev} />
                    <span className="text-[10px] text-slate-600">{group.length} ticket{group.length > 1 ? "s" : ""}</span>
                  </div>
                  {group.map(t => <TicketCard key={t.id} ticket={t} />)}
                </div>
              );
            })}
          </div>
        )}
      </div>
    </div>
  );
}
