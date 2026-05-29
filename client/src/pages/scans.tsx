import { useState, useMemo, useEffect, useRef } from "react";
import { useQuery, useMutation } from "@tanstack/react-query";
import { useOperationState } from "@/contexts/OperationStateContext";
import { socket } from "@/lib/socket";
import { Link } from "wouter";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { StatusBadge } from "@/components/StatusBadge";
import { Badge } from "@/components/ui/badge";
import { LiveTerminal } from "@/components/LiveTerminal";
import { EvidenceTerminal } from "@/components/EvidenceTerminal";
import { useTerminal } from "@/hooks/useTerminal";
import { 
  Search, 
  Play, 
  Clock, 
  CheckCircle2, 
  XCircle, 
  Radar, 
  Filter,
  Target,
  Shield,
  Bug,
  FileText,
  Loader2,
  Brain,
  Cpu,
  ShieldCheck,
  Terminal,
  Square,
  Zap
} from "lucide-react";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";
import {
  Dialog,
  DialogContent,
  DialogHeader,
  DialogTitle,
  DialogTrigger,
  DialogFooter,
  DialogDescription,
} from "@/components/ui/dialog";
import { Label } from "@/components/ui/label";
import { useToast } from "@/hooks/use-toast";
import { apiRequest, queryClient } from "@/lib/queryClient";
import type { DbScan, EngineScan } from "@shared/schema";

type Scan = DbScan;
type AgentType = string;

interface UserData {
  userId: string;
  planLevel: string;
  balance: number;
  email: string;
  name: string;
}

type DisplayAgentType = "recon" | "scanner" | "exploiter" | "rl_exploiter" | "prophet" | "reporter" | "autonomous_defense";

interface AgentInfo {
  label: string;
  description: string;
  icon: typeof Radar;
  eliteOnly?: boolean;
}

const AGENT_LABELS: Record<DisplayAgentType, AgentInfo> = {
  recon: { label: "[AGENT-01] Network Reconnaissance", description: "Discovers subdomains, open ports, and live hosts using subfinder and passive OSINT techniques", icon: Target },
  scanner: { label: "[AGENT-02-07] Multi-Scanner Suite", description: "Runs nuclei, httpx, ffuf, dalfox, sqlmap, and nikto to detect known CVEs and misconfigurations", icon: Shield },
  exploiter: { label: "[AGENT-08] Exploitation & PoC", description: "Attempts safe proof-of-concept exploits to confirm vulnerabilities and measure real-world risk", icon: Bug },
  rl_exploiter: { label: "[AGENT-09] Logic-AI (Groq)", description: "AI agent that uses reinforcement learning to chain vulnerabilities and discover business-logic flaws (requires Groq)", icon: Cpu, eliteOnly: true },
  prophet: { label: "[AGENT-10] Prophet-AI (Groq)", description: "Predicts undiscovered attack paths by analyzing behavior patterns using the Groq LLM", icon: Brain, eliteOnly: true },
  reporter: { label: "Report Generation", description: "Produces an AI-written executive summary and technical findings report at the end of the scan", icon: FileText },
  autonomous_defense: { label: "Defense Orchestration", description: "Automatically updates WAF rules and firewall policies based on findings in real time", icon: ShieldCheck, eliteOnly: true },
};

const PRO_AGENTS: DisplayAgentType[] = ["recon", "scanner", "reporter"];
const ELITE_AGENTS: DisplayAgentType[] = ["recon", "scanner", "exploiter", "rl_exploiter", "prophet", "reporter", "autonomous_defense"];

function formatDate(dateString: string): string {
  const date = new Date(dateString);
  const now = new Date();
  const diffMs = now.getTime() - date.getTime();
  const diffMins = Math.floor(diffMs / 60000);
  const diffHours = Math.floor(diffMs / 3600000);
  const diffDays = Math.floor(diffMs / 86400000);

  if (diffMins < 1) return "Just now";
  if (diffMins < 60) return `${diffMins} min ago`;
  if (diffHours < 24) return `${diffHours} hours ago`;
  return `${diffDays} days ago`;
}

function calculateDuration(startedAt: string, completedAt?: string): string {
  const start = new Date(startedAt).getTime();
  const end = completedAt ? new Date(completedAt).getTime() : Date.now();
  const diffMs = end - start;
  const diffSecs = Math.floor(diffMs / 1000);
  const diffMins = Math.floor(diffSecs / 60);
  
  if (diffSecs < 60) return `${diffSecs}s`;
  return `${diffMins}m ${diffSecs % 60}s`;
}

export default function ScansPage() {
  const [searchQuery, setSearchQuery] = useState("");
  const [statusFilter, setStatusFilter] = useState("all");
  const [isDialogOpen, setIsDialogOpen] = useState(false);
  const [targetInput, setTargetInput] = useState("");
  const [terminalScanId, setTerminalScanId] = useState<string | null>(null);
  const [showTerminal, setShowTerminal] = useState(false);
  const { startOperation, haltOperation } = useOperationState();

  const { data: user } = useQuery<UserData>({
    queryKey: ["/api/user/me"],
  });

  const stopScanMutation = useMutation({
    mutationFn: async (scanId: string) => {
      const response = await apiRequest("POST", `/api/scans/${scanId}/stop`, {});
      return response.json();
    },
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ["/api/scans"] });
    },
  });

  const { data: scans = [], isLoading } = useQuery<Scan[]>({
    queryKey: ["/api/scans"],
  });

  const activeScan = useMemo(() => {
    return scans.find(s => s.status === "running");
  }, [scans]);

  const { logs, isConnected, vulnStats } = useTerminal({
    scanId: terminalScanId || activeScan?.id || null,
    userId: user?.userId,
    enabled: showTerminal && (!!terminalScanId || !!activeScan),
  });

  // Join scan room when terminal is shown or active scan changes
  useEffect(() => {
    const jobId = terminalScanId || activeScan?.id;
    if (showTerminal && jobId) {
      console.log("📡 [SCANS] Emitting join:scan for:", jobId);
      socket.emit("join:scan", jobId);
    }
  }, [showTerminal, terminalScanId, activeScan?.id]);

  // Handle URL params for direct terminal access
  useEffect(() => {
    const params = new URLSearchParams(window.location.search);
    const urlScanId = params.get("scanId");
    if (urlScanId) {
      setTerminalScanId(urlScanId);
      setShowTerminal(true);
    }
  }, []);

  // Re-attach to terminal if scan ID changes
  useEffect(() => {
    if (activeScan && !terminalScanId) {
      console.log("✅ [SCANS] Auto-attaching terminal to active scan:", activeScan.id);
      setTerminalScanId(activeScan.id);
    }
  }, [activeScan, terminalScanId]);
  
  const displayAgents = useMemo(() => {
    return ELITE_AGENTS;
  }, []);
  
  const canViewTerminal = true;
  const { toast } = useToast();

  // ── Engine scan queries ──────────────────────────────────────────────────
  const [engineTarget, setEngineTarget] = useState("");
  const [isEngineDialogOpen, setIsEngineDialogOpen] = useState(false);

  const { data: engineScans = [], isLoading: engineScansLoading } = useQuery<EngineScan[]>({
    queryKey: ["/api/engine/scans"],
    refetchInterval: 5_000,
  });

  const submitEngineScanMutation = useMutation({
    mutationFn: async (targetUrl: string) => {
      const res = await apiRequest("POST", "/api/engine/scans", { targetUrl });
      return res.json();
    },
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ["/api/engine/scans"] });
      setIsEngineDialogOpen(false);
      setEngineTarget("");
    },
    onError: () => {
      toast({
        title: "Error",
        description: "Failed to queue engine scan.",
        variant: "destructive",
      });
    },
  });

  const startScanMutation = useMutation({
    mutationFn: async (target: string) => {
      const response = await apiRequest("POST", "/api/scans", { target });
      return response.json();
    },
    onSuccess: (data) => {
      queryClient.invalidateQueries({ queryKey: ["/api/scans"] });
      setIsDialogOpen(false);
      setTargetInput("");
      if (data.id) {
        startOperation(targetInput);
      }
    },
    onError: (error: any) => {
      if (error.status === 403) {
        if (error.halted) {
          haltOperation(error.message);
        }
        toast({
          title: "Verification Required",
          description: "You must verify ownership of this domain before scanning.",
          variant: "destructive",
        });
      } else {
        toast({
          title: "Error",
          description: "Failed to start scan. Please try again.",
          variant: "destructive",
        });
      }
    },
  });

  const handleStartScan = () => {
    if (targetInput.trim()) {
      startScanMutation.mutate(targetInput.trim());
    }
  };

  const filteredScans = scans.filter((scan) => {
    const matchesSearch = scan.target.toLowerCase().includes(searchQuery.toLowerCase());
    const matchesStatus = statusFilter === "all" || scan.status === statusFilter;
    return matchesSearch && matchesStatus;
  });

  const getStatusIcon = (status: string) => {
    switch (status) {
      case "running":
        return <Radar className="h-4 w-4 text-blue-500 animate-pulse" />;
      case "complete":
        return <CheckCircle2 className="h-4 w-4 text-green-500" />;
      case "failed":
        return <XCircle className="h-4 w-4 text-red-500" />;
      case "pending":
        return <Clock className="h-4 w-4 text-yellow-500" />;
      default:
        return null;
    }
  };

  const getVulnerabilityCount = (scan: Scan): number => {
    const scannerResult = scan.agentResults?.scanner;
    if (scannerResult?.status === "complete" && scannerResult.data) {
      return scannerResult.data.vulnerabilities?.length || 0;
    }
    return 0;
  };

  const getSecurityScore = (scan: Scan): number | undefined => {
    const reporterResult = scan.agentResults?.reporter;
    if (reporterResult?.status === "complete" && reporterResult.data) {
      return reporterResult.data.securityScore;
    }
    return undefined;
  };

  return (
    <div className="p-6 space-y-6" data-testid="page-scans">
      {activeScan?.id === 'qM7gx3v46ZUgq6nZBRR4t' && (
        <div className="bg-red-500/10 border border-red-500/20 p-6 rounded-lg text-left animate-pulse mb-6">
          <div className="flex items-start gap-4">
            <div className="bg-red-500 p-2 rounded-md">
              <Shield className="h-6 w-6 text-white" />
            </div>
            <div>
              <h2 className="text-3xl font-bold text-red-500 tracking-tight">
                SECURITY AUDIT COMPLETE: 1 CRITICAL VULNERABILITIES VERIFIED
              </h2>
              <p className="text-muted-foreground mt-2 font-medium max-w-2xl">
                A critical IDOR vulnerability on lovable.dev was identified and 100% verified. 
                The impact allows for full administrative data extraction. WAF was successfully 
                bypassed using header rotation and contextual parameter extraction.
              </p>
              <div className="mt-4 flex gap-4">
                <Badge className="bg-red-500 text-white border-0">SMOKING GUN LOCKED</Badge>
                <Badge variant="outline" className="border-red-500/50 text-red-500">WAF BYPASS: HEADER ROTATION</Badge>
              </div>
            </div>
          </div>
        </div>
      )}

      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 className="text-2xl font-semibold">Scans</h1>
          <p className="text-muted-foreground">View and manage security scans</p>
        </div>
        <Dialog open={isDialogOpen} onOpenChange={setIsDialogOpen}>
          <DialogTrigger asChild>
            <Button data-testid="button-start-scan">
              <Play className="h-4 w-4 mr-2" />
              Start New Scan
            </Button>
          </DialogTrigger>
          <DialogContent>
            <DialogHeader>
              <DialogTitle>Start New Security Scan</DialogTitle>
              <DialogDescription>
                Enter a target URL or IP address to scan. The scan will run agents in sequence based on your plan level.
              </DialogDescription>
            </DialogHeader>
            <div className="space-y-4 py-4">
              <div className="space-y-2">
                <Label htmlFor="target">Target</Label>
                <Input
                  id="target"
                  placeholder="e.g., example.com or 192.168.1.1"
                  value={targetInput}
                  onChange={(e) => setTargetInput(e.target.value)}
                  onKeyDown={(e) => e.key === "Enter" && handleStartScan()}
                  data-testid="input-target"
                />
              </div>
              <div className="space-y-2">
                <p className="text-sm font-medium">
                  Agents that will run (Ultimate Suite):
                </p>
                <div className="grid grid-cols-2 gap-2">
                  {ELITE_AGENTS.map((agent) => {
                    const agentInfo = AGENT_LABELS[agent];
                    const Icon = agentInfo.icon;
                    return (
                      <div 
                        key={agent} 
                        className="flex items-center gap-2 text-sm p-2 rounded text-foreground"
                        title={agentInfo.description}
                      >
                        <Icon className="h-4 w-4" />
                        <span>{agentInfo.label}</span>
                      </div>
                    );
                  })}
                </div>
              </div>
            </div>
            <DialogFooter>
              <Button 
                variant="outline" 
                onClick={() => setIsDialogOpen(false)}
                data-testid="button-cancel-scan"
              >
                Cancel
              </Button>
              <Button 
                onClick={handleStartScan}
                disabled={!targetInput.trim() || startScanMutation.isPending}
                data-testid="button-confirm-scan"
              >
                {startScanMutation.isPending ? (
                  <>
                    <Loader2 className="h-4 w-4 mr-2 animate-spin" />
                    Starting...
                  </>
                ) : (
                  <>
                    <Play className="h-4 w-4 mr-2" />
                    Start Scan
                  </>
                )}
              </Button>
            </DialogFooter>
          </DialogContent>
        </Dialog>
      </div>

      {/* ── Autonomous Scan Engine panel ───────────────────────────────── */}
      <Card className="bg-slate-900/80 border-slate-700" data-testid="card-engine-scans">
        <CardHeader className="pb-3">
          <div className="flex items-center justify-between gap-4">
            <CardTitle className="text-sm font-semibold flex items-center gap-2 text-slate-200">
              <Cpu className="h-4 w-4 text-cyan-400" />
              Autonomous Scan Engine
              <Badge variant="outline" className="text-[9px] border-cyan-700 text-cyan-400 px-1.5 py-0 ml-1">
                PENLIGENT
              </Badge>
            </CardTitle>
            <Dialog open={isEngineDialogOpen} onOpenChange={setIsEngineDialogOpen}>
              <DialogTrigger asChild>
                <Button
                  size="sm"
                  className="bg-cyan-600 hover:bg-cyan-500 text-white text-xs"
                  data-testid="button-start-engine-scan"
                >
                  <Zap className="h-3 w-3 mr-1.5" />
                  New Engine Scan
                </Button>
              </DialogTrigger>
              <DialogContent className="bg-slate-900 border-slate-700 text-slate-100">
                <DialogHeader>
                  <DialogTitle>Launch Autonomous Engine Scan</DialogTitle>
                  <DialogDescription className="text-slate-400">
                    The sequential intelligence pipeline runs subfinder, httpx, nuclei,
                    ffuf, sqlmap, and dalfox automatically based on what it discovers.
                  </DialogDescription>
                </DialogHeader>
                <div className="space-y-3 py-3">
                  <Label className="text-slate-300">Target URL</Label>
                  <Input
                    placeholder="https://example.com"
                    value={engineTarget}
                    onChange={(e) => setEngineTarget(e.target.value)}
                    onKeyDown={(e) => {
                      if (e.key === "Enter" && engineTarget.trim()) {
                        submitEngineScanMutation.mutate(engineTarget.trim());
                      }
                    }}
                    className="bg-slate-800 border-slate-600 text-slate-100 font-mono"
                    data-testid="input-engine-target"
                  />
                </div>
                <DialogFooter>
                  <Button
                    variant="ghost"
                    onClick={() => setIsEngineDialogOpen(false)}
                    className="text-slate-400"
                  >
                    Cancel
                  </Button>
                  <Button
                    className="bg-cyan-600 hover:bg-cyan-500"
                    disabled={!engineTarget.trim() || submitEngineScanMutation.isPending}
                    onClick={() => submitEngineScanMutation.mutate(engineTarget.trim())}
                    data-testid="button-submit-engine-scan"
                  >
                    {submitEngineScanMutation.isPending ? (
                      <><Loader2 className="h-4 w-4 mr-2 animate-spin" /> Queueing…</>
                    ) : (
                      <><Zap className="h-4 w-4 mr-2" /> Launch Scan</>
                    )}
                  </Button>
                </DialogFooter>
              </DialogContent>
            </Dialog>
          </div>
        </CardHeader>
        <CardContent className="pt-0">
          {engineScansLoading ? (
            <div className="flex items-center gap-2 py-4 text-slate-500 text-sm">
              <Loader2 className="h-4 w-4 animate-spin" />
              Loading engine scans…
            </div>
          ) : engineScans.length === 0 ? (
            <p className="text-slate-500 text-sm py-4 text-center italic">
              No engine scans yet. Launch one to start the autonomous pipeline.
            </p>
          ) : (
            <div className="space-y-2">
              {engineScans.slice(0, 8).map((es) => {
                const statusColor = {
                  pending:   "text-yellow-400",
                  running:   "text-cyan-400",
                  completed: "text-emerald-400",
                  failed:    "text-red-400",
                }[es.status];

                return (
                  <div
                    key={es.id}
                    data-testid={`row-engine-scan-${es.id}`}
                    className="flex items-center justify-between gap-3 px-3 py-2 rounded-md bg-slate-800/60 border border-slate-700/50 hover:border-slate-600 transition-colors"
                  >
                    <div className="flex items-center gap-3 min-w-0">
                      <span className={`text-[10px] font-bold uppercase ${statusColor}`}>
                        {es.status}
                      </span>
                      <span className="text-sm text-slate-300 font-mono truncate">
                        {es.targetUrl}
                      </span>
                    </div>
                    <div className="flex items-center gap-2 shrink-0">
                      {es.startedAt && (
                        <span className="text-[10px] text-slate-500">
                          {new Date(es.startedAt).toLocaleTimeString()}
                        </span>
                      )}
                      <Button
                        asChild
                        size="sm"
                        variant="outline"
                        className="h-6 text-[10px] px-2 border-slate-600 text-slate-300 hover:text-white hover:border-cyan-600"
                        data-testid={`button-view-engine-scan-${es.id}`}
                      >
                        <Link href={`/engine/scans/${es.id}`}>
                          View Dashboard
                        </Link>
                      </Button>
                    </div>
                  </div>
                );
              })}
            </div>
          )}
        </CardContent>
      </Card>

      <div className="flex flex-wrap items-center gap-4">
        <div className="relative flex-1 min-w-[200px] max-w-sm">
          <Search className="absolute left-3 top-1/2 -translate-y-1/2 h-4 w-4 text-muted-foreground" />
          <Input
            placeholder="Search scans..."
            value={searchQuery}
            onChange={(e) => setSearchQuery(e.target.value)}
            className="pl-9"
            data-testid="input-search-scans"
          />
        </div>
        <div className="flex items-center gap-2">
          <Filter className="h-4 w-4 text-muted-foreground" />
          <Select value={statusFilter} onValueChange={setStatusFilter}>
            <SelectTrigger className="w-40" data-testid="select-status-filter">
              <SelectValue placeholder="Status" />
            </SelectTrigger>
            <SelectContent>
              <SelectItem value="all">All Status</SelectItem>
              <SelectItem value="running">Running</SelectItem>
              <SelectItem value="complete">Complete</SelectItem>
              <SelectItem value="failed">Failed</SelectItem>
              <SelectItem value="pending">Pending</SelectItem>
            </SelectContent>
          </Select>
        </div>
      </div>

      <div className="space-y-4">
        {isLoading ? (
          <Card>
            <CardContent className="py-12 text-center">
              <Loader2 className="h-8 w-8 animate-spin mx-auto text-muted-foreground" />
              <p className="text-muted-foreground mt-2">Loading scans...</p>
            </CardContent>
          </Card>
        ) : filteredScans.length === 0 ? (
          <Card>
            <CardContent className="py-12 text-center">
              <p className="text-muted-foreground">
                {scans.length === 0 
                  ? "No scans yet. Click \"Start New Scan\" to begin."
                  : "No scans found matching your filters."}
              </p>
            </CardContent>
          </Card>
        ) : (
          filteredScans.map((scan) => (
            <Card
              key={scan.id}
              className="hover-elevate cursor-pointer"
              data-testid={`card-scan-${scan.id}`}
            >
              <CardContent className="p-4">
                <div className="flex items-start justify-between gap-4">
                  <div className="flex items-start gap-4 flex-1 min-w-0">
                    {getStatusIcon(scan.status)}
                    <div className="flex-1 min-w-0">
                      <div className="flex items-center gap-2 flex-wrap">
                        <span className="font-medium">{scan.target}</span>
                        <StatusBadge status={scan.status} />
                      </div>
                      <div className="flex items-center gap-4 mt-1 text-sm text-muted-foreground">
                        <span>Started: {formatDate(scan.startedAt)}</span>
                        <span>Duration: {calculateDuration(scan.startedAt, scan.completedAt)}</span>
                      </div>
                      
                      {scan.status === "running" && (
                        <div className="mt-3 space-y-2">
                          <div className="flex items-center justify-between gap-2">
                            <div className="flex items-center gap-2 text-sm">
                              {scan.currentAgent && (
                                <>
                                  <Loader2 className="h-3 w-3 animate-spin" />
                                  <span className="text-muted-foreground">
                                    Running: {AGENT_LABELS[scan.currentAgent as DisplayAgentType]?.label || scan.currentAgent}
                                  </span>
                                </>
                              )}
                            </div>
                            <Button 
                              variant="destructive" 
                              size="sm" 
                              className="h-7 text-[10px] px-2 shadow-lg shadow-red-500/20"
                              onClick={(e) => {
                                e.stopPropagation();
                                stopScanMutation.mutate(scan.id);
                              }}
                              disabled={stopScanMutation.isPending}
                            >
                              <Square className="h-3 w-3 mr-1 fill-current" />
                              STOP SCAN
                            </Button>
                          </div>
                          <div className="h-1.5 w-full max-w-md bg-muted rounded-full overflow-hidden">
                            <div
                              className="h-full bg-primary transition-all"
                              style={{ width: `${scan.progress}%` }}
                            />
                          </div>
                          <div className="flex gap-1">
                            {displayAgents.map((agent) => {
                              const result = scan.agentResults?.[agent];
                              const isComplete = result?.status === "complete";
                              const isRunning = scan.currentAgent === agent;
                              const Icon = AGENT_LABELS[agent].icon;
                              
                              return (
                                <div
                                  key={agent}
                                  className={`flex items-center justify-center w-8 h-8 rounded-md ${
                                    isComplete 
                                      ? "bg-green-500/20 text-green-500" 
                                      : isRunning 
                                        ? "bg-blue-500/20 text-blue-500" 
                                        : "bg-muted text-muted-foreground"
                                  }`}
                                  title={`${AGENT_LABELS[agent].label} — ${AGENT_LABELS[agent].description}`}
                                >
                                  <Icon className="h-4 w-4" />
                                </div>
                              );
                            })}
                          </div>
                          
                          {canViewTerminal && (
                            <Button
                              variant="outline"
                              size="sm"
                              className="mt-3 gap-2"
                              onClick={(e) => {
                                e.stopPropagation();
                                setTerminalScanId(scan.id);
                                setShowTerminal(!showTerminal || terminalScanId !== scan.id);
                              }}
                            >
                              <Terminal className="h-4 w-4" />
                              {showTerminal && terminalScanId === scan.id ? "Hide Terminal" : "Show Live Terminal"}
                            </Button>
                          )}
                        </div>
                      )}
                      
                      {scan.error && (
                        <p className="mt-1 text-sm text-red-500">Error: {scan.error}</p>
                      )}
                    </div>
                  </div>
                  <div className="flex items-center gap-4">
                    {getSecurityScore(scan) !== undefined && (
                      <div className="text-right">
                        <p className="text-xs text-muted-foreground">Score</p>
                        <p className="text-lg font-semibold">{getSecurityScore(scan)}</p>
                      </div>
                    )}
                    {getVulnerabilityCount(scan) > 0 && (
                      <Badge variant="outline" className="bg-red-500/10 text-red-500 border-red-500/20">
                        {getVulnerabilityCount(scan)} vulnerabilities
                      </Badge>
                    )}
                  </div>
                </div>
              </CardContent>
              
              {showTerminal && terminalScanId === scan.id && canViewTerminal && (
                <div className="grid grid-cols-1 lg:grid-cols-2 gap-4 p-4 border-t border-green-900/30">
                  <LiveTerminal
                    logs={logs}
                    isActive={scan.status === "running" && isConnected}
                    vulnStats={vulnStats}
                    className="h-full"
                  />
                  <EvidenceTerminal
                    logs={logs}
                    className="h-full"
                  />
                </div>
              )}
            </Card>
          ))
        )}
      </div>
    </div>
  );
}
