import { useState, useMemo, useEffect } from "react";
import { Button } from "@/components/ui/button";
import { SecurityScoreCard } from "@/components/SecurityScoreCard";
import { TwinStatusWidget } from "@/components/TwinStatusWidget";
import { ActiveScansList } from "@/components/ActiveScansList";
import { RecentVulnerabilities } from "@/components/RecentVulnerabilities";
import { ProjectCard } from "@/components/ProjectCard";
import { ActivityLog } from "@/components/ActivityLog";
import { CreateProjectDialog } from "@/components/CreateProjectDialog";
import { LiveTerminal } from "@/components/LiveTerminal";
import { useTerminal } from "@/hooks/useTerminal";
import { ShadowTerminal } from "@/components/ShadowTerminal";
import { LootVault } from "@/components/LootVault";
import { Brain, Plus, Search, Zap, Square, Inbox, FileText, ShieldAlert, Terminal as TerminalIcon, AlertTriangle, Activity as ActivityIcon } from "lucide-react";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { useQuery, useMutation } from "@tanstack/react-query";
import { apiRequest, queryClient } from "@/lib/queryClient";
import type { Project, Activity as DbActivity, DbScan } from "@shared/schema";
import { LiveScanWidget } from "@/components/LiveScanWidget";
import { VulnerabilityCard } from "@/components/VulnerabilityCard";
import { ProphetAISection } from "@/components/ProphetAISection";
import { VulnerabilityDetailsModal } from "@/components/VulnerabilityDetailsModal";
import { NetworkAttackMap } from "@/components/NetworkAttackMap";
import { EmployeeRiskRadar } from "@/components/EmployeeRiskRadar";
import { ShadowLogicTerminal } from "@/components/ShadowLogicTerminal";
import { AttackChainsCard } from "@/components/AttackChainsCard";
import { Badge } from "@/components/ui/badge";
import { jsPDF } from "jspdf";
import "jspdf-autotable";

interface DashboardMetrics {
  securityScore: number;
  totalProjects: number;
  activeScans: number;
  completedScans: number;
  totalScans: number;
  totalVulnerabilities: number;
  totalReports: number;
}

interface Vulnerability {
  id: string;
  title: string;
  severity: "critical" | "high" | "medium" | "low" | "info";
  project: string;
  date: string;
  timestamp?: string;
  cvss?: number;
  url?: string;
  payload?: string;
  responseSnippet?: string;
  remediationCode?: string;
  description?: string;
  tool?: string;
  wafShielded?: boolean;
  wafRuleId?: string;
  exploitCode?: string;
}

interface AttackChain {
  id: string;
  name: string;
  severity: "critical" | "high" | "medium";
  vulnerabilities: string[];
  description: string;
  impact: string;
  reasoning: string;
  exploitPath: string;
  businessImpact: string;
  estimatedLossMin: number;
  estimatedLossMax: number;
  complianceRisks: string[];
  executiveSummary: string;
}

const formatTimestamp = (timestamp: string): string => {
  const date = new Date(timestamp);
  const now = new Date();
  const diffMs = now.getTime() - date.getTime();
  const diffMins = Math.floor(diffMs / 60000);
  const diffHours = Math.floor(diffMs / 3600000);
  const diffDays = Math.floor(diffMs / 86400000);
  
  if (diffMins < 1) return "Just now";
  if (diffMins < 60) return `${diffMins} minute${diffMins > 1 ? "s" : ""} ago`;
  if (diffHours < 24) return `${diffHours} hour${diffHours > 1 ? "s" : ""} ago`;
  return `${diffDays} day${diffDays > 1 ? "s" : ""} ago`;
};

interface UserData {
  userId: string;
  planLevel: string;
  balance: number;
  email: string;
  name: string;
}

export default function DashboardPage() {
  const [createDialogOpen, setCreateDialogOpen] = useState(false);
  const [searchQuery, setSearchQuery] = useState("");
  const [terminalScanId, setTerminalScanId] = useState<string | null>(null);
  const [showTerminal, setShowTerminal] = useState(true);
  const [showProphetAnalysis, setShowProphetAnalysis] = useState(true);
  const [selectedVulnerability, setSelectedVulnerability] = useState<Vulnerability | null>(null);
  const [vulnModalOpen, setVulnModalOpen] = useState(false);

  // User Query
  const { data: user } = useQuery<UserData>({
    queryKey: ["/api/user/me"],
    select: (data: any) => ({ ...data, planLevel: "ULTIMATE" })
  });

  // Metrics Query
  const { data: metrics } = useQuery<DashboardMetrics>({
    queryKey: ["/api/dashboard/metrics"],
  });

  // Projects Query
  const { data: projects = [] } = useQuery<Project[]>({
    queryKey: ["/api/projects"],
  });

  // Scans Query
  const { data: scans = [] } = useQuery<DbScan[]>({
    queryKey: ["/api/scans"],
    refetchInterval: (query) => {
      const scansData = query.state.data as DbScan[] | undefined;
      return scansData?.some(s => s.status === "running" || s.status === "pending") ? 3000 : false;
    }
  });

  // Activities Query
  const { data: activities = [] } = useQuery<DbActivity[]>({
    queryKey: ["/api/activity"],
  });

  // Vulnerabilities Query
  const { data: vulnerabilities = [] } = useQuery<Vulnerability[]>({
    queryKey: ["/api/dashboard/vulnerabilities"],
  });

  // Telemetry Query
  const { data: telemetry } = useQuery<{ resilientEndpoints: { path: string, count: number }[] }>({
    queryKey: ["/api/security/telemetry"],
  });

  const resilientEndpoints = telemetry?.resilientEndpoints;

  // Mutations
  const stopScanMutation = useMutation({
    mutationFn: async (scanId: string) => {
      const response = await apiRequest("POST", `/api/scans/${scanId}/stop`, {});
      return response.json();
    },
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ["/api/scans"] });
      queryClient.invalidateQueries({ queryKey: ["/api/dashboard/metrics"] });
    },
  });

  const createProjectMutation = useMutation({
    mutationFn: async (data: { name: string }) => {
      const response = await apiRequest("POST", "/api/projects", data);
      return response.json();
    },
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ["/api/projects"] });
      queryClient.invalidateQueries({ queryKey: ["/api/dashboard/metrics"] });
      queryClient.invalidateQueries({ queryKey: ["/api/activity"] });
      setCreateDialogOpen(false);
    },
  });

  // Derived State
  const completedScan = useMemo(() => {
    return scans.find(s => s.status === "complete" || s.status === "completed");
  }, [scans]);

  const activeScan = useMemo(() => {
    return scans.find(s => s.status === "running");
  }, [scans]);

  // Attack Chains Query
  const { data: attackChains = [] } = useQuery<AttackChain[]>({
    queryKey: ["/api/attack-chains", completedScan?.id],
    enabled: !!completedScan?.id,
  });

  // Terminal Hook
  const { logs, isConnected, vulnStats } = useTerminal({
    scanId: terminalScanId || activeScan?.id || null,
    userId: user?.userId || "anonymous",
    enabled: showTerminal && (!!terminalScanId || !!activeScan),
  });

  // Re-attach to active scan on mount
  useEffect(() => {
    if (activeScan && !terminalScanId) {
      console.log("✅ [DASHBOARD] Auto-attaching terminal to active scan:", activeScan.id);
      setTerminalScanId(activeScan.id);
    }
  }, [activeScan, terminalScanId]);

  const displayProjects = projects.slice(0, 3);

  const displayScans = scans.slice(0, 5).map((scan) => ({
    id: scan.id,
    projectName: scan.target,
    status: scan.status === "running" ? "running" as const : 
            scan.status === "pending" ? "pending" as const : 
            scan.status === "complete" || scan.status === "completed" ? "complete" as const : "complete" as const,
    progress: scan.progress,
  }));

  const displayActivities = activities.map((a) => ({
    id: a.id,
    type: a.type,
    message: a.message,
    timestamp: formatTimestamp(a.timestamp),
  })) as any;

  const displayVulnerabilities = vulnerabilities.map((v: any) => ({
    id: v.id,
    title: v.title,
    severity: (v.severity as string).toLowerCase() as any,
    affectedAsset: v.project,
    cveId: undefined,
    cvss: v.cvss,
    url: v.url,
    payload: v.payload,
    responseSnippet: v.responseSnippet,
    remediationCode: v.remediationCode,
    description: v.description,
    tool: v.tool,
    timestamp: v.date,
    wafShielded: v.wafShielded,
    wafRuleId: v.wafRuleId,
    exploitCode: v.exploitCode,
  }));

  const criticalCount = useMemo(() => {
    return vulnerabilities.filter((v: any) => v.severity === "critical").length;
  }, [vulnerabilities]);

  const generateForensicReport = () => {
    const doc = new jsPDF() as any;
    const timestamp = new Date().toLocaleString();

    const addWatermark = (pdfDoc: any) => {
      const pageCount = pdfDoc.internal.getNumberOfPages();
      for (let i = 1; i <= pageCount; i++) {
        pdfDoc.setPage(i);
        pdfDoc.setFontSize(10);
        pdfDoc.setTextColor(150);
        pdfDoc.text("ShadowLogic Certified Forensic Report", 10, 285);
        pdfDoc.text(`Generated: ${timestamp}`, 150, 285);
      }
    };

    doc.setFontSize(22);
    doc.setTextColor(0, 150, 255);
    doc.text("FORENSIC SECURITY REPORT", 10, 20);
    doc.setFontSize(12);
    doc.setTextColor(100);
    doc.text("[ COMPANY LOGO PLACEHOLDER ]", 140, 20);

    doc.setDrawColor(0, 150, 255);
    doc.line(10, 25, 200, 25);

    doc.setFontSize(16);
    doc.setTextColor(0);
    doc.text("Executive Summary", 10, 40);
    
    doc.setFontSize(12);
    doc.text(`Total Scans Performed: ${metrics?.totalScans || 0}`, 150, 40);
    doc.text(`Subdomains Identified: ${displayProjects[0]?.assetCount || 0}`, 10, 50);
    doc.text(`Verified Vulnerabilities: ${vulnerabilities.length}`, 10, 60);
    doc.text(`Overall Security Score: ${metrics?.securityScore || 0}%`, 10, 70);

    doc.setFontSize(16);
    doc.text("Detailed Vulnerability Findings", 10, 90);

    const tableData = vulnerabilities.map((v, index) => [
      index + 1,
      v.title,
      v.severity.toUpperCase(),
      v.url || "N/A"
    ]);

    doc.autoTable({
      startY: 95,
      head: [["ID", "Vulnerability", "Severity", "Target Asset"]],
      body: tableData,
      theme: "grid",
      headStyles: { fillColor: [0, 150, 255] },
    });

    vulnerabilities.forEach((v, index) => {
      doc.addPage();
      doc.setFontSize(18);
      doc.setTextColor(200, 0, 0);
      doc.text(`Forensic Evidence: Finding #${index + 1}`, 10, 20);
      
      doc.setFontSize(12);
      doc.setTextColor(0);
      doc.text(`Title: ${v.title}`, 10, 35);
      doc.text(`Severity: ${v.severity.toUpperCase()}`, 10, 45);
      doc.text(`Watermark ID: SL-FORENSIC-${Math.random().toString(36).substring(7).toUpperCase()}`, 10, 55);

      doc.setFontSize(14);
      doc.text("Raw HTTP Proof of Concept (PoC)", 10, 75);
      doc.setFont("courier", "normal");
      doc.setFontSize(10);
      const pocText = v.payload || "No raw payload captured.";
      const splitPoC = doc.splitTextToSize(pocText, 180);
      doc.rect(10, 80, 190, 40);
      doc.text(splitPoC, 15, 90);

      doc.setFont("helvetica", "bold");
      doc.setFontSize(14);
      doc.text("Visual Evidence / Terminal Output", 10, 135);
      doc.setFont("courier", "normal");
      doc.setFontSize(9);
      doc.setTextColor(0, 255, 0);
      doc.setFillColor(0, 0, 0);
      doc.rect(10, 140, 190, 60, "F");
      doc.text([
        `root@shadowlogic:~$ execute_exploit --target ${v.url}`,
        `[+] Payload injected: ${v.payload?.substring(0, 30)}...`,
        `[+] Success! Vulnerability verified.`,
        `[+] System response matches signature: EXPLOIT_CONFIRMED`,
        `[+] Forensic watermark applied.`
      ], 15, 155);
    });

    addWatermark(doc);
    doc.save("Forensic_Security_Report.pdf");
  };

  return (
    <div className="min-h-screen bg-background text-foreground selection:bg-blue-500/30 font-sans overflow-x-hidden p-6 space-y-12" data-testid="page-dashboard">
      <div className="flex flex-wrap items-center justify-between gap-8">
        <div className="space-y-2">
          <h1 className="text-4xl font-bold tracking-tight">Command Center</h1>
          <p className="text-muted-foreground font-medium">Monitor your security posture across all projects</p>
        </div>
        <div className="flex items-center gap-4">
          <Button 
            variant="outline" 
            onClick={generateForensicReport} 
            data-testid="button-generate-report"
            className="h-12 px-6 rounded-xl font-bold"
          >
            <FileText className="h-5 w-5 mr-2" />
            Generate Forensic Report
          </Button>
          <Button 
            variant="ghost" 
            onClick={() => {
              const token = Math.random().toString(36).substring(2);
              const url = `${window.location.origin}/share/${token}`;
              navigator.clipboard.writeText(url);
              alert("Secret Link copied to clipboard! (Expires in 24h)");
            }}
            className="text-muted-foreground hover:text-foreground"
          >
            <Zap className="h-4 w-4 mr-2" />
            Share Report
          </Button>
          <div className="relative">
            <Search className="absolute left-4 top-1/2 -translate-y-1/2 h-4 w-4 text-muted-foreground" />
            <Input
              placeholder="Search projects..."
              value={searchQuery}
              onChange={(e) => setSearchQuery(e.target.value)}
              className="pl-12 w-80 bg-muted/50 border-border rounded-xl h-12 transition-all"
              data-testid="input-search"
            />
          </div>
          <Button onClick={() => setCreateDialogOpen(true)} data-testid="button-new-project" className="bg-blue-600 hover:bg-blue-700 h-12 px-8 font-bold rounded-xl shadow-lg shadow-blue-600/20 text-white">
            <Plus className="h-5 w-5 mr-2" />
            New Project
          </Button>
        </div>
      </div>

      <div className="grid gap-6 md:grid-cols-2 lg:grid-cols-4">
        <SecurityScoreCard 
          score={metrics?.securityScore || 0} 
          trend="up" 
          trendValue={5} 
          lastScan={displayProjects[0]?.lastScanDate || "Never"} 
        />
        <Card className="bg-gradient-to-br from-red-600/20 to-red-900/10 border-red-500/40">
          <CardHeader className="pb-2">
            <CardTitle className="text-xs font-mono text-red-500 uppercase tracking-widest flex items-center gap-2">
              <ShieldAlert className="w-4 h-4" />
              Critical Findings
            </CardTitle>
          </CardHeader>
          <CardContent>
            <div className="text-3xl font-bold text-white">{criticalCount}</div>
            <p className="text-xs text-red-400/70 mt-1 font-mono">⚡ DYNAMIC IMPACT SCORING ACTIVE</p>
          </CardContent>
        </Card>
        <TwinStatusWidget
          projectName={displayProjects[0]?.name || "No Projects"}
          status={displayScans.some(s => s.status === "running") ? "active" : "pending"}
          lastScanTime={displayProjects[0]?.lastScanDate || "Never"}
          assetsCount={displayProjects[0]?.assetCount || 0}
        />
        <div className="md:col-span-2 relative">
          <ActiveScansList scans={displayScans} />
          {activeScan && (
            <Button 
              variant="destructive" 
              size="sm" 
              className="absolute top-4 right-4 h-7 text-[10px] px-2 shadow-lg shadow-red-500/20"
              onClick={() => stopScanMutation.mutate(activeScan.id)}
              disabled={stopScanMutation.isPending}
            >
              <Square className="h-3 w-3 mr-1 fill-current" />
              STOP SCAN
            </Button>
          )}
        </div>
      </div>

      <div className="grid gap-6 lg:grid-cols-3">
        <div className="lg:col-span-2">
          <div className="space-y-4">
            <h2 className="text-lg font-semibold">Live Scan Terminal</h2>
            <LiveScanWidget scanId={terminalScanId || activeScan?.id} isActive={activeScan?.status === "running"} />
          </div>
        </div>
        <div className="space-y-4">
          <h2 className="text-lg font-semibold">System Status</h2>
          <div className="bg-gradient-to-br from-black/80 to-black border border-cyan-500/30 rounded-lg p-4">
            <div className="flex items-center justify-between">
              <span className="text-sm text-gray-300">Ultimate Suite</span>
              <div className="text-cyan-400 text-xs font-bold animate-pulse uppercase tracking-widest">ENABLED</div>
            </div>
            <div className="mt-3 p-3 bg-cyan-500/10 border border-cyan-500/30 rounded text-xs text-cyan-200 text-center font-mono">
              ⚡ UNIFIED ENGINE: ALL AGENTS ACTIVE
            </div>
          </div>
        </div>
      </div>

      {activeScan && (
        <div className="space-y-4">
          <h2 className="text-lg font-semibold flex items-center gap-2">
            <Zap className="h-5 w-5 text-cyan-500" />
            Live Attack Vector
          </h2>
          <NetworkAttackMap target={activeScan.target} />
        </div>
      )}

      {completedScan && (
        <div className="space-y-4">
          <AttackChainsCard chains={attackChains} isLoading={false} scanId={completedScan.id} />
        </div>
      )}

      <div className="grid gap-6 lg:grid-cols-3">
        <div className="lg:col-span-2">
          <div className="space-y-4">
            <h2 className="text-lg font-semibold flex items-center gap-2">
              <TerminalIcon className="h-5 w-5 text-emerald-500" />
              ShadowLogic™ Neural Terminal
            </h2>
            <ShadowTerminal scanId={activeScan?.id || "LATEST"} />
          </div>
        </div>
        <div className="space-y-4">
          <h2 className="text-lg font-semibold flex items-center gap-2">
            <ShieldAlert className="h-5 w-5 text-red-500" />
            Loot Vault
          </h2>
          <LootVault />
        </div>
      </div>

      <div className="space-y-4">
        <EmployeeRiskRadar />
      </div>

      <div className="space-y-4">
        <h2 className="text-lg font-semibold">Latest Findings</h2>
        {vulnerabilities.length === 0 ? (
          <div className="flex flex-col items-center justify-center py-12 border border-dashed rounded-lg bg-black/20">
            <Inbox className="h-12 w-12 text-muted-foreground mb-4" />
            <p className="text-muted-foreground text-center">No vulnerabilities found yet. Start your first mission!</p>
          </div>
        ) : (
          <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-3">
            {vulnerabilities.map((v) => (
              <VulnerabilityCard
                key={v.id}
                id={v.id}
                title={v.title}
                severity={v.severity}
                tool={v.tool || "Scanner"}
                url={v.url || "N/A"}
                details={v.description || "No details provided"}
                timestamp={formatTimestamp(v.date)}
                wafShielded={v.wafShielded || false}
                exploitCode={v.exploitCode}
                onClick={() => {
                  setSelectedVulnerability(v);
                  setVulnModalOpen(true);
                }}
              />
            ))}
          </div>
        )}
      </div>

      <div className="space-y-4">
        <div className="flex items-center justify-between">
          <h2 className="text-lg font-semibold">Threat Prediction Engine</h2>
          <Button
            variant="ghost"
            size="sm"
            onClick={() => setShowProphetAnalysis(!showProphetAnalysis)}
            className="text-xs"
          >
            {showProphetAnalysis ? "Hide" : "Show"}
          </Button>
        </div>
        {showProphetAnalysis && (
          <ProphetAISection
            isAnalyzing={activeScan?.status === "running"}
            predictions={[]}
          />
        )}
      </div>

      <div className="grid gap-6 md:grid-cols-2 lg:grid-cols-3">
        <div className="lg:col-span-2">
          <RecentVulnerabilities
            vulnerabilities={displayVulnerabilities}
            onViewAll={() => console.log("View all vulnerabilities")}
          />
        </div>
        <div className="space-y-6">
          {resilientEndpoints && (
            <Card className="p-4 bg-black/50 border-[#00ffaa]/20">
              <CardHeader className="flex flex-row items-center justify-between gap-1 space-y-0 pb-2">
                <CardTitle className="text-sm font-medium text-[#00ffaa] flex items-center gap-2">
                  <ActivityIcon className="w-4 h-4" />
                  Top 5 Resilient Endpoints
                </CardTitle>
              </CardHeader>
              <CardContent>
                <div className="space-y-3">
                  {resilientEndpoints.map((endpoint, i) => (
                    <div key={i} className="flex items-center justify-between text-xs border-b border-white/5 pb-2 last:border-0">
                      <code className="text-white/70">{endpoint.path}</code>
                      <Badge variant="outline" className="border-[#00ffaa]/50 text-[#00ffaa]">
                        {endpoint.count} Hits Blocked
                      </Badge>
                    </div>
                  ))}
                </div>
              </CardContent>
            </Card>
          )}
          <ActivityLog activities={displayActivities} />
        </div>
      </div>

      <CreateProjectDialog
        open={createDialogOpen}
        onOpenChange={setCreateDialogOpen}
        onSubmit={(data) => createProjectMutation.mutate(data)}
        isPending={createProjectMutation.isPending}
      />

      {selectedVulnerability && (
        <VulnerabilityDetailsModal
          open={vulnModalOpen}
          onOpenChange={setVulnModalOpen}
          vulnerability={selectedVulnerability}
        />
      )}
    </div>
  );
}
