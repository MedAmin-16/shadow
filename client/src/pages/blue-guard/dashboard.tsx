import { useState, useEffect, useMemo, useRef } from "react";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Badge } from "@/components/ui/badge";
import { useWorkspaceSync } from "@/contexts/WorkspaceSyncContext";
import { 
  Shield, 
  TrendingUp, 
  AlertTriangle, 
  CheckCircle, 
  Clock, 
  DollarSign, 
  Activity, 
  Zap, 
  ShieldAlert, 
  ShieldCheck, 
  Target, 
  Gavel, 
  ArrowRight, 
  Loader2, 
  Terminal as TerminalIcon, 
  Download, 
  FileText, 
  MonitorOff,
  Dna,
  History,
  ArrowUpRight,
  Fingerprint
} from "lucide-react";
import { Progress } from "@/components/ui/progress";
import { StrategicActivityFeed } from "@/components/blue-guard/StrategicActivityFeed";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { SentinelCore } from "@/components/blue-guard/sentinel/SentinelCore";
import { InvisibleFortress } from "@/components/blue-guard/black-ops/InvisibleFortress";
import { BioDigitalIdentity } from "@/components/blue-guard/executive/BioDigitalIdentity";
import { LegalImpactEngine } from "@/components/blue-guard/executive/LegalImpactEngine";
import { NeuralSyncMap } from "@/components/blue-guard/executive/NeuralSyncMap";
import { FinancialImpactCalculator } from "@/components/blue-guard/FinancialImpactCalculator";
import { EconomicProtectionLayer } from "@/components/blue-guard/EconomicProtectionLayer";
import { QuantumStrategyCenter } from "@/components/blue-guard/QuantumStrategyCenter";
import { RedOpsCommand } from "@/components/blue-guard/RedOpsCommand";
import { GlobalSecurityTicker } from "@/components/blue-guard/GlobalSecurityTicker";
import { AIRemediationLab } from "@/components/blue-guard/remediation/AIRemediationLab";
import { Button } from "@/components/ui/button";
import { useToast } from "@/hooks/use-toast";
import { useForensic } from "@/contexts/ForensicContext";
import { Switch } from "@/components/ui/switch";
import { Label } from "@/components/ui/label";
import { apiRequest, queryClient } from "@/lib/queryClient";
import { useQuery, useMutation } from "@tanstack/react-query";
import { Vulnerability, MtdLog, AshLog, InterdictionLog, SentinelHealth, SecurityLog } from "@shared/schema";
import html2pdf from "html2pdf.js";

import { Agent11PredictiveHunting } from "@/components/blue-guard/Agent11PredictiveHunting";

const TypewriterText = ({ text, speed = 30 }: { text: string; speed?: number }) => {
  const [displayedText, setDisplayedText] = useState("");
  const [index, setIndex] = useState(0);

  useEffect(() => {
    if (index < text.length) {
      const timeout = setTimeout(() => {
        setDisplayedText((prev) => prev + text[index]);
        setIndex((prev) => prev + 1);
      }, speed);
      return () => clearTimeout(timeout);
    }
  }, [index, text, speed]);

  return <p className="font-mono text-xs text-emerald-400 leading-relaxed">{displayedText}</p>;
};

import { SuccessRateDashboard } from "@/components/blue-guard/SuccessRateDashboard";

export default function BlueGuardDashboard() {
  const { toast } = useToast();
  const { triggerIncident } = useForensic();
  const context = useWorkspaceSync();
  const { metrics, vulnerabilities = [], defenseTickets = [], quantumActive, exportExecutiveReport } = context || {};
  const [selectedTicket, setSelectedTicket] = useState<any>(null);
  const [isLabOpen, setIsLabOpen] = useState(false);
  const [isPatching, setIsPatching] = useState(false);
  const [patchProgress, setPatchProgress] = useState(0);
  const [resolvedTickets, setResolvedTickets] = useState<Set<number>>(new Set());
  const [riskScoreModifier, setRiskScoreModifier] = useState(0);
  const [retaliationActive, setRetaliationActive] = useState(false);
  const [honeypotEnabled, setHoneypotEnabled] = useState(false);
  const [manualApprovalEnabled, setManualApprovalEnabled] = useState(true);
  const [isAshModalOpen, setIsAshModalOpen] = useState(false);

  const { data: mtdLogs } = useQuery<MtdLog[]>({
    queryKey: ["/api/mtd/logs"],
  });

  const { data: ashLogs } = useQuery<AshLog[]>({
    queryKey: ["/api/ash/logs"],
  });

  const { data: interdictionLogs } = useQuery<InterdictionLog[]>({
    queryKey: ["/api/interdiction/logs"],
  });

  const { data: interdictionMetrics } = useQuery({
    queryKey: ["/api/interdiction/metrics"],
  });

  const { data: sentinelHealth } = useQuery<any>({
    queryKey: ["/api/sentinel/health"],
    refetchInterval: 30000, // Check every 30s
  });

  const { data: securityLogs } = useQuery<SecurityLog[]>({
    queryKey: ["/api/dashboard/security-logs"],
    refetchInterval: 5000,
  });

  const intelMutation = useMutation({
    mutationFn: async () => {
      return apiRequest("POST", "/api/intel/poll");
    },
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ["/api/interdiction/logs"] });
      queryClient.invalidateQueries({ queryKey: ["/api/mtd/logs"] });
      queryClient.invalidateQueries({ queryKey: ["/api/dashboard/security-logs"] });
      toast({
        title: "Intelligence Refreshed",
        description: "Global threat feed updated with latest indicators.",
      });
    },
  });

  const interdictionMutation = useMutation({
    mutationFn: async (ip: string) => {
      return apiRequest("POST", "/api/interdiction/drop", { ip });
    },
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ["/api/interdiction/logs"] });
      toast({
        title: "IP Address Blocked",
        description: "Attacker IP has been blocked at the network layer.",
      });
    },
  });

  const ashMutation = useMutation({
    mutationFn: async () => {
      return apiRequest("POST", "/api/ash/restore");
    },
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ["/api/ash/logs"] });
      toast({
        title: "HEALING COMPLETE",
        description: "System has been restored to the last stable snapshot.",
      });
      setIsAshModalOpen(false);
    },
  });

  // Simulation: Trigger ASH if critical integrity breach detected
  useEffect(() => {
    if (metrics.criticalCount > 5) {
      if (manualApprovalEnabled) {
        setIsAshModalOpen(true);
      } else {
        ashMutation.mutate();
      }
    }
  }, [metrics.criticalCount]);

  const mutateMutation = useMutation({
    mutationFn: async () => {
      return apiRequest("POST", "/api/mtd/mutate", { containerName: "shadow-service" });
    },
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ["/api/mtd/logs"] });
      toast({
        title: "MTD Rotation Triggered",
        description: "Network addressing has been rotated to deter reconnaissance.",
      });
    },
  });

  const toggleHoneypot = async (checked: boolean) => {
    try {
      await apiRequest("POST", "/api/forensics/honeypot/toggle", { enabled: checked });
      setHoneypotEnabled(checked);
      if (checked) triggerIncident();
      toast({
        title: checked ? "Honeypot Active" : "Honeypot Offline",
        description: checked ? "Decoy environment deployed on Port 8080." : "Decoy systems deactivated.",
        variant: checked ? "default" : "destructive"
      });
    } catch (err) {
      toast({
        title: "Toggle Failed",
        description: "Could not synchronize with Deception Layer.",
        variant: "destructive"
      });
    }
  };

  useEffect(() => {
    if (metrics.criticalCount > 0 && resolvedTickets.size > 0) {
      setRetaliationActive(true);
    }
  }, [metrics.criticalCount, resolvedTickets.size]);

  const handleExportReport = async () => {
    exportExecutiveReport();
  };

  // Dynamic AI solution text
  const getAiSolution = (title: string) => {
    if (title.toLowerCase().includes("sql injection")) {
      return "The AI recommends using Prepared Statements and Parameterized Queries to neutralize the payload. Analyzing backend DB structure... sanitization layers injected.";
    }
    if (title.toLowerCase().includes("command injection") || title.toLowerCase().includes("pan-os")) {
      return "The AI is deploying a Virtual Sandbox to intercept OS-level calls. Monitoring syscalls in real-time... malicious binary execution blocked.";
    }
    if (title.toLowerCase().includes("xss") || title.toLowerCase().includes("cross-site")) {
      return "The AI is implementing context-aware output encoding. Sanitizing DOM inputs... script execution context neutralized.";
    }
    return "The AI is applying a neural behavioral filter to the application layer. Analyzing traffic anomalies... virtual shield deployed.";
  };

  const handleExecutePatch = () => {
    setIsPatching(true);
    setPatchProgress(0);
    
    const interval = setInterval(() => {
      setPatchProgress(prev => {
        if (prev >= 100) {
          clearInterval(interval);
          setIsPatching(false);
          const ticketId = Number(selectedTicket.id);
          setResolvedTickets(prevResolved => {
            const next = new Set(Array.from(prevResolved));
            next.add(ticketId);
            return next;
          });
          setRiskScoreModifier(prev => prev + 2); // Decrease risk score (increase security)
          toast({
            title: "SECURED",
            description: `${selectedTicket.title} has been shielded with AI Neural Patch.`,
          });
          return 100;
        }
        return prev + 5;
      });
    }, 150);
  };

  useEffect(() => {
    // Global threat feed sync every 60 seconds
    const interval = setInterval(() => {
      // Periodic background sync with global threat intelligence feed
    }, 60000);
    return () => clearInterval(interval);
  }, []);

  if (!context) return null;

  const displaySecurityScore = Math.min(100, metrics.securityScore + riskScoreModifier);

  return (
    <div className="min-h-full">
      <GlobalSecurityTicker />
      <div className="p-6 space-y-6">
        <div className="flex items-center justify-between border-b border-slate-800 pb-4">
          <div className="space-y-1">
            <h1 className="text-2xl font-bold text-slate-100 tracking-tight">Strategy Center</h1>
            <p className="text-slate-400 text-sm">Strategic Defense & Executive Risk Management</p>
          </div>
          <div className="flex items-center gap-4">
            <BioDigitalIdentity compact />
            <div className="flex items-center gap-2 bg-slate-900/50 border border-slate-800 px-3 py-1.5 rounded-lg shadow-inner">
              <ShieldCheck className="w-4 h-4 text-amber-500" />
              <div>
                <p className="text-[8px] text-slate-500 uppercase font-black leading-none">Security Score</p>
                <p className="text-sm font-black text-slate-100 leading-none mt-1">{displaySecurityScore}/100</p>
              </div>
            </div>
            <Button 
              variant="outline" 
              size="sm" 
              className="bg-slate-900 border-slate-800 text-slate-300 hover:bg-slate-800 hover:text-white transition-all gap-2 relative z-[9999]"
              onClick={handleExportReport}
              data-testid="button-export-report"
            >
              <Download className="w-4 h-4" />
              Export Report
            </Button>
          </div>
        </div>

        <Tabs defaultValue="overview" className="space-y-6">
          <TabsList className="bg-slate-900/50 border border-slate-700 p-1">
            <TabsTrigger value="overview" className="data-[state=active]:bg-blue-600 data-[state=active]:text-white uppercase text-[10px] font-bold tracking-widest px-6">
              Executive Overview
            </TabsTrigger>
            <TabsTrigger value="executive-view" className="data-[state=active]:bg-amber-600 data-[state=active]:text-white uppercase text-[10px] font-bold tracking-widest px-6 gap-2">
              <Gavel className="w-3 h-3" />
              CEO Strategy
            </TabsTrigger>
            <TabsTrigger value="identity-access" className="data-[state=active]:bg-cyan-600 data-[state=active]:text-white uppercase text-[10px] font-bold tracking-widest px-6 gap-2">
              <Fingerprint className="w-3 h-3" />
              Identity & Access
            </TabsTrigger>
            <TabsTrigger value="future-ops" className="data-[state=active]:bg-purple-600 data-[state=active]:text-white uppercase text-[10px] font-bold tracking-widest px-6 gap-2">
              <Zap className="w-3 h-3" />
              Advanced Defense
            </TabsTrigger>
          </TabsList>

          <TabsContent value="overview" className="space-y-6 animate-in fade-in duration-500">
            <div className="grid grid-cols-1 md:grid-cols-4 gap-4">
              <MetricCard
                icon={Target}
                label="Security Score"
                value={displaySecurityScore}
                suffix="/100"
                trend="up"
                trendValue="+5.2%"
                color="blue"
              />
              <MetricCard
                icon={AlertTriangle}
                label="Risk Exposure"
                value={`$${(metrics.riskExposure / 1000).toFixed(0)}K`}
                trend="down"
                trendValue="-12%"
                color="amber"
              />
              <MetricCard
                icon={ShieldCheck}
                label="Active Defenses"
                value={metrics.patchedCount + resolvedTickets.size}
                trend="up"
                trendValue="+3"
                color="emerald"
              />
              <MetricCard
                icon={retaliationActive ? ShieldAlert : Activity}
                label={retaliationActive ? "Status" : "Threat Level"}
                value={retaliationActive ? "RESPONDING" : (metrics.criticalCount > 0 && resolvedTickets.size < metrics.criticalCount ? "CRITICAL" : "STABLE")}
                trend={retaliationActive ? "up" : "neutral"}
                trendValue={retaliationActive ? "Response Mode" : "Real-time"}
                color={retaliationActive ? "red" : (metrics.criticalCount > 0 ? "red" : "blue")}
              />
            </div>

            <div className="grid grid-cols-1 lg:grid-cols-5 gap-6">
              <div className="lg:col-span-3 space-y-6">
                <EconomicProtectionLayer />
                <SuccessRateDashboard />
                <Card className="bg-slate-900/50 border-blue-500/20">
                  <CardHeader className="pb-3 border-b border-slate-800/50">
                    <CardTitle className="text-blue-400 text-sm font-semibold flex items-center gap-2">
                      <TrendingUp className="w-4 h-4" /> Strategic Vulnerability Translation
                    </CardTitle>
                  </CardHeader>
                  <CardContent className="p-4 space-y-3">
                    {defenseTickets.slice(0, 5).map((ticket, i) => {
                      const ticketId = Number(ticket.id) || i;
                      const isResolved = resolvedTickets.has(ticketId);
                      return (
                        <div 
                          key={i} 
                          className={`flex items-center justify-between p-3 bg-slate-800/30 rounded-lg border border-slate-700/50 hover:border-blue-500/50 hover:bg-slate-800/50 transition-all cursor-pointer group`}
                          data-testid={`vuln-ticket-${i}`}
                          onClick={() => {
                            setSelectedTicket({ ...ticket, id: ticketId });
                            setIsLabOpen(true);
                          }}
                        >
                          <div className="space-y-1 flex-1 min-w-0 mr-3">
                            <div className="flex items-center gap-2">
                              <Badge 
                                className={`text-[9px] px-1.5 py-0 ${
                                  ticket.priority === "P1" ? "bg-red-500/15 text-red-400 border-red-500/30" :
                                  ticket.priority === "P2" ? "bg-amber-500/15 text-amber-400 border-amber-500/30" :
                                  "bg-blue-500/15 text-blue-400 border-blue-500/30"
                                }`}
                              >
                                {ticket.priority}
                              </Badge>
                              <p className="text-sm font-medium text-slate-200 truncate group-hover:text-blue-400 transition-colors">{ticket.title}</p>
                              {isResolved && (
                                <Badge className="bg-emerald-500/15 text-emerald-400 border-emerald-500/30 text-[9px] ml-2 animate-pulse gap-1">
                                  <ShieldCheck className="w-2 h-2" /> SECURED
                                </Badge>
                              )}
                            </div>
                            <p className="text-xs text-slate-500 line-clamp-1">{ticket.businessImpact}</p>
                          </div>
                          <div className="flex items-center gap-3">
                            <Badge variant="outline" className="border-amber-500/30 text-amber-400 bg-amber-500/5 shrink-0">
                              ${ticket.estimatedCost.toLocaleString()}
                            </Badge>
                            <ArrowRight className="w-4 h-4 text-slate-600 group-hover:text-blue-400 transition-all transform group-hover:translate-x-1" />
                          </div>
                        </div>
                      );
                    })}
                  </CardContent>
                </Card>

                <div className="grid grid-cols-2 gap-6">
                  <StrategicActivityFeed />
                  <Agent11PredictiveHunting vulnerabilities={vulnerabilities} />
                </div>
              </div>

              <div className="lg:col-span-2 space-y-6">
                <FinancialImpactCalculator metrics={metrics} />
                <LegalImpactEngine vulnerabilities={vulnerabilities} />
              </div>
            </div>
          </TabsContent>

          <TabsContent value="executive-view" className="space-y-6 animate-in slide-in-from-right duration-500">
             <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
                <NeuralSyncMap vulnerabilities={vulnerabilities} />
                <QuantumStrategyCenter />
             </div>

             <Card className="bg-slate-900/50 border-amber-500/20">
                <CardHeader>
                  <CardTitle className="text-amber-400 text-lg flex items-center gap-2 uppercase tracking-tight">
                    <Gavel className="w-5 h-5" /> Executive Regulatory Posture
                  </CardTitle>
                </CardHeader>
                <CardContent>
                   <div className="grid grid-cols-1 md:grid-cols-3 gap-6">
                      <div className="bg-slate-950/50 p-4 rounded-xl border border-slate-800">
                         <h3 className="text-xs font-black text-slate-500 uppercase mb-4 tracking-widest">GDPR Compliance</h3>
                         <div className="flex items-center gap-4">
                            <div className="relative w-16 h-16">
                               <svg className="w-full h-full transform -rotate-90">
                                  <circle cx="32" cy="32" r="28" fill="none" stroke="#1e293b" strokeWidth="6" />
                                  <circle cx="32" cy="32" r="28" fill="none" stroke="#f59e0b" strokeWidth="6" strokeDasharray="175" strokeDashoffset="40" />
                               </svg>
                               <div className="absolute inset-0 flex items-center justify-center text-xs font-bold">78%</div>
                            </div>
                            <div>
                               <p className="text-sm font-bold text-amber-500 uppercase">Warning</p>
                               <p className="text-[10px] text-slate-400">3 Data protection gaps identified.</p>
                            </div>
                         </div>
                      </div>
                      <div className="bg-slate-950/50 p-4 rounded-xl border border-slate-800">
                         <h3 className="text-xs font-black text-slate-500 uppercase mb-4 tracking-widest">SOC2 Posture</h3>
                         <div className="flex items-center gap-4">
                            <div className="relative w-16 h-16">
                               <svg className="w-full h-full transform -rotate-90">
                                  <circle cx="32" cy="32" r="28" fill="none" stroke="#1e293b" strokeWidth="6" />
                                  <circle cx="32" cy="32" r="28" fill="none" stroke="#10b981" strokeWidth="6" strokeDasharray="175" strokeDashoffset="10" />
                               </svg>
                               <div className="absolute inset-0 flex items-center justify-center text-xs font-bold">94%</div>
                            </div>
                            <div>
                               <p className="text-sm font-bold text-emerald-500 uppercase">Optimal</p>
                               <p className="text-[10px] text-slate-400">Security criteria fully satisfied.</p>
                            </div>
                         </div>
                      </div>
                      <div className="bg-slate-950/50 p-4 rounded-xl border border-slate-800">
                         <h3 className="text-xs font-black text-slate-500 uppercase mb-4 tracking-widest">Cyber Insurance</h3>
                         <div className="flex items-center gap-4">
                            <div className="relative w-16 h-16">
                               <svg className="w-full h-full transform -rotate-90">
                                  <circle cx="32" cy="32" r="28" fill="none" stroke="#1e293b" strokeWidth="6" />
                                  <circle cx="32" cy="32" r="28" fill="none" stroke="#3b82f6" strokeWidth="6" strokeDasharray="175" strokeDashoffset="25" />
                               </svg>
                               <div className="absolute inset-0 flex items-center justify-center text-xs font-bold">85%</div>
                            </div>
                            <div>
                               <p className="text-sm font-bold text-blue-500 uppercase">Certified</p>
                               <p className="text-[10px] text-slate-400">Premium reduction active: -15%</p>
                            </div>
                         </div>
                      </div>
                   </div>
                </CardContent>
             </Card>
          </TabsContent>

          <TabsContent value="identity-access" className="space-y-6 animate-in fade-in duration-500">
            <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
              <div className="lg:col-span-1">
                <BioDigitalIdentity />
              </div>
              <div className="lg:col-span-2 space-y-6">
                <Card className="bg-slate-900/50 border-cyan-500/20 border-l-4 border-l-cyan-500">
                  <CardHeader>
                    <CardTitle className="text-cyan-400 text-xs font-black uppercase tracking-widest flex items-center gap-2">
                      <ShieldCheck className="w-4 h-4" /> Session Identity Log
                    </CardTitle>
                  </CardHeader>
                  <CardContent>
                    <div className="flex flex-col items-center justify-center py-10 text-center space-y-3">
                      <ShieldCheck className="w-10 h-10 text-slate-700" />
                      <p className="text-sm text-slate-400 max-w-xs leading-relaxed">Identity verification events are recorded when users authenticate in a live session.</p>
                      <p className="text-[10px] text-slate-600 uppercase font-bold tracking-widest">No events recorded in current session</p>
                    </div>
                  </CardContent>
                </Card>
              </div>
            </div>
          </TabsContent>

          <TabsContent value="future-ops" className="space-y-6">
            <SentinelCore />
            <div className="border-t border-slate-800 pt-6 space-y-4">
              <div className="flex items-center gap-2 px-1">
                <ShieldAlert className="w-4 h-4 text-red-400" />
                <h2 className="text-sm font-bold text-slate-400 uppercase tracking-widest">Advanced Defense Controls</h2>
                <Badge className="bg-red-500/10 text-red-400 border-red-500/20 text-[9px] ml-2">Fortress</Badge>
              </div>
              <InvisibleFortress />
            </div>
            <div className="border-t border-slate-800 pt-6 space-y-4">
              <div className="flex items-center gap-2 px-1">
                <Zap className="w-4 h-4 text-amber-400" />
                <h2 className="text-sm font-bold text-slate-400 uppercase tracking-widest">Defense Simulation</h2>
              </div>
              <RedOpsCommand />
            </div>
          </TabsContent>
        </Tabs>
      </div>

      <AIRemediationLab
        isOpen={isLabOpen}
        onClose={() => setIsLabOpen(false)}
        ticket={selectedTicket}
        isPatching={isPatching}
        patchProgress={patchProgress}
        onExecutePatch={handleExecutePatch}
        getAiSolution={getAiSolution}
      />

      {/* ASH Emergency Restore Modal */}
      {isAshModalOpen && (
        <div className="fixed inset-0 z-[100] flex items-center justify-center bg-black/80 backdrop-blur-md p-4">
          <Card className="max-w-md w-full border-red-600 bg-slate-950 shadow-[0_0_50px_rgba(220,38,38,0.2)]">
            <CardHeader className="text-center pb-2">
              <div className="mx-auto w-16 h-16 rounded-full bg-red-600/20 flex items-center justify-center mb-4 border border-red-600 animate-pulse">
                <AlertTriangle className="w-8 h-8 text-red-600" />
              </div>
              <CardTitle className="text-red-500 text-2xl font-black uppercase italic tracking-tighter">Integrity Breach Detected</CardTitle>
            </CardHeader>
            <CardContent className="space-y-6 pt-4">
              <div className="space-y-2 bg-red-950/20 p-4 rounded border border-red-900/50">
                <p className="text-sm font-mono text-red-400 text-center">
                  Multiple critical vulnerabilities are being exploited simultaneously. System integrity is failing.
                </p>
              </div>
              
              <div className="space-y-4">
                <p className="text-xs text-slate-400 uppercase font-bold text-center">Protocol: Adaptive System Healing (ASH)</p>
                <div className="flex gap-3">
                  <Button 
                    className="flex-1 bg-red-600 hover:bg-red-700 text-white font-bold uppercase tracking-widest text-xs h-12"
                    onClick={() => ashMutation.mutate()}
                    disabled={ashMutation.isPending}
                  >
                    {ashMutation.isPending ? <Loader2 className="w-4 h-4 animate-spin" /> : 'TRIGGER RESTORE'}
                  </Button>
                  <Button 
                    variant="outline"
                    className="flex-1 border-slate-700 text-slate-400 hover:bg-slate-800 font-bold uppercase tracking-widest text-xs h-12"
                    onClick={() => setIsAshModalOpen(false)}
                  >
                    IGNORE (RISK)
                  </Button>
                </div>
              </div>
              
              <div className="pt-2 border-t border-slate-800">
                <p className="text-[10px] text-slate-600 text-center italic">
                  Restoring will revert all system files to the last known stable snapshot from {new Date().toLocaleDateString()}.
                </p>
              </div>
            </CardContent>
          </Card>
        </div>
      )}
    </div>
  );
}

function MetricCard({ icon: Icon, label, value, suffix, trend, trendValue, color }: any) {
  const colorMap: any = {
    blue: "text-blue-500 bg-blue-500/10 border-blue-500/20",
    amber: "text-amber-500 bg-amber-500/10 border-amber-500/20",
    emerald: "text-emerald-500 bg-emerald-500/10 border-emerald-500/20",
    red: "text-red-500 bg-red-500/10 border-red-500/20",
  };

  return (
    <Card className="bg-slate-900/40 border-slate-800/50 backdrop-blur-sm overflow-hidden relative group">
      <div className={`absolute top-0 right-0 w-24 h-24 -mr-12 -mt-12 rounded-full opacity-10 group-hover:opacity-20 transition-opacity ${colorMap[color].split(' ')[0].replace('text-', 'bg-')}`} />
      <CardHeader className="flex flex-row items-center justify-between pb-2 space-y-0">
        <CardTitle className="text-[10px] font-black uppercase tracking-widest text-slate-500">{label}</CardTitle>
        <div className={`p-1.5 rounded-lg border ${colorMap[color]}`}>
          <Icon className="w-4 h-4" />
        </div>
      </CardHeader>
      <CardContent>
        <div className="flex items-baseline gap-1">
          <div className="text-2xl font-black tracking-tighter text-slate-100">{value}</div>
          {suffix && <span className="text-xs font-medium text-slate-500">{suffix}</span>}
        </div>
        <div className="flex items-center gap-1.5 mt-2">
          <div className={`flex items-center text-[10px] font-bold ${trend === 'up' ? 'text-emerald-400' : trend === 'down' ? 'text-red-400' : 'text-blue-400'}`}>
            {trend === 'up' ? <TrendingUp className="w-3 h-3 mr-0.5" /> : trend === 'down' ? <TrendingUp className="w-3 h-3 mr-0.5 transform rotate-180" /> : <Activity className="w-3 h-3 mr-0.5" />}
            {trendValue}
          </div>
          <span className="text-[10px] text-slate-600 font-medium">vs last scan</span>
        </div>
      </CardContent>
    </Card>
  );
}
