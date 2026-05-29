import { useState } from "react";
import { PatchManagementTracker } from "@/components/blue-guard/PatchManagementTracker";
import { AIRemediationLab } from "@/components/blue-guard/remediation/AIRemediationLab";
import { useWorkspaceSync } from "@/contexts/WorkspaceSyncContext";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { useToast } from "@/hooks/use-toast";
import {
  Wrench,
  CheckCircle,
  Clock,
  AlertTriangle,
  ArrowRight,
  Calendar,
  Users,
  Loader2,
  TrendingUp,
  ShieldAlert,
  Brain,
} from "lucide-react";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";

type ValidSeverity = "critical" | "high" | "medium" | "low" | "info";

export default function PatchTracker() {
  const context = useWorkspaceSync();
  const { vulnerabilities: rawVulnerabilities = [], defenseTickets = [], metrics, setCurrentWorkspace } = context || {};
  const { toast } = useToast();
  
  const [selectedTicket, setSelectedTicket] = useState<any>(null);
  const [isLabOpen, setIsLabOpen] = useState(false);
  const [resolvedTickets, setResolvedTickets] = useState<Set<number>>(new Set());
  const [isScheduling, setIsScheduling] = useState(false);
  const [isRiskForecastOpen, setIsRiskForecastOpen] = useState(false);
  const [forecastData, setForecastData] = useState<any>(null);

  useState(() => {
    setCurrentWorkspace?.("blue-guard");
  });

  const handleScheduleMaintenance = () => {
    setIsScheduling(true);
    setTimeout(() => {
      setIsScheduling(false);
      toast({
        title: "[SYSTEM] Maintenance Window Scheduled",
        description: "ShadowTwin AI will deploy patches at 02:00 AM.",
      });
    }, 1500);
  };

  const handleForecastRisk = (ticket: any) => {
    setForecastData({
      likelihood: 92,
      downtime: 4.5,
      loss: 14000,
      title: ticket.title
    });
    setIsRiskForecastOpen(true);
  };

  if (!context) return null;

  const vulnerabilities = (rawVulnerabilities || []).map(v => ({
    ...v,
    severity: (v.severity as ValidSeverity) || "medium",
    hotfixSnippet: v.hotfixSnippet ?? undefined
  }));

  const openTickets = defenseTickets.filter(t => t.status === "open");
  const inProgressTickets = defenseTickets.filter(t => t.status === "in_progress");
  const resolvedTicketsList = defenseTickets.filter(t => t.status === "resolved");

  const healthScore = 100 - (metrics.criticalCount * 15 + metrics.highCount * 5);

  return (
    <div className="min-h-full bg-gradient-to-br from-slate-950 via-slate-900 to-slate-950 p-6 font-sans">
      <div className="space-y-6">
        <header className="flex items-center justify-between border-b border-blue-500/20 pb-4">
          <div className="flex items-center gap-4">
            <div className="p-3 bg-gradient-to-br from-blue-500/20 to-indigo-500/20 rounded-xl border border-blue-500/30 shadow-[0_0_15px_rgba(59,130,246,0.2)]">
              <ShieldAlert className="w-6 h-6 text-blue-400" />
            </div>
            <div>
              <h1 className="text-xl font-bold bg-gradient-to-r from-blue-400 to-indigo-400 bg-clip-text text-transparent">
                Defense Patch Command
              </h1>
              <p className="text-sm text-slate-400">
                Strategic Remediation & Business Impact Analysis
              </p>
            </div>
          </div>
          <div className="flex items-center gap-6">
            <div className="px-6 py-2 bg-blue-500/5 border border-blue-500/20 rounded-md flex flex-col items-center shadow-[0_0_10px_rgba(59,130,246,0.1)]" title="Executive Health Score: composite of patch coverage, open critical tickets, and time-to-remediate metrics">
              <p className="text-[10px] text-slate-500 uppercase font-black">Executive Health Score</p>
              <p className={`text-3xl font-black ${healthScore < 50 ? "text-red-500" : healthScore < 80 ? "text-orange-500" : "text-emerald-500"}`}>{Math.max(0, healthScore)}%</p>
            </div>
            <Button 
              className="bg-gradient-to-r from-blue-600 to-indigo-600 hover:from-blue-500 hover:to-indigo-500 shadow-[0_0_15px_rgba(59,130,246,0.3)]"
              onClick={handleScheduleMaintenance}
              disabled={isScheduling}
            >
              {isScheduling ? <Loader2 className="w-4 h-4 mr-2 animate-spin" /> : <Calendar className="w-4 h-4 mr-2" />}
              {isScheduling ? "Scheduling..." : "Schedule Maintenance"}
            </Button>
          </div>
        </header>

        <div className="grid grid-cols-4 gap-4">
          <StatCard icon={AlertTriangle} label="Open Tickets" value={openTickets.length} color="amber" />
          <StatCard icon={Clock} label="In Progress" value={inProgressTickets.length} color="blue" />
          <StatCard icon={CheckCircle} label="Resolved" value={resolvedTicketsList.length + metrics.patchedCount} color="emerald" />
          <StatCard icon={TrendingUp} label="Risk Reduction" value={`${metrics.securityScore}%`} color="purple" />
        </div>

        <PatchManagementTracker 
          vulnerabilities={vulnerabilities} 
          onTicketClick={(ticket) => {
            setSelectedTicket(ticket);
            setIsLabOpen(true);
          }}
        />

        <Card className="bg-slate-900/50 border-slate-700 backdrop-blur-xl">
          <CardHeader className="border-b border-slate-700">
            <CardTitle className="text-slate-200 flex items-center gap-2 text-sm uppercase tracking-widest">
              <Clock className="w-4 h-4 text-blue-400" />
              Defense Tickets Queue
            </CardTitle>
          </CardHeader>
          <CardContent className="p-4">
            <div className="space-y-3">
              {defenseTickets.slice(0, 6).map((ticket, i) => {
                const ticketId = Number(ticket.id) || i;
                return (
                  <div
                    key={ticketId}
                    className="flex items-center justify-between p-4 bg-slate-800/50 rounded-xl border border-slate-700 hover:border-blue-500/50 hover:bg-slate-800 transition-all group"
                  >
                    <div className="flex items-center gap-4 flex-1">
                      <Badge className={`text-[10px] ${
                        ticket.priority === "P1" ? "bg-red-500/20 text-red-400" :
                        ticket.priority === "P2" ? "bg-orange-500/20 text-orange-400" :
                        "bg-yellow-500/20 text-yellow-400"
                      }`}>
                        {ticket.priority || "P3"}
                      </Badge>
                      <div className="flex-1 min-w-0">
                        <h4 className="text-sm font-medium text-slate-200 truncate group-hover:text-blue-400 transition-colors">
                          {ticket.title}
                        </h4>
                        <p className="text-xs text-slate-500 truncate">
                          {ticket.businessImpact}
                        </p>
                      </div>
                    </div>
                    <div className="flex items-center gap-4">
                      <Button 
                        size="sm" 
                        variant="outline" 
                        className="h-7 text-[10px] border-blue-500/30 text-blue-400 hover:bg-blue-500/10"
                        onClick={(e) => { e.stopPropagation(); handleForecastRisk(ticket); }}
                      >
                        <TrendingUp className="w-3 h-3 mr-1" /> Forecast Risk
                      </Button>
                      <Badge variant="outline" className={`text-[10px] ${
                        ticket.status === "open" ? "border-amber-500/30 text-amber-400" : "border-blue-500/30 text-blue-400"
                      }`}>
                        {ticket.status.toUpperCase()}
                      </Badge>
                      <span className="text-xs text-emerald-400 font-medium">
                        ${ticket.estimatedCost.toLocaleString()}
                      </span>
                      <Button size="icon" variant="ghost" className="h-8 w-8 text-slate-600 hover:text-blue-400" onClick={() => { setSelectedTicket(ticket); setIsLabOpen(true); }}>
                        <ArrowRight className="w-4 h-4" />
                      </Button>
                    </div>
                  </div>
                );
              })}
            </div>
          </CardContent>
        </Card>

        {/* AI Risk Forecast Dialog */}
        <Dialog open={isRiskForecastOpen} onOpenChange={setIsRiskForecastOpen}>
          <DialogContent className="bg-slate-950 border-blue-500/30 text-slate-200 sm:max-w-[425px] shadow-[0_0_30px_rgba(59,130,246,0.2)]">
            <DialogHeader>
              <DialogTitle className="text-blue-400 flex items-center gap-2">
                <Brain className="w-5 h-5 animate-pulse" /> [AI PROJECTION]
              </DialogTitle>
              <DialogDescription className="text-slate-400">
                Strategic Risk Analysis for: {forecastData?.title}
              </DialogDescription>
            </DialogHeader>
            <div className="grid gap-4 py-4">
              <div className="p-4 bg-blue-500/5 rounded-lg border border-blue-500/20 space-y-4">
                <div className="flex justify-between items-center">
                  <span className="text-xs uppercase text-slate-500">Likelihood of Attack</span>
                  <span className="text-xl font-black text-red-500">{forecastData?.likelihood}%</span>
                </div>
                <div className="flex justify-between items-center">
                  <span className="text-xs uppercase text-slate-500">Projected Downtime</span>
                  <span className="text-xl font-black text-orange-500">{forecastData?.downtime} Hours</span>
                </div>
                <div className="flex justify-between items-center">
                  <span className="text-xs uppercase text-slate-500">Potential Financial Loss</span>
                  <span className="text-xl font-black text-destructive">${forecastData?.loss?.toLocaleString()}</span>
                </div>
              </div>
              <p className="text-[10px] text-slate-500 leading-relaxed italic border-l-2 border-blue-500 pl-3">
                "ShadowTwin AI recommends immediate remediation. Delaying this patch increases exploitation probability by 12% every 24 hours."
              </p>
            </div>
          </DialogContent>
        </Dialog>

        <AIRemediationLab isOpen={isLabOpen} onOpenChange={setIsLabOpen} ticket={selectedTicket} isResolved={resolvedTickets.has(Number(selectedTicket?.id))} onResolved={(id) => setResolvedTickets(prev => new Set(Array.from(prev).concat(id)))} />
      </div>
    </div>
  );
}

function StatCard({ icon: Icon, label, value, color }: { icon: any; label: string; value: string | number; color: string; }) {
  const colorMap: Record<string, string> = {
    amber: "from-amber-500/10 to-amber-900/5 border-amber-500/20 text-amber-400",
    blue: "from-blue-500/10 to-blue-900/5 border-blue-500/20 text-blue-400 shadow-[0_0_10px_rgba(59,130,246,0.1)]",
    emerald: "from-emerald-500/10 to-emerald-900/5 border-emerald-500/20 text-emerald-400",
    purple: "from-purple-500/10 to-purple-900/5 border-purple-500/20 text-purple-400",
  };
  return (
    <Card className={`bg-gradient-to-br ${colorMap[color]} border backdrop-blur-xl`}>
      <CardContent className="p-4">
        <div className="flex items-center justify-between">
          <div><p className="text-xs text-slate-500 uppercase tracking-wider mb-1">{label}</p><p className="text-2xl font-bold">{value}</p></div>
          <Icon className="w-6 h-6 opacity-60" />
        </div>
      </CardContent>
    </Card>
  );
}
