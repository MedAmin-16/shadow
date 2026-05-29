import { ReactNode } from "react";
import { SidebarProvider, SidebarTrigger } from "@/components/ui/sidebar";
import { BlueGuardSidebar } from "./BlueGuardSidebar";
import { Badge } from "@/components/ui/badge";
import { Shield, AlertTriangle, CheckCircle, Clock, TrendingUp, FileCheck, Github } from "lucide-react";
import { useWorkspaceSync } from "@/contexts/WorkspaceSyncContext";
import { useQuery } from "@tanstack/react-query";
import type { UserSettings } from "@shared/schema";
import { DemoModeBadge } from "@/components/DemoModeBadge";

interface BlueGuardLayoutProps {
  children: ReactNode;
}

export function BlueGuardLayout({ children }: BlueGuardLayoutProps) {
  const { metrics, defenseTickets } = useWorkspaceSync();
  
  const { data: settings } = useQuery<UserSettings>({
    queryKey: ["/api/settings"],
  });

  const githubConnected = settings?.integrations?.github?.connected;
  
  const style = {
    "--sidebar-width": "17rem",
    "--sidebar-width-icon": "3.5rem",
  };

  const getScoreColor = () => {
    if (metrics.securityScore >= 80) return "text-emerald-400";
    if (metrics.securityScore >= 60) return "text-yellow-400";
    return "text-red-400";
  };

  const getScoreStatus = () => {
    if (metrics.securityScore >= 80) return "EXCELLENT";
    if (metrics.securityScore >= 60) return "MODERATE";
    return "AT RISK";
  };

  const getComplianceColor = () => {
    if (metrics.complianceScore >= 90) return "text-emerald-400";
    if (metrics.complianceScore >= 70) return "text-blue-400";
    return "text-amber-400";
  };

  const getComplianceStatus = () => {
    if (metrics.complianceScore >= 90) return "COMPLIANT";
    if (metrics.complianceScore >= 70) return "PARTIAL";
    return "REVIEW NEEDED";
  };

  const openTickets = defenseTickets.filter(t => t.status === "open").length;

  return (
    <SidebarProvider style={style as React.CSSProperties}>
      <div className="flex h-screen w-full bg-slate-950">
        <BlueGuardSidebar />
        <div className="flex flex-col flex-1 overflow-hidden">
          <header className="flex items-center justify-between gap-4 px-4 py-3 border-b border-blue-500/20 bg-slate-950/95 backdrop-blur-md">
            <div className="flex items-center gap-4">
              <SidebarTrigger 
                className="text-slate-400 hover:text-blue-400 hover:bg-slate-900"
                data-testid="button-sidebar-toggle" 
              />
              
              <div className="hidden lg:flex items-center gap-4">
                <div className="flex items-center gap-3 px-4 py-2 bg-slate-900/80 border border-blue-500/20 rounded-lg">
                  <Shield className={`w-5 h-5 ${getScoreColor()}`} />
                  <div className="flex flex-col">
                    <span className="text-[9px] text-slate-500 uppercase tracking-wider font-semibold">Security Score</span>
                    <div className="flex items-baseline gap-2">
                      <span className={`text-lg font-bold ${getScoreColor()}`}>
                        {metrics.securityScore}
                      </span>
                      <span className="text-[10px] text-slate-600">/100</span>
                      <span className={`text-[9px] font-semibold ${getScoreColor()}`}>
                        {getScoreStatus()}
                      </span>
                    </div>
                  </div>
                </div>
                
                <div className="h-8 w-px bg-blue-500/20" />
                
                <div className="flex items-center gap-3 px-4 py-2 bg-slate-900/80 border border-blue-500/20 rounded-lg">
                  <FileCheck className={`w-5 h-5 ${getComplianceColor()}`} />
                  <div className="flex flex-col">
                    <span className="text-[9px] text-slate-500 uppercase tracking-wider font-semibold">Compliance Status</span>
                    <div className="flex items-baseline gap-2">
                      <span className={`text-lg font-bold ${getComplianceColor()}`}>
                        {metrics.complianceScore}%
                      </span>
                      <span className={`text-[9px] font-semibold ${getComplianceColor()}`}>
                        {getComplianceStatus()}
                      </span>
                    </div>
                  </div>
                </div>
              </div>
            </div>
            
            <div className="flex items-center gap-3">
              <DemoModeBadge variant="compact" />
              {metrics.criticalCount > 0 && (
                <Badge className="bg-red-500/10 text-red-400 border border-red-500/20">
                  <AlertTriangle className="w-3 h-3 mr-1" />
                  {metrics.criticalCount} Critical Issues
                </Badge>
              )}
              
              {openTickets > 0 && (
                <Badge className="bg-amber-500/10 text-amber-400 border border-amber-500/20">
                  <Clock className="w-3 h-3 mr-1" />
                  {openTickets} Open Tickets
                </Badge>
              )}
              
              <div className="hidden md:flex items-center gap-2 px-3 py-1.5 bg-slate-900/50 border border-slate-800 rounded-lg">
                <Github className={`w-3.5 h-3.5 ${githubConnected ? "text-emerald-400" : "text-red-400"}`} />
                <span className={`text-[10px] uppercase tracking-wider ${githubConnected ? "text-emerald-400" : "text-red-400"}`}>
                  {githubConnected ? "GitHub" : "GitHub Offline"}
                </span>
                <div className={`w-1.5 h-1.5 rounded-full ${githubConnected ? "bg-emerald-400 animate-pulse" : "bg-red-400"}`} />
              </div>
              
              <div className="hidden md:flex items-center gap-2 px-3 py-1.5 bg-slate-900/50 border border-slate-800 rounded-lg">
                <TrendingUp className="w-3.5 h-3.5 text-emerald-500" />
                <span className="text-[10px] text-slate-500">
                  Risk Trend: <span className="text-emerald-400 font-semibold">Improving</span>
                </span>
              </div>
            </div>
          </header>
          
          <main className="flex-1 overflow-auto bg-gradient-to-br from-slate-950 via-slate-900 to-slate-950">
            {children}
          </main>
        </div>
      </div>
    </SidebarProvider>
  );
}
