import { ReactNode } from "react";
import { SidebarProvider, SidebarTrigger } from "@/components/ui/sidebar";
import { RedOpsSidebar } from "./RedOpsSidebar";
import { Badge } from "@/components/ui/badge";
import { Activity, Skull, Wifi, Server, Zap, AlertCircle, Github } from "lucide-react";
import { useWorkspaceSync } from "@/contexts/WorkspaceSyncContext";
import { useQuery } from "@tanstack/react-query";
import type { UserSettings } from "@shared/schema";
import { SystemConnectivity } from "@/components/red-ops/SystemConnectivity";
import { DemoModeBadge } from "@/components/DemoModeBadge";

interface RedOpsLayoutProps {
  children: ReactNode;
}

export function RedOpsLayout({ children }: RedOpsLayoutProps) {
  const { activeScans, metrics } = useWorkspaceSync();
  
  const { data: settings } = useQuery<UserSettings>({
    queryKey: ["/api/settings"],
  });

  const githubConnected = settings?.integrations?.github?.connected;
  
  const style = {
    "--sidebar-width": "17rem",
    "--sidebar-width-icon": "3.5rem",
  };

  const getThreatLevelColor = () => {
    if (metrics.criticalCount > 5) return "text-red-500";
    if (metrics.criticalCount > 2) return "text-orange-500";
    if (metrics.criticalCount > 0) return "text-yellow-500";
    return "text-emerald-500";
  };

  const getThreatLevel = () => {
    if (metrics.criticalCount > 5) return "CRITICAL";
    if (metrics.criticalCount > 2) return "HIGH";
    if (metrics.criticalCount > 0) return "ELEVATED";
    return "NOMINAL";
  };

  return (
    <SidebarProvider style={style as React.CSSProperties}>
      <div className="flex h-screen w-full bg-zinc-950">
        <RedOpsSidebar />
        <div className="flex flex-col flex-1 overflow-hidden">
          <header className="flex items-center justify-between gap-4 px-4 py-3 border-b border-red-500/20 bg-zinc-950/95 backdrop-blur-md">
            <div className="flex items-center gap-4">
              <SidebarTrigger 
                className="text-zinc-400 hover:text-red-400 hover:bg-zinc-900"
                data-testid="button-sidebar-toggle" 
              />
              
              <div className="hidden lg:flex items-center gap-3">
                <div className="flex items-center gap-2 px-3 py-1.5 bg-zinc-900/80 border border-red-500/30 rounded">
                  <AlertCircle className={`w-3.5 h-3.5 ${getThreatLevelColor()}`} />
                  <div className="flex flex-col">
                    <span className="text-[9px] text-zinc-600 uppercase font-mono tracking-widest">Threat Level</span>
                    <span className={`text-xs font-black font-mono tracking-wider ${getThreatLevelColor()}`}>
                      {getThreatLevel()}
                    </span>
                  </div>
                </div>
                
                <div className="flex items-center gap-2 px-3 py-1.5 bg-zinc-900/80 border border-zinc-800 rounded">
                  <Server className="w-3.5 h-3.5 text-emerald-500" />
                  <div className="flex flex-col">
                    <span className="text-[9px] text-zinc-600 uppercase font-mono tracking-widest">System Status</span>
                    <span className="text-xs text-emerald-500 font-black font-mono tracking-wider">OPERATIONAL</span>
                  </div>
                </div>

                <div className="flex items-center gap-2 px-3 py-1.5 bg-zinc-900/80 border border-zinc-800 rounded">
                  <Wifi className="w-3.5 h-3.5 text-cyan-500" />
                  <div className="flex flex-col">
                    <span className="text-[9px] text-zinc-600 uppercase font-mono tracking-widest">Network</span>
                    <span className="text-xs text-cyan-500 font-black font-mono tracking-wider">CONNECTED</span>
                  </div>
                </div>
              </div>
            </div>
            
            <div className="flex items-center gap-3">
              <DemoModeBadge variant="compact" />
              {activeScans.length > 0 && (
                <Badge className="bg-red-600/20 text-red-400 border border-red-500/50 animate-pulse font-mono text-[10px]">
                  <Activity className="w-3 h-3 mr-1" />
                  {activeScans.length} ACTIVE OPS
                </Badge>
              )}
              
              <div className="hidden lg:block">
                <SystemConnectivity />
              </div>
              
              <div className="hidden md:flex lg:hidden items-center gap-2 px-2 py-1 bg-zinc-900/50 border border-zinc-800 rounded">
                <Github className={`w-3 h-3 ${githubConnected ? "text-emerald-400" : "text-red-400"}`} />
                <span className={`text-[10px] font-mono uppercase tracking-wider ${githubConnected ? "text-emerald-400" : "text-red-400"}`}>
                  {githubConnected ? "GitHub" : "GitHub Offline"}
                </span>
                <div className={`w-1.5 h-1.5 rounded-full ${githubConnected ? "bg-emerald-400 animate-pulse" : "bg-red-400"}`} />
              </div>
              
              <div className="hidden md:flex items-center gap-2 px-2 py-1 bg-zinc-900/50 border border-zinc-800 rounded">
                <Zap className="w-3 h-3 text-yellow-500" />
                <span className="text-[10px] text-zinc-500 font-mono">
                  {metrics.totalVulnerabilities || 0} VULNS TRACKED
                </span>
              </div>
            </div>
          </header>
          
          <main className="flex-1 overflow-auto bg-zinc-950">
            {children}
          </main>
        </div>
      </div>
    </SidebarProvider>
  );
}
