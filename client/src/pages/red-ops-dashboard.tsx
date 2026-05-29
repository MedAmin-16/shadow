import { useState } from "react";
import { useQuery } from "@tanstack/react-query";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { LiveTerminal } from "@/components/LiveTerminal";
import { LootVault } from "@/components/LootVault";
import { AttackChainsCard } from "@/components/AttackChainsCard";
import { NetworkGraph } from "@/components/NetworkGraph";
import {
  Skull,
  Terminal,
  Crosshair,
  Radio,
  Zap,
  Eye,
  Network,
  Database,
  AlertTriangle,
  Activity,
  Target,
  Flame,
  Bug,
  Lock,
} from "lucide-react";

interface ScanData {
  id: string;
  target: string;
  status: string;
  progress: number;
  currentAgent?: string;
}

export default function RedOpsDashboard() {
  const [activeTab, setActiveTab] = useState("terminal");
  
  const { data: scans = [] } = useQuery<ScanData[]>({
    queryKey: ["/api/scans"],
    refetchInterval: 3000,
  });

  const activeScans = scans.filter(s => s.status === "running");
  const completedScans = scans.filter(s => s.status === "complete");

  const { data: vulnerabilities = [] } = useQuery<any[]>({
    queryKey: ["/api/dashboard/vulnerabilities"],
    refetchInterval: 5000,
  });

  const criticalCount = vulnerabilities.filter(v => v.severity === "critical").length;
  const highCount = vulnerabilities.filter(v => v.severity === "high").length;

  return (
    <div className="min-h-screen bg-zinc-950 p-6 font-mono red-ops-theme">
      <div className="absolute inset-0 bg-[url('data:image/svg+xml;base64,PHN2ZyB3aWR0aD0iNDAiIGhlaWdodD0iNDAiIHhtbG5zPSJodHRwOi8vd3d3LnczLm9yZy8yMDAwL3N2ZyI+PGRlZnM+PHBhdHRlcm4gaWQ9ImdyaWQiIHdpZHRoPSI0MCIgaGVpZ2h0PSI0MCIgcGF0dGVyblVuaXRzPSJ1c2VyU3BhY2VPblVzZSI+PHBhdGggZD0iTSAwIDEwIEwgNDAgMTAgTSAxMCAwIEwgMTAgNDAgTSAwIDIwIEwgNDAgMjAgTSAyMCAwIEwgMjAgNDAgTSAwIDMwIEwgNDAgMzAgTSAzMCAwIEwgMzAgNDAiIGZpbGw9Im5vbmUiIHN0cm9rZT0icmdiYSgyMzksMjksMjksMC4wMykiIHN0cm9rZS13aWR0aD0iMSIvPjwvcGF0dGVybj48L2RlZnM+PHJlY3Qgd2lkdGg9IjEwMCUiIGhlaWdodD0iMTAwJSIgZmlsbD0idXJsKCNncmlkKSIvPjwvc3ZnPg==')] opacity-50 pointer-events-none fixed" />
      
      <div className="relative z-10 space-y-6">
        <header className="flex items-center justify-between border-b border-red-500/20 pb-6">
          <div className="flex items-center gap-4">
            <div className="relative">
              <Skull className="w-10 h-10 text-red-500" />
              <div className="absolute -top-1 -right-1 w-3 h-3 bg-red-500 rounded-full animate-pulse" />
            </div>
            <div>
              <h1 className="text-2xl font-bold text-red-500 glitch-text tracking-wider">
                RED-OPS WAR ROOM
              </h1>
              <p className="text-xs text-zinc-500 uppercase tracking-[0.3em]">
                Offensive Security Command Center
              </p>
            </div>
          </div>

          <div className="flex items-center gap-4">
            <div className="flex items-center gap-2 px-4 py-2 bg-zinc-900/80 border border-red-500/30 rounded-lg backdrop-blur-sm">
              <Radio className="w-4 h-4 text-red-500 animate-pulse" />
              <span className="text-red-400 text-sm font-bold">
                {activeScans.length} ACTIVE OPS
              </span>
            </div>
            <Badge variant="destructive" className="bg-red-600/20 text-red-400 border border-red-500/50">
              <Flame className="w-3 h-3 mr-1" />
              THREAT LEVEL: HIGH
            </Badge>
          </div>
        </header>

        <div className="grid grid-cols-4 gap-4">
          <StatCard
            icon={Bug}
            label="VULNS FOUND"
            value={vulnerabilities.length}
            color="red"
          />
          <StatCard
            icon={AlertTriangle}
            label="CRITICAL"
            value={criticalCount}
            color="orange"
            pulse
          />
          <StatCard
            icon={Crosshair}
            label="ACTIVE EXPLOITS"
            value={activeScans.length}
            color="yellow"
          />
          <StatCard
            icon={Lock}
            label="PWNED TARGETS"
            value={completedScans.length}
            color="green"
          />
        </div>

        <div className="grid grid-cols-12 gap-6">
          <div className="col-span-8 space-y-6">
            <Card className="bg-zinc-900/50 border-red-500/20 backdrop-blur-xl overflow-hidden">
              <CardHeader className="border-b border-red-500/20 bg-zinc-900/50">
                <div className="flex items-center justify-between">
                  <div className="flex items-center gap-3">
                    <Terminal className="w-5 h-5 text-red-500" />
                    <CardTitle className="text-red-400 font-mono text-sm tracking-wider">
                      LIVE OPERATION FEED
                    </CardTitle>
                  </div>
                  <Tabs value={activeTab} onValueChange={setActiveTab}>
                    <TabsList className="bg-black/50 border border-red-500/20">
                      <TabsTrigger value="terminal" className="text-xs data-[state=active]:bg-red-500/20 data-[state=active]:text-red-400">
                        Terminal
                      </TabsTrigger>
                      <TabsTrigger value="network" className="text-xs data-[state=active]:bg-red-500/20 data-[state=active]:text-red-400">
                        Network
                      </TabsTrigger>
                      <TabsTrigger value="attacks" className="text-xs data-[state=active]:bg-red-500/20 data-[state=active]:text-red-400">
                        Attack Chains
                      </TabsTrigger>
                    </TabsList>
                  </Tabs>
                </div>
              </CardHeader>
              <CardContent className="p-0 h-[500px] overflow-hidden">
                {activeTab === "terminal" && (
                  <div className="h-full">
                    <LiveTerminal logs={[]} isActive={activeScans.length > 0} />
                  </div>
                )}
                {activeTab === "network" && (
                  <div className="h-full p-4">
                    <NetworkGraph />
                  </div>
                )}
                {activeTab === "attacks" && (
                  <div className="h-full p-4 overflow-auto">
                    <AttackChainsCard chains={[]} />
                  </div>
                )}
              </CardContent>
            </Card>

            <div className="grid grid-cols-2 gap-6">
              <Card className="bg-zinc-900/50 border-red-500/20 backdrop-blur-xl">
                <CardHeader className="border-b border-red-500/20">
                  <div className="flex items-center gap-2">
                    <Target className="w-4 h-4 text-orange-500" />
                    <CardTitle className="text-orange-400 font-mono text-xs tracking-wider">
                      ACTIVE TARGETS
                    </CardTitle>
                  </div>
                </CardHeader>
                <CardContent className="p-4 max-h-[250px] overflow-auto">
                  {activeScans.length === 0 ? (
                    <div className="text-center py-8 text-zinc-600">
                      <Eye className="w-8 h-8 mx-auto mb-2 opacity-50" />
                      <p className="text-xs">No active operations</p>
                    </div>
                  ) : (
                    <div className="space-y-3">
                      {activeScans.map(scan => (
                        <div
                          key={scan.id}
                          className="flex items-center justify-between p-3 bg-black/30 rounded-lg border border-red-500/10"
                        >
                          <div className="flex items-center gap-3">
                            <div className="w-2 h-2 bg-red-500 rounded-full animate-pulse" />
                            <span className="text-zinc-300 text-sm font-mono">
                              {scan.target}
                            </span>
                          </div>
                          <div className="flex items-center gap-2">
                            <span className="text-xs text-zinc-500">
                              {scan.currentAgent || "scanning"}
                            </span>
                            <span className="text-xs text-red-400 font-bold">
                              {scan.progress}%
                            </span>
                          </div>
                        </div>
                      ))}
                    </div>
                  )}
                </CardContent>
              </Card>

              <Card className="bg-zinc-900/50 border-red-500/20 backdrop-blur-xl">
                <CardHeader className="border-b border-red-500/20">
                  <div className="flex items-center gap-2">
                    <Zap className="w-4 h-4 text-yellow-500" />
                    <CardTitle className="text-yellow-400 font-mono text-xs tracking-wider">
                      RECENT EXPLOITS
                    </CardTitle>
                  </div>
                </CardHeader>
                <CardContent className="p-4 max-h-[250px] overflow-auto">
                  {vulnerabilities.slice(0, 5).map((vuln: any, i: number) => (
                    <div
                      key={i}
                      className="flex items-center justify-between p-2 mb-2 bg-black/30 rounded border border-zinc-800"
                    >
                      <div className="flex items-center gap-2">
                        <Badge
                          variant="outline"
                          className={
                            vuln.severity === "critical"
                              ? "border-red-500 text-red-400 text-[10px]"
                              : vuln.severity === "high"
                              ? "border-orange-500 text-orange-400 text-[10px]"
                              : "border-yellow-500 text-yellow-400 text-[10px]"
                          }
                        >
                          {vuln.severity?.toUpperCase()}
                        </Badge>
                        <span className="text-zinc-400 text-xs truncate max-w-[150px]">
                          {vuln.title}
                        </span>
                      </div>
                    </div>
                  ))}
                </CardContent>
              </Card>
            </div>
          </div>

          <div className="col-span-4 space-y-6">
            <LootVault />

            <Card className="bg-zinc-900/50 border-red-500/20 backdrop-blur-xl">
              <CardHeader className="border-b border-red-500/20">
                <div className="flex items-center gap-2">
                  <Activity className="w-4 h-4 text-cyan-500" />
                  <CardTitle className="text-cyan-400 font-mono text-xs tracking-wider">
                    AGENT STATUS
                  </CardTitle>
                </div>
              </CardHeader>
              <CardContent className="p-4 space-y-3">
                {[
                  { name: "RECON", status: "ready", icon: Eye },
                  { name: "SCANNER", status: "ready", icon: Crosshair },
                  { name: "EXPLOITER", status: "ready", icon: Zap },
                  { name: "REPORTER", status: "ready", icon: Database },
                ].map(agent => (
                  <div
                    key={agent.name}
                    className="flex items-center justify-between p-2 bg-black/30 rounded border border-zinc-800"
                  >
                    <div className="flex items-center gap-2">
                      <agent.icon className="w-4 h-4 text-zinc-500" />
                      <span className="text-zinc-400 text-xs font-mono">
                        {agent.name}
                      </span>
                    </div>
                    <Badge
                      variant="outline"
                      className="text-[10px] border-green-500/50 text-green-400"
                    >
                      {agent.status.toUpperCase()}
                    </Badge>
                  </div>
                ))}
              </CardContent>
            </Card>
          </div>
        </div>
      </div>
    </div>
  );
}

function StatCard({
  icon: Icon,
  label,
  value,
  color,
  pulse,
}: {
  icon: any;
  label: string;
  value: number;
  color: string;
  pulse?: boolean;
}) {
  const colorMap: Record<string, string> = {
    red: "from-red-500/20 to-red-900/10 border-red-500/30 text-red-400",
    orange: "from-orange-500/20 to-orange-900/10 border-orange-500/30 text-orange-400",
    yellow: "from-yellow-500/20 to-yellow-900/10 border-yellow-500/30 text-yellow-400",
    green: "from-green-500/20 to-green-900/10 border-green-500/30 text-green-400",
  };

  return (
    <Card className={`bg-gradient-to-br ${colorMap[color]} border backdrop-blur-xl`}>
      <CardContent className="p-4">
        <div className="flex items-center justify-between">
          <div>
            <p className="text-[10px] text-zinc-500 uppercase tracking-wider mb-1">
              {label}
            </p>
            <p className={`text-3xl font-black ${pulse ? "animate-pulse" : ""}`}>
              {value}
            </p>
          </div>
          <Icon className="w-8 h-8 opacity-50" />
        </div>
      </CardContent>
    </Card>
  );
}
