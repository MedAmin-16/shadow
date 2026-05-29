import { useEffect, useState, useRef, useMemo } from "react";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { useWorkspaceSync } from "@/contexts/WorkspaceSyncContext";
import { useForensic } from "@/contexts/ForensicContext";
import { Target, Zap, Shield, AlertTriangle, Activity, Skull, Terminal, Box, Play, Brain, Radar, ArrowRight, Network, Globe, Database, Server, Cpu, Lock, Wand2, Eye, Flame } from "lucide-react";
import { CyberForecasting } from "@/components/red-ops/CyberForecasting";
import { Progress } from "@/components/ui/progress";
import { Link } from "wouter";
import { useMutation, useQuery } from "@tanstack/react-query";
import { apiRequest, queryClient } from "@/lib/queryClient";
import { useToast } from "@/hooks/use-toast";

const FALLBACK_INTEL = [
  "[INTEL] Tracking APT-29 movement in sector 7G...",
  "[ALERT] New RCE found in popular CMS framework...",
  "[INTEL] Ransomware-as-a-Service group 'BlackShadow' active...",
  "[DARKWEB] Leaked credentials for 500+ corporate VPNs...",
  "[ALERT] Zero-day in widespread firewall appliance...",
  "[INTEL] North Korean APT group targeting fintech..."
];

export default function RedOpsDashboard() {
  const { triggerIncident } = useForensic();
  const { metrics, activeScans, liveVulnerabilities, defenseTickets, setCurrentWorkspace, startScan } = useWorkspaceSync();
  const [chaosLog, setChaosLog] = useState<string[]>([]);
  const [isGeneratingPayload, setIsGeneratingPayload] = useState(false);
  const { toast } = useToast();
  const scrollRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    setCurrentWorkspace("red-ops");
  }, [setCurrentWorkspace]);

  const intelFeed = useMemo(() => {
    const realIntel = liveVulnerabilities.slice(0, 8).map(v => {
      const prefix = v.severity === "critical" ? "[CRITICAL]" : v.severity === "high" ? "[HIGH]" : "[ALERT]";
      let target = "target";
      try {
        if (v.url) target = new URL(v.url.startsWith("http") ? v.url : `https://${v.url}`).hostname;
      } catch {}
      return `${prefix} ${v.title} detected on ${target} via ${v.source || "scan"}`;
    });
    return realIntel.length > 0 ? realIntel : FALLBACK_INTEL;
  }, [liveVulnerabilities]);

  const { data: chaosActions = [] } = useQuery<any[]>({
    queryKey: ["/api/ai-chaos/actions"],
  });

  const { data: shadowClones = [] } = useQuery<any[]>({
    queryKey: ["/api/shadow-clones"],
  });

  const chaosMutation = useMutation({
    mutationFn: async (action: { action: string; log: string }) => {
      const res = await apiRequest("POST", "/api/ai-chaos/action", action);
      return res.json();
    },
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ["/api/ai-chaos/actions"] });
    },
  });

  const cloneMutation = useMutation({
    mutationFn: async (target: string) => {
      const res = await apiRequest("POST", "/api/shadow-clones", { target });
      return res.json();
    },
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ["/api/shadow-clones"] });
      toast({
        title: "Shadow Clone Initiated",
        description: "Environment replication in progress...",
      });
    },
  });

  const handleGeneratePayload = async () => {
    setIsGeneratingPayload(true);
    const steps = [
      "[AI] Analyzing target stack...",
      "[AI] Crafting polymorphic exploit...",
      "[AI] Obfuscating payload signature...",
      "[AI] Bypass successful. Payload delivered."
    ];

    for (const step of steps) {
      setChaosLog(prev => [...prev, step]);
      await new Promise(r => setTimeout(r, 800));
    }

    chaosMutation.mutate({
      action: "Zero-Day Payload Generation",
      log: steps.join("\n")
    });
    
    // Broadcast scan to shared context
    startScan("shadowtwin-enterprise-app.io", "Zero-Day Exploit", ["AI Chaos Engine"]);
    
    setIsGeneratingPayload(false);
  };

  const offensiveEngines = [
    {
      name: "ShadowLogic Engine",
      description: "22 Business Logic Tests",
      icon: Brain,
      color: "purple",
      href: "/red-ops/shadowlogic",
      status: "ready"
    },
    {
      name: "Standard Scanning Suite",
      description: "Recon / Scanner / Exploiter",
      icon: Radar,
      color: "cyan",
      href: "/red-ops/stealth",
      status: "ready"
    },
  ];

  const healthScore = 100 - (metrics.criticalCount * 15 + metrics.highCount * 5);

  return (
    <div className="space-y-6 font-mono bg-black text-destructive p-6 selection:bg-destructive selection:text-white">
      <style dangerouslySetInnerHTML={{ __html: `
        @keyframes glitch {
          0% { transform: translate(0); }
          20% { transform: translate(-2px, 2px); }
          40% { transform: translate(-2px, -2px); }
          60% { transform: translate(2px, 2px); }
          80% { transform: translate(2px, -2px); }
          100% { transform: translate(0); }
        }
        .hover-glitch:hover {
          animation: glitch 0.2s infinite;
          text-shadow: 2px 0 #00fff9, -2px 0 #ff00c1;
        }
        .neon-red-glow {
          box-shadow: 0 0 15px rgba(239, 68, 68, 0.3);
        }
        .neon-red-border {
          border-color: rgba(239, 68, 68, 0.5);
        }
      `}} />

      <div className="flex items-center justify-between border-b border-destructive/20 pb-4">
        <div className="space-y-1">
          <h1 className="text-4xl font-black text-destructive tracking-tighter uppercase italic drop-shadow-[0_0_10px_rgba(239,68,68,0.5)]">Red-Ops Command</h1>
          <p className="text-zinc-500 text-xs tracking-widest uppercase">Cyber-Warfare Dashboard // Terminal Access</p>
        </div>
        <div className="flex gap-4">
          <div className="px-6 py-2 bg-destructive/5 border border-destructive/20 rounded-md neon-red-glow flex flex-col items-center">
            <p className="text-[10px] text-zinc-500 uppercase font-black">Executive Health Score</p>
            <p className={`text-3xl font-black ${healthScore < 50 ? "text-red-500" : healthScore < 80 ? "text-orange-500" : "text-emerald-500"}`}>{Math.max(0, healthScore)}%</p>
          </div>
          <div className="px-4 py-2 bg-destructive/10 border border-destructive/20 rounded-md">
            <p className="text-[10px] text-zinc-500 uppercase">Threat Level</p>
            <p className="text-xl font-bold text-destructive animate-pulse">CRITICAL</p>
          </div>
        </div>
      </div>

      <div className="grid grid-cols-1 xl:grid-cols-4 gap-6">
        <div className="xl:col-span-3 space-y-6">
          <div className="grid grid-cols-1 md:grid-cols-2 gap-6">
            {/* AI Chaos Engine Panel */}
            <Card className="bg-zinc-950 border-destructive/40 neon-red-border">
              <CardHeader className="border-b border-destructive/20 bg-destructive/5">
                <CardTitle className="text-destructive text-sm uppercase tracking-widest flex items-center gap-2">
                  <Wand2 className="w-4 h-4" /> AI Chaos Engine
                </CardTitle>
              </CardHeader>
              <CardContent className="p-6 space-y-4">
                <div className="bg-black/80 border border-destructive/20 p-4 h-[160px] overflow-auto rounded font-mono text-[10px] text-destructive/80">
                  {chaosLog.length === 0 && <p className="opacity-40 italic">Waiting for operator instruction...</p>}
                  {chaosLog.map((log, i) => (
                    <div key={i} className="mb-1">{log}</div>
                  ))}
                  {isGeneratingPayload && <div className="animate-pulse">_</div>}
                </div>
                <Button 
                  onClick={handleGeneratePayload} 
                  disabled={isGeneratingPayload}
                  className="w-full bg-destructive text-white font-black hover:bg-destructive/80 hover-glitch h-12 uppercase tracking-tighter"
                >
                  {isGeneratingPayload ? "Generating..." : "Generate Zero-Day Payload"}
                </Button>
              </CardContent>
            </Card>

            {/* Autonomous Pentesting Map */}
            <Card className="bg-zinc-950 border-destructive/40 neon-red-border">
              <CardHeader className="border-b border-destructive/20 bg-destructive/5">
                <CardTitle className="text-destructive text-sm uppercase tracking-widest flex items-center gap-2">
                  <Globe className="w-4 h-4" /> Autonomous Pentesting Map
                </CardTitle>
              </CardHeader>
              <CardContent className="p-6 flex flex-col items-center justify-center space-y-6">
                <div className="relative w-full aspect-video bg-zinc-900/50 rounded-lg border border-destructive/10 overflow-hidden flex items-center justify-center">
                  <div className="absolute inset-0 opacity-20 bg-[url('https://grainy-gradients.vercel.app/noise.svg')]"></div>
                  <div className="grid grid-cols-6 grid-rows-4 gap-4 w-full h-full p-4 relative">
                    {[[15, 25], [72, 18], [42, 60], [88, 45], [20, 78], [55, 35], [30, 50], [80, 70]].map(([x, y], i) => (
                      <div key={i} className={`w-3 h-3 rounded-full bg-destructive/40 animate-ping absolute`} style={{
                        left: `${x}%`,
                        top: `${y}%`,
                        animationDelay: `${i * 0.3}s`,
                      }}></div>
                    ))}
                    <div className="col-span-6 row-span-4 flex items-center justify-center">
                      <Network className="w-32 h-32 text-destructive opacity-20" />
                    </div>
                  </div>
                </div>
                <div className="w-full bg-black/40 p-2 border-l-2 border-destructive text-[10px] font-mono">
                  <span className="text-destructive font-bold">[SYSTEM]</span> ShadowTwin AI is currently probing 4 hidden entry points.
                </div>
              </CardContent>
            </Card>
          </div>

          <div className="grid grid-cols-1 md:grid-cols-3 gap-6">
            {/* Shadow-Clone Pentesting */}
            <Card className="bg-zinc-950 border-destructive/40 neon-red-border">
              <CardHeader className="border-b border-destructive/20">
                <CardTitle className="text-destructive text-sm uppercase tracking-widest flex items-center gap-2">
                  <Database className="w-4 h-4" /> Shadow-Clone Pentesting
                </CardTitle>
              </CardHeader>
              <CardContent className="p-6 space-y-4">
                <p className="text-[10px] text-zinc-500 uppercase leading-relaxed">
                  AI creates an exact replica of your infrastructure to test destructive exploits without touching the live server.
                </p>
                {shadowClones.length > 0 && (
                  <div className="space-y-2">
                    <div className="flex justify-between text-[10px] uppercase">
                      <span>Replication Progress</span>
                      <span>{shadowClones[0].progress}%</span>
                    </div>
                    <Progress value={shadowClones[0].progress} className="h-1 bg-zinc-800 [&>div]:bg-destructive" />
                  </div>
                )}
                <Button 
                  onClick={() => cloneMutation.mutate("production-cluster-01")}
                  disabled={cloneMutation.isPending}
                  variant="outline" 
                  className="w-full border-destructive/40 text-destructive hover:bg-destructive/10 hover-glitch uppercase text-xs"
                >
                  {cloneMutation.isPending ? "Initializing..." : "Launch Clone"}
                </Button>
              </CardContent>
            </Card>

            {/* Exfiltration Simulator */}
            <Card className="bg-zinc-950 border-destructive/40 neon-red-border">
              <CardHeader className="border-b border-destructive/20">
                <CardTitle className="text-destructive text-sm uppercase tracking-widest flex items-center gap-2">
                  <Zap className="w-4 h-4" /> Exfiltration Simulator
                </CardTitle>
              </CardHeader>
              <CardContent className="p-6 flex flex-col items-center justify-center text-center space-y-4">
                <div className="text-5xl font-black text-destructive drop-shadow-[0_0_8px_rgba(239,68,68,0.4)]">
                  {(metrics.criticalCount * 0.5 + 0.5).toFixed(1)}GB
                </div>
                <div className="text-[10px] font-mono leading-tight">
                  <span className="text-destructive font-bold">[SIMULATED]</span> sensitive data could be exfiltrated via identified vulnerabilities.
                </div>
                <Badge variant="outline" className="border-destructive/20 text-destructive bg-destructive/5 text-[10px]">IMPACT ANALYSIS: HIGH</Badge>
              </CardContent>
            </Card>

            {/* Tactical Engines */}
            <div className="space-y-4">
              {offensiveEngines.map((engine) => (
                <Link key={engine.name} href={engine.href}>
                  <Card className="bg-zinc-900 border-zinc-800 hover:border-destructive/40 transition-all cursor-pointer group neon-red-border">
                    <CardContent className="p-4">
                      <div className="flex items-center justify-between">
                        <div className="flex items-center gap-3">
                          <div className="p-2 rounded bg-destructive/10">
                            <engine.icon className="w-5 h-5 text-destructive" />
                          </div>
                          <div>
                            <h3 className="text-sm font-bold text-destructive uppercase tracking-tighter">{engine.name}</h3>
                            <p className="text-[10px] text-zinc-600 uppercase">{engine.description}</p>
                          </div>
                        </div>
                        <ArrowRight className="w-4 h-4 text-destructive opacity-0 group-hover:opacity-100 group-hover:translate-x-1 transition-all" />
                      </div>
                    </CardContent>
                  </Card>
                </Link>
              ))}
            </div>
          </div>
        </div>

        {/* Global Threat Intel Side Panel */}
        <div className="xl:col-span-1 h-full">
          <Card className="bg-zinc-950 border-destructive/40 neon-red-border h-full flex flex-col">
            <CardHeader className="border-b border-destructive/20 bg-destructive/10">
              <CardTitle className="text-destructive text-sm uppercase tracking-widest flex items-center gap-2">
                <Eye className="w-4 h-4 animate-pulse" /> Global Threat Intel
              </CardTitle>
            </CardHeader>
            <CardContent className="flex-1 overflow-hidden p-0 relative">
              <div className="absolute inset-x-0 top-0 h-10 bg-gradient-to-b from-zinc-950 to-transparent z-10"></div>
              <div className="absolute inset-x-0 bottom-0 h-10 bg-gradient-to-t from-zinc-950 to-transparent z-10"></div>
              <div ref={scrollRef} className="h-full overflow-hidden p-4 space-y-6 font-mono text-[10px]">
                {intelFeed.map((intel, i) => (
                  <div key={i} className="border-l-2 border-destructive/30 pl-3 py-1 bg-destructive/5 rounded-r">
                    <div className="flex items-center gap-2 mb-1">
                      <Flame className="w-3 h-3 text-red-500 animate-bounce" />
                      <span className="text-destructive font-black">ALERT_LEVEL: ALPHA</span>
                    </div>
                    <div className="text-zinc-300 leading-relaxed hover-glitch">
                      {intel}
                    </div>
                    <div className="text-[8px] text-zinc-600 mt-2 uppercase tracking-tighter">
                      Timestamp: {new Date().toLocaleTimeString()} // Source: DARK_NET_G01
                    </div>
                  </div>
                ))}
              </div>
            </CardContent>
          </Card>
        </div>
      </div>
    </div>
  );
}
