import { useState, useEffect } from "react";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { 
  Zap, 
  Activity, 
  Crosshair, 
  ShieldX,
  Radio,
  Share2,
  Lock
} from "lucide-react";

export function GhostSwarm() {
  const [active, setActive] = useState(false);
  const [agents, setAgents] = useState(0);

  useEffect(() => {
    if (active) {
      const interval = setInterval(() => {
        setAgents(prev => prev < 482 ? prev + Math.floor(Math.random() * 20) : 482);
      }, 500);
      return () => clearInterval(interval);
    } else {
      setAgents(0);
    }
  }, [active]);

  return (
    <Card className="bg-zinc-950 border-red-900/30 shadow-2xl relative h-[450px] overflow-hidden">
      <CardHeader className="border-b border-red-900/20 pb-3">
        <div className="flex items-center gap-2">
          <Share2 className="w-5 h-5 text-red-500" />
          <CardTitle className="text-xs font-black text-red-500 uppercase tracking-[0.2em]">Ghost-Swarm Attack</CardTitle>
        </div>
      </CardHeader>
      <CardContent className="p-6 space-y-6">
        {/* Predator-Heat-Map Visualization */}
        <div className="relative h-48 bg-zinc-900/50 rounded-xl border border-zinc-800 overflow-hidden">
          <div className="absolute inset-0 opacity-40">
            {/* Grid Lines */}
            <div className="w-full h-full grid grid-cols-10 grid-rows-10 border border-zinc-800/20" />
          </div>
          
          <div className="absolute inset-0 flex items-center justify-center">
            {/* Heat Blobs */}
            {[...Array(active ? 12 : 0)].map((_, i) => (
              <div 
                key={i}
                className="absolute w-12 h-12 rounded-full blur-2xl animate-pulse"
                style={{
                  backgroundColor: i % 2 === 0 ? '#ef4444' : '#f97316',
                  top: `${Math.random() * 80}%`,
                  left: `${Math.random() * 80}%`,
                  opacity: 0.3
                }}
              />
            ))}
            
            {/* Active Agents (Pixels) */}
            <div className="grid grid-cols-20 gap-1 opacity-60">
              {[...Array(active ? 100 : 0)].map((_, i) => (
                <div key={i} className="w-1 h-1 bg-red-500 rounded-sm animate-ping" style={{ animationDelay: `${Math.random() * 2}s` }} />
              ))}
            </div>
          </div>

          <div className="absolute bottom-2 right-2 flex items-center gap-2 bg-black/60 px-2 py-1 rounded border border-red-900/50">
            <div className="w-1.5 h-1.5 rounded-full bg-red-500 animate-pulse" />
            <p className="text-[9px] text-red-500 font-mono font-bold">{agents} GHOST AGENTS ACTIVE</p>
          </div>
          
          <div className="absolute top-2 left-2">
            <p className="text-[8px] text-zinc-500 font-mono uppercase tracking-widest">DECENTRALIZED_PAYLOAD_SPLIT: ACTIVE</p>
          </div>
        </div>

        <div className="space-y-4">
          <div className="flex items-center justify-between">
            <div className="flex items-center gap-2">
              <ShieldX className="w-4 h-4 text-red-500" />
              <p className="text-[10px] text-zinc-300 font-black uppercase">FW Bypass Status</p>
            </div>
            <p className="text-[10px] text-emerald-500 font-black uppercase tracking-widest">Invisibility 99%</p>
          </div>

          <div className="p-3 bg-zinc-900 border border-zinc-800 rounded-lg space-y-2">
            <div className="flex items-center justify-between">
              <span className="text-[9px] text-zinc-500 uppercase font-bold">Latency Per Agent</span>
              <span className="text-[10px] text-red-400 font-mono">14,200ms (Slow-Burn)</span>
            </div>
            <div className="h-0.5 w-full bg-zinc-800 rounded-full overflow-hidden">
              <div className="h-full bg-red-900 w-full animate-pulse" />
            </div>
          </div>
        </div>

        <div className="grid grid-cols-2 gap-4">
          <div className="p-2 bg-black border border-zinc-800 rounded text-center">
            <p className="text-[8px] text-zinc-600 uppercase">Detection Risk</p>
            <p className="text-[10px] text-emerald-500 font-black uppercase">Negligible</p>
          </div>
          <div className="p-2 bg-black border border-zinc-800 rounded text-center">
            <p className="text-[8px] text-zinc-600 uppercase">Payload Integrity</p>
            <p className="text-[10px] text-red-500 font-black uppercase">Verified</p>
          </div>
        </div>

        <Button 
          onClick={() => {
            const nextActive = !active;
            setActive(nextActive);
            if (nextActive) {
              console.log("[GHOST_SWARM] Initializing Decentralized Agent Handshake...");
              console.log("[GHOST_SWARM] Splitting Payload into 482 Micro-Packets...");
              console.log("[GHOST_SWARM] Establishing ultra-slow latency tunnel (14.2s burn)...");
            }
          }}
          className={`w-full font-black uppercase text-[10px] tracking-[0.2em] h-10 ${
            active ? "bg-red-950 text-red-500 border border-red-900/50 shadow-[0_0_20px_rgba(239,68,68,0.2)]" : "bg-red-600 hover:bg-red-500"
          }`}
        >
          {active ? "TERMINATE SWARM" : "COMMENCE DECENTRALIZED ATTACK"}
        </Button>
      </CardContent>
    </Card>
  );
}
