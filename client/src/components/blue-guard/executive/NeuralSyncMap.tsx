import { useState, useEffect } from "react";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Globe, Shield, Zap, Share2 } from "lucide-react";

export function NeuralSyncMap() {
  const [activeNodes, setActiveNodes] = useState(14);

  useEffect(() => {
    const interval = setInterval(() => {
      // Logic to reflect real-time status variability
      setActiveNodes(prev => {
        const delta = Math.random() > 0.5 ? 1 : -1;
        const next = Math.max(12, Math.min(18, prev + delta));
        console.log(`[NEURAL_SYNC] Global Node Update: ${next} Active | Latency: ${Math.floor(Math.random() * 20 + 30)}ms`);
        return next;
      });
    }, 10000);
    return () => clearInterval(interval);
  }, []);

  return (
    <Card className="bg-white border-amber-200 shadow-xl overflow-hidden relative min-h-[400px]">
      <div className="absolute inset-0 bg-[radial-gradient(circle_at_50%_50%,rgba(217,119,6,0.03),transparent)]" />
      <CardHeader className="border-b border-amber-100 bg-amber-50/30 relative z-10">
        <div className="flex items-center justify-between">
          <div className="flex items-center gap-2">
            <Globe className="w-5 h-5 text-amber-600" />
            <CardTitle className="text-xs font-black text-amber-800 uppercase tracking-widest">Global Threat Intelligence Network</CardTitle>
          </div>
          <div className="flex items-center gap-2 bg-white px-2 py-0.5 rounded border border-amber-100">
            <Share2 className="w-3 h-3 text-amber-600 animate-pulse" />
            <span className="text-[9px] font-black text-amber-700">LIVE: {activeNodes} NODES</span>
          </div>
        </div>
      </CardHeader>
      <CardContent className="p-0 h-[400px] relative">
        {/* Simple Global Map Visualization with CSS/Divs */}
        <div className="absolute inset-0 flex items-center justify-center opacity-20">
          <Globe className="w-64 h-64 text-amber-200 stroke-1" />
        </div>

        {/* Intelligence Nodes */}
        <div className="absolute inset-0 z-10">
          {[
            { top: "30%", left: "20%", city: "San Francisco" },
            { top: "40%", left: "75%", city: "London" },
            { top: "65%", left: "45%", city: "Singapore" },
            { top: "50%", left: "30%", city: "New York" }
          ].map((node, i) => (
            <div 
              key={i} 
              className="absolute group cursor-pointer"
              style={{ top: node.top, left: node.left }}
            >
              <div className="w-3 h-3 bg-amber-600 rounded-full animate-ping absolute inset-0" />
              <div className="w-3 h-3 bg-amber-600 rounded-full border-2 border-white relative z-20" />
              <div className="absolute top-4 left-0 bg-white/90 backdrop-blur shadow-lg border border-amber-100 p-2 rounded hidden group-hover:block min-w-[120px] z-30">
                <p className="text-[10px] font-black text-amber-800">{node.city} NODE</p>
                <div className="flex items-center gap-1 mt-1">
                  <Zap className="w-2 h-2 text-amber-500" />
                  <p className="text-[8px] text-slate-500">Threat Data Ingest: Active</p>
                </div>
              </div>
            </div>
          ))}

          {/* Connection Lines (Simulated) */}
          <svg className="absolute inset-0 w-full h-full pointer-events-none opacity-40">
            <line x1="20%" y1="30%" x2="75%" y2="40%" stroke="#d97706" strokeWidth="1" strokeDasharray="4 2" className="animate-pulse" />
            <line x1="75%" y1="40%" x2="45%" y2="65%" stroke="#d97706" strokeWidth="1" strokeDasharray="4 2" />
            <line x1="45%" y1="65%" x2="30%" y2="50%" stroke="#d97706" strokeWidth="1" strokeDasharray="4 2" />
          </svg>
        </div>

        <div className="absolute bottom-6 left-6 right-6 grid grid-cols-3 gap-4 z-20">
          {[
            { label: "Threat Ingest", val: "~12 GB/hr" },
            { label: "Sync Latency", val: "42ms" },
            { label: "Peer Trust", val: "Grade A+" }
          ].map(stat => (
            <div key={stat.label} className="bg-white/90 backdrop-blur border border-amber-100 p-2 rounded shadow-sm">
              <p className="text-[8px] text-amber-600 uppercase font-black">{stat.label}</p>
              <p className="text-[10px] text-slate-800 font-bold">{stat.val}</p>
            </div>
          ))}
        </div>
      </CardContent>
    </Card>
  );
}
