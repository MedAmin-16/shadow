import { useState, useMemo } from "react";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { 
  Cpu, 
  AlertCircle, 
  Terminal, 
  ShieldAlert,
  Zap,
  Activity,
  Layers
} from "lucide-react";

export function NeuralPoisoner() {
  const [poisoning, setPoisoning] = useState(false);

  return (
    <Card className="bg-zinc-950 border-red-900/30 shadow-2xl relative h-[450px] overflow-hidden">
      <CardHeader className="border-b border-red-900/20 pb-3">
        <div className="flex items-center gap-2">
          <Cpu className="w-5 h-5 text-red-500" />
          <CardTitle className="text-xs font-black text-red-500 uppercase tracking-[0.2em]">Neural-Poisoner</CardTitle>
        </div>
      </CardHeader>
      <CardContent className="p-6 space-y-6">
        {/* Neural Net Visualization */}
        <div className="relative h-40 bg-zinc-900/50 rounded-xl border border-zinc-800 overflow-hidden group">
          <div className="absolute inset-0 flex items-center justify-center">
            <div className="grid grid-cols-5 gap-8">
              {[1, 2, 3, 4, 5].map(col => (
                <div key={col} className="flex flex-col gap-4">
                  {[1, 2, 3].map(node => (
                    <div 
                      key={`${col}-${node}`} 
                      className={`w-3 h-3 rounded-full transition-all duration-1000 ${
                        poisoning ? "bg-red-500 shadow-[0_0_10px_rgba(239,68,68,0.8)] animate-pulse" : "bg-zinc-800"
                      }`}
                    />
                  ))}
                </div>
              ))}
            </div>
            
            {/* SVG Connections */}
            <svg className="absolute inset-0 w-full h-full opacity-20 pointer-events-none">
              <path d="M 50 40 L 150 80 L 250 40" stroke={poisoning ? "#ef4444" : "#27272a"} strokeWidth="1" fill="none" />
              <path d="M 50 120 L 150 80 L 250 120" stroke={poisoning ? "#ef4444" : "#27272a"} strokeWidth="1" fill="none" />
              {poisoning && <circle cx="150" cy="80" r="2" fill="#ef4444" className="animate-ping" />}
            </svg>
          </div>
          
          <div className="absolute top-2 left-2">
            <p className="text-[8px] text-zinc-600 font-mono tracking-widest uppercase">Target Model: LLM_CORE_v9</p>
          </div>
        </div>

        <div className="space-y-4">
          <div className="flex items-center justify-between">
            <div className="flex items-center gap-2">
              <ShieldAlert className="w-4 h-4 text-red-500" />
              <p className="text-[10px] text-zinc-300 font-black uppercase">Vulnerability Focus</p>
            </div>
            <Badge className="bg-red-600/10 text-red-500 border-red-500/20 text-[9px]">CRITICAL</Badge>
          </div>

          <div className="grid grid-cols-2 gap-3">
            {[
              { name: "Prompt Injection", status: "Active" },
              { name: "Model Poisoning", status: "Testing" },
              { name: "Weights Hijack", status: "Standby" },
              { name: "Data Leakage", status: "Ready" }
            ].map(item => (
              <div key={item.name} className="p-2 bg-zinc-900 border border-zinc-800 rounded flex justify-between items-center group hover:border-red-900/50 transition-colors">
                <span className="text-[10px] text-zinc-500 group-hover:text-zinc-300">{item.name}</span>
                <div className={`w-1.5 h-1.5 rounded-full ${item.status === 'Active' ? 'bg-red-500 animate-pulse' : 'bg-zinc-800'}`} />
              </div>
            ))}
          </div>
        </div>

        <div className="p-3 bg-red-950/10 border border-red-900/20 rounded-lg">
          <div className="flex items-center justify-between mb-2">
            <p className="text-[9px] text-red-400 font-black uppercase">Poisoning Intensity</p>
            <span className="text-[10px] text-red-500 font-mono">94.2% Success</span>
          </div>
          <div className="h-1 w-full bg-zinc-800 rounded-full overflow-hidden">
            <div 
              className="h-full bg-red-600 transition-all duration-1000" 
              style={{ width: poisoning ? '94.2%' : '12%' }} 
            />
          </div>
        </div>

        <Button 
          onClick={() => {
            const nextPoisoning = !poisoning;
            setPoisoning(nextPoisoning);
            if (nextPoisoning) {
              console.log("[NEURAL_POISONER] Initializing Adversarial Noise Injection...");
              console.log("[NEURAL_POISONER] Target Model: LLM_CORE_v9 | Vector: PROMPT_INJECTION");
            }
          }}
          className={`w-full font-black uppercase text-[10px] tracking-[0.2em] h-10 ${
            poisoning ? "bg-zinc-800 text-red-500 border border-red-900/50" : "bg-red-600 hover:bg-red-500"
          }`}
        >
          {poisoning ? "CEASE POISONING" : "INITIALIZE NEURAL ATTACK"}
        </Button>
      </CardContent>
    </Card>
  );
}
