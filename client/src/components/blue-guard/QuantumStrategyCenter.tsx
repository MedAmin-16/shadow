import { useState, useEffect } from "react";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Badge } from "@/components/ui/badge";
import { Shield, Zap, Cpu, AlertTriangle, CheckCircle2, ChevronRight } from "lucide-react";
import { useQuery } from "@tanstack/react-query";

export function QuantumStrategyCenter() {
  const [isUnderAttack, setIsUnderAttack] = useState(false);
  const { data: quantumData, isLoading } = useQuery<any>({
    queryKey: ["/api/quantum/status"],
  });

  useEffect(() => {
    const handleAttack = (e: any) => {
      if (e.detail.type === 'data_exfiltration') {
        setIsUnderAttack(true);
        setTimeout(() => setIsUnderAttack(false), 8000);
      }
    };
    window.addEventListener('attack_started', handleAttack);
    return () => window.removeEventListener('attack_started', handleAttack);
  }, []);

  if (isLoading || !quantumData) return null;

  const { status, timeline, vulnerableCerts } = quantumData;

  return (
    <Card className={`bg-slate-900/60 border-purple-500/30 backdrop-blur-xl relative overflow-hidden group transition-all duration-500 ${isUnderAttack ? 'ring-4 ring-purple-500 shadow-[0_0_30px_rgba(168,85,247,0.5)] scale-[1.02]' : ''}`}>
      {isUnderAttack && (
        <div className="absolute inset-0 bg-purple-500/10 animate-pulse pointer-events-none z-10" />
      )}
      <div className="absolute top-0 right-0 w-32 h-32 bg-purple-500/5 rounded-full blur-3xl -mr-16 -mt-16 group-hover:bg-purple-500/10 transition-all duration-700" />
      
      <CardHeader className="pb-2 border-b border-slate-800/50">
        <div className="flex items-center justify-between">
          <CardTitle className="text-purple-400 text-sm font-bold flex items-center gap-2 uppercase tracking-tighter">
            <Cpu className="w-4 h-4 animate-pulse" /> Encryption Strategy Center (PQC Migration)
          </CardTitle>
          <Badge className="bg-purple-500/10 text-purple-400 border-purple-500/20 text-[9px] font-black uppercase">
            UPGRADE ACTIVE
          </Badge>
        </div>
      </CardHeader>
      
      <CardContent className="p-4 space-y-6">
        <div className="grid grid-cols-2 gap-4">
          <div className="space-y-4">
            <div className="p-3 bg-slate-950/50 rounded-lg border border-slate-800/50">
              <p className="text-[10px] text-slate-500 uppercase font-black mb-1">Current Encryption Status</p>
              <div className="flex items-center gap-2">
                <Shield className="w-4 h-4 text-purple-400" />
                <p className="text-sm font-bold text-slate-100">{status.algorithm}</p>
              </div>
            </div>

            <div className="p-3 bg-slate-950/50 rounded-lg border border-slate-800/50">
              <p className="text-[10px] text-slate-500 uppercase font-black mb-1">Quantum Resistance Level</p>
              <div className="flex items-center justify-between mb-2">
                <span className="text-2xl font-black text-purple-500">{status.resistanceLevel}%</span>
                <Zap className="w-5 h-5 text-purple-400 animate-bounce" />
              </div>
              <div className="h-1.5 bg-slate-800 rounded-full overflow-hidden">
                <div 
                  className="h-full bg-gradient-to-r from-purple-600 to-purple-400 transition-all duration-1000"
                  style={{ width: `${status.resistanceLevel}%` }}
                />
              </div>
            </div>
          </div>

          <div className="space-y-2">
            <p className="text-[10px] text-slate-500 uppercase font-black mb-1">Quantum-Ready Analyzer</p>
            <div className="space-y-1 max-h-[140px] overflow-y-auto pr-2 custom-scrollbar">
              {vulnerableCerts.map((cert: any) => (
                <div key={cert.id} className="p-2 bg-slate-950/30 border border-slate-800 rounded flex items-center justify-between gap-2">
                  <div className="min-w-0">
                    <p className="text-[9px] font-bold text-slate-300 truncate">{cert.name}</p>
                    <p className="text-[7px] text-slate-500 uppercase font-black">{cert.risk}</p>
                  </div>
                  {cert.vulnerable ? (
                    <AlertTriangle className="w-3 h-3 text-red-500 shrink-0" />
                  ) : (
                    <CheckCircle2 className="w-3 h-3 text-emerald-500 shrink-0" />
                  )}
                </div>
              ))}
            </div>
          </div>
        </div>

        <div className="pt-2">
          <p className="text-[10px] text-slate-500 uppercase font-black mb-3">PQC Migration Path</p>
          <div className="flex items-center justify-between relative px-2">
            <div className="absolute top-1/2 left-0 right-0 h-0.5 bg-slate-800 -translate-y-1/2 z-0" />
            {timeline.map((item: any, i: number) => (
              <div key={i} className="relative z-10 flex flex-col items-center gap-1">
                <div className={`w-3 h-3 rounded-full border-2 ${
                  item.status === 'completed' ? 'bg-purple-500 border-purple-400' :
                  item.status === 'current' ? 'bg-slate-900 border-purple-500 animate-pulse' :
                  'bg-slate-900 border-slate-700'
                }`} />
                <span className={`text-[7px] font-black uppercase tracking-tighter ${
                  item.status === 'pending' ? 'text-slate-600' : 'text-slate-300'
                }`}>{item.step}</span>
              </div>
            ))}
          </div>
        </div>

        <div className="mt-2 p-2 bg-purple-500/5 border border-purple-500/20 rounded-lg flex items-center gap-2 animate-pulse">
          <Zap className="w-3 h-3 text-purple-400" />
          <p className="text-[9px] text-purple-300 font-bold uppercase tracking-widest">
            Quantum-Secure Handshake Active: CRYSTALS-Kyber verified
          </p>
        </div>
      </CardContent>
    </Card>
  );
}
