import { Card, CardContent } from "@/components/ui/card";
import { Badge } from "@/components/ui/badge";
import { Progress } from "@/components/ui/progress";
import { Activity, ShieldCheck, Zap, Lock } from "lucide-react";

export function BehavioralIDCard({ compact = false }: { compact?: boolean }) {
  if (compact) {
    return (
      <Card className="bg-[#0a0f1d]/80 border-[#1a2333] w-full overflow-hidden shadow-xl backdrop-blur-md">
        <CardContent className="p-3">
          <div className="flex flex-row items-center justify-between gap-6">
            <div className="flex items-center gap-3 min-w-[180px]">
              <div className="p-2 bg-[#00ffaa]/10 rounded-lg">
                <Activity className="w-4 h-4 text-[#00ffaa]" />
              </div>
              <div>
                <h3 className="text-xs font-bold text-white tracking-tight">Behavioral Intelligence</h3>
                <p className="text-[10px] text-[#00ffaa]/70 font-bold uppercase tracking-widest">Normal Admin</p>
              </div>
            </div>

            <div className="flex-1 max-w-xs space-y-1">
              <div className="flex justify-between items-end">
                <span className="text-[9px] text-slate-500 uppercase font-bold">Suspicion Score</span>
                <span className="text-sm font-black text-[#00ffaa]">0%</span>
              </div>
              <Progress value={0} className="h-1 bg-slate-800" />
            </div>

            <div className="flex items-center gap-4">
              <div className="bg-[#0d1526] border border-[#1e293b] rounded-lg px-3 py-1.5 flex items-center gap-3">
                <div className="flex flex-col">
                  <span className="text-[8px] text-slate-500 uppercase font-bold">Confidence</span>
                  <div className="flex items-center gap-1.5">
                    <ShieldCheck className="w-3 h-3 text-[#00ffaa]" />
                    <span className="text-xs font-bold text-white">50%</span>
                  </div>
                </div>
                <div className="w-px h-6 bg-slate-800" />
                <div className="flex flex-col">
                  <span className="text-[8px] text-slate-500 uppercase font-bold">Identity State</span>
                  <div className="flex items-center gap-1.5">
                    <Zap className="w-3 h-3 text-amber-500" />
                    <span className="text-xs font-bold text-white">Verified</span>
                  </div>
                </div>
              </div>

              <div className="hidden md:flex bg-black/40 rounded border border-[#1e293b] px-3 py-1.5 flex-col max-w-[150px]">
                <span className="text-[7px] text-amber-500 font-bold uppercase truncate">Ciphertext Blob</span>
                <span className="text-[7px] font-mono text-slate-500 truncate">eyJ2IjotMCwiNTI2NDYzM2I2NDYw...</span>
              </div>
            </div>
          </div>
        </CardContent>
      </Card>
    );
  }

  return (
    <Card className="bg-[#0a0f1d] border-[#1a2333] w-[350px] overflow-hidden shadow-2xl">
      <CardContent className="p-4 space-y-4">
        <div className="flex items-center justify-between">
          <div className="flex items-center gap-2">
            <Activity className="w-5 h-5 text-[#00ffaa]" />
            <h3 className="text-sm font-bold text-white tracking-tight">Behavioral ID Card</h3>
          </div>
          <span className="text-[10px] font-bold text-[#00ffaa] uppercase tracking-widest">Normal Admin</span>
        </div>

        <div className="space-y-1">
          <div className="flex justify-between items-end">
            <span className="text-[10px] text-slate-500 uppercase font-bold">Suspicion Score</span>
            <span className="text-xl font-black text-[#00ffaa]">0%</span>
          </div>
          <Progress value={0} className="h-1 bg-slate-800" />
        </div>

        <div className="bg-[#0d1526] border border-[#1e293b] rounded-lg p-3 space-y-2">
          <div className="flex items-center justify-between">
            <span className="text-[9px] font-black text-slate-400 uppercase tracking-tighter">Privacy-Preserving Analytics</span>
            <Badge variant="outline" className="text-[8px] bg-[#00ffaa]/10 text-[#00ffaa] border-[#00ffaa]/20 px-1 py-0">SECURE HOMOMORPHIC</Badge>
          </div>
          
          <div className="space-y-1">
            <div className="flex justify-between text-[8px]">
              <span className="text-slate-500">Scheme:</span>
              <span className="text-[#00ffaa] font-mono">BFV (Simulated SEAL)</span>
            </div>
            <div className="flex justify-between text-[8px]">
              <span className="text-slate-500">Mode:</span>
              <span className="text-[#00ffaa] font-mono uppercase">Full Homomorphic Encryption</span>
            </div>
          </div>

          <div className="bg-black/40 rounded p-1.5 font-mono text-[7px] break-all text-amber-500/80 border border-amber-500/10">
            <span className="text-amber-500 font-bold block mb-0.5">CIPHERTEXT_BLOB:</span>
            cyJ2IjotMCwiNTI2NDYzM2I2NDYwM2I2MzIzMjUyYmZlYTMzYTM2YTMz...
          </div>
        </div>

        <div className="grid grid-cols-2 gap-3">
          <div className="bg-[#0d1526] border border-[#1e293b] rounded-lg p-2.5 space-y-1">
            <span className="text-[8px] text-slate-500 uppercase font-bold block">Confidence</span>
            <div className="flex items-center gap-1.5">
              <ShieldCheck className="w-3 h-3 text-[#00ffaa]" />
              <span className="text-sm font-bold text-white">50%</span>
            </div>
          </div>
          <div className="bg-[#0d1526] border border-[#1e293b] rounded-lg p-2.5 space-y-1">
            <span className="text-[8px] text-slate-500 uppercase font-bold block">Identity State</span>
            <div className="flex items-center gap-1.5">
              <Zap className="w-3 h-3 text-amber-500" />
              <span className="text-sm font-bold text-white">Verified</span>
            </div>
          </div>
        </div>

        <div className="space-y-1">
          <span className="text-[9px] text-slate-500 uppercase font-black tracking-widest">Threat DNA (Shady Commands)</span>
          <div className="flex gap-2 mt-2">
            <div className="flex-1 bg-black/40 border border-slate-800 rounded px-2 py-1.5 text-[10px] text-slate-400 font-mono">
              Simulate command...
            </div>
            <button className="bg-[#00ffaa] text-black text-[10px] font-bold px-3 py-1.5 rounded hover:bg-[#00cc88] transition-colors uppercase tracking-tighter">
              Exec
            </button>
          </div>
        </div>
      </CardContent>
    </Card>
  );
}
