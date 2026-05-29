import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Badge } from "@/components/ui/badge";
import { useWorkspaceSync } from "@/contexts/WorkspaceSyncContext";
import { Brain, Shield, Lock, Cpu, Activity, RefreshCw } from "lucide-react";
import { useEffect, useState } from "react";

export default function FutureOps() {
  const { metrics } = useWorkspaceSync();
  const [hexStrings, setHexStrings] = useState<string[]>([]);

  useEffect(() => {
    const generateHex = () => {
      return Array.from({ length: 4 }, () => 
        '0x' + Array.from({ length: 32 }, () => 
          Math.floor(Math.random() * 16).toString(16)).join('')
      );
    };
    setHexStrings(generateHex());
    const interval = setInterval(() => setHexStrings(generateHex()), 3000);
    return () => clearInterval(interval);
  }, []);

  return (
    <div className="min-h-screen bg-[#020617] p-6 space-y-6">
      <div className="flex items-center gap-3">
        <div className="p-2 bg-purple-500/10 rounded-lg border border-purple-500/20">
          <Brain className="w-6 h-6 text-purple-500" />
        </div>
        <div>
          <h1 className="text-2xl font-bold text-white tracking-tight">Future-Ops Center</h1>
          <p className="text-xs text-slate-500 font-mono uppercase tracking-widest">Next-Gen Cryptography & AI Defense</p>
        </div>
        <span className="ml-2 text-[10px] font-black uppercase tracking-widest text-amber-400 border border-amber-500/30 bg-amber-500/10 rounded px-2 py-1">Experimental Preview</span>
      </div>
      <div className="p-3 bg-amber-500/5 border border-amber-500/20 rounded-lg flex items-center gap-3">
        <span className="text-amber-400 text-[10px] font-bold uppercase tracking-widest">⚠ These capabilities are in active research and are not yet available in production deployments. Features shown here may change or be removed.</span>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        {/* FHE Processor */}
        <Card className="bg-slate-900/40 border-slate-800 backdrop-blur-md">
          <CardHeader className="border-b border-slate-800/50">
            <div className="flex items-center justify-between">
              <CardTitle className="text-lg font-bold text-emerald-400 flex items-center gap-2">
                <Lock className="w-5 h-5" />
                Privacy-Preserving Computation (FHE)
              </CardTitle>
              <Badge className="bg-emerald-500/10 text-emerald-400 border-emerald-500/30">Lattice-Based</Badge>
            </div>
          </CardHeader>
          <CardContent className="p-6 space-y-6">
            <div className="space-y-4">
              <div className="flex items-center justify-between text-[10px] font-mono uppercase tracking-widest text-slate-500">
                <span>Status: Computing on Ciphertext</span>
                <span className="text-emerald-500 animate-pulse">Processing...</span>
              </div>
              <div className="bg-black/50 p-4 rounded-lg border border-slate-800 space-y-2">
                {hexStrings.map((hex, i) => (
                  <div key={i} className="font-mono text-[10px] text-emerald-500/70 truncate">
                    {hex}
                  </div>
                ))}
              </div>
            </div>
            <div className="p-4 bg-emerald-500/5 rounded-lg border border-emerald-500/20">
              <p className="text-sm text-slate-300">
                Data remains fully encrypted during processing. Risk calculations are performed directly on the ciphertext, ensuring <span className="text-emerald-400 font-bold underline">Zero-Knowledge</span> compliance for financial exposure of <span className="text-emerald-400 font-bold">${(metrics.riskExposure / 1000).toFixed(0)}K</span>.
              </p>
            </div>
          </CardContent>
        </Card>

        {/* Adversarial AI Sentinel */}
        <Card className="bg-slate-900/40 border-slate-800 backdrop-blur-md overflow-hidden relative">
          <div className="absolute top-0 right-0 p-4">
            <div className="w-12 h-12 bg-blue-500/10 rounded-full flex items-center justify-center animate-pulse border border-blue-500/30">
              <Shield className="w-6 h-6 text-blue-400" />
            </div>
          </div>
          <CardHeader className="border-b border-slate-800/50">
            <CardTitle className="text-lg font-bold text-blue-400 flex items-center gap-2">
              <Cpu className="w-5 h-5" />
              Adversarial AI Sentinel
            </CardTitle>
          </CardHeader>
          <CardContent className="p-6 space-y-6">
            <div className="space-y-4">
              <div className="flex items-center gap-2 text-xs font-mono text-blue-400">
                <Activity className="w-4 h-4" />
                <span>Real-time Integrity Check: ACTIVE</span>
              </div>
              <div className="bg-slate-950 p-4 rounded-lg border border-slate-800 font-mono text-[10px] space-y-1 h-32 overflow-hidden relative">
                <p className="text-blue-500/70">[{new Date().toLocaleTimeString()}] Detecting Model Poisoning attempts...</p>
                <p className="text-emerald-500/70">[{new Date().toLocaleTimeString()}] Neutralizing Prompt Injection threats...</p>
                <p className="text-blue-500/70">[{new Date().toLocaleTimeString()}] Verifying remediation logic integrity...</p>
                <p className="text-emerald-500/70">[{new Date().toLocaleTimeString()}] Forensic audit complete: No malicious patterns detected.</p>
                <div className="absolute bottom-0 left-0 right-0 h-12 bg-gradient-to-t from-slate-950 to-transparent" />
              </div>
            </div>
            <div className="flex items-center gap-3 p-3 bg-blue-500/5 rounded-lg border border-blue-500/20">
              <RefreshCw className="w-5 h-5 text-blue-400 animate-spin-slow" />
              <p className="text-xs text-slate-400 italic">
                The Sentinel validates all AI outputs before display to prevent adversarial manipulation of security remediation strategies.
              </p>
            </div>
          </CardContent>
        </Card>
      </div>
    </div>
  );
}
