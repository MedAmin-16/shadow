import { useState, useEffect } from "react";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Progress } from "@/components/ui/progress";
import { 
  ShieldAlert, 
  Ghost, 
  Zap, 
  Binary, 
  Lock, 
  Activity,
  Cpu,
  RefreshCw,
  Loader2,
  AlertTriangle,
  Shield,
  Brain
} from "lucide-react";
import { useToast } from "@/hooks/use-toast";

export function SentinelCore() {
  const { toast } = useToast();
  const [healingActive, setHealingActive] = useState(false);
  const [deceptionActive, setDeceptionActive] = useState(false);
  const [logs, setLogs] = useState<string[]>([]);
  const [modelIntegrity, setModelIntegrity] = useState(100);
  const [isPoisoned, setIsPoisoned] = useState(false);
  const [isAdapting, setIsAdapting] = useState(false);
  const [lastAttack, setLastAttack] = useState<string | null>(null);

  useEffect(() => {
    const handleAttack = (e: any) => {
      setIsAdapting(true);
      const type = e.detail.type;
      setLastAttack(type);
      
      const attackName = type.replace('_', ' ').toUpperCase();
      setLogs(prev => [`[SENTINEL] URGENT: Detecting ${attackName} vector. Adapting neural weights...`, ...prev].slice(-10));
      
      if (type === 'identity_theft') {
        setLogs(prev => [`[AUTH] Bio-Digital Identity check triggered. Verifying keystroke dynamics...`, ...prev].slice(-10));
      }
      
      if (type === 'quantum_breach') {
        setLogs(prev => [`[CRYPTO] PQC shielding active. Classical decryption attempt neutralized.`, ...prev].slice(-10));
      }

      if (type === 'psych_profiling') {
        setLogs(prev => [`[RECON] Anomalous behavioral patterns detected. CorrelationID: ${e.detail.correlationId}`, ...prev].slice(-10));
      }

      if (type === 'system_corruption') {
        setLogs(prev => [`[ASH] System corruption detected. Initializing restoration... ID: ${e.detail.correlationId}`, ...prev].slice(-10));
      }

      setTimeout(() => {
        setIsAdapting(false);
        setLogs(prev => [`[SENTINEL] Defense stabilized. Attack signature neutralized.`, ...prev].slice(-10));
      }, 8000);
    };
    window.addEventListener('attack_started', handleAttack);
    return () => window.removeEventListener('attack_started', handleAttack);
  }, []);


  const toggleHealing = () => {
    setHealingActive(!healingActive);
    toast({
      title: healingActive ? "Self-Healing Disabled" : "Autonomous Self-Healing Active",
      description: healingActive ? "Real-time virtual patching suspended." : "Sentinel is now shielding high-risk exploit paths.",
    });
  };

  const toggleDeception = () => {
    setDeceptionActive(!deceptionActive);
    toast({
      title: deceptionActive ? "Deception Offline" : "Adversarial Deception Online",
      description: deceptionActive ? "Honeypot environments decommissioned." : "Shadow Environment active. Trapping detected threats.",
    });
  };

  return (
    <div className="space-y-6">
      <div className="grid grid-cols-1 md:grid-cols-3 gap-6">
        <Card className={`bg-slate-900/50 border-2 transition-all duration-500 backdrop-blur-xl ${healingActive ? "border-emerald-500/50 shadow-[0_0_20px_rgba(16,185,129,0.2)]" : "border-slate-800"}`}>
          <CardHeader className="pb-2">
            <div className="flex items-center justify-between">
              <div className={`p-2 rounded-lg ${healingActive ? "bg-emerald-500/20" : "bg-slate-800"}`}>
                <ShieldAlert className={`w-6 h-6 ${healingActive ? "text-emerald-400 animate-pulse" : "text-slate-400"}`} />
              </div>
              <Badge variant={healingActive ? "default" : "outline"} className={healingActive ? "bg-emerald-500 text-white" : "text-slate-500"}>
                {healingActive ? "SHIELD ACTIVE" : "STANDBY"}
              </Badge>
            </div>
            <CardTitle className="text-lg mt-4 text-slate-200">Autonomous Self-Healing</CardTitle>
          </CardHeader>
          <CardContent className="space-y-4">
            <p className="text-xs text-slate-400 leading-relaxed">
              Real-time "Virtual Patching" middleware. Automatically blocks exploit paths before deployment.
            </p>
            <Button 
              onClick={toggleHealing}
              className={`w-full font-bold uppercase tracking-widest text-xs h-10 ${healingActive ? "bg-red-500/10 text-red-400 border border-red-500/50 hover:bg-red-500/20" : "bg-emerald-600 hover:bg-emerald-500 text-white shadow-lg shadow-emerald-600/20"}`}
            >
              {healingActive ? "Deactivate Shield" : "Initiate Auto-Heal"}
            </Button>
          </CardContent>
        </Card>

        <Card className={`bg-slate-900/50 border-2 transition-all duration-500 backdrop-blur-xl ${deceptionActive ? "border-purple-500/50 shadow-[0_0_20px_rgba(168,85,247,0.2)]" : "border-slate-800"}`}>
          <CardHeader className="pb-2">
            <div className="flex items-center justify-between">
              <div className={`p-2 rounded-lg ${deceptionActive ? "bg-purple-500/20" : "bg-slate-800"}`}>
                <Ghost className={`w-6 h-6 ${deceptionActive ? "text-purple-400 animate-bounce" : "text-slate-400"}`} />
              </div>
              <Badge variant={deceptionActive ? "default" : "outline"} className={deceptionActive ? "bg-purple-500 text-white" : "text-slate-500"}>
                {deceptionActive ? "HONEYPOT ACTIVE" : "OFFLINE"}
              </Badge>
            </div>
            <CardTitle className="text-lg mt-4 text-slate-200">Adversarial Deception</CardTitle>
          </CardHeader>
          <CardContent className="space-y-4">
            <p className="text-xs text-slate-400 leading-relaxed">
              Deploys honeypot environments that trap and analyze attacker behavior without exposing real assets.
            </p>
            <Button 
              onClick={toggleDeception}
              className={`w-full font-bold uppercase tracking-widest text-xs h-10 ${deceptionActive ? "bg-slate-800 text-slate-400 border border-slate-700 hover:bg-slate-700" : "bg-purple-600 hover:bg-purple-500 text-white shadow-lg shadow-purple-600/20"}`}
            >
              {deceptionActive ? "Disable Ghost" : "Deploy Honeypot"}
            </Button>
          </CardContent>
        </Card>

        <Card className={`bg-slate-900/50 border-2 transition-all duration-500 backdrop-blur-xl ${isAdapting ? "border-emerald-500 shadow-[0_0_30px_rgba(16,185,129,0.3)]" : "border-slate-800"}`}>
          <CardHeader className="pb-2">
            <div className="flex items-center gap-3">
              <div className={`p-2 rounded-lg ${isAdapting ? 'bg-emerald-500/20' : 'bg-blue-500/20'}`}>
                <Brain className={`w-6 h-6 ${isAdapting ? 'text-emerald-400 animate-pulse' : 'text-blue-400'}`} />
              </div>
              <CardTitle className="text-lg text-slate-200">AI Sentinel Core</CardTitle>
              {isAdapting && <Badge className="ml-auto bg-emerald-500 animate-bounce">ADAPTING</Badge>}
            </div>
          </CardHeader>
          <CardContent className="space-y-4">
            <div className="flex items-end justify-between">
              <div className="space-y-1">
                <p className="text-[10px] text-slate-500 uppercase tracking-widest font-bold">Model Integrity</p>
                <p className={`text-4xl font-black font-mono tracking-tighter ${isAdapting ? 'text-emerald-400' : modelIntegrity < 90 ? 'text-red-500' : 'text-blue-400'}`}>
                  {isAdapting ? '99.9%' : modelIntegrity.toFixed(1) + '%'}
                </p>
              </div>
              <div className="text-right">
                <p className="text-[10px] text-slate-500 uppercase font-bold">Threat Response</p>
                <p className={`text-sm font-bold ${isAdapting ? 'text-emerald-500' : 'text-slate-500'}`}>
                  {isAdapting ? 'MAX_DEFENSE' : 'MONITORING'}
                </p>
              </div>
            </div>
            <div className="space-y-2">
              <Progress value={isAdapting ? 100 : modelIntegrity} className={`h-1.5 ${isAdapting ? 'bg-emerald-950' : 'bg-slate-800'}`} />
              <div className="flex justify-between text-[9px] font-mono text-slate-500">
                <span>SENTINEL-LEVEL: 4</span>
                <span>STATUS: {isAdapting ? `RESPONDING_TO_${lastAttack?.toUpperCase()}` : isPoisoned ? "INTEGRITY_RECOVERY" : "SECURE"}</span>
              </div>
            </div>
          </CardContent>
        </Card>
      </div>

      <Card className="bg-slate-900/80 border-slate-700 border shadow-2xl overflow-hidden">
        <CardHeader className="border-b border-slate-700 py-3 flex-row items-center justify-between space-y-0">
          <div className="flex items-center gap-2">
            <Activity className="w-4 h-4 text-emerald-400" />
            <CardTitle className="text-xs font-bold text-slate-300 uppercase tracking-[0.2em]">Sentinel Intelligence Feed</CardTitle>
          </div>
          {isAdapting && <div className="text-[10px] text-emerald-400 animate-pulse font-mono font-bold">ADAPTING DEFENSES...</div>}
        </CardHeader>
        <CardContent className="p-4 bg-slate-950 font-mono text-[11px] h-48 overflow-y-auto custom-scrollbar space-y-1">
          {logs.length === 0 ? (
            <div className="h-full flex items-center justify-center text-slate-700 italic uppercase tracking-widest">
              Awaiting security events...
            </div>
          ) : (
            logs.map((log, i) => (
              <div key={i} className="flex gap-3 animate-in fade-in slide-in-from-left-2 duration-300">
                <span className="text-slate-600">[{new Date().toLocaleTimeString()}]</span>
                <span className={`${
                  log.includes("[HEAL]") || log.includes("SUCCESS") ? "text-emerald-400 font-bold" : 
                  log.includes("[GHOST]") || log.includes("DECEPTION") ? "text-purple-400" : 
                  log.includes("URGENT") || log.includes("ALERT") ? "text-red-400 animate-pulse" :
                  log.includes("[SENTINEL]") ? "text-blue-400" : 
                  "text-slate-400"
                }`}>
                  {log}
                </span>
              </div>
            ))
          )}
        </CardContent>
      </Card>
    </div>
  );
}
