import { useState, useEffect, useMemo } from "react";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { 
  Shield, 
  Orbit, 
  Fingerprint, 
  UserSearch, 
  Mic2, 
  Video, 
  Zap, 
  Activity,
  Scan,
  Database,
  Lock,
  Eye,
  Radar,
  ShieldAlert
} from "lucide-react";
import { useToast } from "@/hooks/use-toast";

import { IncidentReplay } from "./IncidentReplay";

export function InvisibleFortress() {
  const { toast } = useToast();
  const [mtdActive, setMtdActive] = useState(false);
  const [quarantineActive, setQuarantineActive] = useState(false);
  const [rotationCount, setRotationCount] = useState(0);
  const [attackerProfile, setAttackerProfile] = useState<{
    persona: string;
    ego: string;
    risk: number;
    strategy: string;
  } | null>(null);
  const [deepfakeProb, setDeepfakeProb] = useState(12);

  // MTD Rotation Simulation
  useEffect(() => {
    if (mtdActive) {
      const interval = setInterval(() => {
        const entropySeed = Math.random().toString(36).substring(7);
        setRotationCount(prev => prev + 1);
        toast({
          title: "MTD Rotation Complete",
          description: `Network addresses and port mappings have been rotated.`,
        });
      }, 120000);
      return () => clearInterval(interval);
    }
  }, [mtdActive, toast]);

  // Behavioral Analysis Simulation
  useEffect(() => {
    const personas = [
      { persona: "Script Kiddie", ego: "High (Seeking Validation)", risk: 24, strategy: "Redirect to high-interaction honeypot" },
      { persona: "State-Sponsored Actor", ego: "Low (Professional/Stoic)", risk: 92, strategy: "Silent trace and containment" },
      { persona: "Hacktivist", ego: "Medium (Ideologically Driven)", risk: 55, strategy: "Serve decoy data corpus" },
    ];
    
    const interval = setInterval(() => {
      const selected = personas[Math.floor(Math.random() * personas.length)];
      setAttackerProfile(selected);
    }, 12000);
    
    return () => clearInterval(interval);
  }, []);

  return (
    <div className="space-y-6 animate-in fade-in duration-700">
      <div className="flex items-center justify-between bg-red-950/20 border border-red-900/30 p-4 rounded-xl">
        <div className="flex items-center gap-3">
          <div className="p-2 bg-red-600/20 rounded-lg">
            <ShieldAlert className="w-6 h-6 text-red-500 animate-pulse" />
          </div>
          <div>
            <h3 className="text-sm font-black text-red-500 uppercase tracking-widest">Advanced Defense Protocol</h3>
            <p className="text-[10px] text-zinc-500 font-mono italic">Zero-Trust Enforcement / Moving Target Defense / Forensic Replay</p>
          </div>
        </div>
        <div className="flex items-center gap-4">
          <div className="text-right">
            <p className="text-[10px] text-zinc-500 uppercase font-black">Defense Sync</p>
            <p className="text-xs font-mono text-emerald-500">ACTIVE</p>
          </div>
        </div>
      </div>
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        {/* Moving Target Defense (MTD) */}
        <Card className="bg-black border-slate-800 shadow-2xl relative overflow-hidden h-[400px]">
          <div className="absolute inset-0 bg-[radial-gradient(circle_at_50%_50%,rgba(59,130,246,0.05),transparent)] pointer-events-none" />
          <CardHeader className="border-b border-slate-900 pb-3 flex-row items-center justify-between space-y-0">
            <div className="flex items-center gap-2">
              <Orbit className={`w-5 h-5 text-blue-500 ${mtdActive ? 'animate-spin' : ''}`} />
              <CardTitle className="text-xs font-bold text-slate-400 uppercase tracking-widest">Moving Target Defense (MTD)</CardTitle>
            </div>
            <Badge variant={mtdActive ? "default" : "outline"} className={mtdActive ? "bg-blue-600 text-[10px]" : "text-[10px] text-slate-600 border-slate-800"}>
              {mtdActive ? "MTD: ROTATING" : "MTD: STATIC"}
            </Badge>
          </CardHeader>
          <CardContent className="p-6 flex flex-col items-center justify-center space-y-8">
            <div className="relative w-48 h-48 flex items-center justify-center">
              {/* Network Map Visualization */}
              <div className="absolute inset-0 border-2 border-slate-800 rounded-full animate-pulse" />
              <div className="absolute inset-4 border border-blue-500/20 rounded-full animate-ping" />
              
              <div className="relative grid grid-cols-2 gap-4">
                {[1, 2, 3, 4].map(node => (
                  <div key={node} className={`w-10 h-10 rounded bg-slate-900 border flex items-center justify-center transition-all duration-1000 ${
                    mtdActive ? "border-blue-500/50 shadow-[0_0_10px_rgba(59,130,246,0.3)] scale-110" : "border-slate-800"
                  }`}>
                    <Database className={`w-4 h-4 ${mtdActive ? "text-blue-400" : "text-slate-600"}`} />
                  </div>
                ))}
              </div>

              {/* Shifting Elements */}
              {mtdActive && [1, 2, 3].map(i => (
                <div 
                  key={i}
                  className="absolute w-2 h-2 bg-blue-500 rounded-full"
                  style={{
                    animation: `orbit ${i * 3}s linear infinite`,
                    top: '50%',
                    left: '50%',
                    transform: `rotate(${i * 120}deg) translateX(80px)`
                  }}
                />
              ))}
            </div>

            <div className="text-center space-y-4">
              <p className="text-[10px] text-slate-500 uppercase font-mono">Architecture Rotation #{rotationCount}</p>
              <div className="flex flex-col gap-2">
                <Button 
                  onClick={() => setMtdActive(!mtdActive)}
                  className={`h-9 px-8 font-black uppercase text-[10px] tracking-widest w-full ${
                    mtdActive ? "bg-slate-800 text-blue-400 border border-blue-500/50" : "bg-blue-600 hover:bg-blue-500"
                  }`}
                >
                  {mtdActive ? "Stop MTD" : "Activate MTD"}
                </Button>
                <Button 
                  onClick={() => {
                    setQuarantineActive(!quarantineActive);
                    if (!quarantineActive) {
                      console.log("[ZERO_TRUST] Digital Quarantine Triggered | Isolating Node-B7");
                      toast({
                        title: "Node Contained",
                        description: "Suspicious node has been isolated via Zero-Trust protocol.",
                        variant: "destructive"
                      });
                    }
                  }}
                  variant="outline"
                  className={`h-9 px-8 font-black uppercase text-[10px] tracking-widest w-full border-red-900/50 text-red-500 hover:bg-red-950 ${
                    quarantineActive ? "bg-red-900/20" : ""
                  }`}
                >
                  {quarantineActive ? "Release Node" : "Digital Quarantine"}
                </Button>
              </div>
            </div>
          </CardContent>
        </Card>

        {/* Psychological Attacker Profiling */}
        <Card className="bg-black border-slate-800 shadow-2xl flex flex-col">
          <CardHeader className="border-b border-slate-900 pb-3">
            <div className="flex items-center gap-2">
              <Fingerprint className="w-5 h-5 text-purple-500" />
              <CardTitle className="text-xs font-bold text-slate-400 uppercase tracking-widest">Behavioral Threat Analysis</CardTitle>
            </div>
          </CardHeader>
          <CardContent className="p-4 flex-1 space-y-4">
            {attackerProfile ? (
              <div className="space-y-4 animate-in zoom-in-95 duration-500">
                <div className="p-4 bg-slate-900/50 border border-purple-500/30 rounded-xl space-y-3">
                  <div className="flex items-center justify-between">
                    <UserSearch className="w-8 h-8 text-purple-400" />
                    <div className="text-right">
                      <p className="text-[10px] text-slate-500 uppercase font-bold">Persona</p>
                      <p className="text-sm font-bold text-slate-200">{attackerProfile.persona}</p>
                    </div>
                  </div>
                  
                  <div className="grid grid-cols-2 gap-2">
                    <div className="p-2 bg-black border border-slate-800 rounded">
                      <p className="text-[8px] text-slate-500 uppercase">Ego Profile</p>
                      <p className="text-[10px] text-slate-300 font-bold">{attackerProfile.ego}</p>
                    </div>
                    <div className="p-2 bg-black border border-slate-800 rounded text-right">
                      <p className="text-[8px] text-slate-500 uppercase">Risk Level</p>
                      <p className={`text-[10px] font-black ${attackerProfile.risk > 70 ? 'text-red-500' : 'text-amber-500'}`}>{attackerProfile.risk}%</p>
                    </div>
                  </div>
                </div>

                <div className="space-y-2">
                  <h4 className="text-[10px] font-bold text-slate-500 uppercase flex items-center gap-2">
                    <Scan className="w-3 h-3 text-purple-400" />
                    Recommended Response
                  </h4>
                  <div className="p-3 bg-purple-500/5 border border-purple-500/20 rounded-lg">
                    <p className="text-xs text-purple-300 leading-relaxed font-mono italic">
                      "Pattern: {attackerProfile.persona}. Recommended action: {attackerProfile.strategy}."
                    </p>
                  </div>
                </div>

                <div className="p-3 bg-black border border-slate-900 rounded-lg">
                  <p className="text-[9px] text-slate-500 uppercase font-bold mb-2">Signature Behavior</p>
                  <div className="flex flex-wrap gap-1">
                    {["High Error Rate", "Standard Tools", "Persistent", "Predictable"].map(tag => (
                      <Badge key={tag} className="bg-slate-900 border-slate-800 text-[8px] h-4">{tag}</Badge>
                    ))}
                  </div>
                </div>
              </div>
            ) : (
              <div className="h-full flex flex-col items-center justify-center text-center space-y-2 opacity-50">
                <Radar className="w-8 h-8 text-slate-700 animate-spin-slow" />
                <p className="text-[10px] text-slate-600 uppercase font-bold">Awaiting Threat Signature...</p>
              </div>
            )}
          </CardContent>
        </Card>

        {/* Real-Time Deepfake Sentinel (Agent-V) */}
        <Card className="bg-black border-slate-800 shadow-2xl">
          <CardHeader className="border-b border-slate-900 pb-3 flex-row items-center justify-between space-y-0">
            <div className="flex items-center gap-2">
              <Eye className="w-5 h-5 text-emerald-500" />
              <div>
                <CardTitle className="text-xs font-bold text-slate-400 uppercase tracking-widest">Deepfake & Synthetic Media Detection</CardTitle>
                <span className="inline-block mt-1 text-[9px] font-black uppercase tracking-widest text-amber-400 border border-amber-500/30 bg-amber-500/10 rounded px-1 py-0.5">Experimental</span>
              </div>
            </div>
            <Zap className="w-3 h-3 text-amber-500" />
          </CardHeader>
          <CardContent className="p-4 space-y-6">
            <div className="p-4 bg-emerald-500/5 border border-emerald-500/20 rounded-2xl flex flex-col items-center space-y-4">
              <div className="relative">
                <div className="w-24 h-24 rounded-full border-4 border-emerald-500/20 flex items-center justify-center relative">
                  <Video className="w-8 h-8 text-emerald-400" />
                  <div className="absolute -inset-2 border border-emerald-500/30 rounded-full animate-ping" />
                </div>
                <div className="absolute bottom-0 right-0 p-1.5 bg-emerald-500 rounded-full border-2 border-black">
                  <Mic2 className="w-3 h-3 text-black" />
                </div>
              </div>
              
              <div className="w-full space-y-1 text-center">
                <p className="text-[10px] text-slate-500 uppercase font-bold">Deepfake Probability</p>
                <p className={`text-4xl font-black font-mono tracking-tighter ${deepfakeProb > 50 ? 'text-red-500 animate-pulse' : 'text-emerald-400'}`}>
                  {deepfakeProb}%
                </p>
                <div className="h-1 w-full bg-slate-900 rounded-full overflow-hidden">
                  <div 
                    className={`h-full transition-all duration-1000 ${deepfakeProb > 50 ? 'bg-red-500' : 'bg-emerald-500'}`}
                    style={{ width: `${deepfakeProb}%` }}
                  />
                </div>
              </div>
            </div>

            <div className="space-y-3">
              <p className="text-[10px] text-slate-500 uppercase font-black tracking-widest border-b border-slate-900 pb-1">Biometric Analysis</p>
              <div className="grid grid-cols-2 gap-3">
                {[
                  { label: "Voice Latency", val: "Normal (12ms)" },
                  { label: "Facial Artifacts", val: "None Detected" },
                  { label: "Neural Audio", val: "Natural Wave" },
                  { label: "Eye Blink Sync", val: "99.8% Match" }
                ].map(item => (
                  <div key={item.label} className="p-2 bg-slate-900/50 border border-slate-800 rounded">
                    <p className="text-[8px] text-slate-500 uppercase">{item.label}</p>
                    <p className="text-[10px] text-slate-200 font-bold">{item.val}</p>
                  </div>
                ))}
              </div>
            </div>

            <div className="p-3 bg-blue-500/5 border border-blue-500/20 rounded-lg flex items-center justify-between">
              <div className="flex items-center gap-2">
                <Lock className="w-3 h-3 text-blue-400" />
                <span className="text-[10px] text-blue-300 font-bold uppercase tracking-widest">End-to-End Verified</span>
              </div>
              <Activity className="w-3 h-3 text-blue-400 animate-pulse" />
            </div>
          </CardContent>
        </Card>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <IncidentReplay />
        {/* Black-Ops Command Log */}
        <Card className="bg-black border-slate-800 overflow-hidden h-full">
          <div className="p-2 bg-slate-900 flex items-center justify-between px-4 border-b border-slate-800">
            <div className="flex items-center gap-2">
              <div className="w-2 h-2 rounded-full bg-red-500 animate-pulse" />
              <span className="text-[10px] font-black text-slate-400 uppercase tracking-[0.3em]">Advanced Defense Terminal // Live Feed</span>
            </div>
            <span className="text-[10px] font-mono text-slate-600">DRIVER: GROQ-LPU-v4</span>
          </div>
          <CardContent className="p-4 h-full bg-slate-950 font-mono text-[11px] text-slate-500 overflow-y-auto custom-scrollbar">
            <div className="space-y-1">
              <p className="text-blue-500/70">[$] INITIALIZING MOVING TARGET DEFENSE SUBSYSTEM...</p>
              <p className="text-purple-500/70">[$] DEEPFAKE DETECTION: MONITORING AUDIO/VIDEO CHANNELS...</p>
              <p className="text-slate-600">[$] BEHAVIORAL ANALYSIS: MONITORING ACTIVE SESSIONS...</p>
              <p className="text-emerald-500/70">[$] SYNTHETIC MEDIA ANALYSIS: 12% PROBABILITY — NO ACTION REQUIRED.</p>
              <p className="text-slate-600">[$] MTD ADDRESS ROTATION: COMPLETE.</p>
              <p className="text-red-500">[$] THREAT INTELLIGENCE: UPDATING GLOBAL INDICATOR FEED...</p>
              {quarantineActive && <p className="text-red-400 font-bold animate-pulse">[$] ALERT: NODE ISOLATION ACTIVE — NODE-B7 QUARANTINED</p>}
            </div>
          </CardContent>
        </Card>
      </div>
    </div>
  );
}
