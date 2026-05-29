import { useState, useEffect } from "react";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Play, RotateCcw, FileText, ChevronRight, HardDrive, Shield, AlertCircle } from "lucide-react";
import { Button } from "@/components/ui/button";
import { Badge } from "@/components/ui/badge";

export function IncidentReplay() {
  const [isPlaying, setIsPlaying] = useState(false);
  const [step, setStep] = useState(0);

  const attackSteps = [
    { time: "00:01", action: "RECON", detail: "Attacker scanned port 443", status: "detected", blue: "RECONNAISSANCE_LOGGED" },
    { time: "00:04", action: "EXPLOIT", detail: "SQL Injection attempt on /api/login", status: "blocked", blue: "INTERCEPT" },
    { time: "00:06", action: "LATERAL", detail: "Attempted pivot to internal DB", status: "blocked", blue: "CONTAIN" },
    { time: "00:08", action: "EXFIL", detail: "Data extraction attempt detected", status: "blocked", blue: "NEUTRALIZE" },
  ];

  useEffect(() => {
    if (isPlaying) {
      const interval = setInterval(() => {
        setStep(prev => (prev < attackSteps.length - 1 ? prev + 1 : prev));
      }, 2000);
      return () => clearInterval(interval);
    }
  }, [isPlaying]);

  return (
    <Card className="bg-black border-slate-800 shadow-2xl">
      <CardHeader className="border-b border-slate-900 flex-row items-center justify-between py-3">
        <CardTitle className="text-xs font-black text-slate-400 uppercase tracking-widest flex items-center gap-2">
          <RotateCcw className="w-4 h-4 text-red-500" /> Incident Replay Engine
        </CardTitle>
        <div className="flex gap-2">
          <Button 
            size="sm" 
            variant="outline" 
            onClick={() => { setIsPlaying(true); setStep(0); }}
            className="h-7 text-[10px] border-red-900/50 text-red-400 hover:bg-red-900/20"
          >
            <Play className="w-3 h-3 mr-1" /> Replay
          </Button>
          <Button 
            size="sm" 
            variant="outline" 
            className="h-7 text-[10px] border-slate-800 text-slate-400"
            onClick={() => {
              const date = new Date().toISOString().split('T')[0];
              const report = `
================================================================================
SHADOWTWIN | EDR FORENSICS POST-MORTEM REPORT
================================================================================
DATE: ${date}
INCIDENT ID: INC-7729-ALPHA
STATUS: NEUTRALIZED
--------------------------------------------------------------------------------

[1] ATTACKER PROFILING
- ORIGIN: 192.168.1.45 (Spoofed via Multi-Hop Proxy)
- PERSONA: State-Sponsored Actor (Tier 1)
- EGO PROFILE: Professional / Stoic
- RISK LEVEL: 92% (High Persistence)

[2] AI-HIVE THREAT SYNC
- THREAT FEED: ACTIVE
- INGESTED SIGNATURES: 4,821 (Last 60s)
- MATCH FOUND: SQLi-Adversarial-Pattern-v9

[3] INCIDENT TIMELINE
- 00:01 | RECONNAISSANCE | Attacker scanned port 443
- 00:04 | EXPLOITATION  | SQL Injection attempt on /api/login
- 00:06 | CONTAINMENT   | AI-Sentinel isolated node 192.168.1.45
- 00:08 | NEUTRALIZATION| Attack source blacklisted globally

[4] DEFENSIVE COUNTER-MEASURES
- PROTOCOL: GIANT-SLAYER ACTIVE
- ACTION: Zero-Trust Node Isolation (Node-B7)
- STATUS: Virtual Patch Deployed (InjectionFilter v2.4)

================================================================================
REPORT AUTHENTICITY: AI-VERIFIED | [SYSTEM ENGINE: VERIFIED]
================================================================================`;
              const blob = new Blob([report], { type: 'text/plain' });
              const url = URL.createObjectURL(blob);
              const a = document.createElement('a');
              a.href = url;
              a.download = `ShadowTwin_EDR_Forensics_${date}.txt`;
              a.click();
            }}
          >
            <FileText className="w-3 h-3 mr-1" /> Export EDR
          </Button>
        </div>
      </CardHeader>
      <CardContent className="p-6">
        <div className="relative space-y-4">
          <div className="absolute left-4 top-0 bottom-0 w-px bg-slate-800" />
          
          {attackSteps.map((s, i) => (
            <div 
              key={i} 
              className={`relative pl-10 transition-all duration-500 ${i <= step ? "opacity-100 translate-x-0" : "opacity-20 translate-x-4"}`}
            >
              <div className={`absolute left-[13px] top-1 w-2.5 h-2.5 rounded-full border-2 border-black ${
                i <= step ? (s.status === 'blocked' ? 'bg-red-500' : 'bg-emerald-500') : 'bg-slate-800'
              }`} />
              <div className="space-y-1">
                <div className="flex items-center gap-2">
                  <span className="text-[10px] font-mono text-slate-600">{s.time}</span>
                  <span className="text-xs font-black text-slate-300 uppercase">{s.action}</span>
                  <ChevronRight className="w-3 h-3 text-slate-600" />
                  <span className="text-[10px] font-bold text-blue-400 uppercase tracking-tighter">{s.blue}</span>
                  {i === step && isPlaying && <Badge className="bg-red-500/10 text-red-500 text-[8px] h-4 animate-pulse">REPLAYING</Badge>}
                </div>
                <p className="text-[10px] text-slate-500 font-mono">{s.detail}</p>
              </div>
            </div>
          ))}
        </div>
      </CardContent>
    </Card>
  );
}
