import { useState, useEffect } from "react";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Fingerprint, Activity, ShieldCheck, User } from "lucide-react";

export function BioDigitalIdentity({ compact = false }: { compact?: boolean }) {
  const [rhythmMatch, setRhythmMatch] = useState(98.4);
  const [status, setStatus] = useState("VERIFIED");
  const [isVerifying, setIsVerifying] = useState(false);
  const [isOpen, setIsOpen] = useState(false);

  useEffect(() => {
    const handleAttack = (e: any) => {
      if (e.detail.type === 'cred_stuffing') {
        setIsVerifying(true);
        setStatus("VERIFYING_BIOMETRICS");
        setTimeout(() => {
          setIsVerifying(false);
          setStatus("VERIFIED");
        }, 8000);
      }
    };
    window.addEventListener('attack_started', handleAttack);
    return () => window.removeEventListener('attack_started', handleAttack);
  }, [isVerifying]);

  const suspicionScore = status === "VERIFIED" ? 0 : status === "ANOMALY_DETECTED" ? 45 : 85;

  // Contextual Display: Only show full card if audited (verifying) or suspicion > 0
  if (!compact && !isVerifying && suspicionScore === 0) {
    return null;
  }

  if (compact) {
    return (
      <div className="relative">
        <div 
          className="flex items-center gap-1.5 px-2 py-1 bg-slate-900/50 border border-slate-800 rounded-md cursor-pointer hover:border-amber-500/50 transition-all group"
          onClick={() => setIsOpen(!isOpen)}
        >
          <Fingerprint className={`w-3 h-3 ${status === "VERIFIED" ? "text-emerald-400" : "text-amber-400 animate-pulse"}`} />
          <span className="text-[9px] font-black text-slate-300 uppercase tracking-tighter">Identity: {status}</span>
          {suspicionScore > 0 && (
            <Badge className="absolute -top-1 -right-1 h-3 min-w-3 px-0.5 text-[7px] bg-red-500 border-none flex items-center justify-center animate-bounce">
              !
            </Badge>
          )}
        </div>
        
        {isOpen && (
          <div className="fixed top-20 right-4 w-80 z-[100] animate-in fade-in slide-in-from-right-4 duration-300">
             <Card className="bg-slate-900/95 border-amber-500/20 shadow-2xl backdrop-blur-xl border-l-4 border-l-amber-500/50 overflow-hidden">
                <CardHeader className="border-b border-amber-500/10 bg-amber-500/5 py-3">
                  <div className="flex items-center justify-between">
                    <div className="flex items-center gap-2">
                      <Fingerprint className="w-4 h-4 text-amber-500" />
                      <CardTitle className="text-[10px] font-black text-amber-500 uppercase tracking-widest">Behavioral ID Card</CardTitle>
                    </div>
                    <Button variant="ghost" size="sm" className="h-5 w-5 p-0 text-slate-500 hover:text-white" onClick={() => setIsOpen(false)}>×</Button>
                  </div>
                </CardHeader>
                <CardContent className="p-4 space-y-4">
                  <div className="flex items-center justify-between">
                    <div className="space-y-0.5">
                      <p className="text-[8px] text-amber-500/60 uppercase font-black tracking-tighter">Behavioral Analysis</p>
                      <div className="flex items-center gap-1.5">
                        <User className="w-3 h-3 text-slate-400" />
                        <p className="text-xs font-bold text-slate-200">Executive-ID: JS-492</p>
                      </div>
                    </div>
                    <Badge variant="outline" className={`text-[8px] font-black px-1.5 py-0 ${
                      status === "VERIFIED" ? "border-emerald-500/30 text-emerald-400 bg-emerald-500/5" : 
                      status === "VERIFYING_BIOMETRICS" ? "border-blue-500/30 text-blue-400 animate-pulse" :
                      "border-red-500/30 text-red-400 bg-red-500/5 animate-pulse"
                    }`}>
                      {status}
                    </Badge>
                  </div>

                  <div className="space-y-3">
                    <div className="p-3 rounded-lg bg-slate-950/50 border border-slate-800 space-y-2">
                      <div className="flex justify-between items-end">
                        <div>
                          <p className="text-[8px] uppercase font-black text-slate-500">
                            User Rhythm Match
                          </p>
                          <p className="text-xl font-black text-slate-100">
                            {isVerifying ? '99.9%' : rhythmMatch.toFixed(1) + '%'}
                          </p>
                        </div>
                        <Activity className={`w-5 h-5 ${isVerifying ? 'text-blue-400' : 'text-amber-500/50 animate-pulse'}`} />
                      </div>
                      <div className="h-1 w-full bg-slate-800 rounded-full overflow-hidden">
                        <div 
                          className={`h-full transition-all duration-1000 ${isVerifying ? 'bg-blue-500' : 'bg-amber-500'}`}
                          style={{ width: `${isVerifying ? 99.9 : rhythmMatch}%` }}
                        />
                      </div>
                    </div>
                  </div>

                  <div className={`p-2 rounded flex items-center justify-between bg-amber-500/10 border border-amber-500/20`}>
                    <span className="text-[8px] font-black text-amber-500 uppercase tracking-widest">
                      Continuous Auth Active
                    </span>
                    <ShieldCheck className="w-3 h-3 text-amber-500" />
                  </div>
                </CardContent>
             </Card>
          </div>
        )}
      </div>
    );
  }

  return (
    <Card className="bg-slate-900/50 border-amber-500/20 shadow-2xl overflow-hidden relative group backdrop-blur-xl border-l-4 border-l-amber-500/50">
      <CardHeader className="border-b border-amber-500/10 bg-amber-500/5">
        <div className="flex items-center gap-2">
          <Fingerprint className="w-5 h-5 text-amber-500" />
          <CardTitle className="text-xs font-black text-amber-500 uppercase tracking-widest">Behavioral ID Card</CardTitle>
        </div>
      </CardHeader>
      <CardContent className="p-6 space-y-6">
        <div className="flex items-center justify-between">
          <div className="space-y-1">
            <p className="text-[10px] text-amber-500/60 uppercase font-bold tracking-tighter">Behavioral Analysis</p>
            <div className="flex items-center gap-2">
              <User className="w-4 h-4 text-slate-400" />
              <p className="text-sm font-bold text-slate-100 tracking-tight">Executive-ID: JS-492</p>
            </div>
          </div>
          <Badge className={`text-[9px] font-black border-none px-2 py-0.5 ${
            status === "VERIFIED" ? "bg-emerald-500/10 text-emerald-400 border border-emerald-500/20" : 
            status === "VERIFYING_BIOMETRICS" ? "bg-blue-500 text-white animate-bounce" :
            "bg-red-500/10 text-red-400 border border-red-500/20 animate-pulse"
          }`}>
            {status}
          </Badge>
        </div>

        <div className="space-y-4">
          <div className="p-4 rounded-xl bg-slate-950/50 border border-slate-800 space-y-4">
            <div className="flex justify-between items-end">
              <div>
                <p className="text-[10px] uppercase font-black text-slate-500">
                  {isVerifying ? 'Verifying Neural Weights' : 'User Rhythm Match'}
                </p>
                <p className="text-3xl font-black text-slate-100">
                  {isVerifying ? '99.9%' : rhythmMatch.toFixed(1) + '%'}
                </p>
              </div>
              <Activity className={`w-8 h-8 ${isVerifying ? 'text-blue-400' : 'text-amber-500/50 animate-pulse'}`} />
            </div>
            <div className="h-1.5 w-full bg-slate-800 rounded-full overflow-hidden">
              <div 
                className={`h-full transition-all duration-1000 ${isVerifying ? 'bg-blue-500' : 'bg-amber-500'}`}
                style={{ width: `${isVerifying ? 99.9 : rhythmMatch}%` }}
              />
            </div>
          </div>
        </div>

        <div className="p-3 rounded-lg flex items-center justify-between bg-amber-500/10 border border-amber-500/20">
          <span className="text-[10px] font-black text-amber-500 uppercase tracking-widest">
            Continuous Auth Active
          </span>
          <ShieldCheck className="w-4 h-4 text-amber-500" />
        </div>
      </CardContent>
    </Card>
  );
}


