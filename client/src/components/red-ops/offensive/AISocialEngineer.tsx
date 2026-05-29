import { useState, useEffect } from "react";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { 
  Users, 
  Mail, 
  Target, 
  Zap, 
  Search,
  MessageSquare,
  Cpu
} from "lucide-react";

export function AISocialEngineer() {
  const [targetProfiling, setTargetProfiling] = useState(false);
  const [campaignReady, setCampaignReady] = useState(false);

  const startProfiling = () => {
    setTargetProfiling(true);
    console.log("[GROQ_ENGINE] Initiating Executive Profiling | Target: [REDACTED]");
    console.log("[GROQ_ENGINE] Scraping LinkedIn, GitHub, and Corporate Meta-Data...");
    
    setTimeout(() => {
      setTargetProfiling(false);
      setCampaignReady(true);
      console.log("[GROQ_ENGINE] Neural Analysis Complete. Generated Hyper-Personalized Phishing Payload.");
      console.log("[GROQ_ENGINE] Payload Signature: NEURAL_SCRAPE_v2");
    }, 3000);
  };

  return (
    <Card className="bg-zinc-950 border-red-900/30 shadow-2xl relative overflow-hidden">
      <div className="absolute top-0 right-0 p-2 opacity-10">
        <Users className="w-24 h-24 text-red-500" />
      </div>
      <CardHeader className="border-b border-red-900/20 pb-3">
        <div className="flex items-center gap-2">
          <Users className="w-5 h-5 text-red-500" />
          <CardTitle className="text-xs font-black text-red-500 uppercase tracking-[0.2em]">AI Social-Engineer</CardTitle>
        </div>
      </CardHeader>
      <CardContent className="p-6 space-y-6">
        <div className="space-y-4">
          <div className="flex items-center justify-between">
            <p className="text-[10px] text-zinc-500 uppercase font-bold tracking-widest">Target Selection</p>
            <Badge variant="outline" className="text-[9px] border-red-900/50 text-red-400">HYPER-PERSONALIZED</Badge>
          </div>
          
          <div className="p-4 bg-zinc-900/50 border border-zinc-800 rounded-lg space-y-3">
            <div className="flex items-center gap-3">
              <div className="w-10 h-10 rounded-full bg-red-950/50 border border-red-900/30 flex items-center justify-center">
                <Target className="w-5 h-5 text-red-500" />
              </div>
              <div>
                <p className="text-xs font-bold text-zinc-300">Executive Profiling Active</p>
                <p className="text-[10px] text-zinc-500">Scraping LinkedIn, GitHub, and Corporate Meta-Data...</p>
              </div>
            </div>
            
            {targetProfiling && (
              <div className="space-y-2 animate-pulse">
                <div className="h-1 w-full bg-zinc-800 rounded-full overflow-hidden">
                  <div className="h-full bg-red-600 w-2/3" />
                </div>
                <p className="text-[9px] text-red-500 font-mono">NEURAL_SCRAPE: FETCHING_INTERESTS_AND_WRITING_STYLE...</p>
              </div>
            )}
          </div>
        </div>

        <div className="grid grid-cols-2 gap-4">
          <div className="space-y-2">
            <p className="text-[10px] text-zinc-500 uppercase font-bold">Campaign Type</p>
            <div className="flex gap-2">
              <Badge className="bg-red-950 text-red-400 border border-red-900/50 text-[9px]">Spear-Phishing</Badge>
              <Badge className="bg-zinc-900 text-zinc-500 border border-zinc-800 text-[9px]">Whaling</Badge>
            </div>
          </div>
          <div className="space-y-2 text-right">
            <p className="text-[10px] text-zinc-500 uppercase font-bold">Engine</p>
            <p className="text-[10px] text-red-500 font-black tracking-tighter">GROQ-NEURAL-v2</p>
          </div>
        </div>

        {campaignReady && (
          <div className="p-3 bg-red-950/10 border border-red-900/20 rounded-lg space-y-2 animate-in slide-in-from-bottom-2">
            <div className="flex items-center gap-2">
              <Mail className="w-3 h-3 text-red-500" />
              <p className="text-[10px] font-bold text-red-400 uppercase">Payload Generated</p>
            </div>
            <p className="text-[10px] text-zinc-400 italic">"Your recent contribution to the [REDACTED] project requires immediate validation. Click here to..."</p>
          </div>
        )}

        <Button 
          onClick={startProfiling}
          disabled={targetProfiling}
          className="w-full bg-red-600 hover:bg-red-500 text-white font-black uppercase text-[10px] tracking-[0.2em] h-10"
        >
          {targetProfiling ? "Generating Persona..." : campaignReady ? "Launch Campaign" : "Begin Target Profiling"}
        </Button>
      </CardContent>
    </Card>
  );
}
