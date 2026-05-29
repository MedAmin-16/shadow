import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Progress } from "@/components/ui/progress";
import { Badge } from "@/components/ui/badge";
import { useQuery, useMutation } from "@tanstack/react-query";
import { ShieldAlert, ShieldCheck, Zap, Activity } from "lucide-react";
import { BarChart, Bar, XAxis, YAxis, Tooltip, ResponsiveContainer } from "recharts";
import { apiRequest, queryClient } from "@/lib/queryClient";
import { useState } from "react";
import { Input } from "@/components/ui/input";
import { Button } from "@/components/ui/button";

export function PsychProfilingWidget() {
  const [command, setCommand] = useState("");

  const { data: profiling, isLoading } = useQuery({
    queryKey: ["/api/psych-profiling/status"],
  });

  const commandMutation = useMutation({
    mutationFn: async (cmd: string) => {
      const res = await apiRequest("POST", "/api/psych-profiling/command", { command: cmd });
      return res.json();
    },
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ["/api/psych-profiling/status"] });
      setCommand("");
    },
  });

  if (isLoading) return <div className="h-64 animate-pulse bg-slate-900/50 rounded-lg" />;

  const isHighRisk = profiling?.suspicionScore > 70;

  return (
    <Card className="bg-slate-950 border-slate-800 border-t-2 border-t-[#00ffaa]">
      <CardHeader className="flex flex-row items-center justify-between pb-2">
        <CardTitle className="text-sm font-medium flex items-center gap-2">
          <Activity className="h-4 w-4 text-[#00ffaa]" />
          Behavioral ID Card
        </CardTitle>
        <Badge variant={isHighRisk ? "destructive" : "outline"} className={!isHighRisk ? "text-[#00ffaa] border-[#00ffaa]/30" : ""}>
          {profiling?.profile || "Normal Admin"}
        </Badge>
      </CardHeader>
      <CardContent>
        <div className="space-y-4">
          <div className="flex justify-between items-end mb-1">
            <span className="text-xs text-slate-400">Suspicion Score</span>
            <span className={`text-xl font-bold ${isHighRisk ? "text-red-500" : "text-[#00ffaa]"}`}>
              {Math.round(profiling?.suspicionScore || 0)}%
            </span>
          </div>
          <Progress value={profiling?.suspicionScore} className="h-1.5" />
          
          <div className="bg-slate-900/80 p-3 rounded-lg border border-[#00ffaa]/20 mt-2">
            <div className="flex justify-between items-center mb-2">
              <span className="text-[10px] text-slate-400 uppercase font-bold tracking-widest">Privacy-Preserving Analytics</span>
              <Badge variant="outline" className="text-[8px] bg-[#00ffaa]/10 text-[#00ffaa] border-[#00ffaa]/30 uppercase">Secure Homomorphic</Badge>
            </div>
            <div className="space-y-1">
              <div className="flex justify-between text-[9px] font-mono">
                <span className="text-slate-500">Scheme:</span>
                <span className="text-[#00ffaa]">BFV (Simulated SEAL)</span>
              </div>
              <div className="flex justify-between text-[9px] font-mono">
                <span className="text-slate-500">Mode:</span>
                <span className="text-[#00ffaa]">Full Homomorphic Encryption</span>
              </div>
              {profiling?.encryptedScore && (
                <div className="mt-2 p-1.5 bg-black rounded border border-slate-800 font-mono text-[8px] text-slate-500 break-all leading-tight">
                  <span className="text-amber-500 block mb-1">CIPHERTEXT_BLOB:</span>
                  {profiling.encryptedScore.substring(0, 100)}...
                </div>
              )}
            </div>
          </div>

          <div className="grid grid-cols-2 gap-4 pt-2">
            <div className="bg-slate-900/50 p-3 rounded-lg border border-slate-800">
              <span className="text-[10px] text-slate-500 uppercase">Confidence</span>
              <div className="flex items-center gap-2 mt-1">
                <ShieldCheck className="h-4 w-4 text-[#00ffaa]" />
                <span className="text-sm font-bold">{profiling?.confidence || 100}%</span>
              </div>
            </div>
            <div className="bg-slate-900/50 p-3 rounded-lg border border-slate-800">
              <span className="text-[10px] text-slate-500 uppercase">Identity State</span>
              <div className="flex items-center gap-2 mt-1">
                <Zap className={`h-4 w-4 ${isHighRisk ? "text-red-500" : "text-amber-500"}`} />
                <span className="text-sm font-bold">{isHighRisk ? "Compromised" : "Verified"}</span>
              </div>
            </div>
          </div>

          <div className="pt-4">
            <span className="text-xs text-slate-400 mb-2 block font-medium uppercase tracking-tighter">Threat DNA (Shady Commands)</span>
            <div className="h-32 w-full mt-2">
              <ResponsiveContainer width="100%" height="100%">
                <BarChart data={profiling?.threatDNA || []}>
                  <XAxis dataKey="name" hide />
                  <YAxis hide />
                  <Tooltip 
                    contentStyle={{ backgroundColor: '#020617', border: '1px solid #1e293b' }}
                    itemStyle={{ color: '#00ffaa' }}
                  />
                  <Bar dataKey="value" fill="#00ffaa" radius={[2, 2, 0, 0]} />
                </BarChart>
              </ResponsiveContainer>
            </div>
          </div>

          <div className="flex gap-2 pt-2">
            <Input 
              placeholder="Simulate command..." 
              value={command}
              onChange={(e) => setCommand(e.target.value)}
              className="bg-black border-slate-800 text-xs"
              onKeyDown={(e) => e.key === 'Enter' && commandMutation.mutate(command)}
            />
            <Button 
              size="sm" 
              onClick={() => commandMutation.mutate(command)}
              disabled={commandMutation.isPending || !command}
              className="bg-[#00ffaa] text-black hover:bg-[#00cc88]"
            >
              Exec
            </Button>
          </div>
        </div>
      </CardContent>
    </Card>
  );
}
