import { useState, useEffect } from "react";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Progress } from "@/components/ui/progress";
import { Badge } from "@/components/ui/badge";
import { Shield, Zap, Database, Globe } from "lucide-react";
import { useQuery, useMutation } from "@tanstack/react-query";
import { apiRequest } from "@/lib/queryClient";

interface ExfiltrationStatus {
  bytesLeaked: number;
  protocol: 'DNS' | 'ICMP';
  target: string;
  progress: number;
  status: 'active' | 'standby' | 'completed' | 'error';
}

export function ExfiltrationTracker() {
  const { data: status, refetch } = useQuery<ExfiltrationStatus>({
    queryKey: ["/api/red-ops/exfiltration/status"],
    refetchInterval: (query) => (query.state.data?.status === 'active' ? 1000 : false),
  });

  const startMutation = useMutation({
    mutationFn: async (params: { protocol: string; target: string }) => {
      await apiRequest("POST", "/api/red-ops/exfiltration/start", params);
    },
    onSuccess: () => refetch(),
  });

  return (
    <Card className="bg-zinc-950 border-red-900/20">
      <CardHeader className="pb-2 border-b border-red-900/10">
        <CardTitle className="text-[10px] font-black text-red-400 uppercase tracking-widest flex items-center gap-2">
          <Zap className="w-3 h-3" /> Exfiltration Simulator
        </CardTitle>
      </CardHeader>
      <CardContent className="p-4 space-y-4">
        {status?.status === 'standby' || status?.status === 'completed' ? (
          <div className="grid grid-cols-2 gap-2">
            <button 
              onClick={() => startMutation.mutate({ protocol: 'DNS', target: 'exfil.shadowtwin.internal' })}
              className="p-2 border border-red-900/30 rounded bg-red-500/5 hover:bg-red-500/10 text-[9px] uppercase font-bold text-red-400 flex flex-col items-center gap-1"
            >
              <Globe className="w-4 h-4" />
              DNS Tunnel
            </button>
            <button 
              onClick={() => startMutation.mutate({ protocol: 'ICMP', target: '10.0.0.5' })}
              className="p-2 border border-red-900/30 rounded bg-red-500/5 hover:bg-red-500/10 text-[9px] uppercase font-bold text-red-400 flex flex-col items-center gap-1"
            >
              <Zap className="w-4 h-4" />
              ICMP Stealth
            </button>
          </div>
        ) : (
          <div className="space-y-3">
            <div className="flex justify-between items-center text-[10px]">
              <span className="text-zinc-500 uppercase tracking-wider">Protocol: <span className="text-red-400 font-bold">{status?.protocol}</span></span>
              <Badge variant="outline" className="text-[8px] bg-red-500/10 text-red-500 border-red-500/30 animate-pulse">
                IN_PROGRESS
              </Badge>
            </div>
            
            <div className="space-y-1">
              <div className="flex justify-between text-[9px] text-zinc-400">
                <span>PROGRESS</span>
                <span>{status?.progress}%</span>
              </div>
              <Progress value={status?.progress} className="h-1 bg-red-900/20" />
            </div>

            <div className="grid grid-cols-2 gap-2 mt-2">
              <div className="p-2 bg-black/40 border border-red-900/10 rounded">
                <span className="text-[8px] text-zinc-600 block uppercase">Leaked</span>
                <span className="text-xs font-mono text-red-400">{status?.bytesLeaked} B</span>
              </div>
              <div className="p-2 bg-black/40 border border-red-900/10 rounded">
                <span className="text-[8px] text-zinc-600 block uppercase">Target</span>
                <span className="text-[9px] font-mono text-zinc-400 truncate">{status?.target}</span>
              </div>
            </div>
          </div>
        )}

        <div className="pt-2 border-t border-red-900/10">
          <div className="text-[8px] text-zinc-600 uppercase flex items-center gap-1">
            <Shield className="w-2.5 h-2.5 text-emerald-500" /> Stealth Mimicry: Active (Jitter 500ms)
          </div>
        </div>
      </CardContent>
    </Card>
  );
}
