import { useState } from "react";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Button } from "@/components/ui/button";
import { Badge } from "@/components/ui/badge";
import { 
  Zap, 
  Cpu, 
  UserX, 
  AlertTriangle, 
  RefreshCcw, 
  Play, 
  Activity,
  ShieldCheck
} from "lucide-react";
import { useMutation, useQuery } from "@tanstack/react-query";
import { apiRequest, queryClient } from "@/lib/queryClient";
import { useToast } from "@/hooks/use-toast";
import { PieChart, Pie, Cell, ResponsiveContainer, Label } from "recharts";

export function RedOpsCommand() {
  const { toast } = useToast();
  
  const { data: stats } = useQuery<any>({
    queryKey: ["/api/emulation/stats"],
    refetchInterval: 2000,
  });

  const attackMutation = useMutation({
    mutationFn: async (type: string) => {
      return apiRequest("POST", "/api/emulation/trigger", { type });
    },
    onSuccess: (data) => {
      queryClient.invalidateQueries({ queryKey: ["/api/strategic-feed"] });
      queryClient.invalidateQueries({ queryKey: ["/api/emulation/stats"] });
      toast({
        title: `Defense Test: ${data.attackType}`,
        description: `Status: ${data.status} | ID: ${data.correlationId}`,
      });
    }
  });

  const chartData = [
    { name: 'Blocked', value: stats?.blocked || 0, color: '#10b981' },
    { name: 'Attempted', value: (stats?.attempted || 0) - (stats?.blocked || 0), color: '#3b82f6' },
  ];

  if (stats?.attempted === 0) {
    chartData[1].value = 1; // Default state
    chartData[1].color = '#1e293b';
  }

  return (
    <Card className="bg-slate-900/80 border-red-500/20 backdrop-blur-xl relative overflow-hidden group">
      <div className="absolute top-0 right-0 w-32 h-32 bg-red-500/5 rounded-full blur-3xl -mr-16 -mt-16 group-hover:bg-red-500/10 transition-all duration-700" />
      
      <CardHeader className="pb-2 border-b border-slate-800/50">
        <div className="flex items-center justify-between">
          <CardTitle className="text-red-500 text-sm font-bold flex items-center gap-2 uppercase tracking-tighter">
            <Zap className="w-4 h-4" /> Defense Stress Tester
          </CardTitle>
          <Badge className="bg-red-500/10 text-red-400 border-red-500/20 text-[9px] font-black uppercase">
            EMULATION ENGINE ACTIVE
          </Badge>
        </div>
      </CardHeader>
      
      <CardContent className="p-4 space-y-6">
        <div className="grid grid-cols-2 gap-6">
          <div className="space-y-2">
            <p className="text-[10px] text-slate-500 uppercase font-black mb-3">Trigger Attack Sequence</p>
            <div className="grid grid-cols-1 gap-2">
              <Button 
                variant="outline" 
                size="sm" 
                className="justify-start gap-3 bg-slate-950/50 border-slate-800 hover:border-red-500/50 hover:bg-red-500/5 transition-all text-xs"
                onClick={() => attackMutation.mutate("ddos")}
                disabled={attackMutation.isPending}
              >
                <Activity className="w-3.5 h-3.5 text-blue-400" />
                DDoS Simulation
              </Button>
              <Button 
                variant="outline" 
                size="sm" 
                className="justify-start gap-3 bg-slate-950/50 border-slate-800 hover:border-purple-500/50 hover:bg-purple-500/5 transition-all text-xs"
                onClick={() => attackMutation.mutate("quantum_breach")}
                disabled={attackMutation.isPending}
              >
                <Cpu className="w-3.5 h-3.5 text-purple-400" />
                Quantum Breach Attempt
              </Button>
              <Button 
                variant="outline" 
                size="sm" 
                className="justify-start gap-3 bg-slate-950/50 border-slate-800 hover:border-emerald-500/50 hover:bg-emerald-500/5 transition-all text-xs"
                onClick={() => attackMutation.mutate("identity_theft")}
                disabled={attackMutation.isPending}
              >
                <UserX className="w-3.5 h-3.5 text-emerald-400" />
                Identity Spoofing (Bot Simulation)
              </Button>
              <Button 
                variant="outline" 
                size="sm" 
                className="justify-start gap-3 bg-slate-950/50 border-slate-800 hover:border-amber-500/50 hover:bg-amber-500/5 transition-all text-xs"
                onClick={() => attackMutation.mutate("psych_profiling")}
                disabled={attackMutation.isPending}
              >
                <AlertTriangle className="w-3.5 h-3.5 text-amber-400" />
                Behavioral Anomaly Trigger
              </Button>
              <Button 
                variant="outline" 
                size="sm" 
                className="justify-start gap-3 bg-slate-950/50 border-slate-800 hover:border-blue-500/50 hover:bg-blue-500/5 transition-all text-xs"
                onClick={() => attackMutation.mutate("system_corruption")}
                disabled={attackMutation.isPending}
              >
                <RefreshCcw className="w-3.5 h-3.5 text-blue-400" />
                System Integrity Test (Auto-Heal)
              </Button>
            </div>
          </div>

          <div className="flex flex-col items-center justify-center space-y-4">
            <p className="text-[10px] text-slate-500 uppercase font-black">Defensive Success Rate</p>
            <div className="h-[140px] w-full relative">
              <ResponsiveContainer width="100%" height="100%">
                <PieChart>
                  <Pie
                    data={chartData}
                    cx="50%"
                    cy="50%"
                    innerRadius={45}
                    outerRadius={60}
                    paddingAngle={5}
                    dataKey="value"
                  >
                    {chartData.map((entry, index) => (
                      <Cell key={`cell-${index}`} fill={entry.color} />
                    ))}
                    <Label 
                      value={`${stats?.successRate || 0}%`} 
                      position="center" 
                      fill="#fff" 
                      style={{ fontSize: '20px', fontWeight: '900' }}
                    />
                  </Pie>
                </PieChart>
              </ResponsiveContainer>
            </div>
            <div className="flex gap-4">
              <div className="text-center">
                <p className="text-[8px] text-slate-500 uppercase font-bold">Attempted</p>
                <p className="text-sm font-black text-slate-300">{stats?.attempted || 0}</p>
              </div>
              <div className="text-center">
                <p className="text-[8px] text-slate-500 uppercase font-bold">Blocked</p>
                <p className="text-sm font-black text-emerald-500">{stats?.blocked || 0}</p>
              </div>
            </div>
          </div>
        </div>

        <div className="p-3 bg-red-500/5 border border-red-500/20 rounded-lg flex items-center gap-3">
          <ShieldCheck className="w-4 h-4 text-red-500" />
          <p className="text-[10px] text-slate-400 italic">
            "Red-Ops Emulation allows for controlled stress-testing of the platform's autonomous defensive layers."
          </p>
        </div>
      </CardContent>
    </Card>
  );
}
