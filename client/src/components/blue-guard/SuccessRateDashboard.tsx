import { useState, useMemo, useEffect } from "react";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Badge } from "@/components/ui/badge";
import { 
  BarChart, 
  Bar, 
  XAxis, 
  YAxis, 
  Tooltip, 
  ResponsiveContainer,
  Cell
} from "recharts";
import { Shield } from "lucide-react";

export function SuccessRateDashboard() {
  const [data, setData] = useState([
    { name: 'DDoS', blocked: 1240, attempted: 1240 },
    { name: 'Quantum', blocked: 85, attempted: 85 },
    { name: 'Identity', blocked: 412, attempted: 412 },
    { name: 'Psych', blocked: 156, attempted: 156 },
    { name: 'System', blocked: 34, attempted: 34 },
  ]);

  useEffect(() => {
    let pending: Record<string, number> = {};
    let rafId: number | null = null;

    const flush = () => {
      if (Object.keys(pending).length === 0) return;
      const batch = { ...pending };
      pending = {};
      setData(prev => prev.map(item =>
        batch[item.name]
          ? { ...item, blocked: item.blocked + batch[item.name], attempted: item.attempted + batch[item.name] }
          : item
      ));
      rafId = null;
    };

    const handleAttack = (e: any) => {
      const type = e.detail.type;
      const nameMap: Record<string, string> = {
        ddos: 'DDoS',
        quantum_breach: 'Quantum',
        identity_theft: 'Identity',
        psych_profiling: 'Psych',
        system_corruption: 'System'
      };
      const label = nameMap[type];
      if (label) {
        pending[label] = (pending[label] ?? 0) + 1;
        if (rafId === null) rafId = requestAnimationFrame(flush);
      }
    };

    window.addEventListener('attack_started', handleAttack);
    return () => {
      window.removeEventListener('attack_started', handleAttack);
      if (rafId !== null) cancelAnimationFrame(rafId);
    };
  }, []);

  const totalAttempted = data.reduce((acc, curr) => acc + curr.attempted, 0);
  const totalBlocked = data.reduce((acc, curr) => acc + curr.blocked, 0);

  return (
    <Card className="bg-slate-950/50 border-slate-800 backdrop-blur-xl h-full">
      <CardHeader className="pb-2">
        <div className="flex items-center justify-between">
          <div className="flex items-center gap-2">
            <Shield className="w-4 h-4 text-emerald-400" />
            <CardTitle className="text-slate-200 text-sm font-bold uppercase tracking-widest">Defensive Success Rate</CardTitle>
          </div>
          <Badge className="bg-emerald-500/10 text-emerald-400 border-emerald-500/20 text-[10px] font-black">
            100% NEUTRALIZED
          </Badge>
        </div>
      </CardHeader>
      <CardContent className="pt-4 space-y-6">
        <div className="grid grid-cols-2 gap-4">
          <div className="p-3 bg-slate-900/50 border border-slate-800 rounded-lg text-center">
            <p className="text-[10px] text-slate-500 uppercase font-black mb-1">Total Attempts</p>
            <p className="text-2xl font-black text-slate-100 font-mono" data-testid="text-total-attempts">{totalAttempted}</p>
          </div>
          <div className="p-3 bg-slate-900/50 border border-emerald-500/20 rounded-lg text-center">
            <p className="text-[10px] text-emerald-500 uppercase font-black mb-1">Neutralized</p>
            <p className="text-2xl font-black text-emerald-400 font-mono" data-testid="text-neutralized-count">{totalBlocked}</p>
          </div>
        </div>

        <div className="h-[200px] w-full">
          <ResponsiveContainer width="100%" height="100%">
            <BarChart data={data}>
              <XAxis 
                dataKey="name" 
                stroke="#64748b" 
                fontSize={10} 
                tickLine={false} 
                axisLine={false}
              />
              <YAxis hide />
              <Tooltip 
                cursor={{ fill: 'rgba(255,255,255,0.05)' }}
                contentStyle={{ backgroundColor: '#020617', border: '1px solid #1e293b', borderRadius: '8px' }}
                itemStyle={{ fontSize: '10px', fontWeight: 'bold' }}
              />
              <Bar dataKey="blocked" radius={[4, 4, 0, 0]}>
                {data.map((entry, index) => (
                  <Cell key={`cell-${index}`} fill={entry.name === 'System' ? '#ef4444' : '#10b981'} fillOpacity={0.8} />
                ))}
              </Bar>
            </BarChart>
          </ResponsiveContainer>
        </div>
      </CardContent>
    </Card>
  );
}
