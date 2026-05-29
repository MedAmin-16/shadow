import { useState, useMemo, useEffect } from "react";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Badge } from "@/components/ui/badge";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { ShieldCheck, TrendingUp, DollarSign, Activity } from "lucide-react";
import { useQuery } from "@tanstack/react-query";

export function EconomicProtectionLayer() {
  const [industry, setIndustry] = useState("technology");
  const [isUpdating, setIsUpdating] = useState(false);

  useEffect(() => {
    const handleAttack = (e: any) => {
      setIsUpdating(true);
      setTimeout(() => setIsUpdating(false), 8000);
    };
    window.addEventListener('attack_started', handleAttack);
    return () => window.removeEventListener('attack_started', handleAttack);
  }, []);

  const { data: roiData, isLoading } = useQuery<any>({
    queryKey: ["/api/economic-impact", { industry }],
  });

  const formatCurrency = (value: number) => {
    if (value >= 1000000) return `$${(value / 1000000).toFixed(1)}M`;
    if (value >= 1000) return `$${(value / 1000).toFixed(0)}K`;
    return `$${value.toFixed(0)}`;
  };

  const roiPercent = roiData?.resilienceRoi || 0;
  // Gold-themed gauge logic
  const gaugeColor = roiPercent > 500 ? "text-amber-400" : "text-blue-400";
  const strokeDasharray = `${Math.min(roiPercent / 10, 100)} 100`;

  return (
    <Card className={`bg-slate-900/60 border-amber-500/30 backdrop-blur-xl relative overflow-hidden group transition-all duration-500 ${isUpdating ? 'ring-4 ring-amber-500 shadow-[0_0_30px_rgba(245,158,11,0.5)] scale-[1.02]' : ''}`}>
      {isUpdating && (
        <div className="absolute inset-0 bg-amber-500/10 animate-pulse pointer-events-none z-10" />
      )}
      <div className="absolute top-0 right-0 w-32 h-32 bg-amber-500/5 rounded-full blur-3xl -mr-16 -mt-16 group-hover:bg-amber-500/10 transition-all duration-700" />
      
      <CardHeader className="pb-2 border-b border-slate-800/50">
        <div className="flex items-center justify-between">
          <CardTitle className="text-amber-500 text-sm font-bold flex items-center gap-2 uppercase tracking-tighter">
            <ShieldCheck className="w-4 h-4" /> Economic Protection Layer
          </CardTitle>
          <Badge className="bg-amber-500/10 text-amber-400 border-amber-500/20 text-[9px] font-black uppercase">
            ROI ACTIVE
          </Badge>
        </div>
      </CardHeader>
      
      <CardContent className="p-4 space-y-6">
        <div className="flex items-center justify-between gap-4">
          <div className="space-y-1 flex-1">
            <label className="text-[10px] text-slate-500 uppercase font-black tracking-widest">Industry Sector</label>
            <Select value={industry} onValueChange={setIndustry}>
              <SelectTrigger className="h-8 bg-slate-950/50 border-slate-800 text-xs text-slate-300">
                <SelectValue />
              </SelectTrigger>
              <SelectContent className="bg-slate-900 border-slate-800">
                <SelectItem value="finance">Finance & Banking</SelectItem>
                <SelectItem value="healthcare">Healthcare</SelectItem>
                <SelectItem value="technology">Technology</SelectItem>
                <SelectItem value="government">Government</SelectItem>
                <SelectItem value="retail">Retail</SelectItem>
                <SelectItem value="manufacturing">Manufacturing</SelectItem>
              </SelectContent>
            </Select>
          </div>
          
          <div className="relative w-20 h-20 shrink-0">
            <svg viewBox="0 0 36 36" className="w-full h-full transform -rotate-90">
              <path
                d="M18 2.0845 a 15.9155 15.9155 0 0 1 0 31.831 a 15.9155 15.9155 0 0 1 0 -31.831"
                fill="none"
                stroke="#1e293b"
                strokeWidth="3"
              />
              <path
                d="M18 2.0845 a 15.9155 15.9155 0 0 1 0 31.831 a 15.9155 15.9155 0 0 1 0 -31.831"
                fill="none"
                stroke="url(#goldGradient)"
                strokeWidth="3"
                strokeDasharray={strokeDasharray}
                className="transition-all duration-1000 ease-out"
              />
              <defs>
                <linearGradient id="goldGradient" x1="0%" y1="0%" x2="100%" y2="0%">
                  <stop offset="0%" stopColor="#d97706" />
                  <stop offset="100%" stopColor="#fbbf24" />
                </linearGradient>
              </defs>
            </svg>
            <div className="absolute inset-0 flex flex-col items-center justify-center">
              <span className="text-[10px] font-black text-amber-500">{Math.min(Math.round(roiPercent / 10), 100)}%</span>
              <span className="text-[6px] text-slate-500 uppercase font-bold">Fortress</span>
            </div>
          </div>
        </div>

        <div className="grid grid-cols-2 gap-4">
          <div className="p-3 bg-slate-950/50 rounded-lg border border-slate-800/50">
            <div className="flex items-center gap-2 mb-1">
              <DollarSign className="w-3 h-3 text-emerald-400" />
              <span className="text-[10px] text-slate-500 uppercase font-black">Loss Mitigated</span>
            </div>
            <p className="text-lg font-bold text-slate-100 tracking-tighter">
              {isLoading ? "---" : formatCurrency(roiData?.avoidedCosts || 0)}
            </p>
          </div>
          
          <div className="p-3 bg-slate-950/50 rounded-lg border border-slate-800/50">
            <div className="flex items-center gap-2 mb-1">
              <TrendingUp className="w-3 h-3 text-amber-400" />
              <span className="text-[10px] text-slate-500 uppercase font-black">Resilience ROI</span>
            </div>
            <p className="text-lg font-bold text-amber-500 tracking-tighter">
              {isLoading ? "---" : `${Math.round(roiPercent)}%`}
            </p>
          </div>
        </div>

        <div className="pt-2">
          <div className="flex items-center justify-between text-[10px] mb-2">
            <span className="text-slate-500 font-bold uppercase">Financial Fortress Status</span>
            <span className="text-amber-500 font-black uppercase">
              {roiPercent > 1000 ? "RESILIENT" : roiPercent > 500 ? "FORTIFIED" : "PROTECTED"}
            </span>
          </div>
          <div className="h-1.5 bg-slate-800 rounded-full overflow-hidden">
            <div 
              className="h-full bg-gradient-to-r from-amber-600 to-amber-400 transition-all duration-1000"
              style={{ width: `${Math.min(roiPercent / 20, 100)}%` }}
            />
          </div>
        </div>
      </CardContent>
    </Card>
  );
}
