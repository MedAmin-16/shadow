import { useState } from "react";
import { Card } from "@/components/ui/card";
import { Globe, AlertTriangle, TrendingUp, TrendingDown } from "lucide-react";

export function GlobalSecurityTicker() {
  const threatLevel = 42.5;
  const [status] = useState("ELEVATED");

  const regions = [
    { name: "NORTH AMERICA", status: "STABLE", load: "14%" },
    { name: "EUROPE", status: "WATCH", load: "62%" },
    { name: "ASIA PACIFIC", status: "CRITICAL", load: "89%" },
    { name: "MIDDLE EAST", status: "STABLE", load: "24%" },
    { name: "LATAM", status: "WATCH", load: "45%" },
  ];

  return (
    <div className="w-full bg-black border-b border-slate-800 h-10 flex items-center overflow-hidden font-mono text-[10px]">
      <div className="flex items-center gap-2 px-4 border-r border-slate-800 h-full bg-slate-900/50 shrink-0">
        <Globe className="w-3 h-3 text-blue-400 animate-pulse" />
        <span className="text-slate-400 uppercase font-black tracking-widest">Global Status:</span>
        <span className={`${threatLevel > 60 ? 'text-red-500' : 'text-blue-400'} font-black`}>{threatLevel}%</span>
      </div>
      
      <div className="flex items-center gap-8 px-6 animate-marquee whitespace-nowrap">
        {regions.map((region, i) => (
          <div key={i} className="flex items-center gap-2">
            <span className="text-slate-500">{region.name}</span>
            <span className={`font-black ${
              region.status === 'CRITICAL' ? 'text-red-500' : 
              region.status === 'WATCH' ? 'text-amber-500' : 'text-emerald-500'
            }`}>
              [{region.status}]
            </span>
            <span className="text-slate-600">LOAD: {region.load}</span>
            {i % 2 === 0 ? <TrendingUp className="w-2 h-2 text-red-500" /> : <TrendingDown className="w-2 h-2 text-emerald-500" />}
          </div>
        ))}
        {/* Duplicate for seamless marquee */}
        {regions.map((region, i) => (
          <div key={`dup-${i}`} className="flex items-center gap-2">
            <span className="text-slate-500">{region.name}</span>
            <span className={`font-black ${
              region.status === 'CRITICAL' ? 'text-red-500' : 
              region.status === 'WATCH' ? 'text-amber-500' : 'text-emerald-500'
            }`}>
              [{region.status}]
            </span>
            <span className="text-slate-600">LOAD: {region.load}</span>
          </div>
        ))}
      </div>
      
      <div className="ml-auto flex items-center gap-3 px-4 border-l border-slate-800 h-full bg-slate-900/50 shrink-0">
        <AlertTriangle className="w-3 h-3 text-amber-500" />
        <span className="text-amber-500 font-black">THREAT INTEL: UPDATING</span>
      </div>
    </div>
  );
}
