import React, { useEffect, useRef, useState } from "react";
import { Terminal, Shield, Download, Lock } from "lucide-react";
import { Card, CardHeader, CardTitle, CardContent } from "@/components/ui/card";
import { Badge } from "@/components/ui/badge";
import { useQuery } from "@tanstack/react-query";

interface ShadowThought {
  id: string;
  timestamp: string;
  type: string;
  message: string;
  details?: string;
}

export function ShadowTerminal({ scanId }: { scanId: string }) {
  const [thoughts, setThoughts] = useState<ShadowThought[]>([]);
  const scrollRef = useRef<HTMLDivElement>(null);

  const { data: liveThoughts } = useQuery({
    queryKey: ["/api/shadow-logic/scan", scanId, "thoughts"],
    queryFn: async () => {
      const res = await fetch(`/api/shadow-logic/scan/${scanId}/thoughts`);
      const json = await res.json();
      return json.data as ShadowThought[];
    },
    refetchInterval: 2000,
  });

  useEffect(() => {
    if (liveThoughts) {
      setThoughts(liveThoughts);
    }
  }, [liveThoughts]);

  useEffect(() => {
    if (scrollRef.current) {
      scrollRef.current.scrollTop = scrollRef.current.scrollHeight;
    }
  }, [thoughts]);

  const getLogColor = (message: string) => {
    if (message.includes("VULN") || message.includes("CRITICAL") || message.includes("Confirmed")) return "text-red-500 font-bold";
    if (message.includes("success") || message.includes("COMPLETE") || message.includes("✅")) return "text-green-500";
    if (message.includes("EXFIL") || message.includes("EXTRACT") || message.includes("💀")) return "text-yellow-500";
    if (message.includes("hypothesis") || message.includes("🔍")) return "text-purple-400";
    return "text-emerald-400";
  };

  return (
    <Card className="bg-zinc-950 border-zinc-800 font-mono shadow-2xl overflow-hidden">
      <CardHeader className="border-b border-zinc-800 bg-zinc-900/50 py-3 flex flex-row items-center justify-between">
        <div className="flex items-center gap-2">
          <Terminal className="w-5 h-5 text-emerald-500" />
          <CardTitle className="text-sm font-bold text-zinc-100 uppercase tracking-tighter">
            ShadowLogic™ Neural Terminal v3.1
          </CardTitle>
        </div>
        <div className="flex gap-2">
          <Badge variant="outline" className="text-[10px] bg-emerald-500/10 text-emerald-500 border-emerald-500/20">
            ENGINE-ACTIVE
          </Badge>
        </div>
      </CardHeader>
      <CardContent 
        ref={scrollRef}
        className="h-[500px] overflow-y-auto p-4 scrollbar-thin scrollbar-thumb-zinc-800"
      >
        <div className="space-y-1">
          <div className="text-zinc-500 text-[10px] mb-2">
            [SYS] SESSION_ESTABLISHED: ${new Date().toISOString()}
            <br />
            [SYS] PREDATOR_V3_READY: STEALTH_MODE=OFF AGGRESSIVE=ON
          </div>
          {thoughts.map((thought) => (
            <div key={thought.id} className="text-xs leading-relaxed group">
              <span className="text-zinc-600 mr-2">[{new Date(thought.timestamp).toLocaleTimeString()}]</span>
              <span className={getLogColor(thought.message)}>
                {thought.message}
              </span>
              {thought.details && (
                <div className="pl-6 mt-1 text-zinc-500 italic opacity-80 border-l border-zinc-800 ml-2">
                  {thought.details}
                </div>
              )}
            </div>
          ))}
          <div className="h-4 animate-pulse bg-emerald-500/10 w-2 ml-1 inline-block" />
        </div>
      </CardContent>
    </Card>
  );
}
