import { useState, useMemo, useEffect } from "react";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Badge } from "@/components/ui/badge";
import { Input } from "@/components/ui/input";
import { Button } from "@/components/ui/button";
import { 
  Activity, 
  Search, 
  DollarSign, 
  Shield, 
  Zap, 
  Lock,
  History,
  TrendingUp,
  Cpu,
  UserCheck
} from "lucide-react";
import { useQuery } from "@tanstack/react-query";
import { ScrollArea } from "@/components/ui/scroll-area";
import { queryClient } from "@/lib/queryClient";

export function StrategicActivityFeed() {
  const [searchTerm, setSearchTerm] = useState("");
  const [moduleFilter, setModuleFilter] = useState("ALL");

  const { data: feedData, isLoading } = useQuery<any>({
    queryKey: ["/api/strategic-feed"],
    refetchInterval: 3000,
  });

  const filteredEvents = useMemo(() => {
    if (!feedData?.events) return [];
    return feedData.events.filter((e: any) => {
      const matchesSearch = e.action.toLowerCase().includes(searchTerm.toLowerCase()) || 
                           e.correlationId.toLowerCase().includes(searchTerm.toLowerCase()) ||
                           e.impact.toLowerCase().includes(searchTerm.toLowerCase());
      const matchesModule = moduleFilter === "ALL" || e.module === moduleFilter;
      return matchesSearch && matchesModule;
    });
  }, [feedData, searchTerm, moduleFilter]);

  useEffect(() => {
    const handleAttack = () => {
      queryClient.invalidateQueries({ queryKey: ["/api/strategic-feed"] });
    };
    window.addEventListener('attack_started', handleAttack);
    return () => window.removeEventListener('attack_started', handleAttack);
  }, []);

  const getSeverityColor = (severity: string) => {
    switch (severity) {
      case "critical": return "text-red-500 bg-red-500/10 border-red-500/20";
      case "roi": return "text-amber-500 bg-amber-500/10 border-amber-500/20";
      case "high": return "text-orange-500 bg-orange-500/10 border-orange-500/20";
      case "medium": return "text-blue-500 bg-blue-500/10 border-blue-500/20";
      default: return "text-slate-500 bg-slate-500/10 border-slate-500/20";
    }
  };

  const getModuleIcon = (module: string) => {
    switch (module) {
      case "ZERO-DELAY": return <Zap className="w-3 h-3" />;
      case "BLACK-OPS": return <Shield className="w-3 h-3" />;
      case "FHE": return <Lock className="w-3 h-3" />;
      case "QUANTUM": return <Cpu className="w-3 h-3" />;
      case "PSYCH-PROFILING": return <UserCheck className="w-3 h-3" />;
      case "ASH": return <Activity className="w-3 h-3" />;
      default: return <Activity className="w-3 h-3" />;
    }
  };

  return (
    <Card className="bg-slate-950/80 border-slate-800 backdrop-blur-xl flex flex-col h-[600px] relative overflow-hidden group">
      <div className="absolute top-0 left-0 w-full h-1 bg-gradient-to-r from-blue-600 via-amber-500 to-purple-600" />
      
      <CardHeader className="pb-2 border-b border-slate-800/50 space-y-4">
        <div className="flex items-center justify-between">
          <div className="flex items-center gap-2">
            <div className="p-1.5 bg-blue-500/20 rounded-lg">
              <Activity className="w-4 h-4 text-blue-400" />
            </div>
            <div>
              <CardTitle className="text-slate-200 text-sm font-bold uppercase tracking-widest">Strategic Activity Feed</CardTitle>
              <p className="text-[10px] text-slate-500 font-mono">ELK-STYLE CORRELATOR ACTIVE</p>
            </div>
          </div>
          <div className="flex items-center gap-3 px-4 py-2 bg-amber-500/10 border border-amber-500/20 rounded-full">
            <TrendingUp className="w-4 h-4 text-amber-400" />
            <div className="text-right">
              <p className="text-[8px] text-slate-500 uppercase font-black">Mitigated Loss Ticker</p>
              <p className="text-sm font-black text-amber-400 font-mono" data-testid="text-total-savings">
                ${(feedData?.totalSavings || 0).toLocaleString()}
              </p>
            </div>
          </div>
        </div>

        <div className="flex gap-2">
          <div className="relative flex-1">
            <Search className="absolute left-2.5 top-2.5 h-3.5 w-3.5 text-slate-500" />
            <Input
              data-testid="input-search-feed"
              placeholder="Search CorrelationID or Action..."
              className="pl-8 h-9 bg-slate-900/50 border-slate-700 text-xs text-slate-300 focus:ring-blue-500/50"
              value={searchTerm}
              onChange={(e) => setSearchTerm(e.target.value)}
            />
          </div>
          <select 
            data-testid="select-module-filter"
            className="h-9 bg-slate-900/50 border border-slate-700 rounded-md px-3 text-xs text-slate-300 focus:ring-blue-500/50 outline-none"
            value={moduleFilter}
            onChange={(e) => setModuleFilter(e.target.value)}
          >
            <option value="ALL">All Modules</option>
            <option value="MTD">MTD</option>
            <option value="ASH">ASH</option>
            <option value="ZERO-DELAY">Zero-Delay</option>
            <option value="NEURAL-SYNC">Neural-Sync</option>
            <option value="PSYCH-PROFILING">Psych-Profiling</option>
            <option value="FHE">FHE</option>
            <option value="BLACK-OPS">Black-Ops</option>
            <option value="QUANTUM">Quantum</option>
          </select>
        </div>
      </CardHeader>

      <CardContent className="p-0 flex-1 overflow-hidden">
        <ScrollArea className="h-full px-4 py-4">
          <div className="space-y-3">
            {isLoading ? (
              <div className="flex items-center justify-center py-20">
                <Activity className="w-8 h-8 text-blue-500/20 animate-pulse" />
              </div>
            ) : filteredEvents.length === 0 ? (
              <div className="text-center py-20 text-slate-600 font-mono text-xs uppercase">
                No events correlated for selected filters
              </div>
            ) : (
              filteredEvents.map((event: any) => (
                <div 
                  key={event.id}
                  data-testid={`card-feed-event-${event.id}`}
                  className="flex gap-3 p-3 bg-slate-900/40 border border-slate-800/50 rounded-lg hover:border-slate-700 hover:bg-slate-900/60 transition-all group/item"
                >
                  <div className={`mt-1 p-1.5 rounded-md h-fit ${getSeverityColor(event.severity)}`}>
                    {getModuleIcon(event.module)}
                  </div>
                  <div className="flex-1 space-y-1 min-w-0">
                    <div className="flex items-center justify-between">
                      <div className="flex items-center gap-2">
                        <span className="text-[10px] font-black text-blue-500 font-mono">[{event.module}]</span>
                        <span className="text-[10px] text-slate-500 font-mono" data-testid={`text-correlation-id-${event.id}`}>{event.correlationId}</span>
                      </div>
                      <span className="text-[9px] text-slate-600 font-mono">
                        {new Date(event.timestamp).toLocaleTimeString()}
                      </span>
                    </div>
                    <p className="text-xs text-slate-200 font-medium leading-relaxed">
                      {event.action} <span className="text-slate-500">→</span> <span className="text-blue-400/90">{event.impact}</span>
                    </p>
                    {event.financialSaving > 0 && (
                      <div className="flex items-center gap-1.5">
                        <DollarSign className="w-3 h-3 text-amber-500" />
                        <span className="text-[10px] font-black text-amber-500 uppercase">Saving: ${event.financialSaving.toLocaleString()}</span>
                      </div>
                    )}
                  </div>
                  <Button 
                    variant="ghost" 
                    size="icon" 
                    data-testid={`button-replay-${event.id}`}
                    className="h-8 w-8 opacity-0 group-hover/item:opacity-100 hover:bg-blue-500/10 hover:text-blue-400 transition-all"
                    title="Incident Replay"
                  >
                    <History className="w-4 h-4" />
                  </Button>
                </div>
              ))
            )}
          </div>
        </ScrollArea>
      </CardContent>
    </Card>
  );
}
