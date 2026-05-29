import { useState, useEffect, useRef } from "react";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Badge } from "@/components/ui/badge";
import { Crosshair, Radio, MapPin, Fingerprint, Radar, Target, Signal, Zap } from "lucide-react";

interface AttributionLog {
  id: number;
  type: "SIGNAL" | "MATCH" | "TRACE" | "ACTION";
  message: string;
  timestamp: string;
}

interface HunterSeekerProps {
  linkedDomain?: string;
  isActive?: boolean;
}

export function HunterSeeker({ linkedDomain = "client-site.com", isActive = true }: HunterSeekerProps) {
  const [logs, setLogs] = useState<AttributionLog[]>([]);
  const [activeTargets, setActiveTargets] = useState(3);
  const logContainerRef = useRef<HTMLDivElement>(null);

  const attributionSequence: Omit<AttributionLog, "id" | "timestamp">[] = [
    { type: "SIGNAL", message: "Intercepting Proxy Chain..." },
    { type: "MATCH", message: `Traffic pattern identifies verified ${linkedDomain} targets.` },
    { type: "TRACE", message: "Geographic Origin: Eastern Europe | Behavioral DNA: 89% Match to APT-Group." },
    { type: "ACTION", message: "Forensic Beacon planted successfully." },
    { type: "SIGNAL", message: "Anomalous TLS handshake detected on port 443..." },
    { type: "MATCH", message: "Signature matches known C2 infrastructure." },
    { type: "TRACE", message: "Geographic Origin: Southeast Asia | Behavioral DNA: 76% Match to Threat Actor." },
    { type: "ACTION", message: "Attribution artifact captured. Evidence hash generated." },
    { type: "SIGNAL", message: "DNS tunneling attempt intercepted..." },
    { type: "MATCH", message: "Payload extraction successful. Analyzing exfil patterns..." },
    { type: "TRACE", message: "Geographic Origin: Unknown VPN | Behavioral DNA: 92% Match to APT-29." },
    { type: "ACTION", message: "Counter-intelligence beacon deployed. Tracking active." },
  ];

  useEffect(() => {
    if (!isActive) return;

    let logIndex = 0;
    const interval = setInterval(() => {
      const newLog: AttributionLog = {
        id: Date.now(),
        ...attributionSequence[logIndex % attributionSequence.length],
        timestamp: new Date().toLocaleTimeString("en-US", { hour12: false }),
      };
      
      setLogs(prev => [...prev.slice(-15), newLog]);
      logIndex++;

      if (logIndex % 4 === 0) {
        setActiveTargets(prev => Math.max(1, Math.min(8, prev + (Math.random() > 0.5 ? 1 : -1))));
      }
    }, 2500);

    return () => clearInterval(interval);
  }, [isActive, linkedDomain]);

  useEffect(() => {
    if (logContainerRef.current) {
      logContainerRef.current.scrollTop = logContainerRef.current.scrollHeight;
    }
  }, [logs]);

  const getLogColor = (type: AttributionLog["type"]) => {
    switch (type) {
      case "SIGNAL": return "text-yellow-400";
      case "MATCH": return "text-cyan-400";
      case "TRACE": return "text-orange-400";
      case "ACTION": return "text-emerald-400";
      default: return "text-zinc-400";
    }
  };

  const getLogIcon = (type: AttributionLog["type"]) => {
    switch (type) {
      case "SIGNAL": return <Signal className="w-3 h-3" />;
      case "MATCH": return <Target className="w-3 h-3" />;
      case "TRACE": return <MapPin className="w-3 h-3" />;
      case "ACTION": return <Zap className="w-3 h-3" />;
      default: return <Radio className="w-3 h-3" />;
    }
  };

  return (
    <Card className="bg-zinc-950 border-red-900/30 overflow-hidden relative" data-testid="card-hunter-seeker">
      <div className="absolute inset-0 bg-[radial-gradient(circle_at_30%_30%,rgba(239,68,68,0.08),transparent_50%)] pointer-events-none" />
      <div className="absolute top-0 left-0 right-0 h-px bg-gradient-to-r from-transparent via-red-500/50 to-transparent" />
      
      <CardHeader className="pb-3 border-b border-red-900/20">
        <div className="flex items-center justify-between">
          <CardTitle className="text-xs font-black text-red-400 uppercase tracking-[0.2em] flex items-center gap-2">
            <Crosshair className="w-4 h-4 animate-pulse" />
            Hunter-Seeker: Global Attribution
          </CardTitle>
          <Badge className="bg-red-600/20 text-red-400 border-red-500/50 text-[9px] font-mono">
            <div className="w-1.5 h-1.5 rounded-full bg-red-500 animate-pulse mr-1.5" />
            ACTIVE TRACKING
          </Badge>
        </div>
        <div className="flex items-center gap-2 mt-2 pt-2 border-t border-red-900/10">
          <Fingerprint className="w-3 h-3 text-red-400" />
          <span className="text-[10px] text-zinc-500 font-mono">
            Monitoring Asset: <span className="text-red-400">[{linkedDomain}]</span> | Identification: <span className="text-emerald-400">Verified via DNS-Handshake</span>
          </span>
        </div>
      </CardHeader>
      
      <CardContent className="p-4">
        <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
          <div className="flex flex-col items-center justify-center">
            <div className="radar-container w-40 h-40 sonar-core relative border border-red-900/30">
              <div className="radar-sweep" />
              
              <div className="radar-ring absolute inset-4" style={{ animationDelay: "0s" }} />
              <div className="radar-ring absolute inset-8" style={{ animationDelay: "1s" }} />
              <div className="radar-ring absolute inset-12" style={{ animationDelay: "2s" }} />
              
              <div className="absolute inset-0 flex items-center justify-center">
                <div className="w-2 h-2 rounded-full bg-red-500 sonar-core" />
              </div>
              
              {Array.from({ length: activeTargets }).map((_, i) => (
                <div 
                  key={i}
                  className="absolute w-1.5 h-1.5 rounded-full bg-red-400 beacon-active"
                  style={{
                    top: `${25 + Math.random() * 50}%`,
                    left: `${25 + Math.random() * 50}%`,
                    animationDelay: `${i * 0.2}s`
                  }}
                />
              ))}
              
              <div className="absolute inset-0 border border-red-500/20 rounded-full" />
              <div className="absolute inset-0 flex items-center">
                <div className="w-full h-px bg-red-900/30" />
              </div>
              <div className="absolute inset-0 flex justify-center">
                <div className="w-px h-full bg-red-900/30" />
              </div>
            </div>
            
            <div className="mt-3 flex items-center gap-2">
              <Radar className="w-3 h-3 text-red-400 animate-pulse" />
              <span className="text-[10px] text-red-400 font-mono uppercase tracking-widest">
                {activeTargets} Active Targets
              </span>
            </div>
          </div>

          <div className="space-y-2">
            <div className="flex items-center justify-between mb-2">
              <span className="text-[10px] text-zinc-500 uppercase font-black tracking-widest">
                Live Attribution Logs
              </span>
              <Badge variant="outline" className="text-[8px] border-red-900/30 text-red-400">
                REAL-TIME
              </Badge>
            </div>
            
            <div 
              ref={logContainerRef}
              className="h-44 overflow-y-auto space-y-1.5 pr-1 scrollbar-thin scrollbar-thumb-red-900/30 scrollbar-track-transparent"
              data-testid="log-container-attribution"
            >
              {logs.length === 0 ? (
                <div className="flex items-center justify-center h-full">
                  <span className="text-[10px] text-zinc-600 font-mono animate-pulse">
                    Initializing attribution engine...
                  </span>
                </div>
              ) : (
                logs.map((log, index) => (
                  <div 
                    key={log.id} 
                    className="log-entry flex items-start gap-2 py-1 px-2 bg-zinc-900/50 rounded border border-zinc-800/50 hover:border-red-900/30 transition-colors"
                    style={{ animationDelay: `${index * 0.05}s` }}
                    data-testid={`log-entry-${log.id}`}
                  >
                    <span className={`${getLogColor(log.type)} flex-shrink-0 mt-0.5`}>
                      {getLogIcon(log.type)}
                    </span>
                    <div className="flex-1 min-w-0">
                      <div className="flex items-center gap-1.5">
                        <span className={`text-[9px] font-black ${getLogColor(log.type)}`}>
                          [{log.type}]
                        </span>
                        <span className="text-[8px] text-zinc-600 font-mono">
                          {log.timestamp}
                        </span>
                      </div>
                      <p className="text-[10px] text-zinc-400 font-mono leading-relaxed truncate">
                        {log.message}
                      </p>
                    </div>
                  </div>
                ))
              )}
            </div>
          </div>
        </div>
      </CardContent>
    </Card>
  );
}
