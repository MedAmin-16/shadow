import { useState, useEffect } from "react";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Badge } from "@/components/ui/badge";
import { ScrollArea } from "@/components/ui/scroll-area";
import { Brain, Zap, Database, Globe, ArrowDown, Lock, Shield, Activity } from "lucide-react";

interface AttackChainNode {
  id: string;
  agent: string;
  action: string;
  result: string;
  severity: "info" | "low" | "medium" | "high" | "critical";
  timestamp: Date;
  linkedTo?: string;
}

interface NeuralAttackChainerProps {
  vulnerabilities: any[];
  terminalLines?: any[];
}

export function NeuralAttackChainer({ vulnerabilities, terminalLines = [] }: NeuralAttackChainerProps) {
  const [attackChain, setAttackChain] = useState<AttackChainNode[]>([]);
  const [isProcessing, setIsProcessing] = useState(false);

  useEffect(() => {
    const chain: AttackChainNode[] = [];
    
    if (vulnerabilities.length > 0) {
      chain.push({
        id: "recon-1",
        agent: "RECON",
        action: "Subdomain Enumeration",
        result: "Discovered attack surface",
        severity: "info",
        timestamp: new Date(Date.now() - 120000),
      });
    }

    vulnerabilities.forEach((vuln, index) => {
      const severity = vuln.severity || "medium";
      chain.push({
        id: `vuln-${index}`,
        agent: vuln.source?.toUpperCase() || "SCANNER",
        action: vuln.title || "Vulnerability Detected",
        result: severity === "critical" ? "EXPLOITABLE" : severity === "high" ? "HIGH RISK" : "CONFIRMED",
        severity: severity as AttackChainNode["severity"],
        timestamp: new Date(vuln.timestamp || Date.now()),
        linkedTo: index > 0 ? `vuln-${index - 1}` : "recon-1",
      });
    });

    if (vulnerabilities.some(v => v.severity === "critical")) {
      chain.push({
        id: "exploit-final",
        agent: "NEURAL-AI",
        action: "Attack Path Computed",
        result: "FULL CHAIN COMPLETE",
        severity: "critical",
        timestamp: new Date(),
        linkedTo: `vuln-${vulnerabilities.length - 1}`,
      });
    }

    setAttackChain(chain);
    setIsProcessing(chain.length > 0);
  }, [vulnerabilities]);

  const getSeverityColor = (severity: AttackChainNode["severity"]) => {
    switch (severity) {
      case "critical": return "border-red-500 bg-red-500/10 text-red-400";
      case "high": return "border-orange-500 bg-orange-500/10 text-orange-400";
      case "medium": return "border-yellow-500 bg-yellow-500/10 text-yellow-400";
      case "low": return "border-blue-500 bg-blue-500/10 text-blue-400";
      default: return "border-cyan-500 bg-cyan-500/10 text-cyan-400";
    }
  };

  const getAgentIcon = (agent: string) => {
    switch (agent) {
      case "RECON": return Globe;
      case "SCANNER": case "NUCLEI": return Shield;
      case "EXPLOITER": case "SQLMAP": case "DALFOX": return Zap;
      case "NEURAL-AI": return Brain;
      default: return Activity;
    }
  };

  return (
    <Card className="bg-zinc-900/80 border-purple-500/30 backdrop-blur-xl">
      <CardHeader className="border-b border-purple-500/20 py-3">
        <div className="flex items-center justify-between">
          <div className="flex items-center gap-2">
            <div className="relative">
              <Brain className="w-4 h-4 text-purple-500" />
              {isProcessing && (
                <div className="absolute -top-0.5 -right-0.5 w-2 h-2 bg-purple-500 rounded-full animate-ping" />
              )}
            </div>
            <CardTitle className="text-purple-400 font-mono text-xs tracking-wider">
              AUTONOMOUS ATTACK CHAINING
            </CardTitle>
          </div>
          <Badge 
            variant="outline" 
            className={`text-[9px] ${isProcessing ? "border-purple-500/50 text-purple-400 animate-pulse" : "border-zinc-600 text-zinc-500"}`}
          >
            {isProcessing ? "NEURAL LINKING" : "STANDBY"}
          </Badge>
        </div>
      </CardHeader>
      <CardContent className="p-3">
        <ScrollArea className="h-[280px] pr-2">
          {attackChain.length === 0 ? (
            <div className="flex flex-col items-center justify-center h-full text-zinc-600 py-8">
              <Brain className="w-8 h-8 mb-2 opacity-30 animate-pulse" />
              <p className="text-xs">Neural network awaiting attack data...</p>
              <p className="text-[10px] mt-1 text-zinc-700">Run scans to generate attack chains</p>
            </div>
          ) : (
            <div className="relative">
              <div className="absolute left-3 top-0 bottom-0 w-px bg-gradient-to-b from-cyan-500 via-purple-500 to-red-500 opacity-30" />
              
              {attackChain.map((node, index) => {
                const IconComponent = getAgentIcon(node.agent);
                return (
                  <div key={node.id} className="relative pl-8 pb-4 group">
                    <div className={`absolute left-1.5 w-3 h-3 rounded-full border-2 ${getSeverityColor(node.severity)} transition-all duration-300 group-hover:scale-125`}>
                      <div className="absolute inset-0 rounded-full animate-ping opacity-30" 
                           style={{ backgroundColor: node.severity === "critical" ? "#ef4444" : node.severity === "high" ? "#f97316" : "#8b5cf6" }} 
                      />
                    </div>
                    
                    {index < attackChain.length - 1 && (
                      <ArrowDown className="absolute left-2 top-6 w-2 h-2 text-purple-500/50 animate-bounce" />
                    )}
                    
                    <div className={`p-2 rounded border ${getSeverityColor(node.severity)} transition-all duration-200 hover:scale-[1.02]`}>
                      <div className="flex items-center justify-between mb-1">
                        <div className="flex items-center gap-1.5">
                          <IconComponent className="w-3 h-3" />
                          <Badge variant="outline" className={`text-[8px] px-1 py-0 ${getSeverityColor(node.severity)}`}>
                            {node.agent}
                          </Badge>
                        </div>
                        <span className="text-[9px] text-zinc-600">
                          {node.timestamp.toLocaleTimeString()}
                        </span>
                      </div>
                      <p className="text-xs text-zinc-300 font-medium">{node.action}</p>
                      <p className={`text-[10px] mt-0.5 font-mono ${
                        node.severity === "critical" ? "text-red-400" :
                        node.severity === "high" ? "text-orange-400" :
                        "text-zinc-500"
                      }`}>
                        {node.result}
                      </p>
                    </div>
                  </div>
                );
              })}
            </div>
          )}
        </ScrollArea>
        
        {attackChain.length > 0 && (
          <div className="mt-3 pt-3 border-t border-purple-500/20">
            <div className="flex items-center justify-between text-[10px]">
              <span className="text-zinc-500">Chain Depth</span>
              <span className="text-purple-400 font-bold">{attackChain.length} NODES</span>
            </div>
            <div className="flex items-center justify-between text-[10px] mt-1">
              <span className="text-zinc-500">Attack Path</span>
              <span className={`font-bold ${
                attackChain.some(n => n.severity === "critical") ? "text-red-400" : "text-yellow-400"
              }`}>
                {attackChain.some(n => n.severity === "critical") ? "CRITICAL PATH FOUND" : "BUILDING..."}
              </span>
            </div>
          </div>
        )}
      </CardContent>
    </Card>
  );
}
