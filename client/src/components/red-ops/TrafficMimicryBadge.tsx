import { useState, useEffect } from "react";
import { Badge } from "@/components/ui/badge";
import { Radio, Shield, Eye, Network } from "lucide-react";

interface TrafficMimicryBadgeProps {
  isConnected?: boolean;
}

export function TrafficMimicryBadge({ isConnected = true }: TrafficMimicryBadgeProps) {
  const [protocol, setProtocol] = useState<"HTTPS" | "DNS" | "HTTP/2">("HTTPS");
  const [packetCount, setPacketCount] = useState(0);

  useEffect(() => {
    if (!isConnected) return;

    const protocolInterval = setInterval(() => {
      const protocols: ("HTTPS" | "DNS" | "HTTP/2")[] = ["HTTPS", "DNS", "HTTP/2"];
      setProtocol(protocols[Math.floor(Math.random() * protocols.length)]);
    }, 5000);

    const packetInterval = setInterval(() => {
      setPacketCount(prev => prev + Math.floor(Math.random() * 50) + 10);
    }, 1000);

    return () => {
      clearInterval(protocolInterval);
      clearInterval(packetInterval);
    };
  }, [isConnected]);

  if (!isConnected) return null;

  return (
    <div className="relative group">
      <div className="absolute inset-0 bg-gradient-to-r from-cyan-500/20 to-green-500/20 rounded-md blur-sm opacity-0 group-hover:opacity-100 transition-opacity duration-300" />
      
      <Badge 
        variant="outline" 
        className="relative border-cyan-500/50 bg-black/50 backdrop-blur-sm text-cyan-400 text-[10px] px-3 py-1.5 font-mono hover:border-cyan-400 transition-colors cursor-default"
        data-testid="badge-traffic-mimicry"
      >
        <div className="flex items-center gap-2">
          <div className="relative">
            <Network className="w-3 h-3 text-cyan-400" />
            <div className="absolute inset-0 animate-ping">
              <Network className="w-3 h-3 text-cyan-400 opacity-30" />
            </div>
          </div>
          
          <div className="flex items-center gap-1.5">
            <span className="text-zinc-500">TRAFFIC MIMICRY:</span>
            <span className="text-green-400 font-bold animate-pulse">ACTIVE</span>
          </div>
          
          <div className="w-px h-3 bg-zinc-700" />
          
          <div className="flex items-center gap-1">
            <Shield className="w-3 h-3 text-green-500" />
            <span className="text-green-400">{protocol}</span>
          </div>
        </div>
      </Badge>

      <div className="absolute left-0 top-full mt-2 opacity-0 group-hover:opacity-100 transition-all duration-200 pointer-events-none z-50">
        <div className="bg-zinc-900/95 border border-cyan-500/30 rounded-lg p-3 shadow-xl shadow-cyan-500/10 backdrop-blur-xl min-w-[200px]">
          <div className="flex items-center gap-2 mb-2">
            <Eye className="w-3 h-3 text-cyan-500" />
            <span className="text-cyan-400 text-xs font-bold">STEALTH STATUS</span>
          </div>
          <div className="space-y-1.5 text-[10px]">
            <div className="flex justify-between">
              <span className="text-zinc-500">Protocol Masking</span>
              <span className="text-green-400">{protocol}</span>
            </div>
            <div className="flex justify-between">
              <span className="text-zinc-500">Packets Disguised</span>
              <span className="text-cyan-400">{packetCount.toLocaleString()}</span>
            </div>
            <div className="flex justify-between">
              <span className="text-zinc-500">Detection Risk</span>
              <span className="text-green-400">MINIMAL</span>
            </div>
            <div className="mt-2 pt-2 border-t border-zinc-800">
              <p className="text-zinc-600 leading-relaxed">
                AI is disguising attack traffic as normal {protocol} to stay invisible to security monitoring.
              </p>
            </div>
          </div>
        </div>
      </div>
    </div>
  );
}
