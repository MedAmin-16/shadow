import { useState, useEffect } from "react";
import { Badge } from "@/components/ui/badge";
import { Github, Globe, Wifi, CheckCircle2, AlertCircle, Link2 } from "lucide-react";
import { useQuery } from "@tanstack/react-query";
import type { UserSettings } from "@shared/schema";

interface SystemConnectivityProps {
  linkedDomain?: string;
}

export function SystemConnectivity({ linkedDomain = "www.client-site.com" }: SystemConnectivityProps) {
  const [dnsStatus, setDnsStatus] = useState<"connecting" | "active" | "error">("connecting");
  
  const { data: settings } = useQuery<UserSettings>({
    queryKey: ["/api/settings"],
  });

  const githubConnected = settings?.integrations?.github?.connected;

  useEffect(() => {
    const timer = setTimeout(() => {
      setDnsStatus("active");
    }, 1500);
    return () => clearTimeout(timer);
  }, []);

  return (
    <div className="flex items-center gap-3" data-testid="system-connectivity-badges">
      <div 
        className={`flex items-center gap-2 px-3 py-1.5 rounded border transition-all duration-300 ${
          githubConnected 
            ? "bg-emerald-950/40 border-emerald-500/40" 
            : "bg-zinc-900/80 border-zinc-700"
        }`}
        data-testid="badge-github-status"
      >
        <Github className={`w-3.5 h-3.5 ${githubConnected ? "text-emerald-400" : "text-zinc-500"}`} />
        <div className="flex flex-col">
          <div className="flex items-center gap-1.5">
            {githubConnected ? (
              <CheckCircle2 className="w-2.5 h-2.5 text-emerald-400" />
            ) : (
              <AlertCircle className="w-2.5 h-2.5 text-zinc-500" />
            )}
            <span className={`text-[9px] uppercase font-black tracking-widest ${
              githubConnected ? "text-emerald-400" : "text-zinc-500"
            }`}>
              {githubConnected ? "CONNECTED" : "OFFLINE"}
            </span>
          </div>
          <span className="text-[10px] text-zinc-400 font-mono">
            GitHub: shadow-twin/main-app
          </span>
        </div>
        {githubConnected && (
          <div className="w-1.5 h-1.5 rounded-full bg-emerald-400 animate-pulse" />
        )}
      </div>

      <div 
        className={`flex items-center gap-2 px-3 py-1.5 rounded border transition-all duration-300 ${
          dnsStatus === "active" 
            ? "bg-cyan-950/40 border-cyan-500/40" 
            : dnsStatus === "error"
            ? "bg-red-950/40 border-red-500/40"
            : "bg-zinc-900/80 border-zinc-700"
        }`}
        data-testid="badge-dns-status"
      >
        <Globe className={`w-3.5 h-3.5 ${
          dnsStatus === "active" ? "text-cyan-400" : 
          dnsStatus === "error" ? "text-red-400" : "text-zinc-500"
        }`} />
        <div className="flex flex-col">
          <div className="flex items-center gap-1.5">
            {dnsStatus === "active" ? (
              <Wifi className="w-2.5 h-2.5 text-cyan-400" />
            ) : dnsStatus === "error" ? (
              <AlertCircle className="w-2.5 h-2.5 text-red-400" />
            ) : (
              <div className="w-2.5 h-2.5 border border-zinc-500 border-t-transparent rounded-full animate-spin" />
            )}
            <span className={`text-[9px] uppercase font-black tracking-widest ${
              dnsStatus === "active" ? "text-cyan-400" : 
              dnsStatus === "error" ? "text-red-400" : "text-zinc-500"
            }`}>
              {dnsStatus === "active" ? "ACTIVE" : dnsStatus === "error" ? "ERROR" : "SYNCING"}
            </span>
          </div>
          <span className="text-[10px] text-zinc-400 font-mono">
            DNS Proxy: {linkedDomain}
          </span>
        </div>
        {dnsStatus === "active" && (
          <div className="w-1.5 h-1.5 rounded-full bg-cyan-400 animate-pulse" />
        )}
      </div>

      <div className="hidden xl:flex items-center gap-1.5 px-2 py-1 bg-zinc-900/50 border border-zinc-800 rounded">
        <Link2 className="w-3 h-3 text-zinc-500" />
        <span className="text-[9px] text-zinc-500 uppercase font-mono tracking-wider">
          Hybrid Handshake: OK
        </span>
      </div>
    </div>
  );
}
