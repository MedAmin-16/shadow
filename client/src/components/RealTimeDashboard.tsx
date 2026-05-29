import { useState, useEffect } from "react";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Progress } from "@/components/ui/progress";
import { Badge } from "@/components/ui/badge";
import { ScrollArea } from "@/components/ui/scroll-area";
import { Shield, AlertTriangle, Activity, Search, Globe, Lock, FileDown } from "lucide-react";
import { io } from "socket.io-client";
import { generateForensicReport } from "@/lib/forensicReport";

import { Button } from "@/components/ui/button";

interface RealTimeVulnerability {
  id: string;
  type: string;
  severity: "critical" | "high" | "medium" | "low";
  title: string;
  affectedEndpoint: string;
  impact: string;
  timestamp: string;
}

interface ScanProgress {
  phase: string;
  percentage: number;
  currentAction: string;
  discoveredSubdomains: string[];
}

export function RealTimeDashboard({ scanId }: { scanId: string }) {
  const [progress, setProgress] = useState<ScanProgress>({
    phase: "Initializing",
    percentage: 0,
    currentAction: "Starting ShadowLogic Engine...",
    discoveredSubdomains: []
  });
  const [vulnerabilities, setVulnerabilities] = useState<RealTimeVulnerability[]>([]);

  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    if (!scanId) return;

    let isSubscribed = true;
    const socket = io();

    const handle404 = () => {
      setError("Scan Session Expired or Not Found");
      localStorage.removeItem("shadow_logic_scan_id");
      socket.disconnect();
      isSubscribed = false;
    };

    socket.on("connect", () => {
      socket.emit("subscribe:scan", scanId);
    });

    socket.on("scan:progress", (data: any) => {
      if (!isSubscribed) return;
      setProgress(prev => ({
        ...prev,
        phase: data.phase || prev.phase,
        percentage: typeof data.percentage === 'number' ? data.percentage : (typeof data.progress === 'number' ? data.progress : prev.percentage),
        currentAction: data.action || data.message || prev.currentAction,
        discoveredSubdomains: data.subdomains || prev.discoveredSubdomains
      }));
    });

    socket.on("scanProgress", (data: any) => {
      if (!isSubscribed) return;
      console.log("[DASHBOARD] scanProgress received", data);
      setProgress(prev => ({
        ...prev,
        phase: data.phase || prev.phase,
        percentage: typeof data.percentage === 'number' ? data.percentage : (typeof data.progress === 'number' ? data.progress : prev.percentage),
        currentAction: data.action || data.message || prev.currentAction
      }));
    });

    socket.on("vulnerability:discovered", (data: any) => {
      if (!isSubscribed) return;
      console.log("[DASHBOARD] vulnerability:discovered received", data);
      const vuln = data.vulnerability || data;
      setVulnerabilities(prev => {
        if (prev.find(v => v.id === vuln.id)) return prev;
        return [{
          id: vuln.id || Math.random().toString(36).substr(2, 9),
          type: vuln.type || "vulnerability",
          severity: (vuln.severity || "medium") as any,
          title: vuln.title || "Discovered Flaw",
          affectedEndpoint: vuln.affectedEndpoint || vuln.url || "Unknown Endpoint",
          impact: vuln.impact || "Security risk identified.",
          timestamp: vuln.timestamp || new Date().toISOString()
        }, ...prev];
      });
    });

    socket.on("shadowLogic:vulnerability", (data: any) => {
      if (!isSubscribed) return;
      const vuln = data.vulnerability || data;
      setVulnerabilities(prev => {
        if (prev.find(v => v.id === vuln.id)) return prev;
        return [{
          ...vuln,
          timestamp: vuln.timestamp || new Date().toISOString()
        }, ...prev];
      });
    });

    socket.on("CONFIRMED_EXPLOIT", (data: any) => {
      if (!isSubscribed) return;
      setVulnerabilities(prev => {
        if (prev.find(v => v.id === data.id)) return prev;
        return [{
          id: data.id || Math.random().toString(36).substr(2, 9),
          type: data.type || "exploit",
          severity: "critical",
          title: data.title || "Confirmed Logic Exploit",
          affectedEndpoint: data.target || data.url || "Unknown Endpoint",
          impact: data.impact || "Direct business logic compromise verified.",
          timestamp: new Date().toISOString()
        }, ...prev];
      });
    });

    socket.on("scan:not_found", () => {
      handle404();
    });

    // Re-hydrate on mount
    fetch(`/api/shadow-logic/scan/${scanId}/status`)
      .then(res => {
        if (res.status === 404) {
          handle404();
          throw new Error("Scan not found");
        }
        return res.json();
      })
      .then(res => {
        if (!isSubscribed) return;
        if (res.success && res.data) {
          setProgress(prev => ({
            ...prev,
            percentage: res.data.progress || prev.percentage,
            phase: res.data.status || prev.phase
          }));
        }
      })
      .catch(err => {
        console.error("Dashboard hydration error:", err);
      });

    return () => {
      isSubscribed = false;
      socket.off("connect");
      socket.off("scan:progress");
      socket.off("scanProgress");
      socket.off("vulnerability:discovered");
      socket.off("shadowLogic:vulnerability");
      socket.off("CONFIRMED_EXPLOIT");
      socket.off("scan:not_found");
      socket.disconnect();
    };
  }, [scanId]);

  if (error) {
    return (
      <div className="flex flex-col items-center justify-center min-h-screen p-6 bg-background">
        <Card className="w-full max-w-md border-destructive/20 bg-destructive/5">
          <CardHeader>
            <CardTitle className="text-xl font-bold text-destructive flex items-center gap-2">
              <AlertTriangle className="w-6 h-6" />
              Scan Session Error
            </CardTitle>
          </CardHeader>
          <CardContent className="space-y-4">
            <p className="text-foreground/80">{error}</p>
            <Button 
              className="w-full" 
              onClick={() => window.location.href = "/shadow-logic"}
              data-testid="button-start-new-scan"
            >
              Start New Scan
            </Button>
          </CardContent>
        </Card>
      </div>
    );
  }

  return (
    <div className="grid grid-cols-1 md:grid-cols-3 gap-6 p-6 bg-background/50 min-h-screen">
      {/* Scan Progress Overview */}
      <Card className="md:col-span-2 border-primary/20 shadow-lg shadow-primary/5">
        <CardHeader className="flex flex-row items-center justify-between space-y-0 pb-2">
          <CardTitle className="text-xl font-bold flex items-center gap-2">
            <Activity className="w-5 h-5 text-primary animate-pulse" />
            Live Scan Intelligence
          </CardTitle>
          <Badge variant="outline" className="animate-pulse bg-primary/10 text-primary border-primary/20">
            {progress.phase}
          </Badge>
          <Button 
            variant="outline" 
            size="sm" 
            className="ml-4 gap-2 border-primary/50 hover:bg-primary/10"
            onClick={() => generateForensicReport({
              scanId: scanId || "MANUAL-" + Math.random().toString(36).slice(2, 7),
              targetUrl: window.location.origin,
              executiveSummary: {
                totalScans: 1,
                subdomainsFound: progress.discoveredSubdomains.length,
                verifiedVulnerabilities: vulnerabilities.length
              },
              vulnerabilities: vulnerabilities as any,
              discoveredSubdomains: progress.discoveredSubdomains
            })}
          >
            <FileDown className="w-4 h-4" />
            Generate Forensic Report
          </Button>
        </CardHeader>
        <CardContent className="space-y-6">
          <div className="space-y-2">
            <div className="flex justify-between text-sm font-medium">
              <span>Overall Progress</span>
              <span>{progress.percentage}%</span>
            </div>
            <Progress value={progress.percentage} className="h-2" />
          </div>

          <div className="grid grid-cols-2 gap-4">
            <div className="p-4 rounded-lg bg-card border border-border/50">
              <div className="flex items-center gap-2 mb-2">
                <Globe className="w-4 h-4 text-blue-500" />
                <span className="text-xs font-semibold uppercase tracking-wider text-muted-foreground">Subdomains Found</span>
              </div>
              <div className="text-2xl font-bold">{progress.discoveredSubdomains.length}</div>
            </div>
            <div className="p-4 rounded-lg bg-card border border-border/50">
              <div className="flex items-center gap-2 mb-2">
                <Lock className="w-4 h-4 text-amber-500" />
                <span className="text-xs font-semibold uppercase tracking-wider text-muted-foreground">Logic Vulnerabilities</span>
              </div>
              <div className="text-2xl font-bold text-amber-500">{vulnerabilities.length}</div>
            </div>
          </div>

          <div className="p-4 rounded-lg bg-muted/30 border border-border/20 italic text-sm text-muted-foreground">
            Current Action: {progress.currentAction}
          </div>
        </CardContent>
      </Card>

      {/* Discovered Subdomains List */}
      <Card className="border-primary/20 shadow-lg shadow-primary/5">
        <CardHeader>
          <CardTitle className="text-sm font-semibold uppercase tracking-wider flex items-center gap-2">
            <Search className="w-4 h-4" />
            Subdomain Surface
          </CardTitle>
        </CardHeader>
        <CardContent>
          <ScrollArea className="h-[250px] pr-4">
            <div className="space-y-2">
              {progress.discoveredSubdomains.length === 0 ? (
                <div className="text-center py-10 text-muted-foreground text-sm">
                  Scanning targets...
                </div>
              ) : (
                progress.discoveredSubdomains.map((sub, i) => (
                  <div key={i} className="flex items-center justify-between p-2 rounded bg-muted/20 border border-border/10">
                    <span className="text-xs font-mono truncate">{sub}</span>
                    <Badge variant="secondary" className="text-[10px] py-0 h-4">ACTIVE</Badge>
                  </div>
                ))
              )}
            </div>
          </ScrollArea>
        </CardContent>
      </Card>

      {/* Real-time Vulnerability Feed */}
      <Card className="md:col-span-3 border-destructive/20 bg-destructive/5 shadow-lg shadow-destructive/5">
        <CardHeader className="flex flex-row items-center justify-between border-b border-destructive/10 pb-4">
          <CardTitle className="text-xl font-bold flex items-center gap-2 text-destructive">
            <Shield className="w-5 h-5" />
            Verified Exploit Stream
          </CardTitle>
          <Badge variant="destructive" className="bg-destructive/80">
            CRITICAL IMPACT
          </Badge>
        </CardHeader>
        <CardContent className="pt-6">
          <ScrollArea className="h-[400px] pr-4">
            <div className="space-y-4">
              {vulnerabilities.length === 0 ? (
                <div className="flex flex-col items-center justify-center py-20 text-muted-foreground">
                  <Activity className="w-12 h-12 mb-4 opacity-20 animate-pulse" />
                  <p>Awaiting payload confirmation...</p>
                </div>
              ) : (
                vulnerabilities.map((v) => (
                  <div key={v.id} className="p-4 rounded-lg bg-background border border-destructive/20 shadow-sm relative overflow-hidden group hover:border-destructive transition-colors">
                    <div className="absolute top-0 right-0 w-1 h-full bg-destructive" />
                    <div className="flex items-start justify-between mb-2">
                      <div className="space-y-1">
                        <div className="flex items-center gap-2">
                          <AlertTriangle className="w-4 h-4 text-destructive" />
                          <h4 className="font-bold text-lg">{v.title}</h4>
                        </div>
                        <p className="text-xs font-mono text-muted-foreground">{v.affectedEndpoint}</p>
                      </div>
                      <Badge variant="outline" className="border-destructive text-destructive uppercase text-[10px]">
                        {v.severity}
                      </Badge>
                    </div>
                    <p className="text-sm text-foreground/80 mb-3">{v.impact}</p>
                    <div className="flex items-center gap-2 text-[10px] text-muted-foreground font-semibold">
                      <span className="px-1.5 py-0.5 rounded bg-muted">SHADOW-LOGIC-PROOF</span>
                      <span>•</span>
                      <span>{new Date(v.timestamp).toLocaleTimeString()}</span>
                    </div>
                  </div>
                ))
              )}
            </div>
          </ScrollArea>
        </CardContent>
      </Card>
    </div>
  );
}
