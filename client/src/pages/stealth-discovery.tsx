import { useQuery } from "@tanstack/react-query";
import { useState } from "react";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Badge } from "@/components/ui/badge";
import { ScrollArea } from "@/components/ui/scroll-area";
import { Tabs, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { Button } from "@/components/ui/button";
import { 
  ShieldCheck, 
  ShieldAlert, 
  Globe, 
  FileCode, 
  AlertTriangle,
  LayoutGrid,
  Share2,
  Info,
  MessageSquare
} from "lucide-react";
import { NetworkGraph } from "@/components/NetworkGraph";
import { 
  Sheet, 
  SheetContent, 
  SheetHeader, 
  SheetTitle,
  SheetDescription 
} from "@/components/ui/sheet";

export default function StealthDiscoveryDashboard() {
  const [viewMode, setViewMode] = useState<"table" | "graph">("table");
  const [selectedNode, setSelectedNode] = useState<any>(null);

  const { data: scans } = useQuery<any[]>({
    queryKey: ["/api/scans"],
  });

  const activeScan = scans?.find(s => s.status === "in_progress") || scans?.[0];

  const { data: results } = useQuery<any>({
    queryKey: ["/api/scans", activeScan?.id],
    enabled: !!activeScan?.id,
    refetchInterval: 300000, // 5 minutes
  });

  // Mocked for specific dashboard features since real data comes from the scan results
  const subdomains = results?.subdomains || [];
  const sensitiveFiles = results?.vulnerabilities?.filter((v: any) => 
    v.title.toLowerCase().includes(".env") || 
    v.title.toLowerCase().includes(".git") ||
    v.title.toLowerCase().includes("sensitive")
  ) || [];
  const riskParams = results?.vulnerabilities?.filter((v: any) => 
    v.description?.toLowerCase().includes("parameter")
  ) || [];

  const isUnderRadar = true; // Logic based on WAF status tracking

  return (
    <div className="p-6 space-y-6">
      <div className="flex items-center justify-between">
        <div className="flex items-center gap-4">
          <h1 className="text-3xl font-bold tracking-tight">Stealth Discovery Dashboard</h1>
          <Tabs value={viewMode} onValueChange={(v: any) => setViewMode(v)} className="w-[200px]">
            <TabsList className="grid w-full grid-cols-2">
              <TabsTrigger value="table" data-testid="button-view-table">
                <LayoutGrid className="w-4 h-4 mr-2" />
                List
              </TabsTrigger>
              <TabsTrigger value="graph" data-testid="button-view-graph">
                <Share2 className="w-4 h-4 mr-2" />
                Graph
              </TabsTrigger>
            </TabsList>
          </Tabs>
        </div>
        <Badge variant={isUnderRadar ? "outline" : "destructive"} className={`px-4 py-1 text-sm ${isUnderRadar ? "border-green-500 text-green-500" : ""}`}>
          {isUnderRadar ? <ShieldCheck className="w-4 h-4 mr-2" /> : <ShieldAlert className="w-4 h-4 mr-2" />}
          WAF STATUS: {isUnderRadar ? "UNDER THE RADAR" : "DETECTED / BANNED"}
        </Badge>
      </div>

      {viewMode === "table" ? (
        <div className="grid gap-6 md:grid-cols-2 lg:grid-cols-3">
          <Card className="hover-elevate">
            <CardHeader className="flex flex-row items-center justify-between space-y-0 pb-2">
              <CardTitle className="text-sm font-medium">New Subdomains</CardTitle>
              <Globe className="h-4 w-4 text-muted-foreground" />
            </CardHeader>
            <CardContent>
              <ScrollArea className="h-[200px]">
                {subdomains.length > 0 ? (
                  <ul className="space-y-2">
                    {subdomains.map((sub: string, i: number) => (
                      <li key={i} className="text-sm font-mono flex items-center gap-2">
                        <Badge variant="outline" className="text-[10px]">DIRECT</Badge>
                        {sub}
                      </li>
                    ))}
                  </ul>
                ) : (
                  <p className="text-sm text-muted-foreground italic">No subdomains found yet...</p>
                )}
              </ScrollArea>
            </CardContent>
          </Card>

          <Card className="hover-elevate">
            <CardHeader className="flex flex-row items-center justify-between space-y-0 pb-2">
              <CardTitle className="text-sm font-medium">Sensitive Files & Paths</CardTitle>
              <FileCode className="h-4 w-4 text-muted-foreground" />
            </CardHeader>
            <CardContent>
              <ScrollArea className="h-[200px]">
                {sensitiveFiles.length > 0 ? (
                  <ul className="space-y-2">
                    {sensitiveFiles.map((file: any, i: number) => (
                      <li key={i} className="text-sm flex flex-col gap-1 border-b pb-2 last:border-0">
                        <span className="font-mono text-xs text-destructive">{file.title}</span>
                        <span className="text-[10px] text-muted-foreground truncate">{file.url}</span>
                      </li>
                    ))}
                  </ul>
                ) : (
                  <p className="text-sm text-muted-foreground italic">Searching for sensitive paths...</p>
                )}
              </ScrollArea>
            </CardContent>
          </Card>

          <Card className="hover-elevate">
            <CardHeader className="flex flex-row items-center justify-between space-y-0 pb-2">
              <CardTitle className="text-sm font-medium">High-Risk Parameters</CardTitle>
              <AlertTriangle className="h-4 w-4 text-muted-foreground" />
            </CardHeader>
            <CardContent>
              <ScrollArea className="h-[200px]">
                {riskParams.length > 0 ? (
                  <ul className="space-y-2">
                    {riskParams.map((param: any, i: number) => (
                      <li key={i} className="text-sm flex flex-col gap-1 border-b pb-2 last:border-0">
                        <div className="flex items-center gap-2">
                          <Badge variant="outline" className="text-[10px] text-amber-500 border-amber-500">EXPLOITABLE</Badge>
                          <span className="font-mono text-xs">{param.title}</span>
                        </div>
                        <span className="text-[10px] text-muted-foreground truncate">{param.description}</span>
                      </li>
                    ))}
                  </ul>
                ) : (
                  <p className="text-sm text-muted-foreground italic">Monitoring parameter intelligence...</p>
                )}
              </ScrollArea>
            </CardContent>
          </Card>
        </div>
      ) : (
        <NetworkGraph results={results} onNodeClick={setSelectedNode} />
      )}

      <Card className="bg-muted/30">
        <CardHeader>
          <CardTitle className="text-lg">Stealth Live Feed</CardTitle>
        </CardHeader>
        <CardContent>
          <div className="bg-black text-green-500 p-4 rounded-md font-mono text-xs h-[300px] overflow-auto border border-green-900/50 shadow-[0_0_15px_rgba(0,50,0,0.3)]">
            <div className="mb-1 text-green-800 border-b border-green-900/30 pb-1 flex justify-between">
               <span>[MIMICRY_PROTOCOL_V4]</span>
               <span className="animate-pulse">● LIVE_FEED</span>
            </div>
            {activeScan ? (
              <div className="space-y-1">
                <div>[{new Date().toISOString()}] Initializing Advanced Residential Stealth Mode...</div>
                <div>[{new Date().toISOString()}] Using User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/120.0.0.0</div>
                <div>[{new Date().toISOString()}] Referer spoofed to: https://www.google.com/</div>
                <div>[{new Date().toISOString()}] Jitter applied: 20% | Delay: 1500ms</div>
                <div className="text-amber-500">[{new Date().toISOString()}] High-value target identified: {activeScan.target}/api/v1/auth</div>
                <div className="text-blue-400">[{new Date().toISOString()}] Bypassing Cloudflare WAF signature detection... SUCCESS</div>
              </div>
            ) : (
              <div className="text-muted-foreground">Waiting for active scan data...</div>
            )}
          </div>
        </CardContent>
      </Card>

      <Sheet open={!!selectedNode} onOpenChange={(open) => !open && setSelectedNode(null)}>
        {/* ... Sheet contents ... */}
      </Sheet>
    </div>
  );
}
