import { useEffect, useState } from "react";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Badge } from "@/components/ui/badge";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { ScrollArea } from "@/components/ui/scroll-area";
import { useWorkspaceSync } from "@/contexts/WorkspaceSyncContext";
import { Vault, Key, FileText, Shield, Lock, AlertTriangle, Database, Code, Copy, Check, Download, Eye } from "lucide-react";
import { Button } from "@/components/ui/button";

export default function LootVaultOps() {
  const { liveVulnerabilities, metrics, setCurrentWorkspace } = useWorkspaceSync();
  const [activeTab, setActiveTab] = useState("exploits");
  const [copiedId, setCopiedId] = useState<string | null>(null);

  useEffect(() => {
    setCurrentWorkspace("red-ops");
  }, [setCurrentWorkspace]);

  const copyToClipboard = (text: string, id: string) => {
    navigator.clipboard.writeText(text);
    setCopiedId(id);
    setTimeout(() => setCopiedId(null), 2000);
  };

  const lootStats = [
    { icon: AlertTriangle, label: "Critical Vulns", count: metrics.criticalCount, color: "red" },
    { icon: Key, label: "High Vulns", count: metrics.highCount, color: "orange" },
    { icon: Database, label: "Medium Vulns", count: metrics.mediumCount, color: "yellow" },
    { icon: Lock, label: "Low Vulns", count: metrics.lowCount, color: "green" },
  ];

  const credentialKeywords = ["credential", "auth", "login", "password", "token", "secret", "key", "api key", "jwt", "oauth", "session", "cookie", "exposure", "leak", "disclosure"];
  const configKeywords = ["config", "env", "yaml", "yml", ".env", "wp-config", "database", "git", "htpasswd", "backup", "settings", "properties", "sensitive", "exposed file"];

  const credentialVulns = liveVulnerabilities.filter(v =>
    credentialKeywords.some(kw => (v.title + " " + (v.description || "") + " " + (v.category || "")).toLowerCase().includes(kw))
  );

  const configVulns = liveVulnerabilities.filter(v =>
    configKeywords.some(kw => (v.title + " " + (v.description || "") + " " + (v.url || "") + " " + (v.category || "")).toLowerCase().includes(kw)) &&
    !credentialVulns.includes(v)
  );

  const derivedCredentials = credentialVulns.map((v, i) => {
    const title = v.title.toLowerCase();
    const type = title.includes("jwt") ? "JWT Secret" : title.includes("api") ? "API Key" : title.includes("aws") || title.includes("cloud") ? "Cloud Keys" : title.includes("oauth") ? "OAuth Token" : title.includes("session") ? "Session Token" : "Credential";
    return {
      id: v.id || `cred-${i}`,
      type,
      username: v.url ? new URL(v.url.startsWith("http") ? v.url : `https://${v.url}`).hostname : (v.category || "unknown"),
      source: v.url || v.source || "scan finding",
      risk: (v.severity === "info" ? "low" : v.severity) as string,
    };
  });

  const derivedConfigs = configVulns.map((v, i) => {
    let name = v.url ? v.url.split("/").pop() || v.title : v.title;
    name = name.length > 30 ? name.substring(0, 30) + "..." : name;
    return {
      id: v.id || `cfg-${i}`,
      name,
      path: v.url || `/${v.category || "config"}`,
      severity: (v.severity === "info" ? "low" : v.severity) as string,
      source: v.source || "scan",
    };
  });

  return (
    <div className="min-h-full bg-zinc-950 p-6 font-mono">
      <div className="absolute inset-0 bg-[url('data:image/svg+xml;base64,PHN2ZyB3aWR0aD0iNDAiIGhlaWdodD0iNDAiIHhtbG5zPSJodHRwOi8vd3d3LnczLm9yZy8yMDAwL3N2ZyI+PGRlZnM+PHBhdHRlcm4gaWQ9ImdyaWQiIHdpZHRoPSI0MCIgaGVpZ2h0PSI0MCIgcGF0dGVyblVuaXRzPSJ1c2VyU3BhY2VPblVzZSI+PHBhdGggZD0iTSAwIDEwIEwgNDAgMTAgTSAxMCAwIEwgMTAgNDAgTSAwIDIwIEwgNDAgMjAgTSAyMCAwIEwgMjAgNDAgTSAwIDMwIEwgNDAgMzAgTSAzMCAwIEwgMzAgNDAiIGZpbGw9Im5vbmUiIHN0cm9rZT0icmdiYSgyMzQsMTc5LDgsMC4wMykiIHN0cm9rZS13aWR0aD0iMSIvPjwvcGF0dGVybj48L2RlZnM+PHJlY3Qgd2lkdGg9IjEwMCUiIGhlaWdodD0iMTAwJSIgZmlsbD0idXJsKCNncmlkKSIvPjwvc3ZnPg==')] opacity-50 pointer-events-none fixed" />
      
      <div className="relative z-10 space-y-6">
        <header className="flex items-center justify-between border-b border-yellow-500/20 pb-4">
          <div className="flex items-center gap-4">
            <div className="relative p-3 bg-gradient-to-br from-yellow-500/30 to-orange-500/20 rounded-xl border border-yellow-500/30">
              <Vault className="w-6 h-6 text-yellow-400" />
            </div>
            <div>
              <h1 className="text-xl font-bold text-yellow-400 tracking-wider">
                LOOT VAULT
              </h1>
              <p className="text-xs text-zinc-600 uppercase tracking-[0.2em]">
                Extracted Data & Evidence Repository
              </p>
            </div>
          </div>
          <div className="flex items-center gap-3">
            <Badge variant="outline" className="border-yellow-500/50 text-yellow-400">
              <AlertTriangle className="w-3 h-3 mr-1" />
              {metrics.totalVulnerabilities} TOTAL FINDINGS
            </Badge>
          </div>
        </header>

        <div className="grid grid-cols-4 gap-4">
          {lootStats.map((stat) => (
            <Card key={stat.label} className="bg-zinc-900/50 border-zinc-800 backdrop-blur-xl">
              <CardContent className="p-4">
                <div className="flex items-center justify-between">
                  <div>
                    <p className="text-[10px] text-zinc-500 uppercase tracking-wider mb-1">{stat.label}</p>
                    <p className={`text-2xl font-bold ${
                      stat.color === "red" ? "text-red-400" :
                      stat.color === "orange" ? "text-orange-400" :
                      stat.color === "yellow" ? "text-yellow-400" :
                      "text-green-400"
                    }`}>{stat.count}</p>
                  </div>
                  <stat.icon className={`w-6 h-6 opacity-60 ${
                    stat.color === "red" ? "text-red-400" :
                    stat.color === "orange" ? "text-orange-400" :
                    stat.color === "yellow" ? "text-yellow-400" :
                    "text-green-400"
                  }`} />
                </div>
              </CardContent>
            </Card>
          ))}
        </div>

        <Tabs value={activeTab} onValueChange={setActiveTab} className="w-full">
          <TabsList className="bg-black/50 border border-yellow-500/20 p-1">
            <TabsTrigger
              value="exploits"
              className="data-[state=active]:bg-yellow-500/20 data-[state=active]:text-yellow-400"
            >
              <Code className="w-4 h-4 mr-2" />
              Exploit Artifacts ({liveVulnerabilities.length})
            </TabsTrigger>
            <TabsTrigger
              value="credentials"
              className="data-[state=active]:bg-yellow-500/20 data-[state=active]:text-yellow-400"
            >
              <Key className="w-4 h-4 mr-2" />
              Credentials ({derivedCredentials.length})
            </TabsTrigger>
            <TabsTrigger
              value="configs"
              className="data-[state=active]:bg-yellow-500/20 data-[state=active]:text-yellow-400"
            >
              <FileText className="w-4 h-4 mr-2" />
              Config Files ({derivedConfigs.length})
            </TabsTrigger>
          </TabsList>

          <TabsContent value="exploits" className="mt-4">
            <Card className="bg-zinc-900/50 border-yellow-500/20 backdrop-blur-xl">
              <CardHeader className="border-b border-yellow-500/20 py-3">
                <CardTitle className="text-yellow-400 font-mono text-sm tracking-wider">
                  DISCOVERED VULNERABILITIES & EXPLOIT CODE
                </CardTitle>
              </CardHeader>
              <CardContent className="p-0">
                <ScrollArea className="h-[500px]">
                  {liveVulnerabilities.length === 0 ? (
                    <div className="flex flex-col items-center justify-center h-[400px] text-zinc-600">
                      <Vault className="w-12 h-12 mb-4 opacity-30" />
                      <p>No exploits collected yet</p>
                      <p className="text-xs mt-1">Run scans from Stealth Discovery or ShadowLogic</p>
                    </div>
                  ) : (
                    <div className="p-4 space-y-4">
                      {liveVulnerabilities.map((vuln) => (
                        <Card key={vuln.id} className="bg-black/40 border-zinc-800">
                          <CardContent className="p-4">
                            <div className="flex items-start justify-between mb-3">
                              <div className="flex items-center gap-3">
                                <Badge
                                  variant="outline"
                                  className={`text-[10px] ${
                                    vuln.severity === "critical"
                                      ? "border-red-500 text-red-400 bg-red-500/10"
                                      : vuln.severity === "high"
                                      ? "border-orange-500 text-orange-400 bg-orange-500/10"
                                      : "border-yellow-500 text-yellow-400 bg-yellow-500/10"
                                  }`}
                                >
                                  {vuln.severity.toUpperCase()}
                                </Badge>
                                <Badge variant="outline" className="text-[10px] border-zinc-700 text-zinc-400">
                                  {vuln.source}
                                </Badge>
                              </div>
                              <span className="text-xs text-zinc-600">
                                {new Date(vuln.timestamp).toLocaleString()}
                              </span>
                            </div>
                            
                            <h4 className="text-sm text-zinc-200 font-medium mb-2">{vuln.title}</h4>
                            <p className="text-xs text-zinc-500 mb-3">{vuln.description}</p>
                            
                            {vuln.category && (
                              <div className="mb-3">
                                <span className="text-[10px] text-zinc-600 uppercase">Category: </span>
                                <span className="text-xs text-cyan-400">{vuln.category}</span>
                              </div>
                            )}
                            
                            {vuln.exploitCode && (
                              <div className="relative">
                                <div className="flex items-center justify-between mb-2">
                                  <span className="text-[10px] text-zinc-600 uppercase">Exploit Code</span>
                                  <Button
                                    size="sm"
                                    variant="ghost"
                                    className="h-6 px-2 text-xs"
                                    onClick={() => copyToClipboard(vuln.exploitCode || "", vuln.id)}
                                  >
                                    {copiedId === vuln.id ? (
                                      <Check className="w-3 h-3 text-green-400" />
                                    ) : (
                                      <Copy className="w-3 h-3" />
                                    )}
                                  </Button>
                                </div>
                                <pre className="text-xs text-green-400 bg-black/50 p-3 rounded overflow-auto max-h-24 font-mono">
                                  {vuln.exploitCode}
                                </pre>
                              </div>
                            )}
                            
                            <div className="mt-3 pt-3 border-t border-zinc-800 flex items-center justify-between">
                              <span className="text-[10px] text-zinc-600">Target: {vuln.target}</span>
                              <div className="flex gap-2">
                                <Button size="sm" variant="ghost" className="h-6 px-2 text-xs text-cyan-400">
                                  <Eye className="w-3 h-3 mr-1" />
                                  Details
                                </Button>
                                <Button size="sm" variant="ghost" className="h-6 px-2 text-xs text-yellow-400">
                                  <Download className="w-3 h-3 mr-1" />
                                  Export
                                </Button>
                              </div>
                            </div>
                          </CardContent>
                        </Card>
                      ))}
                    </div>
                  )}
                </ScrollArea>
              </CardContent>
            </Card>
          </TabsContent>

          <TabsContent value="credentials" className="mt-4">
            <Card className="bg-zinc-900/50 border-yellow-500/20 backdrop-blur-xl">
              <CardHeader className="border-b border-yellow-500/20 py-3">
                <CardTitle className="text-yellow-400 font-mono text-sm tracking-wider">
                  CREDENTIAL EXPOSURE FINDINGS
                </CardTitle>
              </CardHeader>
              <CardContent className="p-0">
                <ScrollArea className="h-[500px]">
                  {derivedCredentials.length === 0 ? (
                    <div className="flex flex-col items-center justify-center h-[300px] text-zinc-600">
                      <Key className="w-10 h-10 mb-3 opacity-30" />
                      <p className="text-sm">No credential exposure findings</p>
                      <p className="text-xs mt-1">Run scans to detect authentication vulnerabilities</p>
                    </div>
                  ) : (
                    <div className="p-4 space-y-3">
                      {derivedCredentials.map((cred) => (
                        <Card key={cred.id} className="bg-black/40 border-zinc-800">
                          <CardContent className="p-4">
                            <div className="flex items-center justify-between mb-2">
                              <div className="flex items-center gap-2">
                                <Key className="w-4 h-4 text-yellow-400" />
                                <span className="text-sm text-zinc-200">{cred.type}</span>
                              </div>
                              <Badge
                                variant="outline"
                                className={`text-[9px] ${
                                  cred.risk === "critical" ? "border-red-500/50 text-red-400" :
                                  cred.risk === "high" ? "border-orange-500/50 text-orange-400" :
                                  cred.risk === "medium" ? "border-yellow-500/50 text-yellow-400" :
                                  "border-green-500/50 text-green-400"
                                }`}
                              >
                                {cred.risk.toUpperCase()}
                              </Badge>
                            </div>
                            <div className="text-xs text-zinc-500 mb-1">
                              <span className="text-zinc-600">Target: </span>
                              <code className="text-cyan-400">{cred.username}</code>
                            </div>
                            <div className="mt-2 text-[10px] text-zinc-600 font-mono truncate">
                              Source: {cred.source}
                            </div>
                          </CardContent>
                        </Card>
                      ))}
                    </div>
                  )}
                </ScrollArea>
              </CardContent>
            </Card>
          </TabsContent>

          <TabsContent value="configs" className="mt-4">
            <Card className="bg-zinc-900/50 border-yellow-500/20 backdrop-blur-xl">
              <CardHeader className="border-b border-yellow-500/20 py-3">
                <CardTitle className="text-yellow-400 font-mono text-sm tracking-wider">
                  SENSITIVE CONFIGURATION FINDINGS
                </CardTitle>
              </CardHeader>
              <CardContent className="p-0">
                <ScrollArea className="h-[500px]">
                  {derivedConfigs.length === 0 ? (
                    <div className="flex flex-col items-center justify-center h-[300px] text-zinc-600">
                      <FileText className="w-10 h-10 mb-3 opacity-30" />
                      <p className="text-sm">No sensitive configuration findings</p>
                      <p className="text-xs mt-1">Run scans to detect exposed configuration files</p>
                    </div>
                  ) : (
                    <div className="p-4 space-y-3">
                      {derivedConfigs.map((file) => (
                        <Card key={file.id} className="bg-black/40 border-zinc-800">
                          <CardContent className="p-4">
                            <div className="flex items-center justify-between">
                              <div className="flex items-center gap-3 min-w-0">
                                <FileText className="w-5 h-5 text-yellow-400 shrink-0" />
                                <div className="min-w-0">
                                  <p className="text-sm text-zinc-200 truncate">{file.name}</p>
                                  <p className="text-[10px] text-zinc-600 font-mono truncate">{file.path}</p>
                                </div>
                              </div>
                              <div className="flex items-center gap-3 shrink-0">
                                <Badge
                                  variant="outline"
                                  className={`text-[9px] ${
                                    file.severity === "critical" ? "border-red-500/50 text-red-400" :
                                    file.severity === "high" ? "border-orange-500/50 text-orange-400" :
                                    file.severity === "medium" ? "border-yellow-500/50 text-yellow-400" :
                                    "border-green-500/50 text-green-400"
                                  }`}
                                >
                                  {file.severity.toUpperCase()}
                                </Badge>
                                <Button
                                  size="sm"
                                  variant="ghost"
                                  className="text-yellow-400 h-7 w-7 p-0"
                                  onClick={() => copyToClipboard(file.path, file.id)}
                                >
                                  {copiedId === file.id ? <Check className="w-3 h-3" /> : <Copy className="w-3 h-3" />}
                                </Button>
                              </div>
                            </div>
                          </CardContent>
                        </Card>
                      ))}
                    </div>
                  )}
                </ScrollArea>
              </CardContent>
            </Card>
          </TabsContent>
        </Tabs>
      </div>
    </div>
  );
}
