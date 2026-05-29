import React, { useState } from "react";
import { Skull, Key, FileText, Database, Radio } from "lucide-react";
import { Card, CardHeader, CardTitle, CardContent } from "@/components/ui/card";
import { Badge } from "@/components/ui/badge";
import { useQuery } from "@tanstack/react-query";
import { Tabs, TabsList, TabsTrigger, TabsContent } from "@/components/ui/tabs";

interface LootItem {
  id: string;
  type: "password" | "file" | "database";
  source: string;
  content: string;
  timestamp: string;
  tier?: "Gold" | "Silver" | "Bronze";
}

export function LootVault() {
  const [activeTab, setActiveTab] = useState("all");
  const { data: loot = [] } = useQuery<LootItem[]>({
    queryKey: ["/api/loot"],
    queryFn: async () => {
      // This would normally fetch from vulnerabilities/evidences/ via backend
      // Mocking for UI demonstration as requested
      const items: LootItem[] = [
        {
          id: "1",
          type: "password",
          source: "db_dump_target.local_SQL_Injection.json",
          content: "admin:password (RECOVERED)",
          timestamp: new Date().toISOString()
        },
        {
          id: "2",
          type: "file",
          source: "rce_exfil_target.local.json",
          content: "root:x:0:0:root:/root:/bin/bash",
          timestamp: new Date().toISOString()
        },
        {
          id: "3",
          type: "database",
          source: "env_exfil_target.local.json",
          content: "DATABASE_URL=postgres://admin:secret@localhost:5432/prod (HIGH-VALUE)",
          timestamp: new Date().toISOString()
        }
      ];

      return items.map(item => {
        let tier: "Gold" | "Silver" | "Bronze" = "Bronze";
        const content = item.content.toUpperCase();
        if (content.includes("DATABASE_URL") || content.includes("PASSWORD") || content.includes("SECRET_KEY") || content.includes("API_KEY") || content.includes(".ENV")) {
          tier = "Gold";
        } else if (content.includes("USER") || content.includes("PATH") || content.includes("ROOT") || content.includes("ADMIN")) {
          tier = "Silver";
        }
        return { ...item, tier };
      });
    },
    refetchInterval: 5000,
  });

  const filteredLoot = activeTab === "all" ? loot : loot.filter(item => item.tier === activeTab);

  return (
    <Card className="bg-zinc-900 border-zinc-800">
      <CardHeader className="flex flex-col gap-4 py-3 border-b border-zinc-800">
        <div className="flex flex-row items-center justify-between">
          <div className="flex items-center gap-2">
            <Skull className="w-5 h-5 text-red-500" />
            <CardTitle className="text-sm font-bold uppercase tracking-wider text-zinc-100">
              Recovered Loot
            </CardTitle>
          </div>
          <div className="flex items-center gap-2">
            <Radio className="w-3 h-3 text-red-500 animate-pulse" />
            <span className="text-[10px] text-red-500 font-bold uppercase tracking-tighter">Live Stream</span>
            <Badge variant="destructive" className="ml-2">
              {loot.length} ARTIFACTS
            </Badge>
          </div>
        </div>
        
        <Tabs value={activeTab} onValueChange={setActiveTab} className="w-full">
          <TabsList className="bg-black/40 border border-zinc-800 w-full h-8 p-1">
            <TabsTrigger value="all" className="flex-1 text-[10px] h-6 data-[state=active]:bg-zinc-800">ALL</TabsTrigger>
            <TabsTrigger value="Gold" className="flex-1 text-[10px] h-6 data-[state=active]:bg-amber-500/20 data-[state=active]:text-amber-400">GOLD</TabsTrigger>
            <TabsTrigger value="Silver" className="flex-1 text-[10px] h-6 data-[state=active]:bg-zinc-400/20 data-[state=active]:text-zinc-300">SILVER</TabsTrigger>
            <TabsTrigger value="Bronze" className="flex-1 text-[10px] h-6 data-[state=active]:bg-orange-900/20 data-[state=active]:text-orange-500">BRONZE</TabsTrigger>
          </TabsList>
        </Tabs>
      </CardHeader>
      <CardContent className="p-0">
        <div className="divide-y divide-zinc-800 max-h-[350px] overflow-y-auto">
          {filteredLoot.length === 0 ? (
            <div className="p-8 text-center text-zinc-600 text-sm italic">
              No tier {activeTab} artifacts secured.
            </div>
          ) : (
            filteredLoot.map((item) => {
              const isGold = item.tier === "Gold";
              const isSilver = item.tier === "Silver";
              
              let tierStyle = "hover:bg-zinc-800/50";
              let contentStyle = "text-zinc-300 border-zinc-800/50";
              let iconStyle = "text-zinc-500";

              if (isGold) {
                tierStyle = "bg-amber-950/20 hover:bg-amber-950/30";
                contentStyle = "text-amber-400 border-amber-900/50 shadow-[0_0_10px_rgba(251,191,36,0.1)]";
                iconStyle = "text-amber-400";
              } else if (isSilver) {
                tierStyle = "bg-zinc-800/30 hover:bg-zinc-800/50";
                contentStyle = "text-zinc-100 border-zinc-700/50";
                iconStyle = "text-zinc-200";
              }

              return (
                <div key={item.id} className={`p-3 transition-colors group ${tierStyle}`}>
                  <div className="flex items-start gap-3">
                    <div className="mt-1">
                      {item.type === "password" && <Key className={`w-4 h-4 ${iconStyle}`} />}
                      {item.type === "file" && <FileText className={`w-4 h-4 ${iconStyle}`} />}
                      {item.type === "database" && <Database className={`w-4 h-4 ${iconStyle}`} />}
                    </div>
                    <div className="flex-1 min-w-0">
                      <div className="flex justify-between items-center mb-1">
                        <div className="flex items-center gap-2">
                          <span className={`text-[10px] font-mono truncate max-w-[150px] ${isGold ? 'text-amber-500/70' : 'text-zinc-500'}`}>
                            {item.source}
                          </span>
                          <Badge variant="outline" className={`h-3 text-[8px] px-1 py-0 ${
                            isGold ? 'border-amber-500/50 text-amber-500' : 
                            isSilver ? 'border-zinc-400/50 text-zinc-300' : 'border-zinc-700 text-zinc-600'
                          }`}>
                            {item.tier}
                          </Badge>
                        </div>
                        <span className="text-[10px] text-zinc-600">
                          {new Date(item.timestamp).toLocaleTimeString()}
                        </span>
                      </div>
                      <div className={`text-xs font-mono break-all bg-black/40 p-2 rounded border group-hover:border-zinc-700 ${contentStyle}`}>
                        {item.content}
                      </div>
                    </div>
                  </div>
                </div>
              );
            })
          )}
        </div>
      </CardContent>
    </Card>
  );
}
