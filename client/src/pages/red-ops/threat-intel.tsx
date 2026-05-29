import { useState, useEffect } from "react";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { ScrollArea } from "@/components/ui/scroll-area";
import { Progress } from "@/components/ui/progress";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { useWorkspaceSync } from "@/contexts/WorkspaceSyncContext";
import {
  ShieldAlert, Search, AlertTriangle, TrendingUp, Globe,
  Zap, Bug, Database, Activity, CheckCircle, Clock,
  Eye, ExternalLink, Cpu, Lock, Network,
} from "lucide-react";

// ─── Types ────────────────────────────────────────────────────────────────────

interface CVEEntry {
  id: string; cve: string; cvss: number; epss: number;
  severity: "critical"|"high"|"medium"|"low";
  description: string; published: string; kev: boolean;
  exploited: boolean; product: string; vendor: string;
  vector: string; patchAvailable: boolean;
}

interface ThreatActor {
  id: string; name: string; origin: string; active: boolean;
  ttps: string[]; targets: string[]; lastSeen: string;
  motivation: string; sophistication: "nation-state"|"criminal"|"hacktivist";
}

interface BreachRecord {
  id: string; domain: string; date: string; records: number;
  dataTypes: string[]; confirmed: boolean;
}

// ─── Mock intelligence data ───────────────────────────────────────────────────

const CVE_FEED: CVEEntry[] = [
  { id:"c1",  cve:"CVE-2024-21413", cvss:9.8, epss:0.94, severity:"critical", description:"Microsoft Outlook RCE via malformed email attachment — no click required.", published:"2024-02-13", kev:true,  exploited:true,  product:"Outlook",  vendor:"Microsoft", vector:"Network/None/None",  patchAvailable:true  },
  { id:"c2",  cve:"CVE-2024-3400",  cvss:10.0,epss:0.97, severity:"critical", description:"PAN-OS GlobalProtect RCE allowing unauthenticated command execution.", published:"2024-04-12", kev:true,  exploited:true,  product:"PAN-OS",   vendor:"Palo Alto",  vector:"Network/None/None",  patchAvailable:true  },
  { id:"c3",  cve:"CVE-2023-44487", cvss:7.5, epss:0.88, severity:"high",     description:"HTTP/2 Rapid Reset DDoS amplification attack (Cloudflare, AWS, Google).", published:"2023-10-10", kev:true,  exploited:true,  product:"HTTP/2",   vendor:"Multiple",   vector:"Network/None/None",  patchAvailable:true  },
  { id:"c4",  cve:"CVE-2024-4577",  cvss:9.8, epss:0.93, severity:"critical", description:"PHP-CGI argument injection enabling RCE on Windows servers.", published:"2024-06-09", kev:true,  exploited:true,  product:"PHP",      vendor:"PHP Group",  vector:"Network/None/None",  patchAvailable:true  },
  { id:"c5",  cve:"CVE-2023-45143", cvss:9.1, epss:0.71, severity:"critical", description:"lodash prototype pollution leading to code execution via merge functions.", published:"2023-10-03", kev:false, exploited:false, product:"lodash",   vendor:"OpenJS",     vector:"Network/None/None",  patchAvailable:true  },
  { id:"c6",  cve:"CVE-2024-27198", cvss:9.8, epss:0.89, severity:"critical", description:"JetBrains TeamCity authentication bypass — complete server takeover.", published:"2024-03-04", kev:true,  exploited:true,  product:"TeamCity", vendor:"JetBrains",  vector:"Network/None/None",  patchAvailable:true  },
  { id:"c7",  cve:"CVE-2024-1709",  cvss:10.0,epss:0.96, severity:"critical", description:"ConnectWise ScreenConnect auth bypass — arbitrary file upload/exec.", published:"2024-02-19", kev:true,  exploited:true,  product:"ScreenConnect","vendor":"ConnectWise",vector:"Network/None/None",patchAvailable:true },
  { id:"c8",  cve:"CVE-2022-47966", cvss:9.8, epss:0.82, severity:"critical", description:"ManageEngine RCE via SAML authentication — widely exploited by APT groups.", published:"2023-01-10", kev:true,  exploited:true,  product:"ManageEngine","vendor":"Zoho",vector:"Network/None/None",  patchAvailable:true  },
  { id:"c9",  cve:"CVE-2024-20353", cvss:8.6, epss:0.77, severity:"high",     description:"Cisco ASA/FTD DoS via malformed packets in SSL VPN tunnel processing.", published:"2024-04-24", kev:true,  exploited:true,  product:"ASA/FTD",  vendor:"Cisco",      vector:"Network/None/None",  patchAvailable:true  },
  { id:"c10", cve:"CVE-2023-22527", cvss:10.0,epss:0.98, severity:"critical", description:"Atlassian Confluence OGNL injection — pre-auth RCE via template injection.", published:"2024-01-16", kev:true,  exploited:true,  product:"Confluence","vendor":"Atlassian",vector:"Network/None/None", patchAvailable:true  },
];

const THREAT_ACTORS: ThreatActor[] = [
  { id:"ta1", name:"APT29 · Cozy Bear",   origin:"Russia",      active:true,  ttps:["Spear Phishing","Credential Theft","Living off the Land","Supply Chain"],  targets:["Government","Defense","Technology"], lastSeen:"2024-05", motivation:"Espionage",    sophistication:"nation-state" },
  { id:"ta2", name:"Lazarus Group",        origin:"North Korea", active:true,  ttps:["Watering Hole","Zero-Day Exploit","Ransomware","Crypto Theft"],            targets:["Finance","Crypto","Defense"],       lastSeen:"2024-06", motivation:"Financial",    sophistication:"nation-state" },
  { id:"ta3", name:"BlackCat (ALPHV)",     origin:"Unknown",     active:false, ttps:["RaaS","Double Extortion","Data Exfiltration","Lateral Movement"],          targets:["Healthcare","Finance","Legal"],     lastSeen:"2024-03", motivation:"Financial",    sophistication:"criminal"     },
  { id:"ta4", name:"Storm-0558",           origin:"China",       active:true,  ttps:["Token Forgery","Cloud Exploitation","Email Compromise"],                   targets:["Government","Diplomacy"],          lastSeen:"2024-04", motivation:"Espionage",    sophistication:"nation-state" },
  { id:"ta5", name:"Scattered Spider",     origin:"USA/UK",      active:true,  ttps:["Social Engineering","SIM Swap","MFA Bypass","Ransomware"],                 targets:["Telecom","Finance","Hospitality"], lastSeen:"2024-05", motivation:"Financial",    sophistication:"criminal"     },
];

const BREACH_FEED: BreachRecord[] = [
  { id:"b1", domain:"ticketmaster.com",  date:"2024-05", records:560000000, dataTypes:["Email","Payment","Name","Phone"], confirmed:true  },
  { id:"b2", domain:"atandt.com",         date:"2024-04", records:73000000,  dataTypes:["SSN","DOB","Email","Phone"],      confirmed:true  },
  { id:"b3", domain:"change-healthcare.com",date:"2024-02",records:100000000,dataTypes:["Medical","SSN","Insurance"],     confirmed:true  },
  { id:"b4", domain:"snowflake-clients",  date:"2024-06", records:165000000, dataTypes:["Various — 165 customers"],       confirmed:true  },
  { id:"b5", domain:"23andme.com",        date:"2023-12", records:6900000,   dataTypes:["DNA","Health","Ancestry"],       confirmed:true  },
];

// ─── Helpers ──────────────────────────────────────────────────────────────────

const SEV_STYLE: Record<string, string> = {
  critical: "bg-red-500/15 border-red-500/40 text-red-400",
  high:     "bg-orange-500/15 border-orange-500/40 text-orange-400",
  medium:   "bg-yellow-500/15 border-yellow-500/40 text-yellow-400",
  low:      "bg-blue-500/15 border-blue-500/40 text-blue-400",
};

function EpssBar({ score }: { score: number }) {
  const pct = Math.round(score * 100);
  const col = pct >= 80 ? "[&>div]:bg-red-500" : pct >= 50 ? "[&>div]:bg-orange-500" : "[&>div]:bg-yellow-400";
  return (
    <div className="flex items-center gap-2">
      <Progress value={pct} className={`h-1.5 w-16 bg-zinc-800 ${col}`} />
      <span className={`text-[9px] font-bold tabular-nums ${pct >= 80 ? "text-red-400" : pct >= 50 ? "text-orange-400" : "text-yellow-400"}`}>
        {pct}%
      </span>
    </div>
  );
}

// ─── Main ─────────────────────────────────────────────────────────────────────

export default function ThreatIntel() {
  const { setCurrentWorkspace } = useWorkspaceSync();
  useEffect(() => { setCurrentWorkspace?.("red-ops"); }, [setCurrentWorkspace]);

  const [query, setQuery]     = useState("");
  const [tab, setTab]         = useState("cve");

  const filteredCVEs = CVE_FEED.filter(c =>
    !query || c.cve.toLowerCase().includes(query.toLowerCase()) ||
    c.description.toLowerCase().includes(query.toLowerCase()) ||
    c.product.toLowerCase().includes(query.toLowerCase())
  );

  const kevCount  = CVE_FEED.filter(c => c.kev).length;
  const critCount = CVE_FEED.filter(c => c.severity === "critical").length;
  const avgEpss   = Math.round(CVE_FEED.reduce((a,c) => a + c.epss, 0) / CVE_FEED.length * 100);

  return (
    <div className="flex flex-col h-screen bg-[#030507] text-zinc-100 font-mono overflow-hidden">

      {/* Header */}
      <div className="flex-none border-b border-orange-500/20 bg-black/70 px-6 py-3 flex items-center justify-between">
        <div className="flex items-center gap-3">
          <div className="p-1.5 rounded bg-orange-500/10 border border-orange-500/30">
            <ShieldAlert className="w-4 h-4 text-orange-400" />
          </div>
          <div>
            <h1 className="text-[12px] font-bold text-orange-300 tracking-[0.25em] uppercase">Threat Intelligence Engine</h1>
            <p className="text-[9px] text-zinc-600 tracking-widest">CVE · KEV · EPSS · Threat Actors · Breach Intelligence · Phase 4</p>
          </div>
        </div>
        <div className="flex items-center gap-3">
          {([
            [`${kevCount} KEV`,    "bg-red-500/20 border-red-500/40 text-red-400 animate-pulse"],
            [`${critCount} CRITICAL`, "bg-orange-500/20 border-orange-500/40 text-orange-400"],
            [`EPSS AVG ${avgEpss}%`, "bg-yellow-500/20 border-yellow-500/40 text-yellow-400"],
          ] as const).map(([label, cls]) => (
            <Badge key={label} className={`border text-[9px] ${cls}`}>{label}</Badge>
          ))}
        </div>
      </div>

      {/* Search */}
      <div className="flex-none px-6 py-3 border-b border-zinc-800/40 bg-black/40">
        <div className="relative max-w-md">
          <Search className="absolute left-3 top-1/2 -translate-y-1/2 w-3.5 h-3.5 text-zinc-600" />
          <Input value={query} onChange={e => setQuery(e.target.value)}
            placeholder="Search CVE ID, product, vendor..."
            data-testid="input-intel-search"
            className="pl-9 h-8 text-xs bg-zinc-900/80 border-zinc-700/50 text-zinc-200 placeholder:text-zinc-600 focus:border-orange-500/40 focus:ring-0"
          />
        </div>
      </div>

      <div className="flex-1 overflow-hidden px-6 pb-4 pt-3">
        <Tabs value={tab} onValueChange={setTab} className="flex flex-col h-full">
          <TabsList className="flex-none bg-zinc-900/80 border border-zinc-800/60 rounded-lg p-1 w-fit mb-4 gap-1">
            {([
              ["cve",     Bug,         "CVE Feed"],
              ["kev",     AlertTriangle,"KEV Catalog"],
              ["actors",  Eye,          "Threat Actors"],
              ["breaches",Database,     "Breach Intel"],
            ] as const).map(([v, Icon, label]) => (
              <TabsTrigger key={v} value={v}
                className="text-[10px] uppercase tracking-widest px-4 py-1.5 rounded-md data-[state=active]:bg-orange-500/20 data-[state=active]:text-orange-300 data-[state=active]:border data-[state=active]:border-orange-500/30 text-zinc-500"
                data-testid={`tab-intel-${v}`}>
                <Icon className="w-3 h-3 mr-1.5" />{label}
              </TabsTrigger>
            ))}
          </TabsList>

          {/* CVE Feed */}
          <TabsContent value="cve" className="flex-1 overflow-hidden mt-0">
            <div className="h-full flex flex-col">
              <div className="grid grid-cols-[100px_60px_1fr_120px_80px_80px_70px_80px] gap-3 px-3 py-2 border-b border-zinc-800/60 text-[8px] text-zinc-600 uppercase tracking-[0.2em] flex-none">
                <span>CVE ID</span><span>CVSS</span><span>Description</span>
                <span>Product</span><span>EPSS</span><span>Severity</span>
                <span>KEV</span><span>Patch</span>
              </div>
              <ScrollArea className="flex-1">
                {filteredCVEs.map(cve => (
                  <div key={cve.id}
                    className="grid grid-cols-[100px_60px_1fr_120px_80px_80px_70px_80px] gap-3 px-3 py-2.5 border-b border-zinc-900/60 hover:bg-zinc-900/30 items-center"
                    data-testid={`cve-row-${cve.id}`}>
                    <span className="text-[10px] font-bold text-orange-300 font-mono">{cve.cve}</span>
                    <span className={`text-[11px] font-bold tabular-nums ${cve.cvss >= 9 ? "text-red-400" : cve.cvss >= 7 ? "text-orange-400" : "text-yellow-400"}`}>
                      {cve.cvss}
                    </span>
                    <p className="text-[9px] text-zinc-400 line-clamp-2 leading-relaxed">{cve.description}</p>
                    <span className="text-[9px] text-zinc-400 truncate">{cve.product} · {cve.vendor}</span>
                    <EpssBar score={cve.epss} />
                    <Badge className={`text-[8px] border px-1.5 py-0 w-fit ${SEV_STYLE[cve.severity]}`}>{cve.severity}</Badge>
                    {cve.kev
                      ? <Badge className="bg-red-500/20 border-red-500/40 text-red-400 border text-[8px] px-1.5 py-0 w-fit animate-pulse">KEV ⚠</Badge>
                      : <span className="text-[8px] text-zinc-700">—</span>
                    }
                    {cve.patchAvailable
                      ? <Badge className="bg-emerald-500/15 border-emerald-500/40 text-emerald-400 border text-[8px] px-1.5 py-0 w-fit">Available</Badge>
                      : <Badge className="bg-red-500/15 border-red-500/40 text-red-400 border text-[8px] px-1.5 py-0 w-fit">None</Badge>
                    }
                  </div>
                ))}
              </ScrollArea>
            </div>
          </TabsContent>

          {/* KEV Catalog */}
          <TabsContent value="kev" className="flex-1 overflow-hidden mt-0">
            <ScrollArea className="h-full">
              <div className="space-y-3">
                {CVE_FEED.filter(c => c.kev).map(cve => (
                  <div key={cve.id}
                    className="rounded-xl border border-red-500/30 bg-red-500/5 p-4"
                    data-testid={`kev-row-${cve.id}`}>
                    <div className="flex items-start justify-between gap-3">
                      <div className="flex-1">
                        <div className="flex items-center gap-2 mb-1.5">
                          <span className="text-[11px] font-bold text-red-300 font-mono">{cve.cve}</span>
                          <Badge className="bg-red-500/20 border-red-500/40 text-red-400 border text-[8px] px-1.5 py-0 animate-pulse">
                            ACTIVELY EXPLOITED
                          </Badge>
                          <Badge className={`border text-[8px] px-1.5 py-0 ${SEV_STYLE[cve.severity]}`}>{cve.severity}</Badge>
                        </div>
                        <p className="text-[10px] text-zinc-300 leading-relaxed mb-2">{cve.description}</p>
                        <div className="flex items-center gap-4 text-[8px] text-zinc-600">
                          <span>Product: <span className="text-zinc-400">{cve.product}</span></span>
                          <span>Vendor: <span className="text-zinc-400">{cve.vendor}</span></span>
                          <span>Published: <span className="text-zinc-400">{cve.published}</span></span>
                        </div>
                      </div>
                      <div className="text-right flex-none">
                        <div className={`text-xl font-bold tabular-nums ${cve.cvss >= 9 ? "text-red-400" : "text-orange-400"}`}>{cve.cvss}</div>
                        <div className="text-[8px] text-zinc-600">CVSS</div>
                        <div className="mt-1">
                          <EpssBar score={cve.epss} />
                          <div className="text-[7px] text-zinc-600 mt-0.5">EPSS exploit prob.</div>
                        </div>
                      </div>
                    </div>
                  </div>
                ))}
              </div>
            </ScrollArea>
          </TabsContent>

          {/* Threat Actors */}
          <TabsContent value="actors" className="flex-1 overflow-hidden mt-0">
            <div className="grid grid-cols-2 gap-4 h-full">
              {THREAT_ACTORS.map(actor => (
                <div key={actor.id}
                  className={`rounded-xl border p-4 ${actor.active ? "border-red-500/30 bg-red-500/5" : "border-zinc-800/40 bg-black/30"}`}
                  data-testid={`actor-card-${actor.id}`}>
                  <div className="flex items-start justify-between mb-3">
                    <div>
                      <div className="flex items-center gap-2 mb-1">
                        <span className="text-[12px] font-bold text-zinc-200">{actor.name}</span>
                        {actor.active && <div className="w-2 h-2 bg-red-500 rounded-full animate-pulse" />}
                      </div>
                      <div className="flex items-center gap-2">
                        <Badge className={`border text-[8px] px-1.5 py-0 ${
                          actor.sophistication === "nation-state" ? "bg-red-500/15 border-red-500/40 text-red-400" :
                          actor.sophistication === "criminal" ? "bg-orange-500/15 border-orange-500/40 text-orange-400" :
                          "bg-blue-500/15 border-blue-500/40 text-blue-400"
                        }`}>{actor.sophistication}</Badge>
                        <span className="text-[8px] text-zinc-600">Origin: {actor.origin}</span>
                      </div>
                    </div>
                    <span className="text-[8px] text-zinc-600 uppercase">{actor.motivation}</span>
                  </div>
                  <div className="space-y-1.5 mb-3">
                    <p className="text-[8px] text-zinc-600 uppercase tracking-wider">TTPs</p>
                    <div className="flex flex-wrap gap-1">
                      {actor.ttps.map(ttp => (
                        <Badge key={ttp} className="bg-zinc-800/60 border-zinc-700/50 text-zinc-400 border text-[8px] px-1.5 py-0">{ttp}</Badge>
                      ))}
                    </div>
                  </div>
                  <div className="space-y-1">
                    <p className="text-[8px] text-zinc-600 uppercase tracking-wider">Primary Targets</p>
                    <div className="flex flex-wrap gap-1">
                      {actor.targets.map(t => (
                        <Badge key={t} className="bg-red-500/10 border-red-500/30 text-red-400/80 border text-[8px] px-1.5 py-0">{t}</Badge>
                      ))}
                    </div>
                  </div>
                  <div className="mt-2 text-[8px] text-zinc-600">Last seen: <span className="text-zinc-400">{actor.lastSeen}</span></div>
                </div>
              ))}
            </div>
          </TabsContent>

          {/* Breach Intel */}
          <TabsContent value="breaches" className="flex-1 overflow-hidden mt-0">
            <ScrollArea className="h-full">
              <div className="space-y-3">
                {BREACH_FEED.map(breach => (
                  <div key={breach.id}
                    className="rounded-xl border border-zinc-800/50 bg-black/40 p-4 flex items-start justify-between gap-4"
                    data-testid={`breach-card-${breach.id}`}>
                    <div className="flex-1">
                      <div className="flex items-center gap-2 mb-1.5">
                        <Globe className="w-3.5 h-3.5 text-zinc-500" />
                        <span className="text-[11px] font-bold text-zinc-200 font-mono">{breach.domain}</span>
                        {breach.confirmed && (
                          <Badge className="bg-red-500/15 border-red-500/40 text-red-400 border text-[8px] px-1.5 py-0">CONFIRMED</Badge>
                        )}
                        <span className="text-[8px] text-zinc-600">{breach.date}</span>
                      </div>
                      <div className="flex flex-wrap gap-1">
                        {breach.dataTypes.map(dt => (
                          <Badge key={dt} className="bg-zinc-800/60 border-zinc-700/50 text-zinc-400 border text-[8px] px-1.5 py-0">{dt}</Badge>
                        ))}
                      </div>
                    </div>
                    <div className="text-right flex-none">
                      <div className="text-xl font-bold tabular-nums text-red-400">{(breach.records / 1000000).toFixed(0)}M</div>
                      <div className="text-[8px] text-zinc-600">records exposed</div>
                    </div>
                  </div>
                ))}
              </div>
            </ScrollArea>
          </TabsContent>
        </Tabs>
      </div>
    </div>
  );
}
