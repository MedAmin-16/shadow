import { useState, useEffect } from "react";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Progress } from "@/components/ui/progress";
import { ScrollArea } from "@/components/ui/scroll-area";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { Input } from "@/components/ui/input";
import { useWorkspaceSync } from "@/contexts/WorkspaceSyncContext";
import {
  ShieldCheck, AlertTriangle, CheckCircle, Clock, Wrench,
  Search, TrendingDown, Globe, Cpu, Zap, Lock, FileText,
  ChevronRight, BarChart3, Target, Shield,
} from "lucide-react";

// ─── Types ────────────────────────────────────────────────────────────────────

type PatchStatus = "unpatched" | "in-progress" | "patched" | "mitigated";
type PatchPriority = "immediate" | "urgent" | "high" | "medium" | "low";

interface VulnExposure {
  id: string; cve: string; cvss: number; epss: number;
  asset: string; assetType: string;
  status: PatchStatus; priority: PatchPriority;
  description: string; mitigation: string;
  daysOpen: number; patchAvailable: boolean;
  exploitedInWild: boolean;
}

interface AssetRisk {
  id: string; name: string; type: string;
  riskScore: number; vulnCount: number;
  criticalVulns: number; patchLag: number;
  exposure: "internet-facing" | "internal" | "cloud";
}

// ─── Data ─────────────────────────────────────────────────────────────────────

const EXPOSURES: VulnExposure[] = [
  { id:"v1",  cve:"CVE-2024-3400",  cvss:10.0, epss:0.97, asset:"vpn.corp.io",           assetType:"Network",   status:"unpatched",   priority:"immediate", description:"PAN-OS GlobalProtect RCE — unauthenticated command injection via crafted SESSID cookie.",              mitigation:"Upgrade to PAN-OS ≥11.1.2-h3. Apply hotfix immediately. Disable GlobalProtect if unused.", daysOpen:18, patchAvailable:true,  exploitedInWild:true  },
  { id:"v2",  cve:"CVE-2024-21413", cvss:9.8,  epss:0.94, asset:"mail.corp.io",          assetType:"Email",     status:"in-progress", priority:"immediate", description:"Microsoft Outlook RCE via malformed email — no click required, triggers on preview pane.",             mitigation:"Apply January 2024 Patch Tuesday cumulative update KB5034765. Block external emails with RTF.", daysOpen:12, patchAvailable:true,  exploitedInWild:true  },
  { id:"v3",  cve:"CVE-2023-22527", cvss:10.0, epss:0.98, asset:"wiki.internal.corp.io", assetType:"App",       status:"unpatched",   priority:"immediate", description:"Atlassian Confluence OGNL injection — pre-auth RCE via template injection in $\\{...\\} expressions.", mitigation:"Upgrade Confluence to 8.5.4 or later. Restrict access to admin endpoints in network layer.", daysOpen:34, patchAvailable:true,  exploitedInWild:true  },
  { id:"v4",  cve:"CVE-2024-27198", cvss:9.8,  epss:0.89, asset:"ci.corp.io",            assetType:"CI/CD",     status:"in-progress", priority:"urgent",    description:"JetBrains TeamCity auth bypass — complete server takeover via /app/rest/* endpoint.",               mitigation:"Upgrade to TeamCity 2023.11.4 or apply security patch plugin. Isolate CI from internet.", daysOpen:9,  patchAvailable:true,  exploitedInWild:true  },
  { id:"v5",  cve:"CVE-2024-4577",  cvss:9.8,  epss:0.93, asset:"api-legacy.corp.io",    assetType:"Web",       status:"unpatched",   priority:"urgent",    description:"PHP-CGI Windows argument injection — RCE without auth via specially crafted query string.",           mitigation:"Upgrade PHP ≥8.3.8. Migrate from CGI to FPM. Block non-ASCII in query strings via WAF.", daysOpen:5,  patchAvailable:true,  exploitedInWild:true  },
  { id:"v6",  cve:"CVE-2023-45143", cvss:9.1,  epss:0.71, asset:"api.corp.io",           assetType:"API",       status:"in-progress", priority:"high",      description:"lodash prototype pollution — merge() functions allow arbitrary object property injection.",            mitigation:"Upgrade lodash to ≥4.17.21. Use Object.assign() or structuredClone(). Add prototype checks.", daysOpen:41, patchAvailable:true,  exploitedInWild:false },
  { id:"v7",  cve:"CVE-2024-1709",  cvss:10.0, epss:0.96, asset:"support.corp.io",       assetType:"Remote",    status:"patched",     priority:"immediate", description:"ConnectWise ScreenConnect auth bypass allowing arbitrary file upload and code execution.",           mitigation:"Patched — ConnectWise 23.9.10.8768 deployed. Access restricted to VPN-only.", daysOpen:0,  patchAvailable:true,  exploitedInWild:true  },
  { id:"v8",  cve:"CVE-2024-20353", cvss:8.6,  epss:0.77, asset:"fw-01.corp.io",         assetType:"Firewall",  status:"mitigated",   priority:"high",      description:"Cisco ASA DoS via malformed SSL/TLS packets in GlobalProtect tunnel processing.",                    mitigation:"Mitigated — ACL applied to restrict management plane access. Patch window scheduled.", daysOpen:3,  patchAvailable:true,  exploitedInWild:true  },
  { id:"v9",  cve:"CVE-2023-44487", cvss:7.5,  epss:0.88, asset:"nginx-01.corp.io",      assetType:"Web",       status:"patched",     priority:"high",      description:"HTTP/2 Rapid Reset DDoS amplification — 158M req/s burst possible against any HTTP/2 endpoint.",    mitigation:"Patched — nginx 1.25.3 deployed, HTTP/2 connection limits enforced at LB level.", daysOpen:0,  patchAvailable:true,  exploitedInWild:true  },
  { id:"v10", cve:"CVE-2022-47966", cvss:9.8,  epss:0.82, asset:"itsm.corp.io",          assetType:"ITSM",      status:"unpatched",   priority:"urgent",    description:"ManageEngine ServiceDesk RCE via SAML — widely exploited by APT groups for initial access.",       mitigation:"Upgrade ManageEngine to latest. Disable SAML if not required. Restrict to internal.", daysOpen:62, patchAvailable:true,  exploitedInWild:true  },
];

const ASSETS: AssetRisk[] = [
  { id:"a1", name:"api.corp.io",           type:"API Server",    riskScore:94, vulnCount:4, criticalVulns:2, patchLag:38, exposure:"internet-facing" },
  { id:"a2", name:"vpn.corp.io",           type:"VPN Gateway",   riskScore:100,vulnCount:1, criticalVulns:1, patchLag:18, exposure:"internet-facing" },
  { id:"a3", name:"mail.corp.io",          type:"Mail Server",   riskScore:89, vulnCount:2, criticalVulns:1, patchLag:12, exposure:"internet-facing" },
  { id:"a4", name:"wiki.internal.corp.io", type:"Wiki App",      riskScore:82, vulnCount:2, criticalVulns:1, patchLag:34, exposure:"internal"        },
  { id:"a5", name:"ci.corp.io",            type:"CI/CD",         riskScore:78, vulnCount:2, criticalVulns:1, patchLag:9,  exposure:"internet-facing" },
  { id:"a6", name:"api-legacy.corp.io",    type:"Legacy API",    riskScore:85, vulnCount:3, criticalVulns:1, patchLag:5,  exposure:"internet-facing" },
  { id:"a7", name:"fw-01.corp.io",         type:"Firewall",      riskScore:62, vulnCount:1, criticalVulns:0, patchLag:3,  exposure:"internal"        },
  { id:"a8", name:"itsm.corp.io",          type:"ITSM",          riskScore:88, vulnCount:2, criticalVulns:1, patchLag:62, exposure:"internal"        },
];

// ─── Style maps ───────────────────────────────────────────────────────────────

const PRIORITY_STYLE: Record<PatchPriority, string> = {
  immediate: "bg-red-500/20 border-red-500/40 text-red-400",
  urgent:    "bg-orange-500/15 border-orange-500/40 text-orange-400",
  high:      "bg-yellow-500/15 border-yellow-500/40 text-yellow-400",
  medium:    "bg-blue-500/15 border-blue-500/40 text-blue-400",
  low:       "bg-zinc-700/40 border-zinc-600/40 text-zinc-400",
};

const STATUS_STYLE: Record<PatchStatus, string> = {
  unpatched:   "bg-red-500/15 border-red-500/40 text-red-300",
  "in-progress":"bg-amber-500/15 border-amber-500/40 text-amber-300",
  patched:     "bg-emerald-500/15 border-emerald-500/40 text-emerald-400",
  mitigated:   "bg-cyan-500/15 border-cyan-500/40 text-cyan-400",
};

const EXPOSURE_STYLE: Record<string, string> = {
  "internet-facing": "bg-red-500/15 border-red-500/30 text-red-400",
  "internal":        "bg-blue-500/15 border-blue-500/30 text-blue-400",
  "cloud":           "bg-cyan-500/15 border-cyan-500/30 text-cyan-400",
};

// ─── Main ─────────────────────────────────────────────────────────────────────

export default function ThreatShield() {
  const { setCurrentWorkspace } = useWorkspaceSync();
  useEffect(() => { setCurrentWorkspace?.("blue-guard"); }, [setCurrentWorkspace]);

  const [tab, setTab]             = useState("exposure");
  const [query, setQuery]         = useState("");
  const [statusFilter, setStatus] = useState<PatchStatus | "all">("all");
  const [selected, setSelected]   = useState<VulnExposure | null>(null);

  const unpatched    = EXPOSURES.filter(e => e.status === "unpatched").length;
  const inProgress   = EXPOSURES.filter(e => e.status === "in-progress").length;
  const patched      = EXPOSURES.filter(e => e.status === "patched" || e.status === "mitigated").length;
  const wildExploited = EXPOSURES.filter(e => e.exploitedInWild).length;
  const avgDaysOpen  = Math.round(EXPOSURES.filter(e=>e.status==="unpatched").reduce((a,e)=>a+e.daysOpen,0) / (unpatched||1));

  const filtered = EXPOSURES.filter(e => {
    const matchQ = !query || e.cve.toLowerCase().includes(query.toLowerCase()) || e.asset.toLowerCase().includes(query.toLowerCase()) || e.description.toLowerCase().includes(query.toLowerCase());
    const matchS = statusFilter === "all" || e.status === statusFilter;
    return matchQ && matchS;
  });

  return (
    <div className="flex flex-col h-screen bg-[#030610] text-zinc-100 font-mono overflow-hidden">

      {/* Header */}
      <div className="flex-none border-b border-cyan-500/20 bg-black/70 px-6 py-3 flex items-center justify-between">
        <div className="flex items-center gap-3">
          <div className="p-1.5 rounded bg-cyan-500/10 border border-cyan-500/30">
            <ShieldCheck className="w-4 h-4 text-cyan-400" />
          </div>
          <div>
            <h1 className="text-[12px] font-bold text-cyan-300 tracking-[0.25em] uppercase">Threat Shield — Defensive Intelligence</h1>
            <p className="text-[9px] text-zinc-600 tracking-widest">CVE Exposure · Patch Prioritization · Asset Risk · Blue Guard</p>
          </div>
        </div>
        <div className="flex items-center gap-2">
          {([
            [`${unpatched} UNPATCHED`,    "bg-red-500/20 border-red-500/40 text-red-400 animate-pulse"],
            [`${wildExploited} KEV`,       "bg-orange-500/20 border-orange-500/40 text-orange-400"],
            [`${inProgress} IN PROGRESS`, "bg-amber-500/20 border-amber-500/40 text-amber-400"],
            [`${patched} RESOLVED`,        "bg-emerald-500/20 border-emerald-500/40 text-emerald-400"],
          ] as const).map(([label, cls]) => (
            <Badge key={label} className={`border text-[9px] ${cls}`}>{label}</Badge>
          ))}
        </div>
      </div>

      {/* Summary strip */}
      <div className="flex-none grid grid-cols-5 gap-3 px-6 py-3 border-b border-zinc-800/40 bg-black/30">
        {([
          ["Unpatched CVEs",      unpatched,           "text-red-400",     ShieldCheck],
          ["Actively Exploited",  wildExploited,        "text-orange-400",  Zap],
          ["Avg Days Open",       `${avgDaysOpen}d`,    "text-amber-400",   Clock],
          ["Assets at Risk",      ASSETS.filter(a=>a.criticalVulns>0).length, "text-yellow-400", Target],
          ["Remediated",          patched,              "text-emerald-400", CheckCircle],
        ] as const).map(([label, val, col, Icon]) => (
          <div key={label} className="rounded-xl border border-cyan-500/10 bg-black/50 px-4 py-3 flex items-center justify-between">
            <div>
              <p className="text-[8px] text-zinc-600 uppercase tracking-[0.2em] mb-0.5">{label}</p>
              <p className={`text-xl font-bold font-mono tabular-nums ${col}`}>{val}</p>
            </div>
            <Icon className={`w-5 h-5 ${col} opacity-30`} />
          </div>
        ))}
      </div>

      {/* Tabs */}
      <div className="flex-1 overflow-hidden px-6 pb-4 pt-3">
        <Tabs value={tab} onValueChange={setTab} className="flex flex-col h-full">
          <TabsList className="flex-none bg-zinc-900/80 border border-zinc-800/60 rounded-lg p-1 w-fit mb-4 gap-1">
            {([
              ["exposure", AlertTriangle, "CVE Exposure"],
              ["assets",   Target,        "Asset Risk Map"],
              ["patches",  Wrench,        "Patch Priorities"],
            ] as const).map(([v, Icon, label]) => (
              <TabsTrigger key={v} value={v}
                className="text-[10px] uppercase tracking-widest px-4 py-1.5 rounded-md data-[state=active]:bg-cyan-500/20 data-[state=active]:text-cyan-300 data-[state=active]:border data-[state=active]:border-cyan-500/30 text-zinc-500"
                data-testid={`tab-shield-${v}`}>
                <Icon className="w-3 h-3 mr-1.5" />{label}
              </TabsTrigger>
            ))}
          </TabsList>

          {/* CVE EXPOSURE */}
          <TabsContent value="exposure" className="flex-1 overflow-hidden mt-0">
            <div className="h-full flex gap-4">
              {/* Left: list */}
              <div className="flex-1 flex flex-col gap-3">
                {/* Filters */}
                <div className="flex items-center gap-3 flex-none">
                  <div className="relative flex-1 max-w-xs">
                    <Search className="absolute left-3 top-1/2 -translate-y-1/2 w-3 h-3 text-zinc-600" />
                    <Input value={query} onChange={e => setQuery(e.target.value)}
                      placeholder="Search CVE, asset..."
                      data-testid="input-shield-search"
                      className="pl-9 h-7 text-[10px] bg-zinc-900/80 border-zinc-700/50 text-zinc-200 placeholder:text-zinc-600 focus:border-cyan-500/40 focus:ring-0"
                    />
                  </div>
                  {(["all","unpatched","in-progress","patched","mitigated"] as const).map(s => (
                    <button key={s} onClick={() => setStatus(s)}
                      data-testid={`filter-status-${s}`}
                      className={`px-2 py-0.5 rounded text-[8px] uppercase tracking-wider border transition-all ${
                        statusFilter === s
                          ? s === "all" ? "bg-cyan-500/20 border-cyan-500/40 text-cyan-300" : `${STATUS_STYLE[s as PatchStatus]} border-current`
                          : "border-zinc-800/40 text-zinc-600 hover:text-zinc-400"
                      }`}>
                      {s === "all" ? "All" : s.replace("-", " ")}
                    </button>
                  ))}
                </div>

                {/* Table header */}
                <div className="grid grid-cols-[80px_60px_1fr_100px_80px_90px_60px] gap-3 px-3 py-2 border-b border-zinc-800/60 text-[8px] text-zinc-600 uppercase tracking-[0.15em] flex-none">
                  <span>CVE</span><span>CVSS</span><span>Asset</span>
                  <span>Priority</span><span>Status</span><span>KEV</span><span>Days</span>
                </div>

                <ScrollArea className="flex-1">
                  <div className="space-y-1">
                    {filtered.map(vuln => (
                      <button key={vuln.id} onClick={() => setSelected(selected?.id === vuln.id ? null : vuln)}
                        data-testid={`vuln-row-${vuln.id}`}
                        className={`w-full text-left grid grid-cols-[80px_60px_1fr_100px_80px_90px_60px] gap-3 px-3 py-2.5 rounded-lg border items-center transition-all ${
                          selected?.id === vuln.id
                            ? "border-cyan-500/40 bg-cyan-500/8"
                            : vuln.status === "unpatched" ? "border-red-500/15 bg-red-500/5 hover:border-red-500/25" : "border-zinc-800/40 bg-black/20 hover:border-zinc-700/50"
                        }`}>
                        <span className="text-[9px] font-bold text-cyan-300 font-mono truncate">{vuln.cve}</span>
                        <span className={`text-[10px] font-bold tabular-nums ${vuln.cvss >= 9.5 ? "text-red-400" : vuln.cvss >= 8 ? "text-orange-400" : "text-yellow-400"}`}>{vuln.cvss}</span>
                        <div>
                          <p className="text-[9px] text-zinc-300 truncate">{vuln.asset}</p>
                          <p className="text-[8px] text-zinc-600">{vuln.assetType}</p>
                        </div>
                        <Badge className={`text-[8px] border px-1.5 py-0 w-fit ${PRIORITY_STYLE[vuln.priority]}`}>{vuln.priority}</Badge>
                        <Badge className={`text-[8px] border px-1.5 py-0 w-fit ${STATUS_STYLE[vuln.status]}`}>{vuln.status.replace("-"," ")}</Badge>
                        {vuln.exploitedInWild
                          ? <Badge className="bg-red-500/20 border-red-500/40 text-red-400 border text-[8px] px-1.5 py-0 w-fit animate-pulse">KEV ⚠</Badge>
                          : <span className="text-[8px] text-zinc-700">—</span>
                        }
                        <span className={`text-[9px] tabular-nums font-bold ${vuln.daysOpen > 30 ? "text-red-400" : vuln.daysOpen > 14 ? "text-orange-400" : "text-zinc-400"}`}>
                          {vuln.status === "patched" || vuln.status === "mitigated" ? "✓" : `${vuln.daysOpen}d`}
                        </span>
                      </button>
                    ))}
                  </div>
                </ScrollArea>
              </div>

              {/* Right: detail panel */}
              {selected && (
                <div className="w-[300px] flex-none rounded-xl border border-cyan-500/20 bg-black/50 flex flex-col overflow-hidden">
                  <div className="px-4 py-3 border-b border-cyan-500/20 flex items-center justify-between">
                    <span className="text-[9px] text-cyan-400 uppercase tracking-widest font-bold">{selected.cve}</span>
                    <button onClick={() => setSelected(null)} className="text-zinc-600 hover:text-zinc-300 text-sm">✕</button>
                  </div>
                  <ScrollArea className="flex-1">
                    <div className="p-4 space-y-3">
                      <div className="flex items-center gap-2 flex-wrap">
                        <Badge className={`border text-[8px] px-1.5 ${PRIORITY_STYLE[selected.priority]}`}>{selected.priority}</Badge>
                        <Badge className={`border text-[8px] px-1.5 ${STATUS_STYLE[selected.status]}`}>{selected.status.replace("-"," ")}</Badge>
                        {selected.exploitedInWild && <Badge className="bg-red-500/20 border-red-500/40 text-red-400 border text-[8px] px-1.5 animate-pulse">Actively Exploited</Badge>}
                      </div>

                      {([
                        ["Asset",    selected.asset],
                        ["Type",     selected.assetType],
                        ["CVSS",     selected.cvss.toString()],
                        ["EPSS",     `${Math.round(selected.epss * 100)}% exploit prob.`],
                        ["Days Open",selected.daysOpen > 0 ? `${selected.daysOpen} days` : "Resolved"],
                      ] as const).map(([k,v]) => (
                        <div key={k} className="flex justify-between border-b border-zinc-800/40 pb-2">
                          <span className="text-[9px] text-zinc-600">{k}</span>
                          <span className="text-[9px] text-zinc-200 font-mono">{v}</span>
                        </div>
                      ))}

                      <div>
                        <p className="text-[8px] text-zinc-600 uppercase tracking-wider mb-1.5">Description</p>
                        <p className="text-[9px] text-zinc-400 leading-relaxed bg-zinc-900/60 rounded p-2.5 border border-zinc-800/50">{selected.description}</p>
                      </div>

                      <div>
                        <p className="text-[8px] text-cyan-600 uppercase tracking-wider mb-1.5 flex items-center gap-1">
                          <Wrench className="w-2.5 h-2.5" />Mitigation
                        </p>
                        <p className="text-[9px] text-cyan-200/80 leading-relaxed bg-cyan-500/5 rounded p-2.5 border border-cyan-500/20">{selected.mitigation}</p>
                      </div>
                    </div>
                  </ScrollArea>
                </div>
              )}
            </div>
          </TabsContent>

          {/* ASSET RISK MAP */}
          <TabsContent value="assets" className="flex-1 overflow-hidden mt-0">
            <div className="grid grid-cols-2 gap-4 h-full">
              <ScrollArea className="h-full">
                <div className="space-y-2 pr-2">
                  {ASSETS.sort((a,b) => b.riskScore - a.riskScore).map(asset => (
                    <div key={asset.id}
                      className={`rounded-xl border p-4 ${asset.riskScore >= 85 ? "border-red-500/25 bg-red-500/5" : asset.riskScore >= 70 ? "border-orange-500/20 bg-orange-500/5" : "border-zinc-800/50 bg-black/30"}`}
                      data-testid={`asset-card-${asset.id}`}>
                      <div className="flex items-start justify-between mb-2">
                        <div>
                          <p className="text-[11px] font-bold text-zinc-200 font-mono">{asset.name}</p>
                          <div className="flex items-center gap-2 mt-0.5">
                            <span className="text-[8px] text-zinc-600">{asset.type}</span>
                            <Badge className={`border text-[7px] px-1 py-0 ${EXPOSURE_STYLE[asset.exposure]}`}>{asset.exposure}</Badge>
                          </div>
                        </div>
                        <div className="text-right">
                          <div className={`text-2xl font-bold tabular-nums font-mono ${asset.riskScore >= 90 ? "text-red-400" : asset.riskScore >= 75 ? "text-orange-400" : "text-yellow-400"}`}>
                            {asset.riskScore}
                          </div>
                          <div className="text-[7px] text-zinc-600">Risk Score</div>
                        </div>
                      </div>
                      <Progress value={asset.riskScore}
                        className={`h-1 mb-2 bg-zinc-800 ${asset.riskScore >= 90 ? "[&>div]:bg-red-500" : asset.riskScore >= 75 ? "[&>div]:bg-orange-500" : "[&>div]:bg-yellow-400"}`}
                      />
                      <div className="flex items-center gap-4 text-[8px]">
                        <span className="text-zinc-600">Vulns: <span className="text-zinc-300 font-bold">{asset.vulnCount}</span></span>
                        <span className="text-zinc-600">Critical: <span className="text-red-400 font-bold">{asset.criticalVulns}</span></span>
                        <span className="text-zinc-600">Patch Lag: <span className={`font-bold ${asset.patchLag > 30 ? "text-red-400" : asset.patchLag > 14 ? "text-orange-400" : "text-zinc-300"}`}>{asset.patchLag}d</span></span>
                      </div>
                    </div>
                  ))}
                </div>
              </ScrollArea>

              {/* Risk distribution */}
              <div className="space-y-4">
                <div className="rounded-xl border border-cyan-500/15 bg-black/40 p-4">
                  <p className="text-[9px] text-zinc-500 uppercase tracking-[0.2em] mb-3">Risk Distribution</p>
                  {([
                    ["Critical (90+)", ASSETS.filter(a=>a.riskScore>=90).length, "[&>div]:bg-red-500",    "text-red-400"],
                    ["High (75-89)",   ASSETS.filter(a=>a.riskScore>=75&&a.riskScore<90).length, "[&>div]:bg-orange-500","text-orange-400"],
                    ["Medium (50-74)", ASSETS.filter(a=>a.riskScore>=50&&a.riskScore<75).length, "[&>div]:bg-yellow-500","text-yellow-400"],
                    ["Low (<50)",      ASSETS.filter(a=>a.riskScore<50).length, "[&>div]:bg-blue-500", "text-blue-400"],
                  ] as const).map(([label, count, bar, col]) => (
                    <div key={label} className="mb-2.5">
                      <div className="flex justify-between mb-1">
                        <span className="text-[9px] text-zinc-500">{label}</span>
                        <span className={`text-[9px] font-bold tabular-nums ${col}`}>{count} assets</span>
                      </div>
                      <Progress value={(count / ASSETS.length) * 100} className={`h-1.5 bg-zinc-800 ${bar}`} />
                    </div>
                  ))}
                </div>

                <div className="rounded-xl border border-cyan-500/15 bg-black/40 p-4">
                  <p className="text-[9px] text-zinc-500 uppercase tracking-[0.2em] mb-3">Exposure Type</p>
                  {([
                    ["Internet-Facing", ASSETS.filter(a=>a.exposure==="internet-facing").length, "text-red-400"],
                    ["Internal",        ASSETS.filter(a=>a.exposure==="internal").length,        "text-blue-400"],
                    ["Cloud",           ASSETS.filter(a=>a.exposure==="cloud").length,           "text-cyan-400"],
                  ] as const).map(([label, count, col]) => (
                    <div key={label} className="flex justify-between py-2 border-b border-zinc-800/40 last:border-b-0">
                      <span className="text-[9px] text-zinc-500">{label}</span>
                      <span className={`text-[9px] font-bold tabular-nums ${col}`}>{count}</span>
                    </div>
                  ))}
                </div>
              </div>
            </div>
          </TabsContent>

          {/* PATCH PRIORITIES */}
          <TabsContent value="patches" className="flex-1 overflow-hidden mt-0">
            <ScrollArea className="h-full">
              <div className="space-y-3 pr-2">
                {(["immediate","urgent","high","medium"] as PatchPriority[]).map(priority => {
                  const vulns = EXPOSURES.filter(e => e.priority === priority && e.status !== "patched" && e.status !== "mitigated");
                  if (!vulns.length) return null;
                  return (
                    <div key={priority}>
                      <div className={`flex items-center gap-2 mb-2 px-3 py-1.5 rounded-lg border w-fit ${PRIORITY_STYLE[priority]}`}>
                        <Zap className="w-3 h-3" />
                        <span className="text-[9px] font-bold uppercase tracking-widest">{priority} Priority — {vulns.length} {vulns.length === 1 ? "item" : "items"}</span>
                      </div>
                      <div className="space-y-2 ml-4">
                        {vulns.map(v => (
                          <div key={v.id}
                            className="rounded-xl border border-zinc-800/50 bg-black/30 p-4"
                            data-testid={`patch-item-${v.id}`}>
                            <div className="flex items-start justify-between gap-3">
                              <div className="flex-1">
                                <div className="flex items-center gap-2 mb-1">
                                  <span className="text-[10px] font-bold text-cyan-300 font-mono">{v.cve}</span>
                                  {v.exploitedInWild && <Badge className="bg-red-500/20 border-red-500/40 text-red-400 border text-[7px] px-1.5 py-0 animate-pulse">KEV</Badge>}
                                  <Badge className={`border text-[8px] px-1.5 py-0 ${STATUS_STYLE[v.status]}`}>{v.status.replace("-"," ")}</Badge>
                                </div>
                                <p className="text-[9px] text-zinc-400 mb-2 leading-relaxed">{v.description}</p>
                                <div className="rounded-lg bg-cyan-500/5 border border-cyan-500/20 px-3 py-2">
                                  <p className="text-[8px] text-cyan-500/70 uppercase tracking-wider mb-0.5">Recommended Action</p>
                                  <p className="text-[9px] text-cyan-200/80 leading-relaxed">{v.mitigation}</p>
                                </div>
                              </div>
                              <div className="text-right flex-none">
                                <div className={`text-xl font-bold tabular-nums ${v.cvss >= 9.5 ? "text-red-400" : "text-orange-400"}`}>{v.cvss}</div>
                                <div className="text-[7px] text-zinc-600">CVSS</div>
                                <div className="mt-1">
                                  <div className="text-[9px] font-bold text-zinc-400">{v.asset}</div>
                                  {v.daysOpen > 0 && <div className={`text-[8px] font-bold ${v.daysOpen > 30 ? "text-red-400" : "text-orange-400"}`}>{v.daysOpen}d open</div>}
                                </div>
                              </div>
                            </div>
                          </div>
                        ))}
                      </div>
                    </div>
                  );
                })}
              </div>
            </ScrollArea>
          </TabsContent>
        </Tabs>
      </div>
    </div>
  );
}
