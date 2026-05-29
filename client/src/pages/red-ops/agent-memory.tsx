import { useState, useEffect } from "react";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { ScrollArea } from "@/components/ui/scroll-area";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { useWorkspaceSync } from "@/contexts/WorkspaceSyncContext";
import {
  Brain, Database, Search, Target, Key, Lock, Server,
  Clock, Tag, Trash2, Download, Cpu, Globe, Shield, Bug,
  ChevronRight, Layers, Activity,
} from "lucide-react";

// ─── Types ────────────────────────────────────────────────────────────────────

interface MemoryEntry {
  id: string; target: string; type: MemType;
  content: string; tags: string[]; ts: string;
  confidence: number; operation: string; ttl: number;
}
type MemType = "fingerprint"|"bypass"|"credential"|"technology"|"waf"|"auth"|"exploit"|"recon";

// ─── Mock memory data ─────────────────────────────────────────────────────────

const MEMORY_STORE: MemoryEntry[] = [
  { id:"m1",  target:"priority-target.com",  type:"fingerprint", content:"Node.js 20 · Express 4.18 · PostgreSQL 14.2 · nginx 1.24 · Cloudflare WAF", tags:["stack","web","db"], ts:"2026-05-07 17:04", confidence:97, operation:"Op-Alpha-7", ttl:30 },
  { id:"m2",  target:"priority-target.com",  type:"waf",         content:"Cloudflare WAF v3.2 — bypass: double URL-encode, Unicode normalization bypass confirmed (tested 2026-05-07)", tags:["waf","bypass"], ts:"2026-05-07 17:08", confidence:89, operation:"Op-Alpha-7", ttl:30 },
  { id:"m3",  target:"priority-target.com",  type:"exploit",     content:"SQLi confirmed on /api/v1/users?id= — boolean-based blind, payload: 1 AND 1=1-- -", tags:["sqli","api"], ts:"2026-05-07 17:12", confidence:99, operation:"Op-Alpha-7", ttl:90 },
  { id:"m4",  target:"priority-target.com",  type:"credential",  content:"JWT Secret: supersecret123 (low entropy) — forged admin token works on all /admin/* endpoints", tags:["jwt","auth","admin"], ts:"2026-05-07 17:22", confidence:100, operation:"Op-Alpha-7", ttl:90 },
  { id:"m5",  target:"corp-target.net",      type:"fingerprint", content:"Apache 2.4.51 · PHP 8.0 · MySQL 8.0.28 · mod_security disabled · exposed /server-status", tags:["stack","apache","php"], ts:"2026-05-06 14:33", confidence:95, operation:"Op-Beta-2", ttl:30 },
  { id:"m6",  target:"corp-target.net",      type:"auth",        content:"Login form at /admin/login.php — no lockout policy, no CAPTCHA, rate limiting absent (tested 500 req/min)", tags:["auth","bruteforce"], ts:"2026-05-06 14:45", confidence:92, operation:"Op-Beta-2", ttl:60 },
  { id:"m7",  target:"corp-target.net",      type:"bypass",      content:"ModSec rule 941100 blocked — bypass: split payload across HTTP/1.1 pipeline, chunked transfer encoding", tags:["waf","bypass","chunked"], ts:"2026-05-06 15:02", confidence:85, operation:"Op-Beta-2", ttl:60 },
  { id:"m8",  target:"api.target-03.com",    type:"technology",  content:"GraphQL endpoint /graphql — introspection enabled, 47 types exposed, no auth on query depth limit", tags:["graphql","api","recon"], ts:"2026-05-05 09:15", confidence:98, operation:"Op-Gamma-1", ttl:30 },
  { id:"m9",  target:"api.target-03.com",    type:"exploit",     content:"GraphQL IDOR: field userId not validated server-side — any authenticated user can read any profile", tags:["idor","graphql"], ts:"2026-05-05 09:44", confidence:96, operation:"Op-Gamma-1", ttl:90 },
  { id:"m10", target:"admin.target-01.com",  type:"recon",       content:"14 subdomains mapped — admin.target-01.com:8080/actuator exposed Spring Boot metrics, env vars visible", tags:["actuator","spring","recon"], ts:"2026-05-04 11:22", confidence:100, operation:"Op-Delta-4", ttl:30 },
  { id:"m11", target:"admin.target-01.com",  type:"credential",  content:"AWS keys in /actuator/env: AKIA3EXAMPLE + secret — rotated 2026-05-05 but rotation pattern predictable", tags:["aws","credential","actuator"], ts:"2026-05-04 11:35", confidence:91, operation:"Op-Delta-4", ttl:90 },
  { id:"m12", target:"portal.corp.io",       type:"waf",         content:"AWS WAF — custom rules, blocks SQLi/XSS patterns. Bypass confirmed: JSON inline comments in SQL payloads", tags:["aws-waf","bypass","json"], ts:"2026-05-03 16:55", confidence:80, operation:"Op-Echo-9", ttl:60 },
];

const TYPE_STYLE: Record<MemType, { bg: string; color: string; icon: any; label: string }> = {
  fingerprint: { bg:"bg-cyan-500/10 border-cyan-500/30",    color:"text-cyan-400",   icon:Cpu,           label:"Fingerprint"  },
  bypass:      { bg:"bg-orange-500/10 border-orange-500/30",color:"text-orange-400", icon:Shield,        label:"WAF Bypass"   },
  credential:  { bg:"bg-red-500/10 border-red-500/30",      color:"text-red-400",    icon:Key,           label:"Credential"   },
  technology:  { bg:"bg-blue-500/10 border-blue-500/30",    color:"text-blue-400",   icon:Server,        label:"Technology"   },
  waf:         { bg:"bg-amber-500/10 border-amber-500/30",  color:"text-amber-400",  icon:Lock,          label:"WAF Behavior" },
  auth:        { bg:"bg-violet-500/10 border-violet-500/30",color:"text-violet-400", icon:Lock,          label:"Auth Pattern" },
  exploit:     { bg:"bg-red-600/10 border-red-600/30",      color:"text-red-300",    icon:Bug,           label:"Exploit Chain"},
  recon:       { bg:"bg-emerald-500/10 border-emerald-500/30",color:"text-emerald-400",icon:Globe,        label:"Recon Data"   },
};

// ─── Main ─────────────────────────────────────────────────────────────────────

export default function AgentMemory() {
  const { setCurrentWorkspace } = useWorkspaceSync();
  useEffect(() => { setCurrentWorkspace?.("red-ops"); }, [setCurrentWorkspace]);

  const [query, setQuery]       = useState("");
  const [typeFilter, setFilter] = useState<MemType | "all">("all");
  const [selected, setSelected] = useState<MemoryEntry | null>(null);
  const [tab, setTab]           = useState("store");

  const targets    = [...new Set(MEMORY_STORE.map(m => m.target))];
  const totalMem   = MEMORY_STORE.length;
  const highConf   = MEMORY_STORE.filter(m => m.confidence >= 90).length;
  const exploitMem = MEMORY_STORE.filter(m => m.type === "exploit" || m.type === "credential").length;

  const filtered = MEMORY_STORE.filter(m => {
    const matchQ    = !query || m.content.toLowerCase().includes(query.toLowerCase()) || m.target.toLowerCase().includes(query.toLowerCase()) || m.tags.some(t => t.includes(query.toLowerCase()));
    const matchType = typeFilter === "all" || m.type === typeFilter;
    return matchQ && matchType;
  });

  return (
    <div className="flex flex-col h-screen bg-[#030507] text-zinc-100 font-mono overflow-hidden">

      {/* Header */}
      <div className="flex-none border-b border-blue-500/20 bg-black/70 px-6 py-3 flex items-center justify-between">
        <div className="flex items-center gap-3">
          <div className="p-1.5 rounded bg-blue-500/10 border border-blue-500/30">
            <Brain className="w-4 h-4 text-blue-400" />
          </div>
          <div>
            <h1 className="text-[12px] font-bold text-blue-300 tracking-[0.25em] uppercase">Agent Memory System</h1>
            <p className="text-[9px] text-zinc-600 tracking-widest">Persistent Operational Memory · Semantic Retrieval · Phase 2</p>
          </div>
        </div>
        <div className="flex items-center gap-2">
          {([
            [`${totalMem} ENTRIES`,  "bg-blue-500/20 border-blue-500/40 text-blue-400"],
            [`${highConf} HIGH CONF`,"bg-emerald-500/20 border-emerald-500/40 text-emerald-400"],
            [`${exploitMem} CRITICAL`,"bg-red-500/20 border-red-500/40 text-red-400"],
            [`${targets.length} TARGETS`,"bg-violet-500/20 border-violet-500/40 text-violet-400"],
          ] as const).map(([label, cls]) => (
            <Badge key={label} className={`border text-[9px] ${cls}`}>{label}</Badge>
          ))}
        </div>
      </div>

      <div className="flex-1 overflow-hidden flex">

        {/* Left: target list */}
        <div className="w-[220px] flex-none border-r border-zinc-800/60 bg-black/40 flex flex-col">
          <div className="px-4 pt-3 pb-2 border-b border-zinc-800/60">
            <p className="text-[9px] text-zinc-500 uppercase tracking-[0.25em]">Targets in Memory</p>
          </div>
          <ScrollArea className="flex-1">
            <div className="p-2 space-y-1">
              {targets.map(target => {
                const entries = MEMORY_STORE.filter(m => m.target === target);
                const hasCred = entries.some(e => e.type === "credential" || e.type === "exploit");
                return (
                  <button key={target} onClick={() => setQuery(query === target ? "" : target)}
                    data-testid={`memory-target-${target}`}
                    className={`w-full text-left rounded-lg border p-2.5 transition-all text-[10px] ${
                      query === target
                        ? "border-blue-500/50 bg-blue-500/10 text-blue-300"
                        : "border-zinc-800/50 bg-zinc-900/30 text-zinc-400 hover:border-zinc-700/60"
                    }`}>
                    <div className="flex items-center justify-between mb-1">
                      <Globe className="w-3 h-3 text-zinc-600 flex-none" />
                      {hasCred && <div className="w-1.5 h-1.5 bg-red-500 rounded-full animate-pulse" />}
                    </div>
                    <p className="truncate font-semibold">{target}</p>
                    <p className="text-[8px] text-zinc-600 mt-0.5">{entries.length} memory entries</p>
                  </button>
                );
              })}
            </div>
          </ScrollArea>
        </div>

        {/* Main memory view */}
        <div className="flex-1 flex flex-col min-w-0">
          {/* Filters */}
          <div className="flex-none px-4 py-3 border-b border-zinc-800/40 bg-black/30 flex items-center gap-3">
            <div className="relative flex-1 max-w-xs">
              <Search className="absolute left-3 top-1/2 -translate-y-1/2 w-3 h-3 text-zinc-600" />
              <Input value={query} onChange={e => setQuery(e.target.value)}
                placeholder="Semantic search memory..."
                data-testid="input-memory-search"
                className="pl-9 h-7 text-[10px] bg-zinc-900/80 border-zinc-700/50 text-zinc-200 placeholder:text-zinc-600 focus:border-blue-500/40 focus:ring-0"
              />
            </div>
            <div className="flex items-center gap-1 flex-wrap">
              {(["all", ...Object.keys(TYPE_STYLE)] as (MemType|"all")[]).map(t => (
                <button key={t} onClick={() => setFilter(t)}
                  data-testid={`filter-type-${t}`}
                  className={`px-2 py-0.5 rounded text-[8px] uppercase tracking-wider border transition-all ${
                    typeFilter === t
                      ? t === "all" ? "bg-zinc-700/60 border-zinc-600/60 text-zinc-200" : `${TYPE_STYLE[t as MemType]?.bg ?? ""} ${TYPE_STYLE[t as MemType]?.color ?? ""} border-current`
                      : "bg-transparent border-zinc-800/40 text-zinc-600 hover:text-zinc-400"
                  }`}>
                  {t === "all" ? "All" : TYPE_STYLE[t as MemType]?.label ?? t}
                </button>
              ))}
            </div>
          </div>

          {/* Memory entries */}
          <div className="flex-1 overflow-hidden flex">
            <ScrollArea className="flex-1">
              <div className="p-4 space-y-2">
                {filtered.length === 0 ? (
                  <div className="flex flex-col items-center justify-center h-48 text-center">
                    <Brain className="w-8 h-8 text-zinc-800 mb-2" />
                    <p className="text-zinc-600 text-[10px] uppercase tracking-widest">No memory entries match</p>
                  </div>
                ) : filtered.map(mem => {
                  const style = TYPE_STYLE[mem.type];
                  const Icon  = style.icon;
                  return (
                    <button key={mem.id} onClick={() => setSelected(selected?.id === mem.id ? null : mem)}
                      data-testid={`memory-entry-${mem.id}`}
                      className={`w-full text-left rounded-xl border p-3.5 transition-all ${
                        selected?.id === mem.id
                          ? `${style.bg} shadow-lg`
                          : "border-zinc-800/50 bg-black/30 hover:border-zinc-700/50"
                      }`}>
                      <div className="flex items-start justify-between gap-3">
                        <div className="flex items-center gap-2 flex-none">
                          <div className={`p-1.5 rounded border ${style.bg}`}>
                            <Icon className={`w-3 h-3 ${style.color}`} />
                          </div>
                          <div>
                            <span className={`text-[8px] font-bold uppercase tracking-wider ${style.color}`}>{style.label}</span>
                            <p className="text-[9px] text-zinc-500">{mem.target}</p>
                          </div>
                        </div>
                        <div className="flex items-center gap-2 flex-none">
                          <div className={`text-[9px] font-bold tabular-nums ${mem.confidence >= 95 ? "text-emerald-400" : mem.confidence >= 80 ? "text-yellow-400" : "text-orange-400"}`}>
                            {mem.confidence}%
                          </div>
                          <Clock className="w-3 h-3 text-zinc-700" />
                          <span className="text-[8px] text-zinc-600">{mem.ts}</span>
                        </div>
                      </div>

                      <p className="text-[10px] text-zinc-300 mt-2.5 leading-relaxed">{mem.content}</p>

                      <div className="flex items-center gap-2 mt-2.5 flex-wrap">
                        {mem.tags.map(tag => (
                          <Badge key={tag} className="bg-zinc-800/60 border-zinc-700/50 text-zinc-500 border text-[7px] px-1.5 py-0">#{tag}</Badge>
                        ))}
                        <span className="ml-auto text-[8px] text-zinc-600">{mem.operation}</span>
                        <span className="text-[8px] text-zinc-700">TTL {mem.ttl}d</span>
                      </div>
                    </button>
                  );
                })}
              </div>
            </ScrollArea>

            {/* Detail panel */}
            {selected && (
              <div className="w-[260px] flex-none border-l border-zinc-800/60 bg-black/50 flex flex-col">
                <div className="px-4 py-3 border-b border-zinc-800/60 flex items-center justify-between">
                  <span className="text-[9px] text-zinc-500 uppercase tracking-[0.25em]">Memory Detail</span>
                  <button onClick={() => setSelected(null)} className="text-zinc-600 hover:text-zinc-300 text-[10px]">✕</button>
                </div>
                <div className="p-4 space-y-3 overflow-y-auto">
                  {(() => {
                    const style = TYPE_STYLE[selected.type];
                    const Icon  = style.icon;
                    return (
                      <>
                        <div className={`rounded-lg border p-3 ${style.bg}`}>
                          <div className="flex items-center gap-2 mb-1">
                            <Icon className={`w-3.5 h-3.5 ${style.color}`} />
                            <span className={`text-[9px] font-bold uppercase tracking-wider ${style.color}`}>{style.label}</span>
                          </div>
                          <p className="text-[8px] text-zinc-500">{selected.target}</p>
                        </div>

                        {([
                          ["Confidence",  `${selected.confidence}%`],
                          ["Operation",   selected.operation],
                          ["Recorded",    selected.ts],
                          ["TTL",         `${selected.ttl} days`],
                        ] as const).map(([k, v]) => (
                          <div key={k} className="flex justify-between border-b border-zinc-800/40 pb-2">
                            <span className="text-[9px] text-zinc-600">{k}</span>
                            <span className="text-[9px] text-zinc-300 font-mono">{v}</span>
                          </div>
                        ))}

                        <div>
                          <p className="text-[8px] text-zinc-600 uppercase tracking-wider mb-1.5">Content</p>
                          <p className="text-[9px] text-zinc-300 leading-relaxed bg-zinc-900/60 rounded-lg p-2.5 border border-zinc-800/50">
                            {selected.content}
                          </p>
                        </div>

                        <div>
                          <p className="text-[8px] text-zinc-600 uppercase tracking-wider mb-1.5">Tags</p>
                          <div className="flex flex-wrap gap-1">
                            {selected.tags.map(tag => (
                              <Badge key={tag} className="bg-zinc-800/60 border-zinc-700/50 text-zinc-400 border text-[8px] px-1.5">#{tag}</Badge>
                            ))}
                          </div>
                        </div>

                        <Button size="sm" variant="outline"
                          className="w-full h-7 text-[9px] border-red-500/30 text-red-400 hover:bg-red-500/10 uppercase tracking-widest"
                          data-testid={`button-delete-${selected.id}`}>
                          <Trash2 className="w-3 h-3 mr-1.5" />Delete Entry
                        </Button>
                      </>
                    );
                  })()}
                </div>
              </div>
            )}
          </div>
        </div>
      </div>
    </div>
  );
}
