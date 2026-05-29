import { useState, useEffect } from "react";
import { useQuery } from "@tanstack/react-query";
import { Badge } from "@/components/ui/badge";
import { Progress } from "@/components/ui/progress";
import { ScrollArea } from "@/components/ui/scroll-area";
import { useWorkspaceSync } from "@/contexts/WorkspaceSyncContext";
import {
  Activity, Zap, Globe, Cpu, Target, TrendingUp, Radio,
  Wifi, Server, ShieldAlert, Brain, Network, LayoutGrid,
} from "lucide-react";

// ─── Pulse dot ────────────────────────────────────────────────────────────────
function PulseDot({ color = "bg-emerald-500", size = "w-2 h-2" }: { color?: string; size?: string }) {
  return (
    <span className="relative flex-none">
      <span className={`animate-ping absolute inline-flex h-full w-full rounded-full ${color} opacity-40`} />
      <span className={`relative inline-flex rounded-full ${size} ${color}`} />
    </span>
  );
}

// ─── Infrastructure node types ────────────────────────────────────────────────
type NodeType   = "supervisor" | "domain" | "subdomain" | "vuln";
type NodeStatus = "scanning" | "compromised" | "clean";

interface InfraNode {
  id: string; x: number; y: number;
  label: string; sublabel?: string;
  type: NodeType; status: NodeStatus;
  tier: 0 | 1 | 2;
  parentId?: string;
  revealStep: number;
  cve?: string; port?: string;
}

const VB_W = 800;
const VB_H = 460;

// Pre-computed radial layout: supervisor at center, 3 domain spokes, subdomains fanning outward
const INFRA_NODES: InfraNode[] = [
  // ── Hub ──────────────────────────────────────────────────────────────────────
  { id: "supervisor",   x: 400, y: 230, label: "SUPERVISOR",             sublabel: "Multi-Agent Hub",   type: "supervisor", status: "scanning",    tier: 0, revealStep: 0 },
  // ── Tier 1: Root domains ─────────────────────────────────────────────────────
  { id: "corp",         x: 400, y: 62,  label: "corp-target.net",         sublabel: "14 subdomains",    type: "domain",     status: "scanning",    tier: 1, parentId: "supervisor", revealStep: 0 },
  { id: "api",          x: 655, y: 368, label: "api.target-03.com",       sublabel: ":3306 SQLi",       type: "vuln",       status: "compromised", tier: 1, parentId: "supervisor", revealStep: 0, port: "3306", cve: "CVE-2024-21413" },
  { id: "admin",        x: 145, y: 368, label: "admin.target-01.com",     sublabel: "JWT extracted",    type: "domain",     status: "compromised", tier: 1, parentId: "supervisor", revealStep: 0 },
  // ── Tier 2: corp-target.net subdomains (fan across top) ─────────────────────
  { id: "www",          x: 238, y: 26,  label: "www.corp-target.net",     type: "subdomain", status: "clean",      tier: 2, parentId: "corp", revealStep: 1 },
  { id: "mail",         x: 322, y: 14,  label: "mail.corp-target.net",    type: "vuln",      status: "scanning",   tier: 2, parentId: "corp", revealStep: 2, cve: "CVE-2024-21413" },
  { id: "staging-corp", x: 400, y: 12,  label: "staging.corp-target",     type: "subdomain", status: "clean",      tier: 2, parentId: "corp", revealStep: 3 },
  { id: "vpn",          x: 478, y: 14,  label: "vpn.corp-target.net",     type: "subdomain", status: "scanning",   tier: 2, parentId: "corp", revealStep: 4 },
  { id: "portal",       x: 562, y: 26,  label: "portal.corp-target.net",  type: "subdomain", status: "scanning",   tier: 2, parentId: "corp", revealStep: 5 },
  // ── Tier 2: api.target-03.com subdomains (fan bottom-right) ─────────────────
  { id: "db",           x: 762, y: 305, label: "db.target-03.com",        sublabel: ":3306", type: "vuln",      status: "compromised", tier: 2, parentId: "api", revealStep: 1, port: "3306" },
  { id: "cdn-api",      x: 756, y: 398, label: "cdn.target-03.com",       type: "subdomain", status: "clean",      tier: 2, parentId: "api", revealStep: 3 },
  { id: "staging-api",  x: 682, y: 448, label: "staging.target-03",       type: "subdomain", status: "scanning",   tier: 2, parentId: "api", revealStep: 4 },
  // ── Tier 2: admin.target-01.com subdomains (fan bottom-left) ────────────────
  { id: "backup",       x: 30,  y: 305, label: "backup.admin-01.com",     type: "subdomain", status: "scanning",   tier: 2, parentId: "admin", revealStep: 2 },
  { id: "cdn-admin",    x: 38,  y: 398, label: "cdn.admin-01.com",        type: "subdomain", status: "clean",      tier: 2, parentId: "admin", revealStep: 3 },
  { id: "auth",         x: 112, y: 448, label: "auth.admin-01.com",       sublabel: ":8080", type: "vuln",      status: "compromised", tier: 2, parentId: "admin", revealStep: 4, port: "8080" },
];

const NODE_COLORS: Record<string, { fill: string; stroke: string; glow: string; textColor: string }> = {
  supervisor: { fill: "#78350f", stroke: "#f59e0b", glow: "rgba(245,158,11,0.5)",  textColor: "#fbbf24" },
  domain:     { fill: "#0c4a6e", stroke: "#0891b2", glow: "rgba(8,145,178,0.4)",   textColor: "#22d3ee" },
  subdomain:  { fill: "#1e3a5f", stroke: "#2563eb", glow: "rgba(37,99,235,0.3)",   textColor: "#93c5fd" },
  vuln:       { fill: "#7f1d1d", stroke: "#ef4444", glow: "rgba(239,68,68,0.5)",   textColor: "#f87171" },
};

const NODE_RADII: Record<string, number> = { supervisor: 22, domain: 14, subdomain: 9, vuln: 12 };

function getNodeStyle(node: InfraNode) {
  const t = node.status === "compromised" ? "vuln" : node.type;
  return NODE_COLORS[t] ?? NODE_COLORS.subdomain;
}

function getLabelAnchor(node: InfraNode): { anchor: string; dx: number; dy: number } {
  if (node.type === "supervisor") return { anchor: "middle", dx: 0, dy: 34 };
  if (node.y < 80)  return { anchor: "middle", dx: 0, dy: 16 };
  if (node.y > 400) return { anchor: "middle", dx: 0, dy: -14 };
  if (node.x < 120) return { anchor: "start",  dx: 16, dy: 4 };
  if (node.x > 680) return { anchor: "end",    dx: -16, dy: 4 };
  return { anchor: "middle", dx: 0, dy: 16 };
}

function edgeColor(from: InfraNode, to: InfraNode): string {
  if (to.status === "compromised") return "rgba(239,68,68,0.45)";
  if (to.status === "scanning")    return "rgba(6,182,212,0.35)";
  if (from.type === "supervisor")  return "rgba(245,158,11,0.25)";
  return "rgba(100,116,139,0.15)";
}

// Deterministic pulse durations to avoid re-render thrashing
const PULSE_DUR = ["1.8s","2.2s","1.5s","2.5s","1.9s","2.1s","2.4s","1.7s","2.3s","2.0s","1.6s","2.8s","1.4s","2.6s","1.3s"];

// ─── Global threat nodes (for world-map view) ─────────────────────────────────
interface ThreatNode { id: string; x: number; y: number; label: string; severity: "critical"|"high"|"medium"; active: boolean }
const THREAT_NODES: ThreatNode[] = [
  { id:"t1",  x:22, y:38, label:"New York",    severity:"critical", active:true  },
  { id:"t2",  x:14, y:42, label:"San Jose",    severity:"high",     active:true  },
  { id:"t3",  x:48, y:30, label:"London",      severity:"critical", active:true  },
  { id:"t4",  x:52, y:28, label:"Amsterdam",   severity:"medium",   active:false },
  { id:"t5",  x:55, y:35, label:"Frankfurt",   severity:"high",     active:true  },
  { id:"t6",  x:58, y:33, label:"Moscow",      severity:"critical", active:true  },
  { id:"t7",  x:72, y:38, label:"Mumbai",      severity:"medium",   active:false },
  { id:"t8",  x:80, y:40, label:"Singapore",   severity:"high",     active:true  },
  { id:"t9",  x:84, y:32, label:"Tokyo",       severity:"critical", active:true  },
  { id:"t10", x:89, y:55, label:"Sydney",      severity:"medium",   active:false },
  { id:"t11", x:30, y:60, label:"São Paulo",   severity:"high",     active:true  },
  { id:"t12", x:62, y:22, label:"Novosibirsk", severity:"medium",   active:false },
];
const SEV_DOT:  Record<string,string> = { critical:"bg-red-500",    high:"bg-orange-500",    medium:"bg-yellow-500"    };
const SEV_RING: Record<string,string> = { critical:"ring-red-500/50",high:"ring-orange-500/50",medium:"ring-yellow-500/50"};

// ─── Activity feed ─────────────────────────────────────────────────────────────
interface FeedItem { id:string; ts:string; type:string; msg:string; sev:string; nodeId?:string }

function genFeed(): FeedItem[] {
  const items = [
    { type:"EXPLOIT",  msg:"SQLi confirmed — api.target-03.com:3306",        sev:"critical", nodeId:"db"           },
    { type:"RECON",    msg:"subfinder: 14 subdomains — corp-target.net",      sev:"info",     nodeId:"corp"         },
    { type:"VULN",     msg:"CVE-2024-21413 matched — mail.corp-target.net",   sev:"critical", nodeId:"mail"         },
    { type:"STRATEGY", msg:"WAF bypass — encoding rotation initiated",        sev:"high",     nodeId:"supervisor"   },
    { type:"AGENT",    msg:"RECON_WORKER activated → api.target-03.com",      sev:"info",     nodeId:"api"          },
    { type:"EXPLOIT",  msg:"XSS chain confirmed — portal.corp-target.net",    sev:"high",     nodeId:"portal"       },
    { type:"CRED",     msg:"JWT secret extracted — admin.target-01.com",      sev:"critical", nodeId:"admin"        },
    { type:"OPSEC",    msg:"Stealth mode engaged — jitter 800–2400ms",        sev:"info",     nodeId:"supervisor"   },
    { type:"MEMORY",   msg:"Target fingerprint stored — tech: Node/Express",  sev:"info",     nodeId:"supervisor"   },
    { type:"VULN",     msg:"CVE-2023-45143 lodash — staging.target-03",       sev:"high",     nodeId:"staging-api"  },
    { type:"LATERAL",  msg:"Lateral movement vector mapped → cloud IAM",      sev:"critical", nodeId:"auth"         },
    { type:"SCAN",     msg:"nuclei: 3 templates fired → db.target-03.com",    sev:"info",     nodeId:"db"           },
  ];
  const now = Date.now();
  return items.map((it, i) => ({
    id: `feed-${i}`,
    ts: new Date(now - i * 23000).toLocaleTimeString("en", { hour12:false, hour:"2-digit", minute:"2-digit", second:"2-digit" }),
    ...it,
  }));
}

const FEED_BG: Record<string,string> = {
  EXPLOIT:"bg-red-500/20 text-red-400",   VULN:"bg-orange-500/15 text-orange-400",
  STRATEGY:"bg-amber-500/15 text-amber-400", CRED:"bg-red-500/15 text-red-300",
  LATERAL:"bg-red-500/20 text-red-400",   RECON:"bg-cyan-500/10 text-cyan-400",
  AGENT:"bg-emerald-500/10 text-emerald-400", OPSEC:"bg-violet-500/10 text-violet-400",
  MEMORY:"bg-blue-500/10 text-blue-400",  SCAN:"bg-zinc-700/30 text-zinc-400",
};

const AGENT_STATES = [
  { id:"supervisor", label:"SUPERVISOR",     status:"ACTIVE",  color:"text-amber-400",  border:"border-amber-500/40",  bg:"bg-amber-500/8",  target:"priority-target.com",  progress:78  },
  { id:"recon",      label:"RECON_WORKER",   status:"ACTIVE",  color:"text-cyan-400",   border:"border-cyan-500/40",   bg:"bg-cyan-500/8",   target:"corp-target.net",      progress:55  },
  { id:"vuln",       label:"VULN_WORKER",    status:"STANDBY", color:"text-orange-400", border:"border-orange-500/20", bg:"bg-transparent",  target:"—",                    progress:0   },
  { id:"exploit",    label:"EXPLOIT_WORKER", status:"ACTIVE",  color:"text-red-400",    border:"border-red-500/40",    bg:"bg-red-500/8",    target:"api.target-03.com",    progress:92  },
  { id:"apt",        label:"APT-AGENT",      status:"ACTIVE",  color:"text-violet-400", border:"border-violet-500/40", bg:"bg-violet-500/8", target:"admin.target-01.com",  progress:34  },
  { id:"memory",     label:"MEMORY-SYS",     status:"ACTIVE",  color:"text-blue-400",   border:"border-blue-500/40",   bg:"bg-blue-500/8",   target:"global store",         progress:100 },
];

// ─── Main ─────────────────────────────────────────────────────────────────────
export default function CommandCenter() {
  const { metrics, setCurrentWorkspace } = useWorkspaceSync();
  const { data: scans = [] } = useQuery<any[]>({ queryKey: ["/api/scans"] });

  useEffect(() => { setCurrentWorkspace?.(null); }, [setCurrentWorkspace]);

  const [feed]       = useState<FeedItem[]>(genFeed);
  const [tick, setTick]                       = useState(0);
  const [viewMode, setViewMode]               = useState<"local"|"global">("local");
  const [selectedInfra, setSelectedInfra]     = useState<InfraNode | null>(null);
  const [selectedThreat, setSelectedThreat]   = useState<ThreatNode | null>(null);
  const [revealStep, setRevealStep]           = useState(0);

  // Tick every 3s — drives feed highlight cycling
  useEffect(() => {
    const id = setInterval(() => setTick(t => t + 1), 3000);
    return () => clearInterval(id);
  }, []);

  // Progressive subdomain reveal — one new step every 4 s
  useEffect(() => {
    const maxStep = Math.max(...INFRA_NODES.map(n => n.revealStep));
    if (revealStep >= maxStep) return;
    const id = setTimeout(() => setRevealStep(s => s + 1), 4000);
    return () => clearTimeout(id);
  }, [revealStep]);

  const totalScans    = scans.length;
  const criticalCount = metrics.criticalCount  ?? 0;
  const securityScore = metrics.securityScore  ?? 100;
  const riskExposure  = metrics.riskExposure   ?? 0;
  const activeAgents  = AGENT_STATES.filter(a => a.status === "ACTIVE").length;
  const activeThreats = THREAT_NODES.filter(n => n.active).length;

  // Active feed item → highlighted node
  const activeFeedItem    = feed[tick % feed.length];
  const highlightedNodeId = activeFeedItem?.nodeId ?? null;

  // Visible infra nodes & edge list
  const visibleNodes = INFRA_NODES.filter(n => n.revealStep <= revealStep);
  const nodeMap      = Object.fromEntries(visibleNodes.map(n => [n.id, n]));
  const visibleEdges = INFRA_NODES
    .filter(n => n.parentId && nodeMap[n.id] && nodeMap[n.parentId])
    .map(n => ({ id: `${n.parentId}-${n.id}`, fromId: n.parentId!, toId: n.id }));

  return (
    <div className="flex flex-col h-screen bg-[#020406] text-zinc-100 font-mono overflow-hidden select-none">

      {/* ── TOP BAR ────────────────────────────────────────────────────────── */}
      <div className="flex-none h-12 border-b border-red-500/20 bg-black/80 flex items-center justify-between px-6">
        <div className="flex items-center gap-4">
          <div className="flex items-center gap-2">
            <div className="w-2 h-2 rounded-full bg-red-500 animate-pulse" />
            <span className="text-[10px] font-bold text-red-300 tracking-[0.4em] uppercase">Shadow-Command · Global Operations Center</span>
          </div>
          <div className="h-4 w-px bg-zinc-800" />
          <span className="text-[9px] text-zinc-600 tracking-widest uppercase">
            {new Date().toUTCString().replace("GMT","UTC")}
          </span>
        </div>
        <div className="flex items-center gap-3">
          <div className="flex items-center gap-1.5">
            <PulseDot color="bg-emerald-500" size="w-1.5 h-1.5" />
            <span className="text-[9px] text-emerald-400 uppercase tracking-widest">Systems Online</span>
          </div>
          <div className="h-3 w-px bg-zinc-800" />
          <div className="flex items-center gap-1.5">
            <Radio className="w-3 h-3 text-cyan-400 animate-pulse" />
            <span className="text-[9px] text-cyan-400">{activeAgents} agents active</span>
          </div>
          <div className="h-3 w-px bg-zinc-800" />
          <Badge className="bg-red-500/20 border-red-500/40 text-red-400 text-[8px] tracking-widest animate-pulse">
            {activeThreats} THREATS TRACKED
          </Badge>
        </div>
      </div>

      {/* ── KPI STRIP ──────────────────────────────────────────────────────── */}
      <div className="flex-none grid grid-cols-6 border-b border-zinc-800/40 bg-black/60">
        {([
          ["SECURITY SCORE", `${securityScore}`,               "",          ShieldAlert, securityScore >= 70 ? "text-emerald-400" : securityScore >= 40 ? "text-yellow-400" : "text-red-400", "border-r border-zinc-800/40"],
          ["CRITICAL VULNS", criticalCount,                    "ACTIVE",    Zap,         "text-red-400",    "border-r border-zinc-800/40"],
          ["ACTIVE AGENTS",  activeAgents,                     "/ 6 TOTAL", Cpu,         "text-cyan-400",   "border-r border-zinc-800/40"],
          ["OPS EXECUTED",   totalScans + 4,                   "TOTAL",     Target,      "text-violet-400", "border-r border-zinc-800/40"],
          ["THREATS TRACKED",activeThreats,                    "GLOBAL",    Globe,       "text-orange-400", "border-r border-zinc-800/40"],
          ["RISK EXPOSURE",  `$${Math.round(riskExposure/1000)}K`,"EST.",   TrendingUp,  "text-pink-400",   ""],
        ] as const).map(([label, val, sub, Icon, col, border]) => (
          <div key={label} className={`px-5 py-3 flex items-center justify-between ${border}`}>
            <div>
              <p className="text-[8px] text-zinc-600 uppercase tracking-[0.2em] mb-0.5">{label}</p>
              <p className={`text-2xl font-bold tabular-nums ${col}`}>{val}</p>
              {sub && <p className="text-[8px] text-zinc-700 uppercase tracking-wider">{sub}</p>}
            </div>
            <Icon className={`w-5 h-5 ${col} opacity-40`} />
          </div>
        ))}
      </div>

      {/* ── MAIN GRID ──────────────────────────────────────────────────────── */}
      <div className="flex-1 overflow-hidden grid grid-cols-[1fr_280px] grid-rows-[1fr_200px] gap-px bg-zinc-900/30">

        {/* ══ CENTER PANEL ═══════════════════════════════════════════════════ */}
        <div className="relative bg-[#020406] overflow-hidden row-span-1">

          {/* Panel header + mode toggle */}
          <div className="absolute top-0 left-0 right-0 z-20 flex items-center px-4 py-2.5 bg-gradient-to-b from-black/80 to-transparent">
            <div className="flex items-center gap-2 pointer-events-none">
              {viewMode === "local"
                ? <><Network className="w-3 h-3 text-cyan-500" /><span className="text-[8px] text-zinc-500 uppercase tracking-[0.3em]">Target Infrastructure · Local Topology View · Live</span></>
                : <><Globe className="w-3 h-3 text-orange-500" /><span className="text-[8px] text-zinc-500 uppercase tracking-[0.3em]">Global Threat Map · Live</span></>
              }
            </div>
            <div className="ml-auto flex items-center gap-px bg-zinc-950/95 border border-zinc-800/80 rounded-full p-0.5">
              <button
                data-testid="btn-local-mode"
                onClick={() => setViewMode("local")}
                className={`flex items-center gap-1.5 px-3 py-1 rounded-full text-[8px] uppercase tracking-wider transition-all ${
                  viewMode === "local"
                    ? "bg-cyan-500/20 text-cyan-400 border border-cyan-500/40"
                    : "text-zinc-600 hover:text-zinc-400"
                }`}
              >
                <LayoutGrid className="w-2.5 h-2.5" />
                Local Infrastructure
              </button>
              <button
                data-testid="btn-global-mode"
                onClick={() => setViewMode("global")}
                className={`flex items-center gap-1.5 px-3 py-1 rounded-full text-[8px] uppercase tracking-wider transition-all ${
                  viewMode === "global"
                    ? "bg-red-500/20 text-red-400 border border-red-500/40"
                    : "text-zinc-600 hover:text-zinc-400"
                }`}
              >
                <Globe className="w-2.5 h-2.5" />
                Global Threat Grid
              </button>
            </div>
          </div>

          {/* ── LOCAL INFRASTRUCTURE NODE GRAPH ──────────────────────────── */}
          {viewMode === "local" && (
            <div className="absolute inset-0">
              {/* Subtle cyan grid overlay */}
              <svg className="absolute inset-0 w-full h-full opacity-[0.032]" xmlns="http://www.w3.org/2000/svg">
                <defs>
                  <pattern id="infra-grid" width="40" height="40" patternUnits="userSpaceOnUse">
                    <path d="M 40 0 L 0 0 0 40" fill="none" stroke="#06b6d4" strokeWidth="0.5"/>
                  </pattern>
                </defs>
                <rect width="100%" height="100%" fill="url(#infra-grid)" />
              </svg>

              {/* Main topology SVG */}
              <svg
                viewBox={`0 0 ${VB_W} ${VB_H}`}
                className="absolute inset-0 w-full h-full"
                preserveAspectRatio="xMidYMid meet"
                aria-label="Target infrastructure topology graph"
              >
                <defs>
                  <filter id="glow-a" x="-60%" y="-60%" width="220%" height="220%">
                    <feGaussianBlur stdDeviation="5" result="b"/>
                    <feMerge><feMergeNode in="b"/><feMergeNode in="SourceGraphic"/></feMerge>
                  </filter>
                  <filter id="glow-c" x="-60%" y="-60%" width="220%" height="220%">
                    <feGaussianBlur stdDeviation="3.5" result="b"/>
                    <feMerge><feMergeNode in="b"/><feMergeNode in="SourceGraphic"/></feMerge>
                  </filter>
                  <filter id="glow-r" x="-60%" y="-60%" width="220%" height="220%">
                    <feGaussianBlur stdDeviation="4" result="b"/>
                    <feMerge><feMergeNode in="b"/><feMergeNode in="SourceGraphic"/></feMerge>
                  </filter>
                </defs>

                {/* ── Edges ─────────────────────────────────────────────── */}
                {visibleEdges.map((edge, i) => {
                  const from = nodeMap[edge.fromId];
                  const to   = nodeMap[edge.toId];
                  if (!from || !to) return null;
                  const col        = edgeColor(from, to);
                  const isActive   = to.status === "scanning" || to.status === "compromised";
                  const isLit      = to.id === highlightedNodeId || from.id === highlightedNodeId;
                  const litColor   = to.status === "compromised" ? "rgba(239,68,68,0.7)" : "rgba(6,182,212,0.65)";
                  const pulseColor = to.status === "compromised" ? "#ef4444" : "#22d3ee";

                  return (
                    <g key={edge.id}>
                      <line
                        x1={from.x} y1={from.y} x2={to.x} y2={to.y}
                        stroke={isLit ? litColor : col}
                        strokeWidth={isLit ? 1.4 : 0.7}
                        strokeDasharray="5 8"
                      >
                        {isActive && (
                          <animate attributeName="stroke-dashoffset" from="0" to="-26" dur="2s" repeatCount="indefinite"/>
                        )}
                      </line>
                      {/* Travelling scan probe dot */}
                      {isActive && (
                        <circle r="2.8" fill={pulseColor} opacity="0.9">
                          <animateMotion
                            dur={PULSE_DUR[i % PULSE_DUR.length]}
                            repeatCount="indefinite"
                            path={`M${from.x},${from.y} L${to.x},${to.y}`}
                          />
                        </circle>
                      )}
                    </g>
                  );
                })}

                {/* ── Nodes ─────────────────────────────────────────────── */}
                {visibleNodes.map(node => {
                  const style   = getNodeStyle(node);
                  const r       = NODE_RADII[node.type] ?? 9;
                  const { anchor, dx, dy } = getLabelAnchor(node);
                  const isLit   = node.id === highlightedNodeId;
                  const isSel   = selectedInfra?.id === node.id;
                  const glowId  = node.type === "supervisor" ? "url(#glow-a)" : node.status === "compromised" ? "url(#glow-r)" : "url(#glow-c)";

                  return (
                    <g
                      key={node.id}
                      onClick={() => setSelectedInfra(isSel ? null : node)}
                      style={{ cursor: "pointer" }}
                      data-testid={`infra-node-${node.id}`}
                    >
                      {/* Ambient halo */}
                      <circle cx={node.x} cy={node.y} r={r * (isLit ? 3.2 : 2.6)} fill={style.glow} opacity={isLit ? 0.5 : 0.18}>
                        {(node.status === "scanning" || isLit) && (
                          <animate attributeName="opacity" values="0.12;0.48;0.12" dur="2.8s" repeatCount="indefinite"/>
                        )}
                      </circle>

                      {/* Supervisor expanding pulse rings */}
                      {node.type === "supervisor" && (<>
                        <circle cx={node.x} cy={node.y} r={30} fill="none" stroke="#f59e0b" strokeWidth="0.6">
                          <animate attributeName="r" values="26;56;26" dur="3.2s" repeatCount="indefinite"/>
                          <animate attributeName="opacity" values="0.35;0;0.35" dur="3.2s" repeatCount="indefinite"/>
                        </circle>
                        <circle cx={node.x} cy={node.y} r={40} fill="none" stroke="#f59e0b" strokeWidth="0.4">
                          <animate attributeName="r" values="30;70;30" dur="4.5s" begin="1.2s" repeatCount="indefinite"/>
                          <animate attributeName="opacity" values="0.2;0;0.2" dur="4.5s" begin="1.2s" repeatCount="indefinite"/>
                        </circle>
                      </>)}

                      {/* Compromised node breach ring */}
                      {node.status === "compromised" && node.type !== "supervisor" && (
                        <circle cx={node.x} cy={node.y} r={r * 1.5} fill="none" stroke="#ef4444" strokeWidth="1">
                          <animate attributeName="r" values={`${r*1.1};${r*2.8};${r*1.1}`} dur="1.9s" repeatCount="indefinite"/>
                          <animate attributeName="opacity" values="0.45;0;0.45" dur="1.9s" repeatCount="indefinite"/>
                        </circle>
                      )}

                      {/* Core circle */}
                      <circle
                        cx={node.x} cy={node.y} r={r}
                        fill={style.fill}
                        stroke={isSel ? "#ffffff" : style.stroke}
                        strokeWidth={isSel ? 2.2 : isLit ? 1.8 : 1.1}
                        filter={glowId}
                      />

                      {/* Inner pip */}
                      {node.type !== "supervisor" && (
                        <circle cx={node.x} cy={node.y} r={r * 0.33} fill={style.stroke} opacity="0.85"/>
                      )}

                      {/* Supervisor crosshair */}
                      {node.type === "supervisor" && (<>
                        <line x1={node.x - r*0.55} y1={node.y} x2={node.x + r*0.55} y2={node.y} stroke="#fbbf24" strokeWidth="0.9" opacity="0.65"/>
                        <line x1={node.x} y1={node.y - r*0.55} x2={node.x} y2={node.y + r*0.55} stroke="#fbbf24" strokeWidth="0.9" opacity="0.65"/>
                      </>)}

                      {/* Label */}
                      <text
                        x={node.x + dx} y={node.y + dy}
                        textAnchor={anchor as "middle"|"start"|"end"}
                        fill={style.textColor}
                        fontSize={node.type === "supervisor" ? 9 : node.tier === 1 ? 8 : 7}
                        fontFamily="monospace"
                        fontWeight={node.type === "supervisor" ? 700 : 400}
                        opacity={0.88}
                      >
                        {node.label}
                      </text>

                      {/* Sublabel */}
                      {node.sublabel && (
                        <text
                          x={node.x + dx} y={node.y + dy + (node.tier === 0 ? 11 : 9)}
                          textAnchor={anchor as "middle"|"start"|"end"}
                          fill={node.status === "compromised" ? "#f87171" : "#475569"}
                          fontSize={6}
                          fontFamily="monospace"
                          opacity={0.75}
                        >
                          {node.sublabel}
                        </text>
                      )}

                      {/* Inline CVE chip — shown when this node is lit by the feed */}
                      {node.cve && isLit && (
                        <g>
                          <rect
                            x={node.x + (anchor === "end" ? -68 : 10)}
                            y={node.y - r - 16}
                            width={58} height={11} rx={3}
                            fill="rgba(127,29,29,0.92)" stroke="#ef4444" strokeWidth="0.5"
                          />
                          <text
                            x={node.x + (anchor === "end" ? -39 : 39)}
                            y={node.y - r - 8}
                            textAnchor="middle"
                            fill="#f87171" fontSize={5.5} fontFamily="monospace"
                          >
                            {node.cve}
                          </text>
                        </g>
                      )}
                    </g>
                  );
                })}
              </svg>

              {/* Legend / scan counter — bottom-left */}
              <div className="absolute bottom-3 left-4 z-10 pointer-events-none">
                <div className="bg-black/85 border border-zinc-800/60 rounded-lg px-3 py-2 text-[8px] space-y-1.5">
                  <div className="flex items-center gap-2">
                    <span className="w-2 h-2 rounded-full bg-cyan-900 border border-cyan-600/70 inline-block" />
                    <span className="text-zinc-500 w-20">DOMAINS</span>
                    <span className="text-cyan-400 tabular-nums">3</span>
                  </div>
                  <div className="flex items-center gap-2">
                    <span className="w-2 h-2 rounded-full bg-blue-900 border border-blue-600/70 inline-block" />
                    <span className="text-zinc-500 w-20">SUBDOMAINS</span>
                    <span className="text-blue-400 tabular-nums">{visibleNodes.filter(n => n.tier === 2).length} <span className="text-zinc-700">/ 11</span></span>
                  </div>
                  <div className="flex items-center gap-2">
                    <span className="w-2 h-2 rounded-full bg-red-900 border border-red-600/70 inline-block" />
                    <span className="text-zinc-500 w-20">VULNERABLE</span>
                    <span className="text-red-400 tabular-nums">{visibleNodes.filter(n => n.status === "compromised").length}</span>
                  </div>
                  <div className="flex items-center gap-2">
                    <span className="w-2 h-2 rounded-full bg-amber-900 border border-amber-600/70 inline-block" />
                    <span className="text-zinc-500 w-20">SCANNING</span>
                    <span className="text-amber-400 tabular-nums">{visibleNodes.filter(n => n.status === "scanning").length}</span>
                  </div>
                </div>
              </div>

              {/* Selected node detail — bottom-right */}
              {selectedInfra && (
                <div className="absolute bottom-3 right-4 bg-black/92 border border-zinc-700/60 rounded-xl p-3 z-20 min-w-[190px]">
                  <div className="flex items-center justify-between mb-2">
                    <span className="text-[9px] text-zinc-300 uppercase tracking-widest font-bold truncate max-w-[140px]">{selectedInfra.label}</span>
                    <button
                      data-testid="btn-close-node-detail"
                      onClick={() => setSelectedInfra(null)}
                      className="text-zinc-600 hover:text-zinc-300 text-[10px] ml-2"
                    >✕</button>
                  </div>
                  <div className="space-y-1.5">
                    {[
                      ["Type",   selectedInfra.type.toUpperCase()],
                      ["Tier",   `Tier ${selectedInfra.tier}`],
                    ].map(([k, v]) => (
                      <div key={k} className="flex items-center gap-2">
                        <span className="text-[7px] text-zinc-600 uppercase w-12">{k}</span>
                        <span className="text-[8px] text-zinc-400 ml-auto">{v}</span>
                      </div>
                    ))}
                    <div className="flex items-center gap-2">
                      <span className="text-[7px] text-zinc-600 uppercase w-12">Status</span>
                      <Badge className={`text-[7px] px-1.5 py-0 border ml-auto ${
                        selectedInfra.status === "compromised" ? "bg-red-500/20 border-red-500/40 text-red-400"
                        : selectedInfra.status === "scanning"  ? "bg-cyan-500/15 border-cyan-500/40 text-cyan-400"
                        : "bg-zinc-700/30 border-zinc-700/40 text-zinc-500"
                      }`}>{selectedInfra.status.toUpperCase()}</Badge>
                    </div>
                    {selectedInfra.port && (
                      <div className="flex items-center gap-2">
                        <span className="text-[7px] text-zinc-600 uppercase w-12">Port</span>
                        <span className="text-[8px] text-orange-400 ml-auto">:{selectedInfra.port}</span>
                      </div>
                    )}
                    {selectedInfra.cve && (
                      <div className="flex items-center gap-2">
                        <span className="text-[7px] text-zinc-600 uppercase w-12">CVE</span>
                        <span className="text-[8px] text-red-400 ml-auto">{selectedInfra.cve}</span>
                      </div>
                    )}
                  </div>
                </div>
              )}
            </div>
          )}

          {/* ── GLOBAL THREAT MAP (legacy world view) ────────────────────── */}
          {viewMode === "global" && (
            <div className="absolute inset-0 flex items-center justify-center">
              <svg className="absolute inset-0 w-full h-full opacity-[0.04]" xmlns="http://www.w3.org/2000/svg">
                <defs>
                  <pattern id="grid-global" width="40" height="40" patternUnits="userSpaceOnUse">
                    <path d="M 40 0 L 0 0 0 40" fill="none" stroke="#22c55e" strokeWidth="0.5"/>
                  </pattern>
                </defs>
                <rect width="100%" height="100%" fill="url(#grid-global)" />
              </svg>
              {/* Simplified continent outlines */}
              <svg viewBox="0 0 100 60" className="w-full h-full opacity-20 absolute inset-0" preserveAspectRatio="xMidYMid meet">
                <path d="M5,15 L28,12 L30,20 L32,25 L28,35 L22,40 L18,38 L12,30 L8,25 Z" fill="none" stroke="#334155" strokeWidth="0.3"/>
                <path d="M22,42 L32,40 L34,48 L30,58 L24,55 L20,50 Z" fill="none" stroke="#334155" strokeWidth="0.3"/>
                <path d="M42,18 L52,15 L55,20 L53,28 L46,28 L42,24 Z" fill="none" stroke="#334155" strokeWidth="0.3"/>
                <path d="M44,30 L54,28 L56,40 L52,52 L46,50 L42,40 Z" fill="none" stroke="#334155" strokeWidth="0.3"/>
                <path d="M55,15 L88,12 L90,30 L82,35 L70,32 L60,30 L55,22 Z" fill="none" stroke="#334155" strokeWidth="0.3"/>
                <path d="M78,45 L90,43 L92,52 L85,55 L78,52 Z" fill="none" stroke="#334155" strokeWidth="0.3"/>
              </svg>
              {/* Threat dots */}
              {THREAT_NODES.map(node => (
                <div
                  key={node.id}
                  onClick={() => setSelectedThreat(selectedThreat?.id === node.id ? null : node)}
                  className="absolute cursor-pointer group"
                  style={{ left:`${node.x}%`, top:`${node.y}%`, transform:"translate(-50%,-50%)" }}
                  data-testid={`threat-node-${node.id}`}
                >
                  {node.active && (
                    <div className={`absolute inset-0 w-6 h-6 -translate-x-1/2 -translate-y-1/2 top-1/2 left-1/2 rounded-full ${
                      node.severity === "critical" ? "bg-red-500/20 animate-ping" : node.severity === "high" ? "bg-orange-500/15 animate-ping" : "bg-yellow-500/10 animate-ping"
                    }`} style={{ animationDuration: node.severity === "critical" ? "1s" : "2s" }} />
                  )}
                  <div className={`w-2.5 h-2.5 rounded-full ring-2 ${SEV_RING[node.severity]} ${SEV_DOT[node.severity]} ${node.active ? "" : "opacity-40"}`} />
                  <div className="absolute bottom-full left-1/2 -translate-x-1/2 mb-1.5 opacity-0 group-hover:opacity-100 transition-opacity pointer-events-none z-10">
                    <div className="bg-black/90 border border-zinc-700/60 rounded px-2 py-1 whitespace-nowrap text-[8px] text-zinc-300">
                      {node.label}
                      <Badge className={`ml-1.5 text-[7px] px-1 py-0 border ${node.severity==="critical"?"bg-red-500/20 border-red-500/40 text-red-400":node.severity==="high"?"bg-orange-500/15 border-orange-500/40 text-orange-400":"bg-yellow-500/10 border-yellow-500/40 text-yellow-400"}`}>{node.severity}</Badge>
                    </div>
                  </div>
                </div>
              ))}
              {/* Connection lines */}
              <svg className="absolute inset-0 w-full h-full pointer-events-none" style={{ zIndex:1 }}>
                {THREAT_NODES.filter(n => n.active).slice(0,5).map((n,i) => {
                  const next = THREAT_NODES.filter(x => x.active)[(i+1) % THREAT_NODES.filter(x => x.active).length];
                  return (
                    <line key={`conn-${i}`}
                      x1={`${n.x}%`} y1={`${n.y}%`} x2={`${next.x}%`} y2={`${next.y}%`}
                      stroke={n.severity==="critical"?"#ef444430":"#f9731620"}
                      strokeWidth="0.5" strokeDasharray="4 6"
                    >
                      <animate attributeName="stroke-dashoffset" from="0" to="-20" dur="3s" repeatCount="indefinite"/>
                    </line>
                  );
                })}
              </svg>
              {selectedThreat && (
                <div className="absolute bottom-4 left-4 bg-black/90 border border-zinc-700/60 rounded-lg p-3 text-xs z-20">
                  <p className="text-zinc-400 text-[8px] uppercase tracking-widest mb-1">{selectedThreat.label}</p>
                  <div className="flex items-center gap-2">
                    <Badge className={`text-[8px] border ${selectedThreat.severity==="critical"?"bg-red-500/20 border-red-500/40 text-red-400":selectedThreat.severity==="high"?"bg-orange-500/15 border-orange-500/40 text-orange-400":"bg-yellow-500/10 border-yellow-500/40 text-yellow-400"}`}>{selectedThreat.severity}</Badge>
                    <span className="text-zinc-600 text-[8px]">{selectedThreat.active?"● ACTIVE":"○ PASSIVE"}</span>
                  </div>
                </div>
              )}
            </div>
          )}
        </div>

        {/* ── RIGHT: ACTIVITY FEED ─────────────────────────────────────────── */}
        <div className="bg-black/70 border-l border-zinc-800/40 flex flex-col">
          <div className="flex-none px-4 py-2.5 border-b border-zinc-800/40 flex items-center gap-2">
            <Activity className="w-3 h-3 text-emerald-500 animate-pulse" />
            <span className="text-[9px] uppercase tracking-[0.25em] text-zinc-500">Live Activity Feed</span>
          </div>
          <ScrollArea className="flex-1">
            <div className="px-3 py-2 space-y-1.5">
              {feed.map((item, i) => {
                const isActive = i === tick % feed.length;
                return (
                  <div
                    key={item.id}
                    className={`flex items-start gap-2 rounded px-1.5 py-1 transition-all duration-500 ${
                      isActive ? "bg-cyan-500/8 border border-cyan-500/20" : "border border-transparent"
                    }`}
                  >
                    <span className="text-[7px] text-zinc-700 tabular-nums flex-none mt-0.5 w-12">{item.ts}</span>
                    <Badge className={`text-[7px] px-1 py-0 flex-none border-0 ${FEED_BG[item.type] ?? "bg-zinc-700/20 text-zinc-500"}`}>
                      {item.type}
                    </Badge>
                    <span className={`text-[9px] leading-tight transition-colors ${isActive ? "text-zinc-200" : "text-zinc-400"}`}>
                      {item.msg}
                    </span>
                  </div>
                );
              })}
            </div>
          </ScrollArea>
        </div>

        {/* ── BOTTOM: AGENT STATUS GRID ─────────────────────────────────────── */}
        <div className="bg-black/60 border-t border-zinc-800/40 flex items-center gap-2 px-4 overflow-x-auto">
          {AGENT_STATES.map(agent => (
            <div
              key={agent.id}
              className={`flex-none rounded-xl border ${agent.border} ${agent.bg} px-4 py-2.5 min-w-[160px]`}
              data-testid={`agent-status-${agent.id}`}
            >
              <div className="flex items-center justify-between mb-1.5">
                <span className={`text-[9px] font-bold tracking-wider ${agent.color}`}>{agent.label}</span>
                <div className="flex items-center gap-1">
                  {agent.status === "ACTIVE"
                    ? <><div className={`w-1.5 h-1.5 rounded-full ${agent.color.replace("text-","bg-")} animate-pulse`}/><span className={`text-[7px] ${agent.color}`}>ACTIVE</span></>
                    : <span className="text-[7px] text-zinc-600">STANDBY</span>
                  }
                </div>
              </div>
              <p className="text-[8px] text-zinc-600 truncate mb-1.5">{agent.target}</p>
              {agent.status === "ACTIVE" && (
                <Progress value={agent.progress} className={`h-0.5 bg-zinc-800 ${agent.color.replace("text-","[&>div]:bg-")} [&>div]:transition-all`} />
              )}
            </div>
          ))}
        </div>

        {/* ── BOTTOM RIGHT: SYSTEM TELEMETRY ───────────────────────────────── */}
        <div className="bg-black/70 border-t border-l border-zinc-800/40 grid grid-cols-2 gap-px p-3">
          {([
            ["CPU Load",    "23%",     Cpu,    "text-cyan-400",    23],
            ["Memory",      "61%",     Server, "text-violet-400",  61],
            ["Network I/O", "4.2MB/s", Wifi,   "text-emerald-400", 42],
            ["Agent Queue", "3 jobs",  Brain,  "text-amber-400",   30],
          ] as const).map(([label, val, Icon, col, pct]) => (
            <div key={label} className="rounded-lg border border-zinc-800/40 bg-zinc-900/30 p-2 flex flex-col gap-1">
              <div className="flex items-center justify-between">
                <span className="text-[8px] text-zinc-600 uppercase tracking-wider">{label}</span>
                <Icon className={`w-3 h-3 ${col} opacity-60`} />
              </div>
              <span className={`text-sm font-bold font-mono ${col}`}>{val}</span>
              <Progress value={pct} className={`h-0.5 bg-zinc-800 ${col.replace("text-","[&>div]:bg-")} [&>div]:transition-all`} />
            </div>
          ))}
        </div>

      </div>
    </div>
  );
}
