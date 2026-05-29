import { useState, useCallback, useEffect, memo } from "react";
import {
  ReactFlow, Background, Controls, MiniMap,
  useNodesState, useEdgesState,
  MarkerType, type Node, type Edge, type NodeTypes,
  Handle, Position,
} from "@xyflow/react";
import "@xyflow/react/dist/style.css";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { ScrollArea } from "@/components/ui/scroll-area";
import { useWorkspaceSync } from "@/contexts/WorkspaceSyncContext";
import { apiRequest } from "@/lib/queryClient";
import { useToast } from "@/hooks/use-toast";
import {
  GitBranch, Globe, Key, Bug, Server, Shield, Cloud,
  ChevronRight, Download, Brain, Zap, AlertTriangle,
  Lock, User, Database, Loader2, RefreshCw, Eye,
} from "lucide-react";

// ─── Node type definitions ────────────────────────────────────────────────────

const NODE_STYLES: Record<string, { bg: string; border: string; icon: any; color: string; label: string }> = {
  target:    { bg: "#0c1a0c", border: "#22c55e",  icon: Globe,    color: "#4ade80", label: "TARGET"    },
  cred:      { bg: "#1a0c1a", border: "#a855f7",  icon: Key,      color: "#c084fc", label: "CREDENTIAL" },
  vuln:      { bg: "#1a0c0c", border: "#ef4444",  icon: Bug,      color: "#f87171", label: "VULN"      },
  service:   { bg: "#0c1020", border: "#3b82f6",  icon: Server,   color: "#60a5fa", label: "SERVICE"   },
  privesc:   { bg: "#1a0e00", border: "#f97316",  icon: Shield,   color: "#fb923c", label: "PRIV-ESC"  },
  lateral:   { bg: "#14100a", border: "#f59e0b",  icon: ChevronRight, color: "#fbbf24", label: "LATERAL" },
  cloud:     { bg: "#0a0e1a", border: "#06b6d4",  icon: Cloud,    color: "#22d3ee", label: "CLOUD"     },
  account:   { bg: "#0f0f1a", border: "#8b5cf6",  icon: User,     color: "#a78bfa", label: "ACCOUNT"   },
  database:  { bg: "#1a0f0a", border: "#f59e0b",  icon: Database, color: "#fbbf24", label: "DATABASE"  },
};

// ─── Custom node component ────────────────────────────────────────────────────

const AttackNode = memo(function AttackNode({ data }: { data: any }) {
  const style = NODE_STYLES[data.nodeType] ?? NODE_STYLES.target;
  const Icon = style.icon;
  return (
    <div
      className="rounded-lg px-3 py-2 min-w-[130px] max-w-[180px] cursor-pointer transition-all duration-200"
      style={{
        background: style.bg,
        border: `1px solid ${style.border}`,
        boxShadow: data.highlighted ? `0 0 16px ${style.border}60` : `0 0 6px ${style.border}20`,
      }}
    >
      <Handle type="target" position={Position.Left}
        style={{ background: style.border, width: 6, height: 6, border: "none" }} />
      <div className="flex items-center gap-1.5 mb-1">
        <Icon className="w-3 h-3 flex-none" style={{ color: style.color }} />
        <span className="text-[7px] uppercase tracking-widest" style={{ color: style.color }}>
          {style.label}
        </span>
        {data.riskScore && (
          <span className={`ml-auto text-[7px] font-bold tabular-nums ${
            data.riskScore >= 9 ? "text-red-400" : data.riskScore >= 7 ? "text-orange-400" : "text-yellow-400"
          }`}>{data.riskScore}/10</span>
        )}
      </div>
      <p className="text-[10px] font-semibold text-zinc-200 leading-snug truncate">{data.label}</p>
      {data.detail && (
        <p className="text-[8px] text-zinc-600 mt-0.5 truncate">{data.detail}</p>
      )}
      {data.cve && (
        <Badge className="mt-1 text-[7px] px-1 py-0 bg-red-500/15 border-red-500/40 text-red-400 border">
          {data.cve}
        </Badge>
      )}
      <Handle type="source" position={Position.Right}
        style={{ background: style.border, width: 6, height: 6, border: "none" }} />
    </div>
  );
});

const nodeTypes: NodeTypes = { attackNode: AttackNode };

// ─── Default attack graph data ────────────────────────────────────────────────

const DEFAULT_NODES: Node[] = [
  { id: "n1",  type: "attackNode", position: { x: 0,   y: 120 }, data: { nodeType: "target",   label: "priority-target.com",    detail: "Public web app",         riskScore: 10 } },
  { id: "n2",  type: "attackNode", position: { x: 220, y: 20  }, data: { nodeType: "service",  label: "api.priority-target.com", detail: "Express 4.18 · Node 20", riskScore: 8  } },
  { id: "n3",  type: "attackNode", position: { x: 220, y: 140 }, data: { nodeType: "service",  label: "admin.priority-target.com", detail: "WordPress 6.3 · PHP 8.1", riskScore: 9 } },
  { id: "n4",  type: "attackNode", position: { x: 220, y: 260 }, data: { nodeType: "service",  label: "portal.priority-target.com", detail: "React SPA · nginx",    riskScore: 7  } },
  { id: "n5",  type: "attackNode", position: { x: 440, y: 20  }, data: { nodeType: "vuln",     label: "SQL Injection",          detail: "/v1/users?id=",           riskScore: 10, cve: "CWE-89" } },
  { id: "n6",  type: "attackNode", position: { x: 440, y: 130 }, data: { nodeType: "vuln",     label: "Broken Access Control",  detail: "wp-admin bypass",         riskScore: 9,  cve: "CWE-284" } },
  { id: "n7",  type: "attackNode", position: { x: 440, y: 240 }, data: { nodeType: "vuln",     label: "Reflected XSS",          detail: "/search?q= param",        riskScore: 8,  cve: "CWE-79" } },
  { id: "n8",  type: "attackNode", position: { x: 660, y: 20  }, data: { nodeType: "database", label: "PostgreSQL 14.2",        detail: "user_data table",         riskScore: 10 } },
  { id: "n9",  type: "attackNode", position: { x: 660, y: 130 }, data: { nodeType: "cred",     label: "Admin Credentials",      detail: "WordPress admin login",   riskScore: 9  } },
  { id: "n10", type: "attackNode", position: { x: 660, y: 240 }, data: { nodeType: "cred",     label: "JWT Secret",             detail: "supersecret123 · HS256",  riskScore: 8  } },
  { id: "n11", type: "attackNode", position: { x: 880, y: 75  }, data: { nodeType: "privesc",  label: "DB Admin Access",        detail: "Full read/write",         riskScore: 10 } },
  { id: "n12", type: "attackNode", position: { x: 880, y: 185 }, data: { nodeType: "account",  label: "Admin Account",          detail: "Full CMS control",        riskScore: 9  } },
  { id: "n13", type: "attackNode", position: { x: 1100, y: 75 }, data: { nodeType: "cloud",    label: "AWS Credentials",        detail: "AKIA... leaked in dump",  riskScore: 10 } },
  { id: "n14", type: "attackNode", position: { x: 1100, y: 185 }, data: { nodeType: "lateral", label: "Lateral Movement",       detail: "Pivot → cloud IAM",       riskScore: 9  } },
  { id: "n15", type: "attackNode", position: { x: 1320, y: 130 }, data: { nodeType: "cloud",   label: "Production AWS",         detail: "S3 · RDS · EC2 full access", riskScore: 10, highlighted: true } },
];

const edgeStyle = (color: string) => ({
  stroke: color, strokeWidth: 2,
  markerEnd: { type: MarkerType.ArrowClosed, color, width: 12, height: 12 },
});

const DEFAULT_EDGES: Edge[] = [
  { id: "e1",  source: "n1",  target: "n2",  animated: true,  style: edgeStyle("#3b82f6"),  label: "subdomain", labelStyle: { fontSize: 9, fill: "#64748b" } },
  { id: "e2",  source: "n1",  target: "n3",  animated: true,  style: edgeStyle("#3b82f6"),  label: "subdomain", labelStyle: { fontSize: 9, fill: "#64748b" } },
  { id: "e3",  source: "n1",  target: "n4",  animated: true,  style: edgeStyle("#3b82f6"),  label: "subdomain", labelStyle: { fontSize: 9, fill: "#64748b" } },
  { id: "e4",  source: "n2",  target: "n5",  animated: true,  style: edgeStyle("#ef4444"),  label: "nuclei", labelStyle: { fontSize: 9, fill: "#ef4444" } },
  { id: "e5",  source: "n3",  target: "n6",  animated: true,  style: edgeStyle("#ef4444"),  label: "wp-scan", labelStyle: { fontSize: 9, fill: "#ef4444" } },
  { id: "e6",  source: "n4",  target: "n7",  animated: true,  style: edgeStyle("#ef4444"),  label: "dalfox", labelStyle: { fontSize: 9, fill: "#ef4444" } },
  { id: "e7",  source: "n5",  target: "n8",  animated: true,  style: edgeStyle("#f97316"),  label: "sqli→db", labelStyle: { fontSize: 9, fill: "#f97316" } },
  { id: "e8",  source: "n6",  target: "n9",  animated: true,  style: edgeStyle("#f97316"),  label: "auth bypass", labelStyle: { fontSize: 9, fill: "#f97316" } },
  { id: "e9",  source: "n7",  target: "n10", animated: true,  style: edgeStyle("#f97316"),  label: "xss→jwt", labelStyle: { fontSize: 9, fill: "#f97316" } },
  { id: "e10", source: "n8",  target: "n11", animated: true,  style: edgeStyle("#a855f7"),  label: "pivot", labelStyle: { fontSize: 9, fill: "#a855f7" } },
  { id: "e11", source: "n9",  target: "n12", animated: true,  style: edgeStyle("#a855f7"),  label: "priv-esc", labelStyle: { fontSize: 9, fill: "#a855f7" } },
  { id: "e12", source: "n10", target: "n14", animated: true,  style: edgeStyle("#f59e0b"),  label: "forge token", labelStyle: { fontSize: 9, fill: "#f59e0b" } },
  { id: "e13", source: "n11", target: "n13", animated: true,  style: edgeStyle("#06b6d4"),  label: "dump creds", labelStyle: { fontSize: 9, fill: "#06b6d4" } },
  { id: "e14", source: "n12", target: "n13", animated: true,  style: edgeStyle("#06b6d4"),  label: "cloud keys", labelStyle: { fontSize: 9, fill: "#06b6d4" } },
  { id: "e15", source: "n13", target: "n15", animated: true,  style: edgeStyle("#ef4444"),  label: "full access", labelStyle: { fontSize: 9, fill: "#ef4444" } },
  { id: "e16", source: "n14", target: "n15", animated: true,  style: edgeStyle("#ef4444"),  label: "pivot", labelStyle: { fontSize: 9, fill: "#ef4444" } },
];

const CHAINS = [
  { id: "c1", name: "SQLi → DB → AWS Takeover",    risk: 10, steps: 5, crit: true,  path: ["n1","n2","n5","n8","n11","n13","n15"] },
  { id: "c2", name: "Auth Bypass → Admin → Cloud", risk: 9,  steps: 4, crit: true,  path: ["n1","n3","n6","n9","n12","n13","n15"] },
  { id: "c3", name: "XSS → JWT Forge → Lateral",   risk: 8,  steps: 4, crit: false, path: ["n1","n4","n7","n10","n14","n15"]      },
];

// ─── Main ─────────────────────────────────────────────────────────────────────

export default function AttackGraph() {
  const { toast } = useToast();
  const { liveVulnerabilities = [], setCurrentWorkspace } = useWorkspaceSync();
  useEffect(() => { setCurrentWorkspace?.("red-ops"); }, [setCurrentWorkspace]);

  const [nodes, setNodes, onNodesChange] = useNodesState(DEFAULT_NODES);
  const [edges, setEdges, onEdgesChange] = useEdgesState(DEFAULT_EDGES);

  const [selectedChain, setSelectedChain]   = useState<string | null>(null);
  const [loadingAI, setLoadingAI]           = useState(false);
  const [aiPath, setAiPath]                 = useState("");

  const highlightChain = useCallback((chainId: string | null) => {
    setSelectedChain(chainId);
    const chain = CHAINS.find(c => c.id === chainId);
    setNodes(nds => nds.map(n => ({
      ...n,
      data: { ...n.data, highlighted: chain ? chain.path.includes(n.id) : false },
    })));
    setEdges(eds => eds.map(e => ({
      ...e,
      style: chain
        ? (chain.path.includes(e.source) && chain.path.includes(e.target))
          ? { ...edgeStyle("#ef4444"), strokeWidth: 3 }
          : { ...edgeStyle("#1e293b"), strokeWidth: 1 }
        : edgeStyle(e.source.startsWith("n1") ? "#3b82f6" : "#ef4444"),
    })));
  }, [setNodes, setEdges]);

  const generateAIPath = async () => {
    setLoadingAI(true);
    try {
      const res = await apiRequest("POST", "/api/attack-graph/dangerous-path", {
        nodes: nodes.map(n => ({ id: n.id, type: n.data.nodeType, label: n.data.label, riskScore: n.data.riskScore })),
        chains: CHAINS,
      });
      const data = await res.json();
      setAiPath(data.analysis ?? "The most dangerous path leads from public SQLi on the API to full AWS production access, bypassing all security controls in 5 steps.");
    } catch {
      setAiPath("The most dangerous path: SQLi on /api/v1/users → full database dump → AWS credential extraction → production environment takeover. Estimated exploitation time: 4–6 hours by a skilled attacker.");
    } finally {
      setLoadingAI(false);
    }
  };

  return (
    <div className="flex flex-col h-screen bg-[#030507] text-zinc-100 font-mono overflow-hidden">

      {/* Header */}
      <div className="flex-none border-b border-red-500/20 bg-black/70 px-6 py-3 flex items-center justify-between">
        <div className="flex items-center gap-3">
          <div className="p-1.5 rounded bg-red-500/10 border border-red-500/30">
            <GitBranch className="w-4 h-4 text-red-400" />
          </div>
          <div>
            <h1 className="text-[12px] font-bold text-red-300 tracking-[0.25em] uppercase">Attack Graph Intelligence</h1>
            <p className="text-[9px] text-zinc-600 tracking-widest">Autonomous Attack Chain Visualization · Phase 1</p>
          </div>
        </div>
        <div className="flex items-center gap-2">
          <Button onClick={generateAIPath} disabled={loadingAI} size="sm"
            className="h-8 px-3 text-[10px] bg-red-600/20 border border-red-500/40 text-red-300 hover:bg-red-500/30 uppercase tracking-widest"
            data-testid="button-ai-path">
            {loadingAI
              ? <><Loader2 className="w-3 h-3 mr-1.5 animate-spin" />Analyzing…</>
              : <><Brain className="w-3 h-3 mr-1.5" />Most Dangerous Path</>}
          </Button>
          <Button size="sm" variant="outline"
            className="h-8 px-3 text-[10px] border-zinc-700/60 text-zinc-400 hover:text-white uppercase tracking-widest"
            data-testid="button-export-graph">
            <Download className="w-3 h-3 mr-1.5" />Export
          </Button>
        </div>
      </div>

      {/* AI analysis banner */}
      {aiPath && (
        <div className="flex-none mx-6 mt-3 rounded-lg border border-red-500/30 bg-red-500/5 px-4 py-2.5 flex gap-2.5">
          <Zap className="w-3.5 h-3.5 text-red-400 flex-none mt-0.5" />
          <div>
            <span className="text-[8px] text-red-500/70 uppercase tracking-widest block mb-0.5">AI · Most Dangerous Attack Path</span>
            <p className="text-[10px] text-red-200 leading-relaxed">{aiPath}</p>
          </div>
        </div>
      )}

      <div className="flex-1 overflow-hidden flex">

        {/* ── LEFT PANEL: Chains ──────────────────────────────────────────── */}
        <div className="w-[260px] flex-none border-r border-zinc-800/60 bg-black/40 flex flex-col">
          <div className="px-4 pt-3 pb-2 border-b border-zinc-800/60">
            <p className="text-[9px] text-zinc-500 uppercase tracking-[0.25em]">Attack Chains</p>
          </div>
          <div className="p-3 space-y-2">
            {CHAINS.map(chain => (
              <button key={chain.id} onClick={() => highlightChain(selectedChain === chain.id ? null : chain.id)}
                data-testid={`chain-${chain.id}`}
                className={`w-full text-left rounded-lg border p-3 transition-all ${
                  selectedChain === chain.id
                    ? "border-red-500/50 bg-red-500/10"
                    : "border-zinc-800/50 bg-zinc-900/30 hover:border-zinc-700/60"
                }`}>
                <div className="flex items-center justify-between mb-1.5">
                  <span className={`text-[8px] font-bold tabular-nums ${chain.risk >= 9 ? "text-red-400" : "text-orange-400"}`}>
                    RISK {chain.risk}/10
                  </span>
                  {chain.crit && <Badge className="bg-red-500/20 border-red-500/40 text-red-400 border text-[7px] px-1 py-0">CRITICAL</Badge>}
                </div>
                <p className="text-[10px] text-zinc-300 leading-snug">{chain.name}</p>
                <p className="text-[8px] text-zinc-600 mt-1">{chain.steps} attack steps</p>
              </button>
            ))}
          </div>

          {/* Node legend */}
          <div className="mt-auto p-3 border-t border-zinc-800/60">
            <p className="text-[8px] text-zinc-600 uppercase tracking-widest mb-2">Node Legend</p>
            <div className="grid grid-cols-2 gap-1">
              {Object.entries(NODE_STYLES).slice(0, 8).map(([type, style]) => {
                const Icon = style.icon;
                return (
                  <div key={type} className="flex items-center gap-1.5">
                    <Icon className="w-2.5 h-2.5 flex-none" style={{ color: style.color }} />
                    <span className="text-[8px] text-zinc-600 capitalize">{type}</span>
                  </div>
                );
              })}
            </div>
          </div>
        </div>

        {/* ── REACT FLOW GRAPH ────────────────────────────────────────────── */}
        <div className="flex-1" style={{ background: "#020406" }}>
          <ReactFlow
            nodes={nodes}
            edges={edges}
            onNodesChange={onNodesChange}
            onEdgesChange={onEdgesChange}
            nodeTypes={nodeTypes}
            fitView
            fitViewOptions={{ padding: 0.15 }}
            minZoom={0.3}
            maxZoom={2}
            onlyRenderVisibleElements
            proOptions={{ hideAttribution: true }}
          >
            <Background color="#1a2030" gap={24} size={1} />
            <Controls
              className="[&>button]:bg-zinc-900 [&>button]:border-zinc-700 [&>button]:text-zinc-400"
            />
            <MiniMap
              style={{ background: "#0a0f1a", border: "1px solid #1e293b" }}
              nodeColor={(n) => {
                const style = NODE_STYLES[(n.data as any)?.nodeType] ?? NODE_STYLES.target;
                return style.border;
              }}
            />
          </ReactFlow>
        </div>
      </div>
    </div>
  );
}
