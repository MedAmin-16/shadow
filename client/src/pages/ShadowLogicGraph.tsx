import { useEffect, useRef, useState, useCallback } from "react";
import { useQuery } from "@tanstack/react-query";
import { AlertTriangle, Activity, Shield, Cpu, RefreshCw, Info } from "lucide-react";

// ─── Types (mirror server/src/shadowlogic/core/ShadowLogicEngine.ts) ──────────

interface GraphNode {
  id:            string;
  label:         string;
  type:          string;
  weight:        number;
  risk_score:    number;
  is_vulnerable: boolean;
  color_group:   "vulnerable" | "logic_test" | "info";
  exhausted:     boolean;
  param_class?:  string;
  flow_name?:    string;
  flow_step?:    number;
  properties:    Record<string, unknown>;
  // Injected by force-graph at runtime
  x?: number;
  y?: number;
  vx?: number;
  vy?: number;
  fx?: number | null;
  fy?: number | null;
}

interface GraphLink {
  source: string | GraphNode;
  target: string | GraphNode;
  type:   string;
  weight: number;
}

interface Snapshot {
  nodeCount:      number;
  edgeCount:      number;
  goalSummary:    { total: number; completed: number; active: number; pending: number };
  findingSummary: { critical: number; high: number; medium: number; low: number; info: number };
  topGoal:        string | null;
}

interface GraphExport {
  nodes:         GraphNode[];
  links:         GraphLink[];
  snapshot:      Snapshot | null;
  generatedAt:   string;
  engineStatus:  string;
}

// ─── Colour palette ───────────────────────────────────────────────────────────

const NODE_COLORS: Record<string, string> = {
  vulnerable: "#ef4444",  // Red   — confirmed or high-risk node
  logic_test: "#eab308",  // Yellow — endpoint/parameter under logic test
  info:       "#3b82f6",  // Blue  — host, domain, technology (informational)
};

const NODE_BORDER_COLORS: Record<string, string> = {
  vulnerable: "#dc2626",
  logic_test: "#ca8a04",
  info:       "#2563eb",
};

const TYPE_ICONS: Record<string, string> = {
  host:       "🖥",
  domain:     "🌐",
  technology: "⚙",
  endpoint:   "📍",
  parameter:  "🔑",
  service:    "🔌",
  credential: "🔐",
};

const LINK_COLORS: Record<string, string> = {
  vulnerable_to:    "#ef4444",
  has_parameter:    "#f59e0b",
  exposes:          "#6366f1",
  runs_on:          "#64748b",
  depends_on:       "#94a3b8",
  resolves_to:      "#60a5fa",
  communicates_with:"#8b5cf6",
  authenticated_by: "#ec4899",
};

// ─── Tooltip component ────────────────────────────────────────────────────────

interface TooltipProps {
  node:  GraphNode;
  x:     number;
  y:     number;
}

function NodeTooltip({ node, x, y }: TooltipProps) {
  return (
    <div
      style={{ left: x + 16, top: y - 8 }}
      className="fixed z-50 pointer-events-none max-w-xs"
      data-testid={`tooltip-node-${node.id}`}
    >
      <div className="bg-gray-900 border border-gray-700 rounded-lg shadow-2xl p-3 text-xs">
        <div className="flex items-center gap-2 mb-2">
          <span className="text-base">{TYPE_ICONS[node.type] ?? "◉"}</span>
          <span className="font-semibold text-white truncate max-w-[160px]">{node.label}</span>
          {node.is_vulnerable && (
            <span className="ml-auto px-1.5 py-0.5 rounded bg-red-900 text-red-300 font-bold shrink-0">
              VULN
            </span>
          )}
        </div>

        <div className="space-y-1 text-gray-400">
          <div className="flex justify-between">
            <span>Type</span>
            <span className="text-gray-200 font-medium capitalize">{node.type}</span>
          </div>
          <div className="flex justify-between">
            <span>Risk Score</span>
            <span
              className={`font-bold ${
                node.risk_score >= 7 ? "text-red-400"
                : node.risk_score >= 4 ? "text-yellow-400"
                : "text-blue-400"
              }`}
            >
              {node.risk_score}/10
            </span>
          </div>
          <div className="flex justify-between">
            <span>Confidence</span>
            <span className="text-gray-200">{(node.weight * 100).toFixed(0)}%</span>
          </div>
          {node.param_class && (
            <div className="flex justify-between">
              <span>Param Class</span>
              <span className="text-yellow-300 font-medium">{node.param_class}</span>
            </div>
          )}
          {node.flow_name && (
            <div className="flex justify-between">
              <span>Flow</span>
              <span className="text-indigo-300">{node.flow_name} (step {node.flow_step})</span>
            </div>
          )}
          {node.exhausted && (
            <div className="text-gray-500 italic">Node exhausted</div>
          )}
        </div>
      </div>
    </div>
  );
}

// ─── Legend ───────────────────────────────────────────────────────────────────

function Legend() {
  return (
    <div className="flex flex-wrap gap-4 text-xs text-gray-400">
      {[
        { color: NODE_COLORS.vulnerable, label: "Vulnerable / High-Risk" },
        { color: NODE_COLORS.logic_test, label: "Logic Test Surface" },
        { color: NODE_COLORS.info,       label: "Informational" },
      ].map(({ color, label }) => (
        <div key={label} className="flex items-center gap-1.5">
          <div className="w-3 h-3 rounded-full shrink-0" style={{ background: color }} />
          <span>{label}</span>
        </div>
      ))}
      <div className="flex items-center gap-1.5">
        <div className="w-5 h-0.5 rounded" style={{ background: "#ef4444" }} />
        <span>Vulnerable edge</span>
      </div>
      <div className="flex items-center gap-1.5">
        <div className="w-5 h-0.5 rounded" style={{ background: "#f59e0b" }} />
        <span>Has parameter</span>
      </div>
    </div>
  );
}

// ─── Stats bar ────────────────────────────────────────────────────────────────

function StatsBar({ data }: { data: GraphExport }) {
  const vulnerable = data.nodes.filter((n) => n.is_vulnerable).length;
  const logicTest  = data.nodes.filter((n) => n.color_group === "logic_test").length;
  const snap       = data.snapshot;

  const cards = [
    { icon: <Shield className="w-4 h-4" />, label: "Nodes",       value: data.nodes.length,             color: "text-blue-400"   },
    { icon: <Activity className="w-4 h-4" />, label: "Edges",     value: data.links.length,             color: "text-indigo-400" },
    { icon: <AlertTriangle className="w-4 h-4" />, label: "Vulnerable", value: vulnerable,             color: "text-red-400"    },
    { icon: <Cpu className="w-4 h-4" />, label: "Logic Tests",    value: logicTest,                    color: "text-yellow-400" },
    ...(snap ? [
      { icon: <Shield className="w-4 h-4" />, label: "Critical", value: snap.findingSummary.critical, color: "text-red-500"    },
      { icon: <Shield className="w-4 h-4" />, label: "High",     value: snap.findingSummary.high,     color: "text-orange-400" },
    ] : []),
  ];

  return (
    <div className="flex flex-wrap gap-3">
      {cards.map(({ icon, label, value, color }) => (
        <div
          key={label}
          className="flex items-center gap-2 bg-gray-900 border border-gray-800 rounded-lg px-3 py-2"
          data-testid={`stat-${label.toLowerCase().replace(" ", "-")}`}
        >
          <span className={color}>{icon}</span>
          <div>
            <div className={`text-lg font-bold leading-none ${color}`}>{value}</div>
            <div className="text-[10px] text-gray-500 uppercase tracking-wide">{label}</div>
          </div>
        </div>
      ))}
    </div>
  );
}

// ─── Canvas renderer (pure canvas — no external graph library required) ────────

function ForceGraphCanvas({ data, width, height }: {
  data:   GraphExport;
  width:  number;
  height: number;
}) {
  const canvasRef      = useRef<HTMLCanvasElement>(null);
  const animFrameRef   = useRef<number>(0);
  const nodesRef       = useRef<GraphNode[]>([]);
  const linksRef       = useRef<GraphLink[]>([]);
  const [hovered, setHovered] = useState<{ node: GraphNode; x: number; y: number } | null>(null);
  const isDragging     = useRef(false);
  const dragNode       = useRef<GraphNode | null>(null);

  // ── Initialise positions ──────────────────────────────────────────────────
  useEffect(() => {
    const nodes = data.nodes.map((n) => ({
      ...n,
      x:  n.x ?? (Math.random() - 0.5) * width  * 0.6 + width  / 2,
      y:  n.y ?? (Math.random() - 0.5) * height * 0.6 + height / 2,
      vx: 0, vy: 0,
    }));

    const idToNode: Record<string, GraphNode> = {};
    for (const n of nodes) idToNode[n.id] = n;

    const links = data.links.map((l) => ({
      ...l,
      source: typeof l.source === "string" ? (idToNode[l.source] ?? l.source) : l.source,
      target: typeof l.target === "string" ? (idToNode[l.target] ?? l.target) : l.target,
    }));

    nodesRef.current = nodes;
    linksRef.current = links;
  }, [data, width, height]);

  // ── Force simulation ──────────────────────────────────────────────────────
  useEffect(() => {
    const canvas = canvasRef.current;
    if (!canvas) return;
    const ctx = canvas.getContext("2d");
    if (!ctx) return;

    const tick = () => {
      const nodes = nodesRef.current;
      const links = linksRef.current;

      // Apply forces
      for (const n of nodes) {
        if (n.fx != null) { n.x = n.fx; n.vx = 0; }
        if (n.fy != null) { n.y = n.fy; n.vy = 0; }

        // Centre gravity
        n.vx = (n.vx ?? 0) + (width  / 2 - (n.x ?? 0)) * 0.001;
        n.vy = (n.vy ?? 0) + (height / 2 - (n.y ?? 0)) * 0.001;
      }

      // Repulsion
      for (let i = 0; i < nodes.length; i++) {
        for (let j = i + 1; j < nodes.length; j++) {
          const a = nodes[i], b = nodes[j];
          const dx = (a.x ?? 0) - (b.x ?? 0);
          const dy = (a.y ?? 0) - (b.y ?? 0);
          const dist = Math.sqrt(dx * dx + dy * dy) || 1;
          const force = 1800 / (dist * dist);
          const fx = dx / dist * force;
          const fy = dy / dist * force;
          a.vx = (a.vx ?? 0) + fx; a.vy = (a.vy ?? 0) + fy;
          b.vx = (b.vx ?? 0) - fx; b.vy = (b.vy ?? 0) - fy;
        }
      }

      // Link attraction
      for (const l of links) {
        const a = l.source as GraphNode, b = l.target as GraphNode;
        if (!a.id || !b.id) continue;
        const dx = (b.x ?? 0) - (a.x ?? 0);
        const dy = (b.y ?? 0) - (a.y ?? 0);
        const dist = Math.sqrt(dx * dx + dy * dy) || 1;
        const ideal = 120;
        const force = (dist - ideal) * 0.035;
        const fx = dx / dist * force;
        const fy = dy / dist * force;
        if (a.fx == null) { a.vx = (a.vx ?? 0) + fx; a.vy = (a.vy ?? 0) + fy; }
        if (b.fx == null) { b.vx = (b.vx ?? 0) - fx; b.vy = (b.vy ?? 0) - fy; }
      }

      // Integrate + dampen
      for (const n of nodes) {
        n.vx = (n.vx ?? 0) * 0.82;
        n.vy = (n.vy ?? 0) * 0.82;
        if (n.fx == null) { n.x = (n.x ?? 0) + (n.vx ?? 0); }
        if (n.fy == null) { n.y = (n.y ?? 0) + (n.vy ?? 0); }
        n.x = Math.max(20, Math.min(width  - 20, n.x ?? 0));
        n.y = Math.max(20, Math.min(height - 20, n.y ?? 0));
      }

      // Draw
      ctx.clearRect(0, 0, width, height);

      // Background grid
      ctx.strokeStyle = "rgba(255,255,255,0.03)";
      ctx.lineWidth = 1;
      for (let x = 0; x < width; x += 40) {
        ctx.beginPath(); ctx.moveTo(x, 0); ctx.lineTo(x, height); ctx.stroke();
      }
      for (let y = 0; y < height; y += 40) {
        ctx.beginPath(); ctx.moveTo(0, y); ctx.lineTo(width, y); ctx.stroke();
      }

      // Links
      for (const l of links) {
        const a = l.source as GraphNode, b = l.target as GraphNode;
        if (!a.x || !b.x) continue;
        ctx.beginPath();
        ctx.moveTo(a.x, a.y ?? 0);
        ctx.lineTo(b.x, b.y ?? 0);
        ctx.strokeStyle = LINK_COLORS[l.type] ?? "#475569";
        ctx.lineWidth   = Math.max(0.5, (l.weight ?? 0.5) * 2);
        ctx.globalAlpha = 0.55;
        ctx.stroke();
        ctx.globalAlpha = 1;
      }

      // Nodes
      for (const n of nodes) {
        const nx = n.x ?? 0, ny = n.y ?? 0;
        const r  = n.is_vulnerable ? 12 : n.type === "host" ? 14 : 9;
        const col = NODE_COLORS[n.color_group] ?? "#3b82f6";

        // Glow for vulnerable nodes
        if (n.is_vulnerable) {
          const grd = ctx.createRadialGradient(nx, ny, r * 0.5, nx, ny, r * 2.5);
          grd.addColorStop(0, col + "66");
          grd.addColorStop(1, "transparent");
          ctx.beginPath();
          ctx.arc(nx, ny, r * 2.5, 0, Math.PI * 2);
          ctx.fillStyle = grd;
          ctx.fill();
        }

        // Node circle
        ctx.beginPath();
        ctx.arc(nx, ny, r, 0, Math.PI * 2);
        ctx.fillStyle = col;
        ctx.fill();

        // Border
        ctx.strokeStyle = NODE_BORDER_COLORS[n.color_group] ?? col;
        ctx.lineWidth   = n.is_vulnerable ? 2.5 : 1.5;
        ctx.stroke();

        // Risk score ring for high-risk nodes
        if (n.risk_score > 0) {
          ctx.beginPath();
          ctx.arc(nx, ny, r + 4, -Math.PI / 2, -Math.PI / 2 + (Math.PI * 2 * n.risk_score / 10));
          ctx.strokeStyle = n.risk_score >= 7 ? "#ef4444" : n.risk_score >= 4 ? "#eab308" : "#3b82f6";
          ctx.lineWidth   = 2;
          ctx.globalAlpha = 0.7;
          ctx.stroke();
          ctx.globalAlpha = 1;
        }

        // Label
        ctx.font      = `${n.type === "host" ? "bold " : ""}10px system-ui`;
        ctx.fillStyle = "#e2e8f0";
        ctx.textAlign = "center";
        ctx.fillText(n.label.slice(0, 22), nx, ny + r + 13);
      }

      animFrameRef.current = requestAnimationFrame(tick);
    };

    animFrameRef.current = requestAnimationFrame(tick);
    return () => cancelAnimationFrame(animFrameRef.current);
  }, [width, height]);

  // ── Mouse interaction ──────────────────────────────────────────────────────
  const nodeAt = useCallback((mx: number, my: number): GraphNode | null => {
    const rect = canvasRef.current?.getBoundingClientRect();
    if (!rect) return null;
    const cx = mx - rect.left, cy = my - rect.top;
    for (const n of nodesRef.current) {
      const r = n.is_vulnerable ? 12 : n.type === "host" ? 14 : 9;
      const d = Math.sqrt(((n.x ?? 0) - cx) ** 2 + ((n.y ?? 0) - cy) ** 2);
      if (d <= r + 6) return n;
    }
    return null;
  }, []);

  const handleMouseMove = useCallback((e: React.MouseEvent) => {
    const n = nodeAt(e.clientX, e.clientY);
    if (n) setHovered({ node: n, x: e.clientX, y: e.clientY });
    else   setHovered(null);

    if (isDragging.current && dragNode.current) {
      const rect = canvasRef.current?.getBoundingClientRect();
      if (rect) {
        dragNode.current.fx = e.clientX - rect.left;
        dragNode.current.fy = e.clientY - rect.top;
        dragNode.current.x  = dragNode.current.fx;
        dragNode.current.y  = dragNode.current.fy;
      }
    }
  }, [nodeAt]);

  const handleMouseDown = useCallback((e: React.MouseEvent) => {
    const n = nodeAt(e.clientX, e.clientY);
    if (n) { isDragging.current = true; dragNode.current = n; }
  }, [nodeAt]);

  const handleMouseUp = useCallback(() => {
    if (dragNode.current) { dragNode.current.fx = null; dragNode.current.fy = null; }
    isDragging.current = false;
    dragNode.current   = null;
  }, []);

  return (
    <div className="relative w-full" style={{ height }}>
      <canvas
        ref={canvasRef}
        width={width}
        height={height}
        className="w-full rounded-lg bg-gray-950 cursor-grab active:cursor-grabbing"
        onMouseMove={handleMouseMove}
        onMouseDown={handleMouseDown}
        onMouseUp={handleMouseUp}
        onMouseLeave={() => { setHovered(null); handleMouseUp(); }}
        data-testid="shadowlogic-graph-canvas"
      />
      {hovered && <NodeTooltip node={hovered.node} x={hovered.x} y={hovered.y} />}
    </div>
  );
}

// ─── Main page ────────────────────────────────────────────────────────────────

export default function ShadowLogicGraph() {
  const containerRef = useRef<HTMLDivElement>(null);
  const [dims, setDims]   = useState({ width: 900, height: 580 });
  const [polling, setPolling] = useState(true);

  useEffect(() => {
    const measure = () => {
      if (containerRef.current) {
        setDims({
          width:  containerRef.current.clientWidth,
          height: Math.max(500, window.innerHeight - 320),
        });
      }
    };
    measure();
    window.addEventListener("resize", measure);
    return () => window.removeEventListener("resize", measure);
  }, []);

  const { data, isLoading, isError, dataUpdatedAt, refetch } = useQuery<GraphExport>({
    queryKey:        ["/api/shadowlogic/graph"],
    refetchInterval: polling ? 2000 : false,
    staleTime:       0,
  });

  const statusColor: Record<string, string> = {
    running:   "text-green-400",
    completed: "text-blue-400",
    error:     "text-red-400",
    idle:      "text-gray-400",
    paused:    "text-yellow-400",
    stopped:   "text-orange-400",
  };

  return (
    <div className="min-h-screen bg-gray-950 text-gray-100 p-6">
      {/* Header */}
      <div className="flex items-start justify-between mb-6">
        <div>
          <div className="flex items-center gap-3 mb-1">
            <div className="w-8 h-8 rounded-lg bg-indigo-600 flex items-center justify-center">
              <Activity className="w-4 h-4 text-white" />
            </div>
            <h1 className="text-2xl font-bold tracking-tight">ShadowLogic Knowledge Graph</h1>
          </div>
          <p className="text-gray-400 text-sm ml-11">
            Real-time business logic attack surface — live view of the autonomous reasoning engine
          </p>
        </div>

        <div className="flex items-center gap-3">
          {data && (
            <div className="text-right text-xs text-gray-500">
              <div className={`font-semibold ${statusColor[data.engineStatus] ?? "text-gray-400"}`}>
                Engine: {data.engineStatus.toUpperCase()}
              </div>
              <div>Updated {new Date(data.generatedAt).toLocaleTimeString()}</div>
            </div>
          )}

          <button
            onClick={() => setPolling((p) => !p)}
            className={`flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-medium border transition-colors ${
              polling
                ? "bg-green-900/40 border-green-700 text-green-300"
                : "bg-gray-800 border-gray-700 text-gray-400"
            }`}
            data-testid="button-toggle-polling"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${polling ? "animate-spin" : ""}`} />
            {polling ? "Live" : "Paused"}
          </button>

          <button
            onClick={() => refetch()}
            className="flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-medium bg-indigo-900/40 border border-indigo-700 text-indigo-300 hover:bg-indigo-900/70 transition-colors"
            data-testid="button-refresh-graph"
          >
            <RefreshCw className="w-3.5 h-3.5" />
            Refresh
          </button>
        </div>
      </div>

      {/* Stats bar */}
      {data && <div className="mb-4"><StatsBar data={data} /></div>}

      {/* Active goal */}
      {data?.snapshot?.topGoal && (
        <div className="mb-4 flex items-center gap-2 bg-indigo-950/60 border border-indigo-800 rounded-lg px-4 py-2 text-sm">
          <Cpu className="w-4 h-4 text-indigo-400 shrink-0" />
          <span className="text-gray-400">Active goal:</span>
          <span className="text-indigo-300 font-semibold">{data.snapshot.topGoal}</span>
        </div>
      )}

      {/* Legend */}
      <div className="mb-4 p-3 bg-gray-900 border border-gray-800 rounded-lg">
        <Legend />
      </div>

      {/* Graph canvas */}
      <div
        ref={containerRef}
        className="border border-gray-800 rounded-xl overflow-hidden shadow-2xl"
      >
        {isLoading && (
          <div className="flex items-center justify-center bg-gray-950 rounded-xl" style={{ height: dims.height }}>
            <div className="text-center">
              <div className="w-8 h-8 border-2 border-indigo-500 border-t-transparent rounded-full animate-spin mx-auto mb-3" />
              <p className="text-gray-400 text-sm">Loading knowledge graph…</p>
            </div>
          </div>
        )}

        {isError && (
          <div className="flex items-center justify-center bg-gray-950 rounded-xl" style={{ height: dims.height }}>
            <div className="text-center">
              <AlertTriangle className="w-8 h-8 text-red-500 mx-auto mb-3" />
              <p className="text-red-400 font-medium">Failed to load graph</p>
              <p className="text-gray-500 text-sm mt-1">Check that you are authenticated and try again.</p>
            </div>
          </div>
        )}

        {data && data.nodes.length === 0 && (
          <div className="flex items-center justify-center bg-gray-950 rounded-xl" style={{ height: dims.height }}>
            <div className="text-center">
              <Info className="w-8 h-8 text-blue-400 mx-auto mb-3" />
              <p className="text-gray-300 font-medium">Knowledge graph is empty</p>
              <p className="text-gray-500 text-sm mt-1">Start a ShadowLogic scan to populate the graph.</p>
            </div>
          </div>
        )}

        {data && data.nodes.length > 0 && (
          <ForceGraphCanvas
            data={data}
            width={dims.width}
            height={dims.height}
          />
        )}
      </div>

      {/* Finding summary table */}
      {data && data.nodes.filter((n) => n.is_vulnerable).length > 0 && (
        <div className="mt-6">
          <h2 className="text-sm font-semibold text-gray-400 uppercase tracking-wider mb-3">
            Vulnerable Nodes
          </h2>
          <div className="border border-gray-800 rounded-xl overflow-hidden">
            <table className="w-full text-sm">
              <thead>
                <tr className="bg-gray-900 text-gray-400 text-xs uppercase tracking-wide">
                  <th className="px-4 py-2.5 text-left">Node</th>
                  <th className="px-4 py-2.5 text-left">Type</th>
                  <th className="px-4 py-2.5 text-left">Param Class</th>
                  <th className="px-4 py-2.5 text-left">Flow</th>
                  <th className="px-4 py-2.5 text-center">Risk Score</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-gray-800">
                {data.nodes
                  .filter((n) => n.is_vulnerable)
                  .sort((a, b) => b.risk_score - a.risk_score)
                  .map((n) => (
                    <tr
                      key={n.id}
                      className="bg-gray-950 hover:bg-gray-900 transition-colors"
                      data-testid={`row-vuln-${n.id}`}
                    >
                      <td className="px-4 py-2.5 font-medium text-white">
                        {TYPE_ICONS[n.type] ?? "◉"} {n.label}
                      </td>
                      <td className="px-4 py-2.5 text-gray-400 capitalize">{n.type}</td>
                      <td className="px-4 py-2.5">
                        {n.param_class ? (
                          <span className="px-2 py-0.5 rounded-full bg-yellow-900/40 border border-yellow-800 text-yellow-300 text-xs">
                            {n.param_class}
                          </span>
                        ) : (
                          <span className="text-gray-600">—</span>
                        )}
                      </td>
                      <td className="px-4 py-2.5 text-indigo-400">
                        {n.flow_name ? `${n.flow_name} / step ${n.flow_step}` : "—"}
                      </td>
                      <td className="px-4 py-2.5 text-center">
                        <span
                          className={`inline-flex items-center gap-1 px-2 py-0.5 rounded-full text-xs font-bold ${
                            n.risk_score >= 7
                              ? "bg-red-900/50 border border-red-700 text-red-300"
                              : n.risk_score >= 4
                              ? "bg-yellow-900/50 border border-yellow-700 text-yellow-300"
                              : "bg-blue-900/50 border border-blue-700 text-blue-300"
                          }`}
                        >
                          {n.risk_score}/10
                        </span>
                      </td>
                    </tr>
                  ))}
              </tbody>
            </table>
          </div>
        </div>
      )}
    </div>
  );
}
