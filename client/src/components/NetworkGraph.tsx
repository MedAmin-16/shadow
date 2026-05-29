import { useCallback, useMemo, useEffect } from 'react';
import ReactFlow, {
  Background,
  Controls,
  MiniMap,
  useNodesState,
  useEdgesState,
  MarkerType,
  Node,
  Edge,
} from 'reactflow';
import 'reactflow/dist/style.css';

const nodeTypes = {}; // Custom node types could be added here

interface NetworkGraphProps {
  scans?: any[];
  results?: any;
  onNodeClick?: (data: any) => void;
}

export function NetworkGraph({ results, onNodeClick }: NetworkGraphProps) {
  const initialNodes: Node[] = useMemo(() => {
    if (!results) return [];

    const nodes: Node[] = [];
    const target = results.target || 'Target';

    // Root Node
    nodes.push({
      id: 'root',
      data: { label: target, type: 'root', status: 'scanned' },
      position: { x: 250, y: 0 },
      style: { 
        background: '#0f172a', 
        color: '#22d3ee', 
        border: '2px solid #06b6d4',
        boxShadow: '0 0 10px #06b6d4',
        fontFamily: 'monospace',
        borderRadius: '4px'
      },
    });

    // Subdomains
    const subdomains = results.subdomains || [];
    subdomains.forEach((sub: string, i: number) => {
      nodes.push({
        id: `sub-${i}`,
        data: { label: sub, type: 'subdomain', status: 'scanned' },
        position: { x: 100 + (i * 150), y: 150 },
        style: { 
          background: '#0f172a', 
          color: '#94a3b8', 
          border: '1px solid #334155',
          fontFamily: 'monospace',
          fontSize: '10px',
          borderRadius: '4px'
        },
      });
    });

    // Vulnerabilities as nodes
    const vulnerabilities = results.vulnerabilities || [];
    vulnerabilities.forEach((vuln: any, i: number) => {
      nodes.push({
        id: `vuln-${i}`,
        data: { ...vuln, type: 'vulnerability' },
        position: { x: 50 + (i * 200), y: 300 },
        style: { 
          background: '#450a0a', 
          color: '#f87171', 
          border: '1px solid #991b1b',
          boxShadow: '0 0 5px #ef4444',
          fontFamily: 'monospace',
          fontSize: '10px',
          borderRadius: '4px'
        },
      });
    });

    return nodes;
  }, [results]);

  const initialEdges: Edge[] = useMemo(() => {
    if (!results) return [];
    const edges: Edge[] = [];

    // Connect root to subdomains
    const subdomains = results.subdomains || [];
    subdomains.forEach((_: any, i: number) => {
      edges.push({
        id: `e-root-sub-${i}`,
        source: 'root',
        target: `sub-${i}`,
        animated: true,
        style: { stroke: '#0891b2' },
        markerEnd: { type: MarkerType.ArrowClosed, color: '#0891b2' },
      });
    });

    // Connect subdomains to vulnerabilities (simplified mapping)
    const vulnerabilities = results.vulnerabilities || [];
    vulnerabilities.forEach((_: any, i: number) => {
      // Logic could be more complex to match vulnerabilities to specific nodes
      const targetSubIndex = i % (subdomains.length || 1);
      edges.push({
        id: `e-sub-vuln-${i}`,
        source: subdomains.length > 0 ? `sub-${targetSubIndex}` : 'root',
        target: `vuln-${i}`,
        animated: false,
        style: { stroke: '#991b1b' },
      });
    });

    return edges;
  }, [results]);

  const [nodes, setNodes, onNodesChange] = useNodesState(initialNodes);
  const [edges, setEdges, onEdgesChange] = useEdgesState(initialEdges);

  useEffect(() => {
    setNodes(initialNodes);
    setEdges(initialEdges);
  }, [initialNodes, initialEdges, setNodes, setEdges]);

  const onConnect = useCallback((params: any) => {
    // Read-only graph for now
  }, []);

  const handleNodeClick = useCallback((event: React.MouseEvent, node: Node) => {
    if (onNodeClick) {
      onNodeClick(node.data);
    }
  }, [onNodeClick]);

  return (
    <div className="w-full h-[600px] bg-[#020617] border border-cyan-500/20 rounded-xl overflow-hidden relative group">
      <div className="absolute top-4 left-4 z-10">
        <h3 className="text-cyan-500 text-xs font-bold uppercase tracking-widest bg-black/50 px-2 py-1 rounded border border-cyan-500/30">
          Neural Attack Surface Visualizer
        </h3>
      </div>
      <ReactFlow
        nodes={nodes}
        edges={edges}
        onNodesChange={onNodesChange}
        onEdgesChange={onEdgesChange}
        onConnect={onConnect}
        onNodeClick={handleNodeClick}
        fitView
        className="bg-[#020617]"
      >
        <Background color="#06b6d4" gap={20} size={1} />
        <Controls showInteractive={false} className="fill-cyan-500" />
        <MiniMap 
          nodeColor={(n) => {
            if (n.data?.type === 'root') return '#06b6d4';
            if (n.data?.type === 'vulnerability') return '#ef4444';
            return '#334155';
          }}
          maskColor="rgba(0, 0, 0, 0.7)"
          className="bg-[#0f172a] border border-cyan-500/20"
        />
      </ReactFlow>
    </div>
  );
}
