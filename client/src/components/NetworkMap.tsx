import React, { useEffect, useRef, useMemo, useState } from 'react';
import CytoscapeComponent from 'react-cytoscapejs';
import cytoscape from 'cytoscape';
import { Ghost } from 'lucide-react';
import { Switch } from '@/components/ui/switch';

interface NetworkMapProps {
  findings: any[];
  onNodeClick?: (data: any) => void;
}

export const NetworkMap: React.FC<NetworkMapProps> = ({ findings, onNodeClick }) => {
  const cyRef = useRef<cytoscape.Core | null>(null);
  const [deployDecoys, setDeployDecoys] = useState(false);

  const elements = useMemo(() => {
    const nodes: any[] = [];
    const edges: any[] = [];
    const seenNodes = new Set();

    findings.forEach((finding) => {
      const target = finding.target || 'unknown';
      if (!seenNodes.has(target)) {
        nodes.push({
          data: { 
            id: target, 
            label: target,
            type: finding.findingType,
            status: finding.severity === 'CRITICAL' ? 500 : 200,
            vulnerable: finding.severity === 'CRITICAL',
            details: finding.data
          },
        });
        seenNodes.add(target);
      }

      const sourceId = (finding.type === "EXPLOIT" || finding.type === "RECON") ? finding.metadata?.parent : null;
      if (sourceId && seenNodes.has(sourceId)) {
        edges.push({
          data: { 
            source: sourceId, 
            target: target,
            vulnerable: finding.severity === 'CRITICAL'
          }
        });
      }
    });

    if (deployDecoys) {
      const decoys = [
        { id: 'shadow-db', label: 'Shadow DB-Mirror' },
        { id: 'shadow-auth', label: 'Shadow Auth-Relay' }
      ];
      decoys.forEach(decoy => {
        nodes.push({
          data: { 
            id: decoy.id, 
            label: decoy.label,
            type: 'DECOY',
            isDecoy: true,
            status: 200
          }
        });
      });
    }

    return [...nodes, ...edges];
  }, [findings, deployDecoys]);

  const style: any[] = [
    {
      selector: 'node',
      style: {
        'background-color': '#00ffaa',
        'label': 'data(label)',
        'color': '#00ffaa',
        'font-size': '12px',
        'text-valign': 'bottom',
        'text-halign': 'center',
        'width': 30,
        'height': 30,
        'border-width': 2,
        'border-color': '#00ffaa',
        'overlay-padding': '6px',
        'z-index': 10,
        'transition-property': 'width, height, background-color, border-width',
        'transition-duration': '0.3s'
      }
    },
    {
      selector: 'node[?isDecoy]',
      style: {
        'background-color': '#a855f7',
        'border-color': '#a855f7',
        'color': '#a855f7',
        'shape': 'star'
      }
    },
    {
      selector: 'node:selected',
      style: {
        'border-width': 4,
        'border-color': '#fff',
        'width': 40,
        'height': 40
      }
    },
    {
      selector: 'node[status >= 500], [?vulnerable]',
      style: {
        'background-color': '#ff0055',
        'border-color': '#ff0055',
        'color': '#ff0055',
        'line-color': '#ff0055',
        'target-arrow-color': '#ff0055'
      }
    },
    {
      selector: 'node.pulsing-ip',
      style: {
        'border-width': 4,
        'border-color': '#ff00ff',
        'shadow-blur': 20,
        'shadow-color': '#ff00ff'
      }
    },
    {
      selector: 'edge',
      style: {
        'width': 2,
        'line-color': 'rgba(255, 255, 255, 0.2)',
        'curve-style': 'bezier',
        'target-arrow-shape': 'triangle',
        'target-arrow-color': 'rgba(255, 255, 255, 0.2)',
        'arrow-scale': 1,
        'line-style': 'solid'
      }
    },
    {
      selector: 'edge.pulsing',
      style: {
        'width': 4,
        'line-color': '#00ffaa',
        'opacity': 1,
        'line-dash-pattern': [6, 3],
        'line-dash-offset': 24,
        'transition-property': 'line-dash-offset',
        'transition-duration': '0.5s'
      }
    },
    {
      selector: 'edge[?vulnerable]',
      style: {
        'line-color': '#ff0055',
        'target-arrow-color': '#ff0055',
        'opacity': 0.8
      }
    }
  ];

  useEffect(() => {
    if (cyRef.current) {
      const cy = cyRef.current;
      
      // Force layout run on elements change
      cy.layout({ name: 'cose', animate: true, fit: true, padding: 30 }).run();
      
      // Force resize to fix 0px height bug
      setTimeout(() => {
        cy.resize();
        cy.fit();
      }, 100);

      const pulseInterval = setInterval(() => {
        // Node bounce/pulse
        cy.nodes().forEach(node => {
          if (node.data('vulnerable')) {
            node.animate({
              style: { 'width': 45, 'height': 45 },
              duration: 400
            }).animate({
              style: { 'width': 35, 'height': 35 },
              duration: 400
            });
          }
        });

        // Edge pulsing effect
        cy.edges().forEach(edge => {
          edge.addClass('pulsing');
          setTimeout(() => edge.removeClass('pulsing'), 1000);
        });

        // Ghost-Swarm pulsing random IPs
        if (Math.random() > 0.7) {
          const randomNode = cy.nodes()[Math.floor(Math.random() * cy.nodes().length)];
          if (randomNode) {
            randomNode.addClass('pulsing-ip');
            setTimeout(() => randomNode.removeClass('pulsing-ip'), 1000);
          }
        }
      }, 2000);

      return () => clearInterval(pulseInterval);
    }
  }, [elements]);

  return (
    <div className="w-full h-[500px] min-h-[500px] bg-black/40 border border-[#00ffaa]/20 rounded-lg overflow-hidden relative" data-testid="container-network-map">
      <div className="absolute top-4 right-4 z-20 flex items-center gap-2 bg-black/60 p-2 border border-purple-500/30 rounded-lg backdrop-blur-md">
        <Ghost className={`w-3 h-3 ${deployDecoys ? 'text-purple-400' : 'text-slate-500'}`} />
        <span className="text-[10px] font-bold text-slate-300 uppercase tracking-tighter">Deploy Decoys</span>
        <Switch 
          checked={deployDecoys} 
          onCheckedChange={setDeployDecoys}
          className="scale-75"
        />
      </div>
      <CytoscapeComponent
        elements={elements}
        style={{ width: '100%', height: '100%' }}
        stylesheet={style}
        cy={(cy: any) => {
          cyRef.current = cy;
          cy.on('tap', 'node', (evt: any) => {
            const nodeData = evt.target.data();
            // Simulate vulnerability data for the side panel
            const simulatedVulnerabilities = [
              "Open Port 80 (HTTP) - Cleartext Data Leakage",
              "Outdated SSH (v7.2) - Potential RCE",
              "Unauthenticated Redis Instance",
              "Misconfigured S3 Bucket (Public Read)"
            ].filter(() => Math.random() > 0.5);
            
            onNodeClick?.({ 
              ...nodeData, 
              simulatedVulnerabilities: simulatedVulnerabilities.length > 0 ? simulatedVulnerabilities : ["No critical logic flaws detected"]
            });
          });
          cy.layout({ name: 'cose', animate: true }).run();
        }}
        layout={{ name: 'cose' }}
      />
      <div className="absolute top-4 left-4 p-2 bg-black/60 border border-[#00ffaa]/40 rounded text-[10px] text-[#00ffaa] font-mono">
        AUTONOMOUS_NETWORK_MAP_V1.0
      </div>
    </div>
  );
};
