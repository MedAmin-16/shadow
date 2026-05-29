import { useEffect, useRef } from 'react';

export function NetworkAttackMap({ target }: { target: string }) {
  const canvasRef = useRef<HTMLCanvasElement>(null);

  useEffect(() => {
    const canvas = canvasRef.current;
    if (!canvas) return;
    const ctx = canvas.getContext('2d');
    if (!ctx) return;

    let animationFrame: number;
    const nodes = [
      { x: 100, y: 150, label: 'ShadowTwin Node' },
      { x: 300, y: 150, label: target },
      { x: 500, y: 100, label: 'api.' + target },
      { x: 500, y: 200, label: 'dev.' + target },
    ];

    const draw = () => {
      ctx.clearRect(0, 0, canvas.width, canvas.height);
      ctx.strokeStyle = '#06b6d4';
      ctx.lineWidth = 2;
      
      // Draw connections
      nodes.slice(1).forEach((node, i) => {
        ctx.beginPath();
        ctx.moveTo(nodes[0].x, nodes[0].y);
        ctx.lineTo(node.x, node.y);
        ctx.stroke();
        
        // Animated packet
        const time = Date.now() / 1000;
        const progress = (time % 2) / 2;
        const px = nodes[0].x + (node.x - nodes[0].x) * progress;
        const py = nodes[0].y + (node.y - nodes[0].y) * progress;
        ctx.fillStyle = '#22d3ee';
        ctx.beginPath();
        ctx.arc(px, py, 4, 0, Math.PI * 2);
        ctx.fill();
      });

      // Draw nodes
      nodes.forEach(node => {
        ctx.fillStyle = '#0f172a';
        ctx.strokeStyle = '#06b6d4';
        ctx.beginPath();
        ctx.arc(node.x, node.y, 10, 0, Math.PI * 2);
        ctx.fill();
        ctx.stroke();
        ctx.fillStyle = '#94a3b8';
        ctx.font = '10px monospace';
        ctx.fillText(node.label, node.x - 30, node.y + 25);
      });

      animationFrame = requestAnimationFrame(draw);
    };

    draw();
    return () => cancelAnimationFrame(animationFrame);
  }, [target]);

  return (
    <div className="bg-slate-900/50 border border-cyan-500/20 rounded-xl p-4">
      <h3 className="text-cyan-500 text-xs font-bold uppercase tracking-widest mb-4">Network Attack Map</h3>
      <canvas ref={canvasRef} width={600} height={300} className="w-full h-auto" />
    </div>
  );
}
