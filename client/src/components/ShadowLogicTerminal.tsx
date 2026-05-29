import { useState, useEffect, useRef, useCallback } from "react";
import { Badge } from "@/components/ui/badge";
import { cn } from "@/lib/utils";
import type { ShadowLogicThought } from "@shared/shadowLogic";
import { Cpu, Shield, Terminal as TerminalIcon, Play, Pause, Trash2, RefreshCw } from "lucide-react";
import * as ReactWindowNamespace from "react-window";
// @ts-ignore
import { AutoSizer } from "react-virtualized-auto-sizer";

// Robust export resolution for react-window in Vite/ESM
const ReactWindow: any = ReactWindowNamespace;
const FixedSizeList = ReactWindow.FixedSizeList || ReactWindow.default?.FixedSizeList || (typeof window !== 'undefined' ? (window as any).ReactWindow?.FixedSizeList : null);

interface ShadowLogicTerminalProps {
  thoughts: ShadowLogicThought[];
  isActive: boolean;
  className?: string;
  scanId: string;
}

export function ShadowLogicTerminal({ thoughts, isActive, className }: ShadowLogicTerminalProps) {
  const [telemetry, setTelemetry] = useState({ pps: 0, vulns: 0 });
  const [isPaused, setIsPaused] = useState(false);
  const [internalThoughts, setInternalThoughts] = useState<ShadowLogicThought[]>([]);
  const scrollRef = useRef<any>(null);
  const [expandedPayload, setExpandedPayload] = useState<string | null>(null);
  const workerRef = useRef<Worker | null>(null);
  const lastRenderTime = useRef<number>(0);
  const frameId = useRef<number | null>(null);
  const [workerMessage, setWorkerMessage] = useState<string | null>(null);
  const lastProcessedIndex = useRef<number>(0);

  useEffect(() => {
    workerRef.current = new Worker(new URL("../workers/correlationWorker.js", import.meta.url));
    workerRef.current.onmessage = (e) => {
      const { type, data } = e.data;
      if (type === "CORRELATION_READY") {
        setWorkerMessage(data);
        setTimeout(() => setWorkerMessage(null), 3000);
      }
    };
    return () => {
      workerRef.current?.terminate();
    };
  }, []);

  useEffect(() => {
    if (isPaused) {
      if (frameId.current) cancelAnimationFrame(frameId.current);
      return;
    }

    const updateUI = () => {
      const now = performance.now();
      if (now - lastRenderTime.current >= 33) {
        setInternalThoughts(prev => {
          if (thoughts.length === prev.length) return prev;
          
          const newItemsCount = thoughts.length - lastProcessedIndex.current;
          if (newItemsCount > 50) {
            lastProcessedIndex.current = thoughts.length;
          }

          let next = thoughts.slice(-1000);
          
          if (next.length > 500) {
            const criticals = next.filter(t => t.type === 'error' || t.type === 'success' || t.message.includes('CRITICAL'));
            const others = next.filter(t => t.type !== 'error' && t.type !== 'success' && !t.message.includes('CRITICAL'));
            next = [...criticals, ...others].slice(-500);
          }
          return next;
        });

        if (thoughts.length > 0) {
          const lastThought = thoughts[thoughts.length - 1];
          if (lastThought.type === 'observation' || lastThought.type === 'discovery') {
            workerRef.current?.postMessage({ 
              type: 'CORRELATE_GRAPH', 
              data: { target: lastThought.message } 
            });
          }
        }

        lastRenderTime.current = now;
      }
      frameId.current = requestAnimationFrame(updateUI);
    };

    frameId.current = requestAnimationFrame(updateUI);
    return () => {
      if (frameId.current) cancelAnimationFrame(frameId.current);
    };
  }, [thoughts, isPaused]);

  useEffect(() => {
    const purgeInterval = setInterval(() => {
      if (internalThoughts.length > 500) {
        setInternalThoughts(prev => prev.slice(-250));
      }
    }, 60000);
    return () => clearInterval(purgeInterval);
  }, [internalThoughts.length]);

  const manualPurge = () => {
    setInternalThoughts([]);
  };

  useEffect(() => {
    if (!isPaused && scrollRef.current && internalThoughts.length > 0) {
      scrollRef.current.scrollToItem(internalThoughts.length - 1, "end");
    }
  }, [internalThoughts.length, isPaused]);

  useEffect(() => {
    if (!isActive) {
      setTelemetry(t => ({ ...t, pps: 0 }));
      return;
    }

    const interval = setInterval(() => {
      setTelemetry(prev => ({
        pps: Math.floor(Math.random() * 150) + 50,
        vulns: thoughts.filter(t => t.type === 'success' && t.message.toLowerCase().includes('vulnerability')).length
      }));
    }, 1000);

    return () => clearInterval(interval);
  }, [isActive, thoughts.length]);

  const formatMessage = (thought: ShadowLogicThought) => {
    const msg = thought.message;
    if (!msg || typeof msg !== 'string') return null;
    if (msg.includes("[Shadow Logic - CRITICAL]")) {
      return (
        <div className="flex flex-col gap-1">
          <span className="text-red-500 font-black tracking-tighter uppercase animate-pulse border-b border-red-500/30 pb-1 mb-1">
            {msg}
          </span>
          {thought.details && thought.details.includes("EXPLOIT: curl") && (
            <div className="bg-zinc-900/80 p-2 rounded border border-red-500/20 my-1">
              <p className="text-[10px] text-red-400/60 uppercase font-bold mb-1 tracking-widest">Verification Command</p>
              <code className="text-[11px] text-red-200 break-all bg-black/50 p-1 block rounded">
                {thought.details.split("EXPLOIT: ")[1]}
              </code>
            </div>
          )}
        </div>
      );
    }
    
    const colorClass = msg.includes("[ACTION]") ? "text-blue-400 font-bold" :
                      msg.includes("[HYPOTHESIS]") ? "text-purple-400 font-mono italic" :
                      msg.includes("[SUCCESS]") || msg.includes("[DISCOVERY]") ? "text-emerald-500 font-bold" :
                      msg.includes("[WARNING]") || msg.includes("[DEAD-END]") ? "text-amber-500 font-bold" :
                      msg.includes("[ATTACK]") ? "text-orange-500 font-bold" :
                      msg.includes("[STEALTH]") ? "text-blue-400 font-bold" :
                      msg.includes("[MAPPING]") ? "text-purple-400 font-bold" :
                      msg.includes("[FUZZING]") ? "text-yellow-400 font-bold" :
                      msg.includes("[RACE]") ? "text-pink-500 font-black" :
                      msg.includes("[REPORT]") ? "text-indigo-400 font-bold" :
                      msg.includes("[CLEANUP]") ? "text-zinc-500 font-mono italic" :
                      thought.type === 'discovery' ? "text-cyan-400 opacity-90" : "text-[#00ffaa] opacity-80";
    
    return <span className={colorClass}>{msg}</span>;
  };

  const Row = useCallback(({ index, style }: { index: number; style: React.CSSProperties }) => {
    const thought = internalThoughts[index];
    if (!thought) return null;

    return (
      <div style={style} className="group relative px-4">
        <div className="flex items-start gap-3 opacity-90 hover:opacity-100 transition-opacity">
          <span className="text-[#00ffaa]/30 shrink-0 select-none">
            [{new Date(thought.timestamp).toLocaleTimeString([], { hour12: false, hour: '2-digit', minute: '2-digit', second: '2-digit' })}]
          </span>
          <span className="text-cyan-600 shrink-0 select-none">$</span>
          <div className="flex flex-col flex-1">
            <div className="flex items-center justify-between">
              <div className="whitespace-pre-wrap">{formatMessage(thought)}</div>
              {thought.message.toLowerCase().includes("payload") && (
                <button 
                  onClick={() => setExpandedPayload(expandedPayload === thought.id ? null : thought.id)}
                  className="text-[10px] text-cyan-500/60 hover:text-cyan-400 uppercase tracking-tighter transition-colors"
                >
                  {expandedPayload === thought.id ? "[Hide Details]" : "[Inspect Payload]"}
                </button>
              )}
            </div>
            
            {expandedPayload === thought.id && (
              <div className="mt-2 p-3 rounded bg-black/80 border border-cyan-900/40 text-[10px] text-cyan-300 animate-in slide-in-from-top-2 duration-200">
                <div className="flex items-center justify-between mb-2 border-b border-cyan-900/20 pb-1">
                  <span className="font-bold text-cyan-500">HTTP/1.1 REQUEST DUMP</span>
                  <Badge variant="outline" className="h-4 text-[8px] border-cyan-900/40 text-cyan-500">INTERCEPTED</Badge>
                </div>
                <pre className="whitespace-pre-wrap opacity-80 text-[9px] leading-tight">
                  {`POST /api/v1/checkout/apply-coupon HTTP/1.1\nHost: target-server.internal\nContent-Type: application/json\n\n{\n  "coupon_code": "SUMMER50",\n  "items": [{"id": "premium_tier", "qty": -1}]\n}`}
                </pre>
              </div>
            )}
          </div>
        </div>
      </div>
    );
  }, [internalThoughts, expandedPayload]);

  return (
    <div className={cn("flex flex-col h-full matrix-terminal border border-[#00ffaa]/20 rounded-lg shadow-[0_0_30px_rgba(0,255,170,0.1)] overflow-hidden", className)}>
      <div className="matrix-scanline" />
      
      <div className="flex items-center justify-between px-4 py-2 border-b border-[#00ffaa]/20 bg-black/60 backdrop-blur-md z-10">
        <div className="flex items-center gap-6">
          <div className="flex items-center gap-2">
            <TerminalIcon className="w-4 h-4 text-[#00ffaa] animate-pulse" />
            <span className="text-[10px] font-mono text-[#00ffaa]/60 uppercase tracking-widest">System Console</span>
          </div>
          <div className="h-4 w-px bg-[#00ffaa]/10" />
          <div className="flex items-center gap-4">
            <div className="flex flex-col">
              <span className="text-[8px] text-[#00ffaa]/40 font-mono uppercase">Status</span>
              <span className={cn("text-[10px] font-mono font-bold", isActive ? "text-red-500 animate-pulse" : "text-zinc-600")}>
                {isActive ? "AGGRESSIVE" : "STANDBY"}
              </span>
            </div>
            <div className="flex flex-col">
              <span className="text-[8px] text-[#00ffaa]/40 font-mono uppercase">PPS</span>
              <span className="text-[10px] font-mono text-cyan-400">{telemetry.pps.toString().padStart(3, '0')}</span>
            </div>
            <div className="flex flex-col">
              <span className="text-[8px] text-[#00ffaa]/40 font-mono uppercase">Vulns</span>
              <span className="text-[10px] font-mono text-emerald-400">{telemetry.vulns.toString().padStart(2, '0')}</span>
            </div>
          </div>
        </div>
        
        <div className="flex items-center gap-2">
          {workerMessage && (
            <div className="flex items-center gap-2 px-2 py-0.5 rounded bg-blue-500/10 border border-blue-500/30 text-[9px] text-blue-400 font-mono animate-in fade-in slide-in-from-right-2">
              <RefreshCw className="w-2.5 h-2.5 animate-spin" />
              {workerMessage}
            </div>
          )}
          <button 
            onClick={() => setIsPaused(!isPaused)}
            className={cn(
              "flex items-center gap-1.5 px-3 py-1 rounded border transition-all",
              isPaused 
                ? "bg-amber-500/10 border-amber-500/50 text-amber-500" 
                : "bg-[#00ffaa]/5 border-[#00ffaa]/20 text-[#00ffaa] hover:bg-[#00ffaa]/10"
            )}
          >
            {isPaused ? <Play className="w-3 h-3" /> : <Pause className="w-3 h-3" />}
            <span className="text-[10px] font-mono uppercase tracking-tighter">{isPaused ? "RESUME" : "PAUSE"}</span>
          </button>
          <button 
            onClick={manualPurge}
            className="p-1 rounded border border-red-500/20 text-red-500/60 hover:text-red-500 hover:bg-red-500/10 transition-colors"
            title="Manual Memory Purge"
          >
            <Trash2 className="w-3 h-3" />
          </button>
        </div>
      </div>

      <div className="flex-1 font-mono text-[12px] leading-relaxed z-10 relative">
        {internalThoughts.length === 0 && (
          <div className="absolute inset-0 flex items-center justify-center text-[#00ffaa]/20 italic animate-pulse z-20">
            Initializing neural security interface...
          </div>
        )}
        <div style={{ height: '100%', width: '100%' }}>
          <AutoSizer>
            {({ height, width }: { height: number; width: number }) => (
              <FixedSizeList
                ref={scrollRef}
                height={height}
                itemCount={internalThoughts.length}
                itemSize={48} 
                width={width}
                className="scrollbar-thin scrollbar-thumb-[#00ffaa]/20"
              >
                {Row}
              </FixedSizeList>
            )}
          </AutoSizer>
        </div>
      </div>

      <div className="px-4 py-2 border-t border-[#00ffaa]/10 bg-black/40 flex justify-between items-center z-10">
        <div className="flex gap-4">
          <div className="flex items-center gap-1.5">
            <Shield className="w-3 h-3 text-[#00ffaa]/40" />
            <span className="text-[10px] text-[#00ffaa]/60 font-mono">SCAN_LEVEL: ENTERPRISE</span>
          </div>
          <div className="flex items-center gap-1.5">
            <Cpu className="w-3 h-3 text-[#00ffaa]/40" />
            <span className="text-[10px] text-[#00ffaa]/60 font-mono">ENGINE: SHADOW_CORE_v8</span>
          </div>
        </div>
        <div className="text-[9px] text-[#00ffaa]/30 font-mono uppercase tracking-widest">
          ShadowLogic Neural Audit System © 2026
        </div>
      </div>
    </div>
  );
}
