import { useEffect, useRef, useCallback, memo, useState } from "react";
import * as ReactWindowNamespace from "react-window";
import { cn } from "@/lib/utils";
import { io, Socket } from "socket.io-client";

// Robust export resolution for react-window in Vite/ESM
const ReactWindow: any = ReactWindowNamespace;
const FixedSizeList = ReactWindow.FixedSizeList || ReactWindow.default?.FixedSizeList || (typeof window !== 'undefined' ? (window as any).ReactWindow?.FixedSizeList : null);

interface LogEntry {
  id: string;
  timestamp: string;
  type: "info" | "error" | "stdout" | "finding" | "debug" | "stealth" | "attack" | "success" | "critical";
  message: string;
  agentLabel?: string;
}

const getLogColor = (message: string, type: string) => {
  const msg = message.toUpperCase();
  if (msg.includes("[STEALTH]") || msg.includes("[IDENTITY]") || msg.includes("[HARDCORE-SCAN]")) return "text-blue-400";
  if (msg.includes("[ATTACK]") || msg.includes("[PIVOT]") || msg.includes("[FUZZ]") || msg.includes("[CRAWL]")) return "text-orange-400";
  if (msg.includes("[SUCCESS]") || msg.includes("[FOUND]") || msg.includes("[VERIFIED]")) return "text-emerald-400 font-bold";
  if (msg.includes("[CRITICAL]") || msg.includes("[BLOCKED]") || msg.includes("[WAF]")) return "text-red-500 font-bold animate-pulse";
  
  switch (type) {
    case "error":
    case "critical":
      return "text-red-500 font-bold animate-pulse";
    case "finding":
    case "success":
      return "text-emerald-400 font-bold";
    case "stealth":
      return "text-blue-400";
    case "attack":
      return "text-orange-400";
    case "debug":
      return "text-zinc-500";
    default:
      return "text-amber-200/90";
  }
};

const LogRow = memo(({ data, index, style }: { data: LogEntry[]; index: number; style: React.CSSProperties }) => {
  const log = data[index];
  if (!log) return null;

  return (
    <div style={style} className="flex gap-2 px-4 py-0.5 font-mono text-[11px] border-l-2 border-transparent hover:bg-amber-950/20 transition-colors group">
      <span className="text-zinc-600 shrink-0 select-none">[{new Date(log.timestamp).toLocaleTimeString()}]</span>
      {log.agentLabel && (
        <span className="text-amber-600/60 shrink-0 select-none">[{log.agentLabel}]</span>
      )}
      <span className={cn("break-all", getLogColor(log.message, log.type))}>
        {log.message}
      </span>
    </div>
  );
});

LogRow.displayName = "LogRow";

export function ProSecurityTerminal({ scanId, isActive }: { scanId: string; isActive: boolean }) {
  const [logs, setLogs] = useState<LogEntry[]>([]);
  const [autoScroll, setAutoScroll] = useState(true);
  const listRef = useRef<List>(null);
  const socketRef = useRef<Socket | null>(null);
  const containerRef = useRef<HTMLDivElement>(null);
  const [dimensions, setDimensions] = useState({ height: 500, width: 800 });

  useEffect(() => {
    if (!containerRef.current) return;
    const resizeObserver = new ResizeObserver((entries) => {
      for (let entry of entries) {
        setDimensions({
          height: entry.contentRect.height,
          width: entry.contentRect.width
        });
      }
    });
    resizeObserver.observe(containerRef.current);
    return () => resizeObserver.disconnect();
  }, []);

  const addLog = useCallback((log: LogEntry) => {
    setLogs((prev) => {
      const newLogs = [...prev, log];
      return newLogs.slice(-10000); // Keep last 10k logs
    });
  }, []);

  useEffect(() => {
    if (!scanId) return;

    const socket = io();
    socketRef.current = socket;

    socket.on("connect", () => {
      socket.emit("scan:join", scanId);
    });

    socket.on("terminal:log", (data: any) => {
      if (data.scanId === scanId) {
        addLog({
          id: data.id || Math.random().toString(36),
          timestamp: data.timestamp || new Date().toISOString(),
          type: data.type || "stdout",
          message: data.message,
          agentLabel: data.agentLabel
        });
      }
    });

    return () => {
      socket.off("terminal:log");
      socket.disconnect();
    };
  }, [scanId, addLog]);

  useEffect(() => {
    if (autoScroll && listRef.current && logs.length > 0) {
      listRef.current.scrollToItem(logs.length - 1, "end");
    }
  }, [logs.length, autoScroll]);

  const handleScroll = ({ scrollDirection, scrollOffset, scrollUpdateWasRequested }: any) => {
    if (!scrollUpdateWasRequested && scrollDirection === "backward") {
      setAutoScroll(false);
    }
  };

  return (
    <div className="flex flex-col h-full bg-black/90 font-mono relative overflow-hidden group/terminal" ref={containerRef}>
      <div className="flex items-center justify-between px-4 py-2 border-b border-amber-900/30 bg-zinc-950/50 backdrop-blur-sm z-10">
        <div className="flex items-center gap-2">
          <div className={cn("w-2 h-2 rounded-full", isActive ? "bg-emerald-500 animate-pulse" : "bg-zinc-600")} />
          <span className="text-[10px] text-amber-500/80 uppercase tracking-widest font-bold">PRO-SECURITY-CONSOLE v2.1</span>
        </div>
        <div className="flex gap-4 items-center">
          <button 
            onClick={() => setAutoScroll(true)}
            className={cn(
              "text-[9px] uppercase transition-colors px-2 py-0.5 rounded border",
              autoScroll 
                ? "bg-amber-500/20 text-amber-400 border-amber-500/50" 
                : "text-zinc-500 border-zinc-800 hover:border-amber-900/50 hover:text-amber-600"
            )}
          >
            {autoScroll ? "● Autoscroll Locked" : "○ Resume Scroll"}
          </button>
          <span className="text-[9px] text-zinc-600">{logs.length} EVENTS LOADED</span>
        </div>
      </div>

      <div className="flex-1 min-h-0">
        {FixedSizeList ? (
          <FixedSizeList
            ref={listRef}
            height={dimensions.height - 40}
            itemCount={logs.length}
            itemSize={22}
            width="100%"
            itemData={logs}
            onScroll={handleScroll}
            className="scrollbar-thin scrollbar-thumb-amber-900/30 scrollbar-track-transparent"
          >
            {LogRow}
          </FixedSizeList>
        ) : (
          <div className="p-4 text-red-500 font-mono text-xs">CRITICAL: TERMINAL ENGINE LOAD FAILURE</div>
        )}
      </div>

      {!autoScroll && (
        <button 
          onClick={() => setAutoScroll(true)}
          className="absolute bottom-4 right-8 bg-amber-500 text-black text-[10px] px-3 py-1 rounded-full font-bold shadow-lg hover:bg-amber-400 transition-all animate-bounce z-20"
        >
          NEW LOGS BELOW ↓
        </button>
      )}
    </div>
  );
}
