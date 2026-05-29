import { useEffect, useRef, useState, useCallback, memo } from "react";
import * as ReactWindowNamespace from "react-window";
import throttle from "lodash/throttle";
import { cn } from "@/lib/utils";
import { Terminal, Trash2, Download } from "lucide-react";
import { Button } from "@/components/ui/button";
import { io, Socket } from "socket.io-client";

// Robust export resolution for react-window in Vite/ESM
const ReactWindow: any = ReactWindowNamespace;
const List = ReactWindow.FixedSizeList || ReactWindow.default?.FixedSizeList || (typeof window !== 'undefined' ? (window as any).ReactWindow?.FixedSizeList : null);

interface LogEntry {
  id: string;
  timestamp: string;
  message: string;
  type: "info" | "success" | "warning" | "error" | "debug" | "discovery" | "action" | "stdout" | "stderr";
  agentLabel?: string;
}

interface LiveStreamingTerminalProps {
  scanId: string;
  isActive: boolean;
  className?: string;
}

const LogRow = memo(({ index, style, data }: { index: number; style: React.CSSProperties; data: LogEntry[] }) => {
  const log = data[index];
  
  const getLogColor = (type: string, message: string) => {
    const msg = message.toUpperCase();
    if (msg.includes("[CRITICAL]")) return "text-red-600 font-bold bg-red-950/20 px-1 rounded";
    if (msg.includes("[HIGH]")) return "text-red-400 font-bold";
    if (msg.includes("[MEDIUM]")) return "text-amber-500 font-bold";
    if (msg.includes("[LOW]")) return "text-blue-400 font-bold";
    if (msg.includes("REASONING") || msg.includes("🧠")) return "text-purple-400 font-bold";
    if (msg.includes("ACTION") || msg.includes("⚡")) return "text-amber-400 font-bold";
    if (msg.includes("ERROR") || type === "error") return "text-red-500";
    if (msg.includes("SUCCESS") || type === "success") return "text-emerald-400";
    return "text-zinc-300";
  };

  return (
    <div style={style} className="flex items-start gap-2 group px-4">
      <span className="text-[9px] text-zinc-800 whitespace-nowrap pt-1">
        {new Date(log.timestamp).toLocaleTimeString([], { hour12: false, hour: '2-digit', minute: '2-digit', second: '2-digit' })}
      </span>
      <p className={cn("text-xs leading-relaxed break-all", getLogColor(log.type, log.message))}>
        {log.agentLabel && <span className="font-bold mr-1 opacity-50">[{log.agentLabel}]</span>}
        {log.message}
      </p>
    </div>
  );
});

export function LiveStreamingTerminal({ scanId, isActive, className }: LiveStreamingTerminalProps) {
  const [logs, setLogs] = useState<LogEntry[]>([]);
  const [filter, setFilter] = useState<string>("all");
  const [socketConnected, setSocketConnected] = useState(false);
  const listRef = useRef<List>(null);
  const socketRef = useRef<Socket | null>(null);
  const logQueue = useRef<LogEntry[]>([]);

  const throttledUpdate = useCallback(
    throttle(() => {
      if (logQueue.current.length > 0) {
        setLogs(prev => [...prev, ...logQueue.current].slice(-2000));
        logQueue.current = [];
      }
    }, 200),
    []
  );

  const filteredLogs = logs.filter(log => {
    if (filter === "all") return true;
    if (filter === "vulnerability") return log.agentLabel === "DISCOVERY" || log.message.includes("Vulnerability Discovered");
    return log.type === filter;
  });

  useEffect(() => {
    if (!scanId || !isActive) return;

    if (!socketRef.current) {
      socketRef.current = io({
        reconnection: true,
        reconnectionAttempts: 10,
        timeout: 10000,
      });
    }

    const socket = socketRef.current;

    const handleConnect = () => {
      const roomName = `scan:${scanId}`;
      setSocketConnected(true);
      socket.emit("join:scan", roomName);
      socket.emit("subscribe:scan", roomName);
    };

    socket.on("connect", handleConnect);
    socket.on("disconnect", () => setSocketConnected(false));

    const addLog = (data: any) => {
      const newLog: LogEntry = {
        id: data.id || Math.random().toString(36).substr(2, 9),
        timestamp: data.timestamp || new Date().toISOString(),
        message: data.message || data.log || (typeof data === 'string' ? data : JSON.stringify(data)),
        type: data.type || "info",
        agentLabel: data.agentLabel
      };
      logQueue.current.push(newLog);
      throttledUpdate();
    };

    socket.on("live_stream_log", addLog);
    socket.on("terminal:log", addLog);
    
    // Initial check to force reconnection if already active
    if (socket.connected) handleConnect();

    return () => {
      socket.off("connect", handleConnect);
      socket.off("disconnect");
      socket.off("live_stream_log", addLog);
      socket.off("terminal:log", addLog);
      socket.disconnect();
      socketRef.current = null;
    };
  }, [scanId, isActive, throttledUpdate]);

  useEffect(() => {
    if (listRef.current && filteredLogs.length > 0) {
      listRef.current.scrollToItem(filteredLogs.length - 1);
    }
  }, [filteredLogs]);

  const clearTerminal = () => setLogs([]);

  const exportLogs = () => {
    const logContent = logs.map(log => 
      `[${new Date(log.timestamp).toISOString()}] [${log.agentLabel || log.type.toUpperCase()}] ${log.message}`
    ).join("\n");
    const blob = new Blob([logContent], { type: "text/plain" });
    const url = URL.createObjectURL(blob);
    const link = document.createElement("a");
    link.href = url;
    link.download = `shadowtwin-logs-${scanId}.txt`;
    link.click();
    URL.revokeObjectURL(url);
  };

  return (
    <div className={cn("flex flex-col h-full bg-black border border-zinc-800 rounded-md overflow-hidden font-mono", className)}>
      <div className="flex items-center justify-between px-3 py-2 bg-zinc-950 border-b border-zinc-800">
        <div className="flex items-center gap-4">
          <div className="flex items-center gap-2">
            <Terminal className="w-4 h-4 text-emerald-500" />
            <span className="text-xs font-bold text-zinc-400 uppercase tracking-widest">Security Feed</span>
            <div className="flex items-center gap-1 ml-2 bg-zinc-900 px-1.5 py-0.5 rounded border border-zinc-800">
              <div className={cn("w-1.5 h-1.5 rounded-full", socketConnected ? "bg-emerald-500 shadow-[0_0_5px_rgba(16,185,129,0.5)]" : "bg-red-500")} />
              <span className="text-[9px] text-zinc-500 uppercase font-bold">
                {socketConnected ? "Connected" : "Disconnected"} | ID: {scanId?.substring(0, 8)}...
              </span>
            </div>
          </div>
        </div>
        
        <div className="flex items-center gap-2">
          <select 
            value={filter} 
            onChange={(e) => setFilter(e.target.value)}
            className="bg-zinc-900 border border-zinc-800 text-[10px] text-zinc-400 rounded px-1.5 py-0.5 focus:outline-none focus:border-emerald-500/50 uppercase font-bold"
          >
            <option value="all">All Logs</option>
            <option value="vulnerability">Vulns Only</option>
            <option value="info">Info</option>
            <option value="warning">Warnings</option>
            <option value="error">Errors</option>
            <option value="action">Actions</option>
          </select>
          <Button variant="ghost" size="icon" onClick={exportLogs} className="h-6 w-6 text-zinc-500 hover:text-emerald-400" title="Export">
            <Download className="w-3 h-3" />
          </Button>
          <Button variant="ghost" size="icon" onClick={clearTerminal} className="h-6 w-6 text-zinc-500 hover:text-red-400" title="Clear terminal">
            <Trash2 className="w-3 h-3" />
          </Button>
        </div>
      </div>

      <div className="flex-1 bg-black">
        {filteredLogs.length > 0 ? (
          <List
            ref={listRef}
            height={460}
            itemCount={filteredLogs.length}
            itemSize={24}
            width="100%"
            itemData={filteredLogs}
          >
            {LogRow}
          </List>
        ) : isActive && (
          <div className="flex items-center gap-2 p-4">
            <div className="w-1 h-4 bg-emerald-500 animate-pulse" />
            <span className="text-xs text-emerald-900 animate-pulse italic">Neural pathways active... waiting for data...</span>
          </div>
        )}
      </div>
    </div>
  );
}
