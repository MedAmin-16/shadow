import { useEffect, useState, useCallback, useRef } from "react";
import { io, Socket } from "socket.io-client";
import type { TerminalLog } from "@/components/LiveTerminal";

interface UseTerminalOptions {
  scanId: string | null;
  userId?: string;
  enabled?: boolean;
}

export interface VulnerabilityStats {
  critical: number;
  high: number;
  medium: number;
  low: number;
}

interface UseTerminalReturn {
  logs: TerminalLog[];
  isConnected: boolean;
  clearLogs: () => void;
  vulnStats: VulnerabilityStats;
}

export function useTerminal({ scanId, userId, enabled = true }: UseTerminalOptions): UseTerminalReturn {
  const [logs, setLogs] = useState<TerminalLog[]>([]);
  const [isConnected, setIsConnected] = useState(false);
  const [vulnStats, setVulnStats] = useState<VulnerabilityStats>({
    critical: 0,
    high: 0,
    medium: 0,
    low: 0,
  });
  const socketRef = useRef<Socket | null>(null);
  const logQueue = useRef<TerminalLog[]>([]);
  const lastUpdateRef = useRef<number>(0);

  const clearLogs = useCallback(() => {
    setLogs([]);
  }, []);

  const flushLogs = useCallback(() => {
    if (logQueue.current.length === 0) return;
    
    setLogs((prev) => {
      const newLogs = [...prev, ...logQueue.current].slice(-200); // Circular Buffer: last 200 logs
      logQueue.current = [];
      return newLogs;
    });
    lastUpdateRef.current = Date.now();
  }, []);

  useEffect(() => {
    if (!enabled || !scanId) {
      return;
    }

    const socket = io({
      path: "/socket.io",
      transports: ["websocket", "polling"],
    });

    socketRef.current = socket;

    socket.on("connect", () => {
      console.log("✅ [SOCKET] Connected to server, ID:", socket.id);
      setIsConnected(true);
      
      if (userId) {
        console.log(`✅ [SOCKET] Authenticating as user: ${userId}`);
        socket.emit("authenticate", userId);
      }
      
      if (scanId) {
        const roomName = `scan:${scanId}`;
        console.log(`✅ [SOCKET] Subscribing to and Joining scan room: ${roomName}`);
        socket.emit("subscribe:scan", roomName);
        socket.emit("join:scan", roomName);
      }
    });

    socket.on("room:joined", (data: { roomId: string }) => {
      console.log(`✅ [SOCKET] Confirmed joined room: ${data.roomId}`);
    });

    socket.on("reconnect", () => {
      console.log("✅ [SOCKET] Reconnected to server");
      if (userId) {
        socket.emit("authenticate", userId);
      }
      if (scanId) {
        const roomName = `scan:${scanId}`;
        socket.emit("subscribe:scan", roomName);
        socket.emit("join:scan", roomName);
      }
    });

    socket.on("disconnect", () => {
      setIsConnected(false);
    });

    socket.on("live_stream_log", (data: TerminalLog & { scanId: string }) => {
      logQueue.current.push(data);
      if (Date.now() - lastUpdateRef.current > 500) {
        flushLogs();
      }
    });

    socket.on("terminal:log", (data: TerminalLog & { scanId: string }) => {
      logQueue.current.push(data);
      if (Date.now() - lastUpdateRef.current > 500) {
        flushLogs();
      }
    });

    socket.on("scan:progress", (data: any) => {
      if (!scanId || data.scanId === scanId || data.scanId === `scan:${scanId}`) {
        window.dispatchEvent(new CustomEvent("scan:progress", { detail: data }));
      }
    });

    socket.on("scanProgress", (data: any) => {
      if (!scanId || data.scanId === scanId || data.scanId === `scan:${scanId}`) {
        window.dispatchEvent(new CustomEvent("scanProgress", { detail: data }));
      }
    });

    socket.on("vulnerability:discovered", (data: any) => {
      if (!scanId || data.scanId === scanId || data.scanId === `scan:${scanId}`) {
        window.dispatchEvent(new CustomEvent("vulnerability:discovered", { detail: data }));
      }
    });

    socket.on("live_stream_log_batch", (data: { logs: (TerminalLog & { scanId: string })[]; scanId: string }) => {
      if (!scanId || data.scanId === scanId || data.scanId === `scan:${scanId}`) {
        const newLogs = data.logs.map(log => ({
          id: log.id || `log-${Date.now()}-${Math.random()}`,
          timestamp: log.timestamp || new Date().toISOString(),
          type: log.type || "stdout",
          message: log.message || "",
          command: log.command,
          isAiLog: log.isAiLog ?? false,
          agentLabel: log.agentLabel,
        }));
        setLogs((prev) => [...prev, ...newLogs].slice(-500));
      }
    });

    socket.on("shadowLogic:thought", (data: any) => {
      if (!scanId || data.scanId === scanId || data.scanId === `scan:${scanId}`) {
        const thoughtLog: TerminalLog = {
          id: data.id || `thought-${Date.now()}`,
          timestamp: data.timestamp || new Date().toISOString(),
          type: data.type || "action", // Mapping to UI
          message: `[AI THOUGHT] ${data.message}`,
          isAiLog: true,
          agentLabel: "SHADOWLOGIC"
        };
        setLogs((prev) => [...prev, thoughtLog].slice(-500));
      }
    });

    socket.on("vulnerability:stats", (data: { scanId: string; stats: VulnerabilityStats }) => {
      if (data.scanId === scanId) {
        console.log("✅ [SOCKET] Vulnerability stats updated:", data.stats);
        setVulnStats(data.stats);
      }
    });

    return () => {
      if (socketRef.current) {
        socketRef.current.emit("unsubscribe:scan", scanId);
        socketRef.current.disconnect();
        socketRef.current = null;
      }
    };
  }, [scanId, userId, enabled, flushLogs]);

  useEffect(() => {
    if (scanId) {
      setLogs([]);
    }
  }, [scanId]);

  return {
    logs,
    isConnected,
    clearLogs,
    vulnStats,
  };
}
