import { Server as SocketServer, Socket } from "socket.io";
import type { Server as HttpServer } from "http";
import { storage } from "../../storage";
import { stripAnsi } from "../utils/ansiCleaner";
import { sessionStateManager } from "../utils/sessionStateManager";

let io: SocketServer | null = null;

const logger = {
  info: (msg: string) => console.log(`[Socket Info] ${msg}`),
  warn: (msg: string) => console.warn(`[Socket Warn] ${msg}`),
  error: (msg: string) => console.error(`[Socket Error] ${msg}`),
  debug: (msg: string) => console.debug(`[Socket Debug] ${msg}`),
};

export function initSocketServer(httpServer: HttpServer): SocketServer {
  io = new SocketServer(httpServer, {
    cors: {
      origin: "*",
      methods: ["GET", "POST"],
    },
    path: "/socket.io",
  });

  io.on("connection", (socket) => {
    logger.info(`Client connected: ${socket.id}`);
    
    socket.on("join-scan", (scanId: string) => {
      socket.join(`scan:${scanId}`);
      logger.info(`Client ${socket.id} joined scan:${scanId}`);
    });

    socket.on("disconnect", () => {
      logger.info(`Client disconnected: ${socket.id}`);
    });
  });

  return io;
}

export function getSocketServer(): SocketServer | null {
  return io;
}

export function emitTerminalLog(scanId: string, log: any): void {
  if (io) {
    io.to(`scan:${scanId}`).emit("terminal:log", {
      ...log,
      scanId,
      timestamp: new Date().toISOString()
    });
  }
}

export function emitScanLog(scanId: string, log: string, progress: number) {
  if (io) {
    io.to(`scan:${scanId}`).emit("scan-update", {
      scanId,
      log,
      progress,
      timestamp: new Date().toISOString()
    });
  }
}

export function emitScanFinding(scanId: string, finding: any) {
  if (io) {
    io.to(`scan:${scanId}`).emit("scan-finding", {
      scanId,
      finding,
      timestamp: new Date().toISOString()
    });
  }
}

export function emitScanCompleted(payload: any): void {
  if (io) {
    io.to(`scan:${payload.jobId}`).emit("scanCompleted", payload);
  }
}

export function emitScanProgress(jobId: string, progress: number, phase?: string, eta?: string): void {
  if (io) {
    io.to(`scan:${jobId}`).emit("scanProgress", { jobId, progress, phase, eta });
  }
}

export function emitAiThought(scanId: string, thought: string, type: string = "reasoning"): void {
  if (io) {
    io.to(`scan:${scanId}`).emit("aiThought", { scanId, thought: `[AI THOUGHT]: ${thought}`, type });
  }
}

export function emitStdoutLog(scanId: string, output: string, metadata?: any): void {
  emitTerminalLog(scanId, {
    id: `stdout-${Date.now()}`,
    type: "stdout",
    message: output,
    ...metadata
  });
}

export function emitExecLog(scanId: string, command: string, metadata?: any): void {
  emitTerminalLog(scanId, {
    id: `exec-${Date.now()}`,
    type: "exec",
    message: command,
    command,
    ...metadata
  });
}

export function emitErrorLog(scanId: string, message: string): void {
  emitTerminalLog(scanId, {
    id: `error-${Date.now()}`,
    type: "error",
    message,
    isAiLog: false
  });
}

export function emitWarningLog(scanId: string, message: string, isAiLog = false): void {
  emitTerminalLog(scanId, {
    id: `warn-${Date.now()}`,
    type: "warning",
    message,
    isAiLog
  });
}

export function emitInfoLog(scanId: string, message: string, isAiLog = false): void {
  emitTerminalLog(scanId, {
    id: `info-${Date.now()}`,
    type: "info",
    message,
    isAiLog
  });
}

export function emitStrategicEvent(event: any): void {
  if (io) {
    io.to("dashboard:live").emit("strategic:event", event);
  }
}

export function emitVulnerabilityFound(data: any): void {
  if (io) {
    io.to("dashboard:live").emit("vulnerability:found", data);
    if (data.scanId) io.to(`scan:${data.scanId}`).emit("vulnerability:found", data);
  }
}

export function emitTicketCreated(data: any): void {
  if (io) io.to("dashboard:live").emit("ticket:created", data);
}

export function emitComplianceUpdate(data: any): void {
  if (io) io.to("dashboard:live").emit("compliance:update", data);
}

export function emitTerminalLogToRoom(scanId: string, log: any): void {
  emitTerminalLog(scanId, log);
}

export function emitToScan(scanId: string, event: string, data: any): void {
  if (io) {
    io.to(`scan:${scanId}`).emit(event, data);
  }
}

export function emitAiThoughtLog(scanId: string, thought: string): void {
  emitTerminalLog(scanId, {
    id: `ai-${Date.now()}`,
    type: "ai_thought",
    message: thought,
    isAiLog: true
  });
}

export function emitShadowEvent(scanId: string, event: { 
  step: "flow_mapping" | "hypothesis" | "adversarial_simulation"; 
  message: string; 
  details?: any;
}): void {
  if (io) {
    io.to(`scan:${scanId}`).emit("shadow:event", {
      ...event,
      scanId,
      timestamp: new Date().toISOString()
    });
  }
}
