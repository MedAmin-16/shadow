type LogLevel = "info" | "warn" | "error" | "debug" | "exploit";

interface LogEntry {
  timestamp: string;
  level: LogLevel;
  source: string;
  message: string;
  data?: Record<string, unknown>;
}

const logs: LogEntry[] = [];
const MAX_LOGS = 10000;

export function createLogger(source: string) {
  return {
    info: (message: string, data?: Record<string, unknown>) => logMessage("info", source, message, data),
    warn: (message: string, data?: Record<string, unknown>) => logMessage("warn", source, message, data),
    error: (message: string, data?: Record<string, unknown>) => logMessage("error", source, message, data),
    debug: (message: string, data?: Record<string, unknown>) => logMessage("debug", source, message, data),
    exploit: (message: string, data?: Record<string, unknown>) => logMessage("exploit", source, message, data),
  };
}

function logMessage(level: LogLevel, source: string, message: string, data?: Record<string, unknown>) {
  const timestamp = new Date().toISOString();
  const entry: LogEntry = { timestamp, level, source, message, data };
  
  logs.push(entry);
  if (logs.length > MAX_LOGS) {
    logs.shift();
  }

  const formattedTime = new Date().toLocaleTimeString("en-US", {
    hour: "numeric",
    minute: "2-digit",
    second: "2-digit",
    hour12: true,
  });

  const levelColors: Record<LogLevel, string> = {
    info: "\x1b[36m",
    warn: "\x1b[33m",
    error: "\x1b[31m",
    debug: "\x1b[90m",
    exploit: "\x1b[35m",
  };
  const reset = "\x1b[0m";

  if (level === "exploit") {
    console.log(`\n\x1b[1m\x1b[35m[!] LIVE EXPLOIT DETECTED\x1b[0m`);
    console.log(`${formattedTime} \x1b[35m[${source}]\x1b[0m ${message}`);
    if (data) {
      console.log(`🎯 Target URL/Endpoint: ${data.target || 'N/A'}`);
      console.log(`💣 Payload Sent: ${data.payload || 'N/A'}`);
      console.log(`📤 Server Response: ${data.responseCode || 'N/A'} - ${data.responseFragment || 'N/A'}`);
      console.log(`🚩 Vulnerability Type: ${data.vulnType || 'N/A'}`);
      console.log(`📸 Evidence Summary: ${data.evidence || 'N/A'}`);
    }
    console.log(`\x1b[35m----------------------------------------\x1b[0m\n`);
  } else {
    console.log(`${formattedTime} ${levelColors[level]}[${source}]${reset} ${message}`);
    if (data) {
      console.log(`  ${JSON.stringify(data)}`);
    }
  }

  // Live Stream to Frontend
  try {
    const { getSocketServer } = require("../sockets/socketManager");
    const io = getSocketServer();
    if (io) {
      const { sessionStateManager } = require("./sessionStateManager");
      const session = sessionStateManager.get();
      const activeScanId = session?.active_scan_id;

      if (activeScanId) {
        const payload = {
          id: `log-${Date.now()}-${Math.random().toString(36).substr(2, 9)}`,
          timestamp,
          type: (level === "exploit" ? "finding" : level === "debug" ? "debug" : "stdout"),
          message: `[${source}] ${message}`,
          isAiLog: source === "shadowLogic" || source === "prophet",
          agentLabel: source
        };
        io.to(`scan:${activeScanId}`).emit("terminal:log", { ...payload, scanId: activeScanId });
        io.to("dashboard:live").emit("terminal:log", { ...payload, scanId: activeScanId });
      }
    }
  } catch (err) {
    // Ignore socket emit errors in logger to prevent loops
  }
}

export function getLogs(options?: { level?: LogLevel; source?: string; limit?: number }): LogEntry[] {
  let filtered = [...logs];
  
  if (options?.level) {
    filtered = filtered.filter((l) => l.level === options.level);
  }
  if (options?.source) {
    filtered = filtered.filter((l) => l.source === options.source);
  }
  if (options?.limit) {
    filtered = filtered.slice(-options.limit);
  }
  
  return filtered;
}
