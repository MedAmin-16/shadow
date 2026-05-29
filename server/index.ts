import express, { type Request, Response, NextFunction } from "express";
import session from "express-session";
import connectPgSimple from "connect-pg-simple";
import { registerRoutes } from "./routes";
import { agentCore } from "./agents";
import { reportSchedulerService } from "./src/services/reportScheduler";
import { serveStatic } from "./static";
import { createServer } from "http";
import { initSocketServer, getSocketServer } from "./src/sockets/socketManager";
import { initQueue, queueManager } from "./queue";
import { initWorker } from "./worker";
import { initEmailService } from "./src/services/emailService";
import { emitTerminalLog } from "./src/sockets/socketManager";
import { sessionStateManager } from "./src/utils/sessionStateManager";
import { IS_DEMO_MODE } from "./pro_auth_engine";
import { seedDemoData } from "./demo_data_seeder";
import { startBackupCron } from "./src/devops/backup";
import { logger } from "./src/devops/logger";
import { pool } from "./db";

// ── P0.6: Eager encryption key validation at startup ─────────────────────────
// Import triggers deriveKey() → throws immediately if key is invalid in prod.
if (process.env.NODE_ENV === "production") {
  const raw = process.env.ENCRYPTION_KEY;
  if (!raw) {
    throw new Error(
      "[STARTUP] ENCRYPTION_KEY is required in production. " +
      "Set a 32-character ASCII string or 64-char hex string."
    );
  }
  const isHex64 = raw.length === 64 && /^[0-9a-fA-F]{64}$/.test(raw);
  const isAscii32 = raw.length === 32;
  if (!isHex64 && !isAscii32) {
    throw new Error(
      `[STARTUP] ENCRYPTION_KEY must be exactly 32 ASCII chars or 64 hex chars (got ${raw.length} chars). Refusing to boot.`
    );
  }
}

// Global Log Interceptor
const originalLog = console.log;
const originalStdoutWrite = process.stdout.write.bind(process.stdout);

console.log = (...args: any[]) => {
  const message = args.map(arg => typeof arg === 'object' ? JSON.stringify(arg) : String(arg)).join(' ');
  originalLog.apply(console, args);
  
  const activeScanId = sessionStateManager.get().active_scan_id;
  if (activeScanId) {
    emitTerminalLog(activeScanId, {
      id: `live-${Date.now()}-${Math.random().toString(36).substr(2, 5)}`,
      timestamp: new Date().toISOString(),
      type: "stdout",
      message: `[CONSOLE] ${message}`,
      isAiLog: false
    });
  }
};

process.stdout.write = ((chunk: any, encoding?: any, callback?: any): boolean => {
  const message = chunk.toString();
  const activeScanId = sessionStateManager.get().active_scan_id;
  if (activeScanId && !message.includes("[STREAM]")) {
    emitTerminalLog(activeScanId, {
      id: `stdout-${Date.now()}-${Math.random().toString(36).substr(2, 5)}`,
      timestamp: new Date().toISOString(),
      type: "stdout",
      message: message.trim(),
      isAiLog: false
    });
  }
  return originalStdoutWrite(chunk, encoding, callback);
}) as any;

// On Replit: add workspace bin to PATH for nuclei/subfinder/dalfox tools
// On VPS: set TOOLS_BIN_DIR=/usr/local/bin or wherever tools are installed
if (process.env.REPL_ID || process.env.REPLIT_DEPLOYMENT_ID) {
  process.env.PATH = `/home/runner/workspace/bin:${process.env.PATH || "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin"}`;
} else if (process.env.TOOLS_BIN_DIR) {
  process.env.PATH = `${process.env.TOOLS_BIN_DIR}:${process.env.PATH || "/usr/local/bin:/usr/bin"}`;
}

import helmet from "helmet";
import cors from "cors";
import { strictRateLimiter } from "./src/middlewares/rateLimiter";

const app = express();
const httpServer = createServer(app);

const isProd = process.env.NODE_ENV === "production";

app.use(helmet({
  // ── Content Security Policy ─────────────────────────────────────────────
  contentSecurityPolicy: {
    directives: {
      "default-src":     ["'self'"],
      // 'unsafe-inline' required for Vite HMR in dev; restricted in prod
      "script-src":      isProd
        ? ["'self'"]
        : ["'self'", "'unsafe-inline'", "'unsafe-eval'"],
      "script-src-attr": ["'none'"],
      "style-src":       ["'self'", "'unsafe-inline'", "https://fonts.googleapis.com"],
      "img-src":         ["'self'", "data:", "blob:"],
      "font-src":        ["'self'", "data:", "https://fonts.gstatic.com"],
      "connect-src":     ["'self'", "ws:", "wss:"],          // WebSocket / Socket.IO
      "media-src":       ["'none'"],
      "object-src":      ["'none'"],
      "frame-src":       ["'none'"],
      "frame-ancestors": ["'none'"],
      "base-uri":        ["'self'"],
      "form-action":     ["'self'"],
      ...(isProd ? { "upgrade-insecure-requests": [] } : {}),
    } as any,
  },
  // ── HTTP Strict Transport Security ──────────────────────────────────────
  hsts: isProd
    ? { maxAge: 31_536_000, includeSubDomains: true, preload: true }
    : false,
  // ── Other headers ────────────────────────────────────────────────────────
  frameguard:          { action: "deny" },
  noSniff:             true,
  xssFilter:           true,
  referrerPolicy:      { policy: "strict-origin-when-cross-origin" },
  crossOriginEmbedderPolicy: false,  // incompatible with Socket.IO + Vite
  crossOriginOpenerPolicy:   { policy: "same-origin" },
}));
// Allow all Replit proxy origins as well as localhost for dev
const allowedOrigins = [
  "http://localhost:5000",
  "http://0.0.0.0:5000",
  ...(process.env.REPLIT_DOMAINS
    ? process.env.REPLIT_DOMAINS.split(",").map((d) => `https://${d.trim()}`)
    : []),
  ...(process.env.VITE_FRONTEND_URL ? [process.env.VITE_FRONTEND_URL] : []),
];
app.use(cors({
  origin: (origin, cb) => {
    // Allow requests with no origin (server-to-server, curl) or matching origins
    if (!origin || allowedOrigins.includes(origin)) return cb(null, true);
    // Also allow any *.replit.dev / *.repl.co subdomain
    if (/\.replit\.dev$/.test(origin) || /\.repl\.co$/.test(origin)) return cb(null, true);
    cb(new Error(`CORS: origin ${origin} not allowed`));
  },
  credentials: true,
}));
// app.use("/api/", strictRateLimiter);

declare module "http" {
  interface IncomingMessage {
    rawBody: unknown;
  }
}

declare module "express-session" {
  interface SessionData {
    userId?: string;
  }
}

const PgSessionStore = connectPgSimple(session);

app.set("trust proxy", 1);

// app.use((req, res, next) => {
//   const origin = req.get("origin") || "http://localhost:5000";
//   res.set("Access-Control-Allow-Origin", origin);
//   res.set("Access-Control-Allow-Credentials", "true");
//   res.set("Access-Control-Allow-Methods", "GET, POST, PUT, DELETE, PATCH, OPTIONS");
//   res.set("Access-Control-Allow-Headers", "Content-Type, Authorization, X-Requested-With, X-User-ID, Set-Cookie");
//   
//   if (req.method === "OPTIONS") {
//     return res.sendStatus(200);
//   }
//   
//   next();
// });

app.use(
  express.json({
    verify: (req, _res, buf) => {
      req.rawBody = buf;
    },
  }),
);

app.use(express.urlencoded({ extended: false }));

const SESSION_SECRET = process.env.SESSION_SECRET ?? (() => {
  if (process.env.NODE_ENV === "production") {
    throw new Error("SESSION_SECRET must be set in production");
  }
  return "shadowtwin-dev-session-secret-NOT-for-prod";
})();

app.use(
  session({
    secret: SESSION_SECRET,
    resave: true,
    saveUninitialized: true,
    store: new PgSessionStore({
      pool,
      tableName: "session",
      createTableIfMissing: true,
    }),
    proxy: true,
    cookie: {
      secure: process.env.NODE_ENV === "production",
      httpOnly: true,
      maxAge: 60 * 60 * 1000, // 1 hour expiry
      sameSite: "strict",
      path: "/",
    },
  })
);

export function log(message: string, source = "express") {
  const formattedTime = new Date().toLocaleTimeString("en-US", {
    hour: "numeric",
    minute: "2-digit",
    second: "2-digit",
    hour12: true,
  });

  console.log(`${formattedTime} [${source}] ${message}`);
}

app.use((req, res, next) => {
  const start = Date.now();
  const path = req.path;
  let capturedJsonResponse: Record<string, unknown> | undefined = undefined;

  const originalResJson = res.json;
  res.json = function (bodyJson, ...args) {
    capturedJsonResponse = bodyJson;
    return originalResJson.apply(res, [bodyJson, ...args]);
  };

  res.on("finish", () => {
    const duration = Date.now() - start;
    if (path.startsWith("/api")) {
      // Mute messy polling logs
      if (path === "/api/scans" && req.method === "GET") {
        return;
      }

      let logLine = `${req.method} ${path} ${res.statusCode} in ${duration}ms`;
      if (capturedJsonResponse) {
        logLine += ` :: ${JSON.stringify(capturedJsonResponse)}`;
      }

      log(logLine);
    }
  });

  next();
});

(async () => {
  const io = initSocketServer(httpServer);

  await initQueue();
  await initWorker(io);
  queueManager.setIo(io);

  const queueStatus = await queueManager.getStatus();
  log(
    `Queue mode: ${queueStatus.mode.toUpperCase()} — ` +
    `${queueStatus.agentCount} agents registered` +
    (queueStatus.redisConnected ? ` (Redis: ${queueStatus.redisUrl})` : " (no Redis — jobs run in-process)"),
    "queue",
  );

  initEmailService();

  const server = await registerRoutes(httpServer, app);
  agentCore.setIo(getSocketServer());

  // MOCK DATA INSERT FOR UI VERIFICATION
  try {
    const { storage } = await import("./storage");

    // Create mock user first to satisfy foreign keys — dev/staging only
    let adminUser = await storage.getUserByUsername("admin");
    if (!adminUser && process.env.NODE_ENV !== "production") {
      const { hashPassword } = await import("./utils/password");
      adminUser = await storage.createUser({
        username: "admin",
        email: "admin@shadowtwin.info",
        password_hash: await hashPassword("admin123-change-in-seed"),
        isAdmin: true
      });
    }
    // Ensure the admin user always has isAdmin:true (idempotent fix)
    if (adminUser && !adminUser.isAdmin) {
      const { db } = await import("./db");
      const { users } = await import("../shared/schema");
      const { eq } = await import("drizzle-orm");
      await db.update(users).set({ isAdmin: true }).where(eq(users.id, adminUser.id));
      adminUser = { ...adminUser, isAdmin: true };
    }
    if (!adminUser) {
      adminUser = await storage.getUserByEmail("admin@shadowtwin.info");
    }

    const mockScanId = "mock-ui-verification-id";
    // Check if mock scan exists
    let mockScan = await storage.getScan(mockScanId);
    if (!mockScan) {
      mockScan = await storage.createScan({
        id: mockScanId,
        userId: adminUser.id,
        target: "shadowtwin.info",
        scanType: "ultimate",
        status: "completed",
        progress: 100
      });
    }
    
    // Only insert mock vulnerability if not already present
    const mockVulnId = "07f27b18-4690-4df9-810c-d0d3099ec750";
    const existingVulns = await storage.getVulnerabilitiesByScanId(mockScanId);
    const mockVulnExists = existingVulns.some((v: any) => v.id === mockVulnId);
    if (!mockVulnExists) {
      await storage.createVulnerability({
        id: mockVulnId,
        scanId: mockScanId,
        userId: adminUser.id, 
        title: "🔐 [CRITICAL] Hardcoded Forensic Evidence Found",
        severity: "critical",
        description: "FORCED MOCK RESULT: This is a hardcoded finding to verify the Results UI is working.",
        remediation: "Verify UI components are rendering this data correctly.",
        financialLoss: 550000,
        legalClause: "GDPR Article 32: Security of processing; Tunisia Data Protection Law (Law No. 2004-63)",
      });
      console.log("[MOCK] Inserted CRITICAL vulnerability for UI verification.");
    }
    // Seed comprehensive demo data if DEMO MODE is enabled
    if (IS_DEMO_MODE && adminUser) {
      seedDemoData(adminUser.id).catch(err => {
        console.error("[DemoSeeder] Background seed failed:", err);
      });
    }
  } catch (err) {
    console.error("[MOCK_ERROR] Failed to insert mock data:", err);
  }

  // Start report scheduler loop (every 1 hour)
  setInterval(() => {
    reportSchedulerService.processPendingSchedules().catch(err => {
      console.error("[ReportScheduler] Critical error in processing loop:", err);
    });
  }, 3600000);

  // Initial check
  reportSchedulerService.processPendingSchedules().catch(err => {
    console.error("[ReportScheduler] Initial processing error:", err);
  });

  app.use((err: Error, _req: Request, res: Response, _next: NextFunction) => {
    const status = (err as Error & { status?: number }).status || 500;
    console.error("[ERROR]", err);
    const message =
      process.env.NODE_ENV === "production"
        ? status < 500 ? err.message : "Internal Server Error"
        : err.message || "Internal Server Error";
    res.status(status).json({ message });
  });

  if (process.env.NODE_ENV === "production") {
    serveStatic(app);
  } else {
    const { setupVite } = await import("./vite");
    await setupVite(httpServer, app);
  }

  const port = parseInt(process.env.PORT || "5000", 10);
  httpServer.listen(
    {
      port,
      host: "0.0.0.0",
      reusePort: true,
    },
    () => {
      log(`serving on port ${port}`);
      // Start daily backup cron (03:00 UTC) + structured file logging
      startBackupCron();
      logger.info("ShadowTwin platform online", { port, mode: process.env.NODE_ENV ?? "development" });
    },
  );
})();
