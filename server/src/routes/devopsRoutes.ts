/**
 * devopsRoutes.ts — /api/devops/* routes
 *
 * All routes require an active admin session.
 * Health checks are cached (60s TTL). Security report runs npm audit.
 */

import { Router } from "express";
import { getCachedHealthCheck, runHealthCheck } from "../devops/healthCheck";
import { getWatchdogStatus } from "../devops/watchdog";
import { runBackup } from "../devops/backup";
import { generateSecurityReport } from "../devops/securityReport";
import { sessionAuth } from "../middlewares/sessionAuth";
import { devopsRateLimiter } from "../middlewares/rateLimiter";
import { logger } from "../devops/logger";

const router = Router();

// Apply rate limiter to all devops routes
router.use(devopsRateLimiter);

// ── Admin auth guard ───────────────────────────────────────────────────────────

function adminGuard(req: any, res: any, next: any) {
  sessionAuth(req, res, () => {
    if (!req.userId) return res.status(401).json({ error: "Authentication required" });
    if (!req.isAdmin) return res.status(403).json({ error: "Admin access required" });
    next();
  });
}

// ── GET /api/devops/health — Cached platform health report ────────────────────

router.get("/health", adminGuard, async (_req, res) => {
  try {
    const report = await getCachedHealthCheck();
    res.json(report);
  } catch (err) {
    logger.error(`[DevOps] Health check failed: ${err}`);
    res.status(500).json({ error: "Health check failed", detail: String(err) });
  }
});

// ── GET /api/devops/health/live — Force-fresh (no cache) ─────────────────────

router.get("/health/live", adminGuard, async (_req, res) => {
  try {
    const report = await runHealthCheck();
    res.json(report);
  } catch (err) {
    logger.error(`[DevOps] Live health check failed: ${err}`);
    res.status(500).json({ error: "Live health check failed", detail: String(err) });
  }
});

// ── GET /api/devops/watchdog — Watchdog task status ──────────────────────────

router.get("/watchdog", adminGuard, (_req, res) => {
  res.json({ tasks: getWatchdogStatus() });
});

// ── POST /api/devops/backup — Manual backup trigger ──────────────────────────

router.post("/backup", adminGuard, async (_req, res) => {
  try {
    res.json({ status: "accepted", message: "Backup job queued in background" });
    setImmediate(() => {
      runBackup().catch(err => logger.error(`[DevOps] Manual backup failed: ${err}`));
    });
  } catch (err) {
    res.status(500).json({ error: String(err) });
  }
});

// ── GET /api/devops/security-report — OWASP Top 10 runtime audit ─────────────

router.get("/security-report", adminGuard, async (_req, res) => {
  try {
    const report = await generateSecurityReport();
    res.json(report);
  } catch (err) {
    logger.error(`[DevOps] Security report failed: ${err}`);
    res.status(500).json({ error: "Security report failed", detail: String(err) });
  }
});

// ── POST /api/devops/demo-toggle — Enable/disable live demo simulation ────────

router.post("/demo-toggle", adminGuard, async (req, res) => {
  try {
    const { enable } = req.body as { enable?: boolean };

    if (typeof enable !== "boolean") {
      res.status(400).json({ error: "Body must include { enable: true | false }" });
      return;
    }

    if (enable) {
      process.env.ALLOW_DEMO_SEEDING = "true";
      logger.info("[DevOps] Demo simulation stream ENABLED by admin");
      res.json({ active: true, message: "Demo simulation stream enabled. Live events will now be seeded." });
    } else {
      process.env.ALLOW_DEMO_SEEDING = "false";
      logger.info("[DevOps] Demo simulation stream DISABLED by admin");
      res.json({ active: false, message: "Demo simulation stream disabled. Existing data remains intact." });
    }
  } catch (err) {
    logger.error(`[DevOps] Demo toggle failed: ${err}`);
    res.status(500).json({ error: "Demo toggle failed", detail: String(err) });
  }
});

// ── GET /api/devops/demo-status — Current demo simulation status ──────────────

router.get("/demo-status", adminGuard, (_req, res) => {
  res.json({ active: process.env.ALLOW_DEMO_SEEDING === "true" });
});

export default router;
