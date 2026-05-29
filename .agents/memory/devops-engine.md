---
name: DevOps Engine
description: Location and structure of the DevOps/resilience engine added to ShadowTwin.
---

**Files:**
- `server/src/devops/logger.ts` — Winston + DailyRotateFile; exports `logger`, `logDevOps`, `logError`
- `server/src/devops/healthCheck.ts` — binary checks, DB ping, resources, playwright; exports `runHealthCheck`, `getCachedHealthCheck` (60s TTL)
- `server/src/devops/watchdog.ts` — exponential-backoff in-process watchdog; exports `registerWatchdog`, `watchdogHeartbeat`, `getWatchdogStatus`
- `server/src/devops/backup.ts` — pg_dump + JSON fallback, 7-file retention, cron 03:00 UTC; exports `runBackup`, `startBackupCron`
- `server/src/routes/devopsRoutes.ts` — GET /api/devops/health, /health/live, /watchdog; POST /backup (all admin-only)

**Auth guard:** uses `req.isAdmin` set by sessionAuth middleware (from session.isAdmin). No DB lookup needed.

**Startup integration:** `startBackupCron()` and `logger.info(...)` called inside `httpServer.listen()` callback in server/index.ts.

**Why:** Centralised structured logging (Winston rotating files in logs/) and 24h backup cron run without Redis or external services.
