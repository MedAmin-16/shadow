/**
 * backup.ts — ShadowTwin Automated Database Backup (24h cron)
 *
 * Runs a pg_dump (if DATABASE_URL is set) or a JSON dump of critical
 * storage tables and writes output to secret_vault/backups/.
 *
 * Retention: keeps the last 7 daily snapshots.
 * Cron fires at 03:00 UTC every day.
 */

import cron from "node-cron";
import { execFile } from "child_process";
import { promisify } from "util";
import path from "path";
import fs from "fs";
import { logger } from "./logger";

const exec        = promisify(execFile);
const BACKUP_DIR  = path.resolve(process.cwd(), "secret_vault", "backups");
const MAX_BACKUPS = 7;

if (!fs.existsSync(BACKUP_DIR)) {
  fs.mkdirSync(BACKUP_DIR, { recursive: true });
}

// ─── Helpers ──────────────────────────────────────────────────────────────────

function isoStamp(): string {
  return new Date().toISOString().replace(/[:.]/g, "-").slice(0, 19);
}

async function pruneOldBackups(): Promise<void> {
  const files = fs
    .readdirSync(BACKUP_DIR)
    .filter(f => f.startsWith("backup-") && (f.endsWith(".sql") || f.endsWith(".json")))
    .map(f => ({ name: f, mtime: fs.statSync(path.join(BACKUP_DIR, f)).mtimeMs }))
    .sort((a, b) => b.mtime - a.mtime);

  const toDelete = files.slice(MAX_BACKUPS);
  for (const f of toDelete) {
    fs.unlinkSync(path.join(BACKUP_DIR, f.name));
    logger.info(`[Backup] Pruned old backup: ${f.name}`);
  }
}

// ─── pg_dump backup ───────────────────────────────────────────────────────────

async function runPgDump(): Promise<string> {
  const dbUrl = process.env.DATABASE_URL;
  if (!dbUrl) throw new Error("DATABASE_URL not set — cannot run pg_dump");

  const outFile = path.join(BACKUP_DIR, `backup-${isoStamp()}.sql`);
  await exec("pg_dump", ["--clean", "--if-exists", "-f", outFile, dbUrl], {
    timeout: 120_000,
  });
  return outFile;
}

// ─── JSON dump fallback ───────────────────────────────────────────────────────

async function runJsonDump(): Promise<string> {
  const { storage } = await import("../../storage");
  const outFile = path.join(BACKUP_DIR, `backup-${isoStamp()}.json`);

  const [users, scans, vulnerabilities] = await Promise.allSettled([
    (storage as any).getAllUsers?.() ?? Promise.resolve([]),
    (storage as any).getAllScans?.() ?? Promise.resolve([]),
    (storage as any).getAllVulnerabilities?.() ?? Promise.resolve([]),
  ]);

  const payload = {
    timestamp:       new Date().toISOString(),
    users:           users.status === "fulfilled" ? users.value : [],
    scans:           scans.status === "fulfilled" ? scans.value : [],
    vulnerabilities: vulnerabilities.status === "fulfilled" ? vulnerabilities.value : [],
  };

  fs.writeFileSync(outFile, JSON.stringify(payload, null, 2), "utf-8");
  return outFile;
}

// ─── Main backup task ─────────────────────────────────────────────────────────

export async function runBackup(): Promise<void> {
  logger.info("[Backup] Starting scheduled backup…");
  try {
    let outFile: string;
    if (process.env.DATABASE_URL) {
      try {
        outFile = await runPgDump();
        logger.info(`[Backup] pg_dump completed → ${path.basename(outFile)}`);
      } catch (pgErr) {
        logger.warn(`[Backup] pg_dump failed (${pgErr}), falling back to JSON dump…`);
        outFile = await runJsonDump();
        logger.info(`[Backup] JSON dump completed → ${path.basename(outFile)}`);
      }
    } else {
      outFile = await runJsonDump();
      logger.info(`[Backup] JSON dump completed → ${path.basename(outFile)}`);
    }

    await pruneOldBackups();

    const statMb = (fs.statSync(outFile).size / 1024 / 1024).toFixed(2);
    logger.info(`[Backup] Backup finalised · size ${statMb} MB · path ${outFile}`);
  } catch (err) {
    logger.error(`[Backup] Backup task failed: ${err}`);
  }
}

// ─── Cron schedule ────────────────────────────────────────────────────────────

let _started = false;

export function startBackupCron(runImmediately = false): void {
  if (_started) return;
  _started = true;

  cron.schedule("0 3 * * *", () => {
    runBackup().catch(err => logger.error(`[Backup] Uncaught cron error: ${err}`));
  }, { timezone: "UTC" });

  logger.info("[Backup] Cron scheduler armed — daily backup at 03:00 UTC");

  if (runImmediately) {
    runBackup().catch(err => logger.error(`[Backup] Immediate backup failed: ${err}`));
  }
}
