/**
 * watchdog.ts — ShadowTwin Process Health Watchdog
 *
 * Monitors long-running async tasks. If a registered task exceeds its
 * deadline, the watchdog emits a warning and can optionally spawn a
 * replacement via the provided restartFn.
 *
 * Exponential back-off: restart delays double per consecutive failure
 * (base 2 s → max 120 s), resetting on a clean run.
 *
 * NOTE: This is an in-process watchdog — no SIGKILL. For OS-level
 * supervisor semantics, pair with Docker's `restart: unless-stopped`
 * in docker-compose.yml.
 */

import { logger } from "./logger.js";

export interface WatchdogEntry {
  name:        string;
  restartFn:   () => Promise<void>;
  timeoutMs:   number;
  /** Consecutive failure count — drives back-off. */
  failures:    number;
  lastStarted: number;
  handle:      NodeJS.Timeout | null;
}

const registry = new Map<string, WatchdogEntry>();

const BASE_BACKOFF_MS = 2_000;
const MAX_BACKOFF_MS  = 120_000;

function backoffMs(failures: number): number {
  return Math.min(BASE_BACKOFF_MS * Math.pow(2, failures), MAX_BACKOFF_MS);
}

/**
 * Register a long-running task with the watchdog.
 * @param name       Unique task name
 * @param restartFn  Async factory that re-starts the task
 * @param timeoutMs  Hard deadline; if the task hasn't "checked in" within
 *                   this window the watchdog fires a warning.
 */
export function registerWatchdog(
  name: string,
  restartFn: () => Promise<void>,
  timeoutMs = 60_000,
): void {
  if (registry.has(name)) {
    logger.warn(`[Watchdog] '${name}' already registered — ignoring duplicate.`);
    return;
  }
  registry.set(name, {
    name,
    restartFn,
    timeoutMs,
    failures:    0,
    lastStarted: Date.now(),
    handle:      null,
  });
  logger.info(`[Watchdog] Registered task '${name}' (timeout ${timeoutMs / 1000}s)`);
}

/**
 * Mark a task as healthy — resets failure counter and clears the deadline
 * timer. Call this inside the task's main loop.
 */
export function watchdogHeartbeat(name: string): void {
  const entry = registry.get(name);
  if (!entry) return;
  if (entry.handle) clearTimeout(entry.handle);
  entry.failures    = 0;
  entry.lastStarted = Date.now();
  entry.handle      = setTimeout(() => triggerRestart(name), entry.timeoutMs);
}

async function triggerRestart(name: string): Promise<void> {
  const entry = registry.get(name);
  if (!entry) return;

  entry.failures += 1;
  const delay = backoffMs(entry.failures - 1);

  logger.error(
    `[Watchdog] Task '${name}' missed heartbeat (failure #${entry.failures}). ` +
    `Restarting in ${delay / 1000}s…`
  );

  await new Promise(r => setTimeout(r, delay));

  try {
    await entry.restartFn();
    logger.info(`[Watchdog] Task '${name}' restarted successfully.`);
    watchdogHeartbeat(name);
  } catch (err) {
    logger.error(`[Watchdog] Restart of '${name}' failed: ${err}`);
    // Schedule another attempt with further back-off
    setTimeout(() => triggerRestart(name), backoffMs(entry.failures));
  }
}

/** Stop a watched task cleanly. */
export function deregisterWatchdog(name: string): void {
  const entry = registry.get(name);
  if (!entry) return;
  if (entry.handle) clearTimeout(entry.handle);
  registry.delete(name);
  logger.info(`[Watchdog] Deregistered task '${name}'.`);
}

/** Return a snapshot of all registered tasks for the health endpoint. */
export function getWatchdogStatus(): Array<{ name: string; failures: number; ageMs: number }> {
  return Array.from(registry.values()).map(e => ({
    name:     e.name,
    failures: e.failures,
    ageMs:    Date.now() - e.lastStarted,
  }));
}
