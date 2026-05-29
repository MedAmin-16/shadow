/**
 * logger.ts — ShadowTwin Structured Logging (Winston)
 *
 * Outputs:
 *   • Console  — coloured, human-readable (dev / prod)
 *   • logs/combined-%DATE%.log  — all levels, JSON, 10 MB / 3 rotations
 *   • logs/error-%DATE%.log     — error only, JSON, 10 MB / 3 rotations
 *
 * Import `logger` instead of using console.log for structured output.
 */

import winston from "winston";
import DailyRotateFile from "winston-daily-rotate-file";
import path from "path";
import fs from "fs";

const LOG_DIR = path.resolve(process.cwd(), "logs");
if (!fs.existsSync(LOG_DIR)) fs.mkdirSync(LOG_DIR, { recursive: true });

// ─── Formats ──────────────────────────────────────────────────────────────────

const timestamp = winston.format.timestamp({ format: "YYYY-MM-DD HH:mm:ss.SSS" });

const jsonFormat = winston.format.combine(
  timestamp,
  winston.format.errors({ stack: true }),
  winston.format.json(),
);

const consoleFormat = winston.format.combine(
  timestamp,
  winston.format.colorize({ all: true }),
  winston.format.printf(({ level, message, timestamp: ts, source, ...meta }) => {
    const src   = source ? ` [${source}]` : "";
    const extra = Object.keys(meta).length ? ` ${JSON.stringify(meta)}` : "";
    return `${ts}${src} ${level}: ${message}${extra}`;
  }),
);

// ─── Rotation transport factory ───────────────────────────────────────────────

function makeRotatingTransport(filename: string, level?: string): DailyRotateFile {
  return new DailyRotateFile({
    filename: path.join(LOG_DIR, filename),
    datePattern: "YYYY-MM-DD",
    maxSize: "10m",
    maxFiles: "3",
    level,
    format: jsonFormat,
    zippedArchive: false,
  });
}

// ─── Logger instance ──────────────────────────────────────────────────────────

export const logger = winston.createLogger({
  level: process.env.LOG_LEVEL ?? "info",
  defaultMeta: { service: "shadowtwin" },
  transports: [
    new winston.transports.Console({
      format: consoleFormat,
      silent: process.env.NODE_ENV === "test",
    }),
    makeRotatingTransport("combined-%DATE%.log"),
    makeRotatingTransport("error-%DATE%.log", "error"),
  ],
  exitOnError: false,
});

// ─── Convenience helpers ──────────────────────────────────────────────────────

export function logDevOps(message: string, meta?: Record<string, unknown>) {
  logger.info(message, { source: "devops", ...meta });
}

export function logError(message: string, err?: unknown) {
  const stack = err instanceof Error ? err.stack : String(err ?? "");
  logger.error(message, { source: "devops", stack });
}
