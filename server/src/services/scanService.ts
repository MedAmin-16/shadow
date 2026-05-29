import { db } from "../../db";
import { desc, eq } from "drizzle-orm";
import {
  engineScansTable,
  scanResultsTable,
  scanLogsTable,
  type EngineScan,
  type ScanResult,
  type ScanLog,
  type InsertEngineScan,
  type InsertScanResult,
  type InsertScanLog,
} from "@shared/schema";

// ─── Types ──────────────────────────────────────────────────────────────────

type ScanStatus = "pending" | "running" | "completed" | "failed";
type ScanSeverity = "critical" | "high" | "medium" | "low" | "info";

/** Arbitrary JSON payload captured as evidence for a vulnerability finding. */
type EvidencePayload = Record<string, unknown>;

// ─── Service ─────────────────────────────────────────────────────────────────

/**
 * ScanService
 *
 * Data-access layer for the autonomous scanning engine.  All methods operate
 * through Drizzle ORM so every query is type-safe and parameterised.
 *
 * Error handling strategy:
 *   - Drizzle / pg driver errors are caught, wrapped with a descriptive
 *     message, and re-thrown so callers can decide whether to surface them to
 *     the user or simply log them.  The original cause is preserved via the
 *     Error `cause` option (Node ≥ 16.9).
 */
export class ScanService {
  /**
   * Initialises a new scan job in `engine_scans`.
   *
   * @returns The newly created scan row, including its auto-assigned serial id.
   */
  async createScan(userId: string, targetUrl: string): Promise<EngineScan> {
    const payload: InsertEngineScan = {
      userId,
      targetUrl,
      status: "pending",
      startedAt: new Date(),
    };

    try {
      const [row] = await db
        .insert(engineScansTable)
        .values(payload)
        .returning();

      if (!row) {
        throw new Error("Insert returned no rows — this should never happen.");
      }

      return row;
    } catch (err) {
      throw new Error(
        `ScanService.createScan failed for user "${userId}" → target "${targetUrl}": ${String(err)}`,
        { cause: err },
      );
    }
  }

  /**
   * Updates the `status` (and optionally `completedAt`) of an existing scan.
   *
   * @returns The updated scan row.
   * @throws  If the scanId does not exist.
   */
  async updateScanStatus(
    scanId: number,
    status: ScanStatus,
    completedAt?: Date,
  ): Promise<EngineScan> {
    const updates: Partial<typeof engineScansTable.$inferInsert> = { status };
    if (completedAt !== undefined) {
      updates.completedAt = completedAt;
    }

    try {
      const [row] = await db
        .update(engineScansTable)
        .set(updates)
        .where(eq(engineScansTable.id, scanId))
        .returning();

      if (!row) {
        throw new Error(`No engine_scans row found with id ${scanId}.`);
      }

      return row;
    } catch (err) {
      throw new Error(
        `ScanService.updateScanStatus failed for scanId ${scanId} → status "${status}": ${String(err)}`,
        { cause: err },
      );
    }
  }

  /**
   * Appends a structured log entry produced by a scanning agent.
   *
   * @returns The inserted log row.
   */
  async logAgentActivity(
    scanId: number,
    agentName: string,
    message: string,
  ): Promise<ScanLog> {
    const payload: InsertScanLog = {
      scanId,
      agentName,
      logMessage: message,
      timestamp: new Date(),
    };

    try {
      const [row] = await db
        .insert(scanLogsTable)
        .values(payload)
        .returning();

      if (!row) {
        throw new Error("Insert returned no rows — this should never happen.");
      }

      return row;
    } catch (err) {
      throw new Error(
        `ScanService.logAgentActivity failed for scanId ${scanId} agent "${agentName}": ${String(err)}`,
        { cause: err },
      );
    }
  }

  /**
   * Records a vulnerability finding in `scan_results`.
   *
   * @param evidence - A plain JSON object containing request/response excerpts
   *                   or any other proof of exploitation.  Stored as jsonb.
   * @returns The inserted result row.
   */
  async reportVulnerability(
    scanId: number,
    vulnerabilityName: string,
    severity: ScanSeverity,
    description: string,
    evidence: EvidencePayload,
    solution: string,
  ): Promise<ScanResult> {
    const payload: InsertScanResult = {
      scanId,
      vulnerabilityName,
      severity,
      description,
      evidence,
      solution,
    };

    try {
      const [row] = await db
        .insert(scanResultsTable)
        .values(payload)
        .returning();

      if (!row) {
        throw new Error("Insert returned no rows — this should never happen.");
      }

      return row;
    } catch (err) {
      throw new Error(
        `ScanService.reportVulnerability failed for scanId ${scanId} vuln "${vulnerabilityName}": ${String(err)}`,
        { cause: err },
      );
    }
  }

  // ─── Read helpers (used by controllers / agents) ────────────────────────

  /** Returns all engine scans for a user, newest first. */
  async getScansByUser(userId: string, limit = 50): Promise<EngineScan[]> {
    try {
      return await db
        .select()
        .from(engineScansTable)
        .where(eq(engineScansTable.userId, userId))
        .orderBy(desc(engineScansTable.startedAt))
        .limit(limit);
    } catch (err) {
      throw new Error(
        `ScanService.getScansByUser failed for userId "${userId}": ${String(err)}`,
        { cause: err },
      );
    }
  }

  /** Returns the scan row for the given id, or null if not found. */
  async getScan(scanId: number): Promise<EngineScan | null> {
    try {
      const [row] = await db
        .select()
        .from(engineScansTable)
        .where(eq(engineScansTable.id, scanId));

      return row ?? null;
    } catch (err) {
      throw new Error(
        `ScanService.getScan failed for scanId ${scanId}: ${String(err)}`,
        { cause: err },
      );
    }
  }

  /** Returns all result rows for a given scan, ordered by severity (worst first). */
  async getScanResults(scanId: number): Promise<ScanResult[]> {
    try {
      return await db
        .select()
        .from(scanResultsTable)
        .where(eq(scanResultsTable.scanId, scanId))
        .orderBy(scanResultsTable.severity);
    } catch (err) {
      throw new Error(
        `ScanService.getScanResults failed for scanId ${scanId}: ${String(err)}`,
        { cause: err },
      );
    }
  }

  /** Returns all log rows for a given scan in chronological order. */
  async getScanLogs(scanId: number): Promise<ScanLog[]> {
    try {
      return await db
        .select()
        .from(scanLogsTable)
        .where(eq(scanLogsTable.scanId, scanId))
        .orderBy(scanLogsTable.timestamp);
    } catch (err) {
      throw new Error(
        `ScanService.getScanLogs failed for scanId ${scanId}: ${String(err)}`,
        { cause: err },
      );
    }
  }
}

/** Singleton instance — import this everywhere instead of calling `new ScanService()`. */
export const scanService = new ScanService();
