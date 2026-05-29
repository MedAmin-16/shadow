import { Router } from "express";
import { z } from "zod";
import { sessionAuth } from "../middlewares/sessionAuth";
import { scanService } from "../services/scanService";
import { taskOrchestrator } from "../services/taskOrchestrator";
import { isPrivateTarget } from "../utils/networkUtils";
import { generateScanReport } from "../reports/reportGenerator";

const router = Router();

// ── Validation schema ──────────────────────────────────────────────────────

const submitScanSchema = z.object({
  targetUrl: z
    .string({ required_error: "targetUrl is required" })
    .min(1, "targetUrl must not be empty")
    .refine(
      (v) => {
        try {
          new URL(v.startsWith("http") ? v : `https://${v}`);
          return true;
        } catch {
          return false;
        }
      },
      { message: "targetUrl must be a valid URL" },
    ),
});

// ── GET /api/engine/scans ──────────────────────────────────────────────────

/**
 * List all engine scans for the authenticated user, newest first.
 */
router.get("/", sessionAuth, async (req, res) => {
  const userId = (req as any).userId as string;
  try {
    const scans = await scanService.getScansByUser(userId);
    res.json(scans);
  } catch (err) {
    console.error(`[SCAN_LIST] failed — userId=${userId}: ${String(err)}`);
    res.status(500).json({ error: "Failed to retrieve scans." });
  }
});

// ── POST /api/engine/scans ─────────────────────────────────────────────────

/**
 * Submit a new autonomous scan job.
 *
 * Authentication : required (sessionAuth)
 * Security checks: rejects RFC-1918 / loopback / link-local targets (SSRF)
 * Response       : 202 Accepted — scan is queued, processing is async
 *
 * Body:
 *   { "targetUrl": "https://example.com" }
 *
 * Success (202):
 *   { "scanId": 42, "status": "pending", "message": "Scan queued successfully." }
 */
router.post("/", sessionAuth, async (req, res) => {
  // 1. Parse and validate the request body
  const parsed = submitScanSchema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({
      error: "Validation failed",
      details: parsed.error.flatten().fieldErrors,
    });
    return;
  }

  const { targetUrl } = parsed.data;
  const userId = (req as any).userId as string;

  // 2. SSRF guard — block private / internal network targets
  if (isPrivateTarget(targetUrl)) {
    console.warn(
      `[SCAN_SUBMIT] SSRF attempt blocked — userId=${userId} targetUrl=${targetUrl} ip=${req.ip}`,
    );
    res.status(403).json({
      error: "Forbidden",
      message: "Scanning private or internal network addresses is prohibited.",
    });
    return;
  }

  // 3. Create the scan record in the database
  let scan;
  try {
    scan = await scanService.createScan(userId, targetUrl);
  } catch (err) {
    console.error(`[SCAN_SUBMIT] createScan failed — userId=${userId}: ${String(err)}`);
    res.status(500).json({ error: "Failed to initialise scan. Please try again." });
    return;
  }

  // 4. Hand off to the task orchestrator — returns immediately, scan runs async
  taskOrchestrator.addTask({ scanId: scan.id, targetUrl, userId });

  console.info(
    `[SCAN_SUBMIT] Queued — userId=${userId} scanId=${scan.id} target=${targetUrl} pendingJobs=${taskOrchestrator.pendingCount}`,
  );

  // 5. Respond 202 Accepted so the client knows the job is in flight
  res.status(202).json({
    scanId: scan.id,
    status: "pending",
    message: "Scan queued successfully. Poll /api/engine/scans/:id for status updates.",
  });
});

// ── GET /api/engine/scans/:id ──────────────────────────────────────────────

/**
 * Fetch the current status and metadata for a queued or completed scan.
 */
router.get("/:id", sessionAuth, async (req, res) => {
  const scanId = parseInt(req.params.id, 10);
  if (isNaN(scanId)) {
    res.status(400).json({ error: "Invalid scan id." });
    return;
  }

  const userId = (req as any).userId as string;

  try {
    const scan = await scanService.getScan(scanId);
    if (!scan) {
      res.status(404).json({ error: "Scan not found." });
      return;
    }

    // Enforce ownership — users may only read their own scans
    if (scan.userId !== userId) {
      res.status(403).json({ error: "Access denied." });
      return;
    }

    res.json(scan);
  } catch (err) {
    console.error(`[SCAN_GET] getScan failed — scanId=${scanId}: ${String(err)}`);
    res.status(500).json({ error: "Failed to retrieve scan." });
  }
});

// ── GET /api/engine/scans/:id/results ─────────────────────────────────────

router.get("/:id/results", sessionAuth, async (req, res) => {
  const scanId = parseInt(req.params.id, 10);
  if (isNaN(scanId)) {
    res.status(400).json({ error: "Invalid scan id." });
    return;
  }

  const userId = (req as any).userId as string;

  try {
    const scan = await scanService.getScan(scanId);
    if (!scan) {
      res.status(404).json({ error: "Scan not found." });
      return;
    }
    if (scan.userId !== userId) {
      res.status(403).json({ error: "Access denied." });
      return;
    }

    const results = await scanService.getScanResults(scanId);
    res.json(results);
  } catch (err) {
    console.error(`[SCAN_RESULTS] failed — scanId=${scanId}: ${String(err)}`);
    res.status(500).json({ error: "Failed to retrieve scan results." });
  }
});

// ── GET /api/engine/scans/:id/logs ────────────────────────────────────────

router.get("/:id/logs", sessionAuth, async (req, res) => {
  const scanId = parseInt(req.params.id, 10);
  if (isNaN(scanId)) {
    res.status(400).json({ error: "Invalid scan id." });
    return;
  }

  const userId = (req as any).userId as string;

  try {
    const scan = await scanService.getScan(scanId);
    if (!scan) {
      res.status(404).json({ error: "Scan not found." });
      return;
    }
    if (scan.userId !== userId) {
      res.status(403).json({ error: "Access denied." });
      return;
    }

    const logs = await scanService.getScanLogs(scanId);
    res.json(logs);
  } catch (err) {
    console.error(`[SCAN_LOGS] failed — scanId=${scanId}: ${String(err)}`);
    res.status(500).json({ error: "Failed to retrieve scan logs." });
  }
});

// ── GET /api/engine/scans/:id/report ──────────────────────────────────────

/**
 * Generate and stream a PDF security audit report for a completed scan.
 *
 * The PDF is rendered on-demand by Puppeteer from the reportTemplate.html
 * and streams directly to the browser — no file is written to disk.
 *
 * Response headers:
 *   Content-Type:        application/pdf
 *   Content-Disposition: attachment; filename="shadowtwin-report-<id>.pdf"
 */
router.get("/:id/report", sessionAuth, async (req, res) => {
  const scanId = parseInt(req.params.id, 10);
  if (isNaN(scanId)) {
    res.status(400).json({ error: "Invalid scan id." });
    return;
  }

  const userId = (req as any).userId as string;

  try {
    const scan = await scanService.getScan(scanId);
    if (!scan) {
      res.status(404).json({ error: "Scan not found." });
      return;
    }

    if (scan.userId !== userId) {
      res.status(403).json({ error: "Access denied." });
      return;
    }

    if (scan.status !== "completed") {
      res.status(409).json({
        error: "Report unavailable.",
        message: `Scan is currently "${scan.status}". Reports can only be generated for completed scans.`,
      });
      return;
    }

    console.info(`[REPORT] Generating PDF for scan #${scanId} — userId=${userId}`);

    const pdfBuffer = await generateScanReport(scanId);

    const filename = `shadowtwin-report-${scanId}.pdf`;

    res.setHeader("Content-Type", "application/pdf");
    res.setHeader("Content-Disposition", `attachment; filename="${filename}"`);
    res.setHeader("Content-Length", pdfBuffer.length);
    res.setHeader("Cache-Control", "no-store");
    res.end(pdfBuffer);

    console.info(`[REPORT] PDF delivered — scan #${scanId}, ${pdfBuffer.length} bytes`);
  } catch (err) {
    console.error(`[REPORT] PDF generation failed — scanId=${scanId}: ${String(err)}`);
    res.status(500).json({ error: "Failed to generate report. Please try again." });
  }
});

export default router;
