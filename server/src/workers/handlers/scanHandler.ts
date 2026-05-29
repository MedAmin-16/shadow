import type { Job } from "bullmq";
import type { AgentJobData, AgentJobResult } from "../../types/agentJobs";
import { storage } from "../../../storage";
import { runSequentialScan } from "../../../agents/sequentialScan";
import { discoverSubdomains } from "../../../agents/recon";
import { runScannerAgent } from "../../../agents/scanner";
import { runExploiterAgent } from "../../../agents/exploiter";
import { runStealthExploiterAgent } from "../../../agents/stealthExploiter";
import { createReport, generatePdfReport } from "../../services/reportService";
import { sendScanCompletedEmail } from "../../services/emailService";
import {
  emitScanProgress,
  emitScanCompleted,
  emitInfoLog,
  emitErrorLog,
  emitWarningLog,
} from "../../sockets/socketManager";

export async function handleSequentialScan(
  job: Job<AgentJobData, AgentJobResult>,
  data: AgentJobData,
): Promise<AgentJobResult> {
  const { scanId, target, userId, options } = data;
  if (!target) throw new Error("target is required for sequential_scan");

  emitInfoLog(scanId, `[WORKER] Sequential scan started → ${target}`);
  await job.updateProgress(5);
  await storage.updateScan(scanId, { status: "running", progress: 5 });

  try {
    await job.updateProgress(10);
    emitScanProgress(scanId, 10, "recon");
    emitInfoLog(scanId, "[WORKER] Phase 1 — Reconnaissance");
    await runSequentialScan(scanId, target, userId);

    await job.updateProgress(90);
    emitScanProgress(scanId, 90, "reporting");
    emitInfoLog(scanId, "[WORKER] Generating final report…");

    const scan = await storage.getScan(scanId);
    const report = await createReport({
      jobId: scanId,
      userId,
      target,
      result: (scan?.results ?? {}) as Record<string, unknown>,
    });
    if (report) await generatePdfReport(report.id);

    await storage.updateScan(scanId, { status: "completed", progress: 100 });
    await job.updateProgress(100);

    emitScanCompleted({ jobId: scanId, userId, target, status: "completed" });

    if (process.env.SMTP_HOST && options.email) {
      await sendScanCompletedEmail(options.email as string, {
        jobId: scanId,
        target,
        status: "completed",
        result: {},
      });
    }

    emitInfoLog(scanId, "[WORKER] Sequential scan complete ✓");
    return { success: true, scanId, jobType: "sequential_scan" };
  } catch (err) {
    const msg = String(err);
    emitErrorLog(scanId, `[WORKER] Sequential scan failed: ${msg}`);
    await storage.updateScan(scanId, { status: "failed" });
    emitScanCompleted({ jobId: scanId, userId, target, status: "failed", error: msg });
    return { success: false, scanId, jobType: "sequential_scan", error: msg };
  }
}

export async function handleRecon(
  job: Job<AgentJobData, AgentJobResult>,
  data: AgentJobData,
): Promise<AgentJobResult> {
  const { scanId, target, userId } = data;
  if (!target) throw new Error("target is required for recon");

  emitInfoLog(scanId, `[WORKER] Recon agent started → ${target}`);
  await job.updateProgress(10);
  await storage.updateScan(scanId, { status: "running", progress: 10 });

  try {
    const scan = await storage.getScan(scanId);
    if (!scan) throw new Error("Scan record not found");

    const findings = await discoverSubdomains(scanId, target!);
    await job.updateProgress(100);
    await storage.updateScan(scanId, { status: "completed", progress: 100 });
    emitScanProgress(scanId, 100, "completed");
    emitInfoLog(scanId, "[WORKER] Recon complete ✓");
    return { success: true, scanId, jobType: "recon", output: { findings } };
  } catch (err) {
    const msg = String(err);
    emitErrorLog(scanId, `[WORKER] Recon failed: ${msg}`);
    await storage.updateScan(scanId, { status: "failed" });
    return { success: false, scanId, jobType: "recon", error: msg };
  }
}

export async function handleScanner(
  job: Job<AgentJobData, AgentJobResult>,
  data: AgentJobData,
): Promise<AgentJobResult> {
  const { scanId, target } = data;
  if (!target) throw new Error("target is required for scanner");

  emitInfoLog(scanId, `[WORKER] Vulnerability scanner started → ${target}`);
  await job.updateProgress(10);
  await storage.updateScan(scanId, { status: "running", progress: 10 });

  try {
    const scan = await storage.getScan(scanId);
    if (!scan) throw new Error("Scan record not found");

    const findings = await runScannerAgent(target!, {} as any, { scanId, userId });
    await job.updateProgress(100);
    await storage.updateScan(scanId, { status: "completed", progress: 100 });
    emitScanProgress(scanId, 100, "completed");
    emitInfoLog(scanId, "[WORKER] Scanner complete ✓");
    return { success: true, scanId, jobType: "scanner", output: { findings } };
  } catch (err) {
    const msg = String(err);
    emitErrorLog(scanId, `[WORKER] Scanner failed: ${msg}`);
    await storage.updateScan(scanId, { status: "failed" });
    return { success: false, scanId, jobType: "scanner", error: msg };
  }
}

export async function handleExploiter(
  job: Job<AgentJobData, AgentJobResult>,
  data: AgentJobData,
): Promise<AgentJobResult> {
  const { scanId, target } = data;
  if (!target) throw new Error("target is required for exploiter");

  emitInfoLog(scanId, `[WORKER] Exploit engine started → ${target}`);
  await job.updateProgress(10);
  await storage.updateScan(scanId, { status: "running", progress: 10 });

  try {
    const scan = await storage.getScan(scanId);
    if (!scan) throw new Error("Scan record not found");

    const findings = await runExploiterAgent(scan as any, {} as any);
    await job.updateProgress(100);
    await storage.updateScan(scanId, { status: "completed", progress: 100 });
    emitInfoLog(scanId, "[WORKER] Exploiter complete ✓");
    return { success: true, scanId, jobType: "exploiter", output: { findings } };
  } catch (err) {
    const msg = String(err);
    emitErrorLog(scanId, `[WORKER] Exploiter failed: ${msg}`);
    await storage.updateScan(scanId, { status: "failed" });
    return { success: false, scanId, jobType: "exploiter", error: msg };
  }
}

export async function handleStealthExploiter(
  job: Job<AgentJobData, AgentJobResult>,
  data: AgentJobData,
): Promise<AgentJobResult> {
  const { scanId, target } = data;
  if (!target) throw new Error("target is required for stealth_exploiter");

  emitInfoLog(scanId, `[WORKER] Stealth exploiter started → ${target}`);
  await job.updateProgress(10);
  await storage.updateScan(scanId, { status: "running", progress: 10 });

  try {
    const scan = await storage.getScan(scanId);
    if (!scan) throw new Error("Scan record not found");

    const findings = await runStealthExploiterAgent(scan as any, {} as any, {} as any);
    await job.updateProgress(100);
    await storage.updateScan(scanId, { status: "completed", progress: 100 });
    emitInfoLog(scanId, "[WORKER] Stealth exploiter complete ✓");
    return { success: true, scanId, jobType: "stealth_exploiter", output: { findings } };
  } catch (err) {
    const msg = String(err);
    emitErrorLog(scanId, `[WORKER] Stealth exploiter failed: ${msg}`);
    await storage.updateScan(scanId, { status: "failed" });
    return { success: false, scanId, jobType: "stealth_exploiter", error: msg };
  }
}
