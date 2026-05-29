import type { Job } from "bullmq";
import type { AgentJobData, AgentJobResult } from "../../types/agentJobs";
import { storage } from "../../../storage";
import { createReport, generatePdfReport } from "../../services/reportService";
import { getAttackChainsForScan } from "../../services/attackChainer";
import {
  emitInfoLog,
  emitErrorLog,
  emitScanProgress,
} from "../../sockets/socketManager";

export async function handleReportGenerate(
  job: Job<AgentJobData, AgentJobResult>,
  data: AgentJobData,
): Promise<AgentJobResult> {
  const { scanId, userId, options } = data;
  const reportScanId = (options.reportScanId as string) ?? scanId;
  emitInfoLog(scanId, `[WORKER] Report generation started — scan: ${reportScanId}`);
  await job.updateProgress(10);

  try {
    const scan = await storage.getScan(reportScanId);
    if (!scan) throw new Error(`Scan ${reportScanId} not found`);

    await job.updateProgress(30);
    emitScanProgress(scanId, 30, "building_report");

    const report = await createReport({
      jobId:  reportScanId,
      userId,
      target: scan.target,
      result: (scan.results ?? {}) as Record<string, unknown>,
    });

    if (!report) throw new Error("Report creation returned null");

    await job.updateProgress(70);
    emitScanProgress(scanId, 70, "generating_pdf");
    await generatePdfReport(report.id);

    await job.updateProgress(100);
    emitInfoLog(scanId, `[WORKER] Report generated — ID: ${report.id} ✓`);
    return { success: true, scanId, jobType: "report_generate", output: { reportId: report.id } };
  } catch (err) {
    const msg = String(err);
    emitErrorLog(scanId, `[WORKER] Report generation failed: ${msg}`);
    return { success: false, scanId, jobType: "report_generate", error: msg };
  }
}

export async function handleAttackChain(
  job: Job<AgentJobData, AgentJobResult>,
  data: AgentJobData,
): Promise<AgentJobResult> {
  const { scanId, userId, options } = data;
  const chainScanId = (options.chainScanId as string) ?? scanId;
  emitInfoLog(scanId, `[WORKER] Attack chain analysis started — scan: ${chainScanId}`);
  await job.updateProgress(10);

  try {
    await job.updateProgress(30);
    emitScanProgress(scanId, 30, "correlating_vulns");
    const chains = await getAttackChainsForScan(chainScanId, userId);
    await job.updateProgress(100);
    emitInfoLog(scanId, `[WORKER] Attack chain analysis complete — ${chains.length} chain(s) found ✓`);
    return { success: true, scanId, jobType: "attack_chain", output: { chains } };
  } catch (err) {
    const msg = String(err);
    emitErrorLog(scanId, `[WORKER] Attack chain analysis failed: ${msg}`);
    return { success: false, scanId, jobType: "attack_chain", error: msg };
  }
}

export async function handleSandboxAnalysis(
  job: Job<AgentJobData, AgentJobResult>,
  data: AgentJobData,
): Promise<AgentJobResult> {
  const { scanId, userId, options } = data;
  const vulnerabilityId = options.vulnerabilityId as string;
  const analysisType    = (options.analysisType as string) ?? "behavioral_analysis";
  if (!vulnerabilityId) throw new Error("options.vulnerabilityId is required for sandbox_analysis");

  emitInfoLog(scanId, `[WORKER] Sandbox analysis started — vuln: ${vulnerabilityId}, type: ${analysisType}`);
  await job.updateProgress(10);

  try {
    const { runSandboxAnalysis } = await import("../../services/sandbox");
    await job.updateProgress(30);
    emitScanProgress(scanId, 30, "sandbox_execution");

    const result = await runSandboxAnalysis({ scanId, vulnerabilityId, analysisType } as any);
    await job.updateProgress(100);
    emitInfoLog(scanId, `[WORKER] Sandbox analysis complete — risk: ${result?.riskLevel ?? "unknown"} ✓`);
    return { success: true, scanId, jobType: "sandbox_analysis", output: result as any };
  } catch (err) {
    const msg = String(err);
    emitErrorLog(scanId, `[WORKER] Sandbox analysis failed: ${msg}`);
    return { success: false, scanId, jobType: "sandbox_analysis", error: msg };
  }
}
