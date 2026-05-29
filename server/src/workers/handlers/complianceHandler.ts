import type { Job } from "bullmq";
import type { AgentJobData, AgentJobResult } from "../../types/agentJobs";
import { storage } from "../../../storage";
import {
  emitInfoLog,
  emitErrorLog,
  emitScanProgress,
} from "../../sockets/socketManager";

export async function handleComplianceReport(
  job: Job<AgentJobData, AgentJobResult>,
  data: AgentJobData,
): Promise<AgentJobResult> {
  const { scanId, userId, options } = data;
  const frameworks = (options.frameworks as string[]) ?? ["iso27001"];
  emitInfoLog(scanId, `[WORKER] Compliance report generation started — frameworks: ${frameworks.join(", ")}`);
  await job.updateProgress(10);

  try {
    await job.updateProgress(30);
    emitScanProgress(scanId, 30, "mapping_controls");

    const { generateComplianceReport } = await import("../../services/compliance");
    const reports = await Promise.all(
      frameworks.map((fw: string) => generateComplianceReport({ scanId, framework: fw as any })),
    );

    await job.updateProgress(90);
    for (const report of reports) {
      await storage.createComplianceReport({
        userId,
        scanId,
        framework: report.framework,
        status:    report.overallScore >= 70 ? "passed" : "failed",
        score:     report.overallScore,
        data:      report as any,
      });
    }

    await job.updateProgress(100);
    emitInfoLog(scanId, `[WORKER] Compliance reports complete — ${reports.length} framework(s) ✓`);
    return { success: true, scanId, jobType: "compliance_report", output: { reports } };
  } catch (err) {
    const msg = String(err);
    emitErrorLog(scanId, `[WORKER] Compliance report failed: ${msg}`);
    return { success: false, scanId, jobType: "compliance_report", error: msg };
  }
}

export async function handlePhishingCampaign(
  job: Job<AgentJobData, AgentJobResult>,
  data: AgentJobData,
): Promise<AgentJobResult> {
  const { scanId, userId, options } = data;
  const campaignId = options.campaignId as string;
  emitInfoLog(scanId, `[WORKER] Phishing campaign execution started — ID: ${campaignId}`);
  await job.updateProgress(10);

  try {
    await job.updateProgress(30);
    emitScanProgress(scanId, 30, "sending_emails");

    const { runPhishingCampaign } = await import("../../services/phishing");
    const result = await runPhishingCampaign(campaignId, userId);

    await job.updateProgress(100);
    emitInfoLog(scanId, `[WORKER] Phishing campaign complete — ${result?.emailsSent ?? 0} email(s) sent ✓`);
    return { success: true, scanId, jobType: "phishing_campaign", output: result as any };
  } catch (err) {
    const msg = String(err);
    emitErrorLog(scanId, `[WORKER] Phishing campaign failed: ${msg}`);
    return { success: false, scanId, jobType: "phishing_campaign", error: msg };
  }
}

export async function handleApiSecurity(
  job: Job<AgentJobData, AgentJobResult>,
  data: AgentJobData,
): Promise<AgentJobResult> {
  const { scanId, userId, options } = data;
  const spec    = options.spec as string;
  const specName = (options.specName as string) ?? "API Spec";
  if (!spec) throw new Error("options.spec (OpenAPI spec) is required for api_security");

  emitInfoLog(scanId, `[WORKER] API security analysis started — ${specName}`);
  await job.updateProgress(10);

  try {
    await job.updateProgress(30);
    emitScanProgress(scanId, 30, "parsing_spec");

    const { analyzeApiSpecContent } = await import("../../services/apiSecurity");
    const analysis = await analyzeApiSpecContent(spec, specName);

    await storage.createApiSecuritySpec({ userId, name: specName, spec, analysis });

    await job.updateProgress(100);
    emitInfoLog(scanId, `[WORKER] API security analysis complete ✓`);
    return { success: true, scanId, jobType: "api_security", output: { analysis } };
  } catch (err) {
    const msg = String(err);
    emitErrorLog(scanId, `[WORKER] API security failed: ${msg}`);
    return { success: false, scanId, jobType: "api_security", error: msg };
  }
}

export async function handleCicdScan(
  job: Job<AgentJobData, AgentJobResult>,
  data: AgentJobData,
): Promise<AgentJobResult> {
  const { scanId, userId, options } = data;
  const pipeline = (options.pipeline as string) ?? "github-actions";
  emitInfoLog(scanId, `[WORKER] CI/CD security scan started — pipeline: ${pipeline}`);
  await job.updateProgress(10);

  try {
    const { CicdService } = await import("../../services/cicdService");
    const result = await CicdService.scanPipeline(userId, pipeline, options);
    await job.updateProgress(100);
    emitInfoLog(scanId, "[WORKER] CI/CD scan complete ✓");
    return { success: true, scanId, jobType: "cicd_scan", output: result as any };
  } catch (err) {
    const msg = String(err);
    emitErrorLog(scanId, `[WORKER] CI/CD scan failed: ${msg}`);
    return { success: false, scanId, jobType: "cicd_scan", error: msg };
  }
}
