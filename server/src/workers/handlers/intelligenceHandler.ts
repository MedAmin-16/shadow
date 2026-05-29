import type { Job } from "bullmq";
import type { AgentJobData, AgentJobResult } from "../../types/agentJobs";
import { storage } from "../../../storage";
import { SecretScanService } from "../../services/secretScanService";
import { EmployeeRiskRadarService } from "../../services/employeeRiskRadarService";
import { WordlistIntelligence } from "../../services/wordlistIntelligence";
import {
  emitInfoLog,
  emitErrorLog,
  emitScanProgress,
  emitScanFinding,
} from "../../sockets/socketManager";

const employeeRiskService = new EmployeeRiskRadarService();

export async function handleThreatIntel(
  job: Job<AgentJobData, AgentJobResult>,
  data: AgentJobData,
): Promise<AgentJobResult> {
  const { scanId, target, userId, options } = data;
  emitInfoLog(scanId, `[WORKER] Threat intelligence gathering started${target ? ` → ${target}` : ""}`);
  await job.updateProgress(10);

  try {
    const query = (options.query as string) ?? target ?? "";
    const { getThreatIntelligence } = await import("../../services/threatIntel");
    const intel = await getThreatIntelligence(query, {
      source:   (options.source as string) ?? "all",
      severity: options.severity as string | undefined,
      limit:    (options.limit as number) ?? 20,
    });
    await job.updateProgress(100);
    emitInfoLog(scanId, `[WORKER] Threat intel complete — ${(intel as any[])?.length ?? 0} indicator(s) ✓`);
    return { success: true, scanId, jobType: "threat_intel", output: { intel } };
  } catch (err) {
    const msg = String(err);
    emitErrorLog(scanId, `[WORKER] Threat intel failed: ${msg}`);
    return { success: false, scanId, jobType: "threat_intel", error: msg };
  }
}

export async function handleSecretScan(
  job: Job<AgentJobData, AgentJobResult>,
  data: AgentJobData,
): Promise<AgentJobResult> {
  const { scanId, target, userId } = data;
  if (!target) throw new Error("target is required for secret_scan");

  emitInfoLog(scanId, `[WORKER] Secret scanner started → ${target}`);
  await job.updateProgress(5);
  await storage.updateScan(scanId, { status: "running", progress: 5 });

  try {
    const service = new SecretScanService();
    const results: any[] = [];

    await service.streamSecretScan(target, (finding: any) => {
      results.push(finding);
      emitScanFinding(scanId, { ...finding, jobType: "secret_scan" });
    });

    await job.updateProgress(100);
    await storage.updateScan(scanId, { status: "completed", progress: 100 });
    emitInfoLog(scanId, `[WORKER] Secret scan complete — ${results.length} secret(s) found ✓`);
    return { success: true, scanId, jobType: "secret_scan", output: { secrets: results } };
  } catch (err) {
    const msg = String(err);
    emitErrorLog(scanId, `[WORKER] Secret scan failed: ${msg}`);
    await storage.updateScan(scanId, { status: "failed" });
    return { success: false, scanId, jobType: "secret_scan", error: msg };
  }
}

export async function handleEmployeeRisk(
  job: Job<AgentJobData, AgentJobResult>,
  data: AgentJobData,
): Promise<AgentJobResult> {
  const { scanId, target, userId, options } = data;
  const domain = (options.domain as string) ?? target ?? "";
  if (!domain) throw new Error("options.domain or target is required for employee_risk");

  emitInfoLog(scanId, `[WORKER] Employee Risk Radar started → ${domain}`);
  await job.updateProgress(10);

  try {
    await job.updateProgress(30);
    emitScanProgress(scanId, 30, "osint_gathering");
    const result = await employeeRiskService.performRadarScan(userId, domain);
    await job.updateProgress(100);
    emitInfoLog(scanId, "[WORKER] Employee Risk Radar complete ✓");
    return { success: true, scanId, jobType: "employee_risk", output: result as any };
  } catch (err) {
    const msg = String(err);
    emitErrorLog(scanId, `[WORKER] Employee Risk Radar failed: ${msg}`);
    return { success: false, scanId, jobType: "employee_risk", error: msg };
  }
}

export async function handleSupplyChainScan(
  job: Job<AgentJobData, AgentJobResult>,
  data: AgentJobData,
): Promise<AgentJobResult> {
  const { scanId, userId, options } = data;
  const packages = (options.packages as string[]) ?? [];
  emitInfoLog(scanId, `[WORKER] Supply chain risk scan — ${packages.length} package(s)`);
  await job.updateProgress(10);

  try {
    const risks = await storage.getSupplyChainRisks(userId);
    await job.updateProgress(100);
    emitInfoLog(scanId, `[WORKER] Supply chain scan complete — ${risks.length} risk(s) ✓`);
    return { success: true, scanId, jobType: "supply_chain_scan", output: { risks } };
  } catch (err) {
    const msg = String(err);
    emitErrorLog(scanId, `[WORKER] Supply chain scan failed: ${msg}`);
    return { success: false, scanId, jobType: "supply_chain_scan", error: msg };
  }
}

export async function handleWordlistGenerate(
  job: Job<AgentJobData, AgentJobResult>,
  data: AgentJobData,
): Promise<AgentJobResult> {
  const { scanId, target, userId, options } = data;
  emitInfoLog(scanId, `[WORKER] Wordlist intelligence generation started → ${target}`);
  await job.updateProgress(10);

  try {
    const wordlistResult = await WordlistIntelligence.generateCustomWordlist(target ?? "");
    const wordlist = wordlistResult.keywords;
    await job.updateProgress(100);
    emitInfoLog(scanId, `[WORKER] Wordlist generated — ${wordlist?.length ?? 0} entries ✓`);
    return { success: true, scanId, jobType: "wordlist_generate", output: { wordlist } };
  } catch (err) {
    const msg = String(err);
    emitErrorLog(scanId, `[WORKER] Wordlist generation failed: ${msg}`);
    return { success: false, scanId, jobType: "wordlist_generate", error: msg };
  }
}
