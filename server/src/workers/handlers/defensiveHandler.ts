import type { Job } from "bullmq";
import type { AgentJobData, AgentJobResult } from "../../types/agentJobs";
import { storage } from "../../../storage";
import { InterdictionService } from "../../services/interdictionService";
import { MtdService } from "../../services/mtdService";
import { AshService } from "../../services/ashService";
import { AiSentinelService } from "../../services/aiSentinelService";
import { PatchService } from "../../services/patchService";
import {
  emitInfoLog,
  emitErrorLog,
  emitScanProgress,
} from "../../sockets/socketManager";

export async function handleSentinelCheck(
  job: Job<AgentJobData, AgentJobResult>,
  data: AgentJobData,
): Promise<AgentJobResult> {
  const { scanId, userId } = data;
  emitInfoLog(scanId, "[WORKER] Sentinel integrity check started");
  await job.updateProgress(10);

  try {
    const health = await AiSentinelService.getModelHealth();
    await job.updateProgress(100);
    emitScanProgress(scanId, 100, "completed");
    emitInfoLog(scanId, `[WORKER] Sentinel check complete — status: ${health?.status ?? "ok"} ✓`);
    return { success: true, scanId, jobType: "sentinel_check", output: health as any };
  } catch (err) {
    const msg = String(err);
    emitErrorLog(scanId, `[WORKER] Sentinel check failed: ${msg}`);
    return { success: false, scanId, jobType: "sentinel_check", error: msg };
  }
}

export async function handleInterdiction(
  job: Job<AgentJobData, AgentJobResult>,
  data: AgentJobData,
): Promise<AgentJobResult> {
  const { scanId, options } = data;
  const ip = (options.ip as string) ?? "";
  if (!ip) throw new Error("options.ip is required for interdiction");

  emitInfoLog(scanId, `[WORKER] Threat interdiction → blocking ${ip}`);
  await job.updateProgress(10);

  try {
    const result = await InterdictionService.dropPacket(ip);
    await storage.createInterdictionLog({
      userId: data.userId,
      ip,
      method:       result.method as string,
      latencySaved: result.latencySaved as string,
    });
    await job.updateProgress(100);
    emitInfoLog(scanId, `[WORKER] Interdiction applied — method: ${result.method} ✓`);
    return { success: true, scanId, jobType: "interdiction", output: result as any };
  } catch (err) {
    const msg = String(err);
    emitErrorLog(scanId, `[WORKER] Interdiction failed: ${msg}`);
    return { success: false, scanId, jobType: "interdiction", error: msg };
  }
}

export async function handleAshRestore(
  job: Job<AgentJobData, AgentJobResult>,
  data: AgentJobData,
): Promise<AgentJobResult> {
  const { scanId, userId } = data;
  emitInfoLog(scanId, "[WORKER] ASH — Emergency Restore Protocol initiated");
  await job.updateProgress(10);

  try {
    const result = await AshService.triggerEmergencyRestore();
    await storage.createAshLog({
      userId,
      action:     "emergency_restore",
      status:     result.success ? "completed" : "failed",
      snapshotId: result.snapshotId ?? null,
      message:    result.message ?? null,
    });
    await job.updateProgress(100);
    emitInfoLog(scanId, `[WORKER] ASH restore complete — mode: ${result.mode ?? "live"} ✓`);
    return { success: true, scanId, jobType: "ash_restore", output: result as any };
  } catch (err) {
    const msg = String(err);
    emitErrorLog(scanId, `[WORKER] ASH restore failed: ${msg}`);
    return { success: false, scanId, jobType: "ash_restore", error: msg };
  }
}

export async function handleMtdMutate(
  job: Job<AgentJobData, AgentJobResult>,
  data: AgentJobData,
): Promise<AgentJobResult> {
  const { scanId, userId, options } = data;
  const containerName = (options.containerName as string) ?? "shadow-twin-server";
  emitInfoLog(scanId, `[WORKER] MTD mutation triggered → ${containerName}`);
  await job.updateProgress(10);

  try {
    const result = await MtdService.mutateInfrastructure(userId, containerName);
    await job.updateProgress(100);
    emitInfoLog(scanId, `[WORKER] MTD mutation complete — new port: ${result.newPort} ✓`);
    return { success: true, scanId, jobType: "mtd_mutate", output: result as any };
  } catch (err) {
    const msg = String(err);
    emitErrorLog(scanId, `[WORKER] MTD mutate failed: ${msg}`);
    return { success: false, scanId, jobType: "mtd_mutate", error: msg };
  }
}

export async function handlePatchApply(
  job: Job<AgentJobData, AgentJobResult>,
  data: AgentJobData,
): Promise<AgentJobResult> {
  const { scanId, userId, options } = data;
  const patchId = options.patchId as string;
  if (!patchId) throw new Error("options.patchId is required for patch_apply");

  emitInfoLog(scanId, `[WORKER] Applying patch ${patchId}…`);
  await job.updateProgress(10);

  try {
    const result = await PatchService.applyPatch(patchId);
    await job.updateProgress(100);
    emitInfoLog(scanId, `[WORKER] Patch ${patchId} applied ✓`);
    return { success: true, scanId, jobType: "patch_apply", output: result as any };
  } catch (err) {
    const msg = String(err);
    emitErrorLog(scanId, `[WORKER] Patch apply failed: ${msg}`);
    return { success: false, scanId, jobType: "patch_apply", error: msg };
  }
}

export async function handleHoneypotAnalyze(
  job: Job<AgentJobData, AgentJobResult>,
  data: AgentJobData,
): Promise<AgentJobResult> {
  const { scanId, userId } = data;
  emitInfoLog(scanId, "[WORKER] Honeypot event analysis started");
  await job.updateProgress(20);

  try {
    const events = await storage.getHoneypotEvents(userId);
    const summary = {
      total:    events.length,
      byType:   events.reduce((acc: Record<string, number>, e: any) => {
        acc[e.eventType] = (acc[e.eventType] ?? 0) + 1;
        return acc;
      }, {}),
      latest:   events[0] ?? null,
    };
    await job.updateProgress(100);
    emitInfoLog(scanId, `[WORKER] Honeypot analysis complete — ${events.length} events ✓`);
    return { success: true, scanId, jobType: "honeypot_analyze", output: summary };
  } catch (err) {
    const msg = String(err);
    emitErrorLog(scanId, `[WORKER] Honeypot analysis failed: ${msg}`);
    return { success: false, scanId, jobType: "honeypot_analyze", error: msg };
  }
}

export async function handleCanaryDeploy(
  job: Job<AgentJobData, AgentJobResult>,
  data: AgentJobData,
): Promise<AgentJobResult> {
  const { scanId, userId, options } = data;
  const name = (options.name as string) ?? "shadow-canary";
  const type = (options.type as string) ?? "URL";
  emitInfoLog(scanId, `[WORKER] Deploying canary token — name: ${name}, type: ${type}`);
  await job.updateProgress(20);

  try {
    const token = await storage.createCanaryToken({ userId, name, type, token: generateToken() });
    await job.updateProgress(100);
    emitInfoLog(scanId, `[WORKER] Canary token deployed ✓`);
    return { success: true, scanId, jobType: "canary_deploy", output: token as any };
  } catch (err) {
    const msg = String(err);
    emitErrorLog(scanId, `[WORKER] Canary deploy failed: ${msg}`);
    return { success: false, scanId, jobType: "canary_deploy", error: msg };
  }
}

function generateToken(): string {
  return `st_${Date.now().toString(36)}_${Math.random().toString(36).slice(2)}`;
}
