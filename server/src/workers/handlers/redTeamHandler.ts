import type { Job } from "bullmq";
import type { AgentJobData, AgentJobResult } from "../../types/agentJobs";
import { storage } from "../../../storage";
import { runRLExploiterAgent } from "../../../agents/rlExploiter";
import { runProphetAgent } from "../../../agents/prophet";
import { runAutonomousDefense } from "../../../agents/autonomousDefense";
import { AdversaryEmulationService } from "../../services/emulationService";
import {
  emitInfoLog,
  emitErrorLog,
  emitScanProgress,
} from "../../sockets/socketManager";

export async function handleRLExploiter(
  job: Job<AgentJobData, AgentJobResult>,
  data: AgentJobData,
): Promise<AgentJobResult> {
  const { scanId, target, userId, options } = data;
  if (!target) throw new Error("target is required for rl_exploiter");

  emitInfoLog(scanId, `[WORKER] RL Exploit Engine (Level 7) started → ${target}`);
  await job.updateProgress(5);
  await storage.updateScan(scanId, { status: "running", progress: 5 });

  try {
    const scan = await storage.getScan(scanId);
    if (!scan) throw new Error("Scan record not found");

    await job.updateProgress(20);
    emitScanProgress(scanId, 20, "rl_warmup");

    const findings = await runRLExploiterAgent(scan as any, {} as any, {
      planLevel: (options.planLevel as any) ?? "ULTIMATE",
    } as any);

    await job.updateProgress(100);
    await storage.updateScan(scanId, { status: "completed", progress: 100 });
    emitInfoLog(scanId, "[WORKER] RL Exploiter complete ✓");
    return { success: true, scanId, jobType: "rl_exploiter", output: { findings } };
  } catch (err) {
    const msg = String(err);
    emitErrorLog(scanId, `[WORKER] RL Exploiter failed: ${msg}`);
    await storage.updateScan(scanId, { status: "failed" });
    return { success: false, scanId, jobType: "rl_exploiter", error: msg };
  }
}

export async function handleProphet(
  job: Job<AgentJobData, AgentJobResult>,
  data: AgentJobData,
): Promise<AgentJobResult> {
  const { scanId, userId, options } = data;

  emitInfoLog(scanId, "[WORKER] Prophet — Causal & Financial analysis started");
  await job.updateProgress(5);

  try {
    const scan = await storage.getScan(scanId);
    if (!scan) throw new Error("Scan record not found");

    await job.updateProgress(20);
    const result = await runProphetAgent(scan as any, {} as any, {
      planLevel: (options.planLevel as any) ?? "ULTIMATE",
    } as any);

    await job.updateProgress(100);
    emitInfoLog(scanId, "[WORKER] Prophet analysis complete ✓");
    return { success: true, scanId, jobType: "prophet", output: { result } };
  } catch (err) {
    const msg = String(err);
    emitErrorLog(scanId, `[WORKER] Prophet failed: ${msg}`);
    return { success: false, scanId, jobType: "prophet", error: msg };
  }
}

export async function handleAutonomousDefense(
  job: Job<AgentJobData, AgentJobResult>,
  data: AgentJobData,
): Promise<AgentJobResult> {
  const { scanId, userId, options } = data;

  emitInfoLog(scanId, "[WORKER] Autonomous Defense deployment started");
  await job.updateProgress(10);

  try {
    const scan = await storage.getScan(scanId);
    if (!scan) throw new Error("Scan record not found");

    await job.updateProgress(30);
    const result = await runAutonomousDefense(scan as any, {} as any, {
      planLevel: (options.planLevel as any) ?? "ULTIMATE",
    } as any);

    await job.updateProgress(100);
    emitInfoLog(scanId, "[WORKER] Autonomous Defense deployed ✓");
    return { success: true, scanId, jobType: "autonomous_defense", output: result as any };
  } catch (err) {
    const msg = String(err);
    emitErrorLog(scanId, `[WORKER] Autonomous Defense failed: ${msg}`);
    return { success: false, scanId, jobType: "autonomous_defense", error: msg };
  }
}

export async function handleAIChaos(
  job: Job<AgentJobData, AgentJobResult>,
  data: AgentJobData,
): Promise<AgentJobResult> {
  const { scanId, userId, options } = data;
  const attackType = (options.attackType as string) ?? "DDOS";

  emitInfoLog(scanId, `[WORKER] AI Chaos Engine — attack type: ${attackType}`);
  await job.updateProgress(10);

  try {
    const result = await AdversaryEmulationService.triggerAttack(attackType, userId);
    await job.updateProgress(100);
    emitInfoLog(scanId, `[WORKER] AI Chaos Engine complete — ${result.status} ✓`);
    return { success: true, scanId, jobType: "ai_chaos", output: result as any };
  } catch (err) {
    const msg = String(err);
    emitErrorLog(scanId, `[WORKER] AI Chaos Engine failed: ${msg}`);
    return { success: false, scanId, jobType: "ai_chaos", error: msg };
  }
}

export async function handleEmulation(
  job: Job<AgentJobData, AgentJobResult>,
  data: AgentJobData,
): Promise<AgentJobResult> {
  const { scanId, userId, options } = data;
  const attackType = (options.attackType as string) ?? "DDOS";

  emitInfoLog(scanId, `[WORKER] Adversary Emulation — type: ${attackType}`);
  await job.updateProgress(10);

  try {
    const result = await AdversaryEmulationService.triggerAttack(attackType, userId);
    await job.updateProgress(100);
    emitInfoLog(scanId, `[WORKER] Adversary Emulation complete — ${result.status} ✓`);
    return { success: true, scanId, jobType: "emulation", output: result as any };
  } catch (err) {
    const msg = String(err);
    emitErrorLog(scanId, `[WORKER] Adversary Emulation failed: ${msg}`);
    return { success: false, scanId, jobType: "emulation", error: msg };
  }
}
