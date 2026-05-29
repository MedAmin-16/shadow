import type { Job } from "bullmq";
import type { AgentJobData, AgentJobResult } from "../../types/agentJobs";
import { storage } from "../../../storage";
import { ShadowLogicAgent } from "../../../agents/shadowLogic";
import type { ShadowLogicScanConfig } from "@shared/shadowLogic";
import {
  emitInfoLog,
  emitErrorLog,
  emitScanProgress,
} from "../../sockets/socketManager";

export async function handleShadowLogic(
  job: Job<AgentJobData, AgentJobResult>,
  data: AgentJobData,
  io: any,
): Promise<AgentJobResult> {
  const { scanId, target, userId, options } = data;
  if (!target) throw new Error("target is required for shadow_logic");

  emitInfoLog(scanId, `[WORKER] Shadow Logic engine started → ${target}`);
  await job.updateProgress(5);
  await storage.updateScan(scanId, { status: "running", progress: 5 });

  try {
    const testTypes = (options.testTypes as ShadowLogicScanConfig["testTypes"]) ?? [
      "price_manipulation",
      "quantity_manipulation",
      "privilege_escalation_vertical",
      "idor",
      "workflow_bypass",
      "parameter_tampering",
      "broken_authentication",
      "mass_assignment",
      "race_condition",
    ];

    const config: ShadowLogicScanConfig = {
      targetUrl:          target,
      registrationUrl:    options.registrationUrl as string | undefined,
      loginUrl:           options.loginUrl as string | undefined,
      testCredentials:    options.testCredentials as any,
      altTestCredentials: options.altTestCredentials as any,
      testTypes,
      maxDepth:           (options.maxDepth as number) ?? 10,
      safetyMode:         (options.safetyMode as boolean) ?? true,
      headless:           (options.headless as boolean) ?? true,
    };

    const agent = new ShadowLogicAgent(config, userId, scanId, io);

    agent.on("phase", async (phase: string) => {
      const phaseProgress: Record<string, number> = {
        initializing: 5,
        registering:  10,
        mapping:      25,
        analyzing:    40,
        testing:      60,
        exploiting:   75,
        autonomous_exploitation: 85,
        reporting:    92,
        completed:    100,
      };
      const pct = phaseProgress[phase] ?? 50;
      await job.updateProgress(pct);
      await storage.updateScan(scanId, { progress: pct });
      emitScanProgress(scanId, pct, phase);
    });

    const result = await agent.runAudit();

    await job.updateProgress(100);
    await storage.updateScan(scanId, { status: "completed", progress: 100 });
    emitInfoLog(scanId, `[WORKER] Shadow Logic complete — ${result?.vulnerabilities?.length ?? 0} finding(s) ✓`);

    return {
      success: true,
      scanId,
      jobType: "shadow_logic",
      output: result as unknown as Record<string, unknown>,
    };
  } catch (err) {
    const msg = String(err);
    emitErrorLog(scanId, `[WORKER] Shadow Logic failed: ${msg}`);
    await storage.updateScan(scanId, { status: "failed" });
    return { success: false, scanId, jobType: "shadow_logic", error: msg };
  }
}
