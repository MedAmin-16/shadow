import { Worker, Job } from "bullmq";
import type { AgentJobData, AgentJobResult } from "../types/agentJobs";
import { AGENT_JOB_TYPES, AGENT_DISPLAY_NAMES } from "../types/agentJobs";
import { createLogger } from "../utils/logger";
import {
  emitInfoLog,
  emitErrorLog,
  emitScanProgress,
  emitToScan,
} from "../sockets/socketManager";

// ── Handler imports ────────────────────────────────────────────────────────
import {
  handleSequentialScan,
  handleRecon,
  handleScanner,
  handleExploiter,
  handleStealthExploiter,
} from "./handlers/scanHandler";
import { handleShadowLogic } from "./handlers/shadowLogicHandler";
import {
  handleRLExploiter,
  handleProphet,
  handleAutonomousDefense,
  handleAIChaos,
  handleEmulation,
} from "./handlers/redTeamHandler";
import {
  handleSentinelCheck,
  handleInterdiction,
  handleAshRestore,
  handleMtdMutate,
  handlePatchApply,
  handleHoneypotAnalyze,
  handleCanaryDeploy,
} from "./handlers/defensiveHandler";
import {
  handleThreatIntel,
  handleSecretScan,
  handleEmployeeRisk,
  handleSupplyChainScan,
  handleWordlistGenerate,
} from "./handlers/intelligenceHandler";
import {
  handleComplianceReport,
  handlePhishingCampaign,
  handleApiSecurity,
  handleCicdScan,
} from "./handlers/complianceHandler";
import {
  handleReportGenerate,
  handleAttackChain,
  handleSandboxAnalysis,
} from "./handlers/reportHandler";

const logger = createLogger("agent-worker");

let agentWorker: Worker<AgentJobData, AgentJobResult> | null = null;

function getRedisConnection() {
  if (process.env.REDIS_URL) return { url: process.env.REDIS_URL };
  return {
    host: process.env.REDIS_HOST || "localhost",
    port: parseInt(process.env.REDIS_PORT || "6379"),
  };
}

async function routeJob(
  job: Job<AgentJobData, AgentJobResult>,
  io: any,
): Promise<AgentJobResult> {
  const { jobType, scanId } = job.data;
  const label = AGENT_DISPLAY_NAMES[jobType] ?? jobType;

  logger.info(`Processing [${jobType}] ${scanId} — "${label}"`);

  emitToScan(scanId, "agent:started", {
    scanId,
    jobType,
    label,
    timestamp: new Date().toISOString(),
  });

  switch (jobType) {
    // ── Offensive / Red Ops ────────────────────────────────────────────────
    case AGENT_JOB_TYPES.SEQUENTIAL_SCAN:
      return handleSequentialScan(job, job.data);
    case AGENT_JOB_TYPES.RECON:
      return handleRecon(job, job.data);
    case AGENT_JOB_TYPES.SCANNER:
      return handleScanner(job, job.data);
    case AGENT_JOB_TYPES.EXPLOITER:
      return handleExploiter(job, job.data);
    case AGENT_JOB_TYPES.STEALTH_EXPLOITER:
      return handleStealthExploiter(job, job.data);
    case AGENT_JOB_TYPES.RL_EXPLOITER:
      return handleRLExploiter(job, job.data);
    case AGENT_JOB_TYPES.PROPHET:
      return handleProphet(job, job.data);
    case AGENT_JOB_TYPES.AUTONOMOUS_DEFENSE:
      return handleAutonomousDefense(job, job.data);
    case AGENT_JOB_TYPES.SHADOW_LOGIC:
      return handleShadowLogic(job, job.data, io);
    case AGENT_JOB_TYPES.AI_RED_TEAM:
      return handleSequentialScan(job, { ...job.data, options: { ...job.data.options, redTeam: true } });
    case AGENT_JOB_TYPES.AI_CHAOS:
      return handleAIChaos(job, job.data);
    case AGENT_JOB_TYPES.SANDBOX_ANALYSIS:
      return handleSandboxAnalysis(job, job.data);
    case AGENT_JOB_TYPES.SECRET_SCAN:
      return handleSecretScan(job, job.data);
    case AGENT_JOB_TYPES.API_SECURITY:
      return handleApiSecurity(job, job.data);
    case AGENT_JOB_TYPES.WORDLIST_GENERATE:
      return handleWordlistGenerate(job, job.data);

    // ── Defensive / Blue Guard ─────────────────────────────────────────────
    case AGENT_JOB_TYPES.SENTINEL_CHECK:
      return handleSentinelCheck(job, job.data);
    case AGENT_JOB_TYPES.INTERDICTION:
      return handleInterdiction(job, job.data);
    case AGENT_JOB_TYPES.ASH_RESTORE:
      return handleAshRestore(job, job.data);
    case AGENT_JOB_TYPES.MTD_MUTATE:
      return handleMtdMutate(job, job.data);
    case AGENT_JOB_TYPES.PATCH_APPLY:
      return handlePatchApply(job, job.data);
    case AGENT_JOB_TYPES.HONEYPOT_ANALYZE:
      return handleHoneypotAnalyze(job, job.data);
    case AGENT_JOB_TYPES.CANARY_DEPLOY:
      return handleCanaryDeploy(job, job.data);

    // ── Intelligence ───────────────────────────────────────────────────────
    case AGENT_JOB_TYPES.THREAT_INTEL:
      return handleThreatIntel(job, job.data);
    case AGENT_JOB_TYPES.EMPLOYEE_RISK:
      return handleEmployeeRisk(job, job.data);
    case AGENT_JOB_TYPES.SUPPLY_CHAIN_SCAN:
      return handleSupplyChainScan(job, job.data);
    case AGENT_JOB_TYPES.EMULATION:
      return handleEmulation(job, job.data);

    // ── Governance & Compliance ────────────────────────────────────────────
    case AGENT_JOB_TYPES.COMPLIANCE_REPORT:
      return handleComplianceReport(job, job.data);
    case AGENT_JOB_TYPES.PHISHING_CAMPAIGN:
      return handlePhishingCampaign(job, job.data);
    case AGENT_JOB_TYPES.REPORT_GENERATE:
      return handleReportGenerate(job, job.data);
    case AGENT_JOB_TYPES.ATTACK_CHAIN:
      return handleAttackChain(job, job.data);
    case AGENT_JOB_TYPES.CICD_SCAN:
      return handleCicdScan(job, job.data);

    default:
      throw new Error(`Unknown agent job type: ${jobType}`);
  }
}

export async function initAgentWorker(io: any): Promise<Worker<AgentJobData, AgentJobResult> | null> {
  if (!process.env.REDIS_URL && !process.env.REDIS_HOST) {
    logger.warn("Redis not configured. Agent worker disabled.");
    return null;
  }

  try {
    agentWorker = new Worker<AgentJobData, AgentJobResult>(
      "agentQueue",
      async (job: Job<AgentJobData, AgentJobResult>) => {
        const { scanId, jobType } = job.data;
        const startedAt = Date.now();

        try {
          const result = await routeJob(job, io);

          const elapsed = ((Date.now() - startedAt) / 1000).toFixed(1);
          const label   = AGENT_DISPLAY_NAMES[jobType] ?? jobType;
          logger.info(`Completed [${jobType}] ${scanId} in ${elapsed}s`);

          emitToScan(scanId, "agent:completed", {
            scanId,
            jobType,
            label,
            success:    result.success,
            elapsedSec: elapsed,
            timestamp:  new Date().toISOString(),
          });

          return result;
        } catch (err) {
          const msg = String(err);
          logger.error(`Failed [${jobType}] ${scanId}: ${msg}`);
          emitErrorLog(scanId, `[WORKER] Job failed: ${msg}`);
          emitToScan(scanId, "agent:failed", {
            scanId,
            jobType,
            error:     msg,
            timestamp: new Date().toISOString(),
          });
          throw err;
        }
      },
      {
        connection:  getRedisConnection(),
        concurrency: 8,
        limiter: {
          max:      20,
          duration: 60_000,
        },
      },
    );

    agentWorker.on("completed", (job) => {
      logger.info(`Job ${job.id} (${job.name}) completed`);
    });

    agentWorker.on("failed", (job, error) => {
      logger.error(`Job ${job?.id} (${job?.name}) failed: ${error.message}`);
    });

    agentWorker.on("stalled", (jobId) => {
      logger.warn(`Job ${jobId} stalled — will retry`);
    });

    agentWorker.on("progress", (job, progress) => {
      const pct = typeof progress === "number" ? progress : 0;
      emitScanProgress(job.data.scanId, pct);
    });

    logger.info("Agent worker initialized — handling 31 job types");
    return agentWorker;
  } catch (error) {
    logger.error("Failed to initialize agent worker", { error: String(error) });
    return null;
  }
}

export function getAgentWorker(): Worker<AgentJobData, AgentJobResult> | null {
  return agentWorker;
}

/**
 * Fallback: run a job in-process when Redis is unavailable.
 * Called by routes when dispatchAgentJob returns { queued: false }.
 */
export async function runJobInProcess(data: AgentJobData, io: any): Promise<AgentJobResult> {
  logger.warn(`[IN-PROCESS] Running ${data.jobType}:${data.scanId} synchronously (no Redis)`);

  const fakeJob = {
    data,
    updateProgress: async (pct: number) => {
      emitScanProgress(data.scanId, pct);
    },
  } as unknown as Job<AgentJobData, AgentJobResult>;

  try {
    return await routeJob(fakeJob, io);
  } catch (err) {
    const msg = String(err);
    return { success: false, scanId: data.scanId, jobType: data.jobType, error: msg };
  }
}
