import { createLogger } from "../utils/logger";
import { dispatchAgentJob, getAgentQueue, getQueueMetrics } from "../queues/agentQueue";
import { runJobInProcess } from "../workers/agentWorker";
import type { AgentJobData } from "../types/agentJobs";
import { AGENT_JOB_TYPES, AGENT_DISPLAY_NAMES } from "../types/agentJobs";

const logger = createLogger("queue-manager");

export type QueueMode = "bullmq" | "in-process";

export interface QueueStatus {
  mode: QueueMode;
  redisConnected: boolean;
  redisUrl: string | null;
  metrics: {
    waiting: number;
    active: number;
    completed: number;
    failed: number;
    delayed: number;
  } | null;
  agentCount: number;
}

/**
 * QueueManager — unified entry-point for dispatching any agent job.
 *
 * When Redis is available the job is enqueued in BullMQ's agentQueue.
 * When Redis is unavailable the job runs synchronously in-process so the
 * server remains fully functional without Redis (dev / Replit environment).
 *
 * On VPS: set REDIS_URL=redis://localhost:6379 (or a managed Redis URL).
 * The system will automatically upgrade from in-process to BullMQ mode.
 */
export class QueueManager {
  private static instance: QueueManager;
  private io: any = null;

  private constructor() {}

  static getInstance(): QueueManager {
    if (!QueueManager.instance) {
      QueueManager.instance = new QueueManager();
    }
    return QueueManager.instance;
  }

  setIo(io: any) {
    this.io = io;
  }

  /** Returns "bullmq" when Redis is available, "in-process" otherwise. */
  getMode(): QueueMode {
    return getAgentQueue() ? "bullmq" : "in-process";
  }

  /** Full status snapshot — used by the /api/queue/status endpoint. */
  async getStatus(): Promise<QueueStatus> {
    const redisConnected = getAgentQueue() !== null;
    const redisUrl = process.env.REDIS_URL
      ? process.env.REDIS_URL.replace(/:\/\/[^@]+@/, "://***@")  // mask credentials
      : process.env.REDIS_HOST
        ? `${process.env.REDIS_HOST}:${process.env.REDIS_PORT ?? 6379}`
        : null;

    let metrics: QueueStatus["metrics"] = null;
    if (redisConnected) {
      metrics = (await getQueueMetrics()) ?? null;
    }

    return {
      mode:          redisConnected ? "bullmq" : "in-process",
      redisConnected,
      redisUrl,
      metrics,
      agentCount:    Object.keys(AGENT_DISPLAY_NAMES).length,
    };
  }

  async dispatch(data: AgentJobData): Promise<{ jobId: string | null; queued: boolean }> {
    const { queued, jobId } = await dispatchAgentJob(data);

    if (!queued) {
      logger.warn(`[QueueManager] Redis unavailable — running ${data.jobType} in-process for ${data.scanId}`);
      setImmediate(() => runJobInProcess(data, this.io));
    } else {
      logger.info(`[QueueManager] Queued ${data.jobType} → job ${jobId} (scan ${data.scanId})`);
    }

    return { jobId, queued };
  }

  // ── Convenience dispatchers ────────────────────────────────────────────────

  /** Backward-compatible shim used by ShadowLogic routes. */
  async addToQueue(scanId: string, target: string, userId: string, io: any) {
    this.io = io;
    return this.dispatchShadowLogic(scanId, target, userId);
  }

  async dispatchShadowLogic(
    scanId: string,
    target: string,
    userId: string,
    options: Record<string, unknown> = {},
  ) {
    return this.dispatch({
      jobType: AGENT_JOB_TYPES.SHADOW_LOGIC,
      scanId,
      target,
      userId,
      options,
    });
  }

  async dispatchSequentialScan(
    scanId: string,
    target: string,
    userId: string,
    options: Record<string, unknown> = {},
  ) {
    return this.dispatch({
      jobType: AGENT_JOB_TYPES.SEQUENTIAL_SCAN,
      scanId,
      target,
      userId,
      options,
    });
  }

  async dispatchRedTeam(
    scanId: string,
    target: string,
    userId: string,
    options: Record<string, unknown> = {},
  ) {
    return this.dispatch({
      jobType: AGENT_JOB_TYPES.AI_RED_TEAM,
      scanId,
      target,
      userId,
      options,
    });
  }

  async dispatchRecon(
    scanId: string,
    target: string,
    userId: string,
    options: Record<string, unknown> = {},
  ) {
    return this.dispatch({
      jobType: AGENT_JOB_TYPES.RECON,
      scanId,
      target,
      userId,
      options,
    });
  }

  async dispatchRLExploiter(
    scanId: string,
    target: string,
    userId: string,
    options: Record<string, unknown> = {},
  ) {
    return this.dispatch({
      jobType: AGENT_JOB_TYPES.RL_EXPLOITER,
      scanId,
      target,
      userId,
      options,
    });
  }

  async dispatchComplianceReport(
    scanId: string,
    userId: string,
    frameworks: string[],
    options: Record<string, unknown> = {},
  ) {
    return this.dispatch({
      jobType: AGENT_JOB_TYPES.COMPLIANCE_REPORT,
      scanId,
      userId,
      options: { ...options, frameworks },
    });
  }

  async dispatchAttackChain(scanId: string, userId: string, chainScanId?: string) {
    return this.dispatch({
      jobType: AGENT_JOB_TYPES.ATTACK_CHAIN,
      scanId,
      userId,
      options: { chainScanId: chainScanId ?? scanId },
    });
  }

  async dispatchThreatIntel(
    scanId: string,
    userId: string,
    query: string,
    options: Record<string, unknown> = {},
  ) {
    return this.dispatch({
      jobType: AGENT_JOB_TYPES.THREAT_INTEL,
      scanId,
      userId,
      options: { ...options, query },
    });
  }

  async dispatchInterdiction(scanId: string, userId: string, ip: string) {
    return this.dispatch({
      jobType: AGENT_JOB_TYPES.INTERDICTION,
      scanId,
      userId,
      options: { ip },
    });
  }

  async dispatchMtdMutate(scanId: string, userId: string, containerName?: string) {
    return this.dispatch({
      jobType: AGENT_JOB_TYPES.MTD_MUTATE,
      scanId,
      userId,
      options: { containerName: containerName ?? "shadow-twin-server" },
    });
  }

  async dispatchAshRestore(scanId: string, userId: string) {
    return this.dispatch({
      jobType: AGENT_JOB_TYPES.ASH_RESTORE,
      scanId,
      userId,
      options: {},
    });
  }

  async dispatchSentinelCheck(scanId: string, userId: string) {
    return this.dispatch({
      jobType: AGENT_JOB_TYPES.SENTINEL_CHECK,
      scanId,
      userId,
      options: {},
    });
  }

  async dispatchSecretScan(
    scanId: string,
    target: string,
    userId: string,
    options: Record<string, unknown> = {},
  ) {
    return this.dispatch({
      jobType: AGENT_JOB_TYPES.SECRET_SCAN,
      scanId,
      target,
      userId,
      options,
    });
  }

  async dispatchEmployeeRisk(
    scanId: string,
    userId: string,
    domain: string,
    options: Record<string, unknown> = {},
  ) {
    return this.dispatch({
      jobType: AGENT_JOB_TYPES.EMPLOYEE_RISK,
      scanId,
      userId,
      options: { ...options, domain },
    });
  }

  async dispatchSandboxAnalysis(
    scanId: string,
    userId: string,
    vulnerabilityId: string,
    analysisType = "behavioral_analysis",
  ) {
    return this.dispatch({
      jobType: AGENT_JOB_TYPES.SANDBOX_ANALYSIS,
      scanId,
      userId,
      options: { vulnerabilityId, analysisType },
    });
  }

  async dispatchReportGenerate(scanId: string, userId: string, reportScanId?: string) {
    return this.dispatch({
      jobType: AGENT_JOB_TYPES.REPORT_GENERATE,
      scanId,
      userId,
      options: { reportScanId: reportScanId ?? scanId },
    });
  }

  async dispatchCicdScan(
    scanId: string,
    userId: string,
    pipeline: string,
    options: Record<string, unknown> = {},
  ) {
    return this.dispatch({
      jobType: AGENT_JOB_TYPES.CICD_SCAN,
      scanId,
      userId,
      options: { ...options, pipeline },
    });
  }

  /** @deprecated Use dispatch() directly. */
  getQueueStats() {
    const queue = getAgentQueue();
    return queue
      ? { connected: true, mode: "bullmq" }
      : { connected: false, mode: "in-process", reason: "Redis not available" };
  }
}

export const queueManager = QueueManager.getInstance();
