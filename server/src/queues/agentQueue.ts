import { Queue, QueueEvents } from "bullmq";
import { createLogger } from "../utils/logger";
import type { AgentJobData, AgentJobResult, AgentJobType } from "../types/agentJobs";

const logger = createLogger("agent-queue");

function getRedisConnection() {
  if (process.env.REDIS_URL) return { url: process.env.REDIS_URL };
  return {
    host: process.env.REDIS_HOST || "localhost",
    port: parseInt(process.env.REDIS_PORT || "6379"),
  };
}

const QUEUE_NAME = "agentQueue";

let agentQueue: Queue<AgentJobData, AgentJobResult> | null = null;
let agentQueueEvents: QueueEvents | null = null;

export async function initAgentQueue(): Promise<Queue<AgentJobData, AgentJobResult> | null> {
  if (!process.env.REDIS_URL && !process.env.REDIS_HOST) {
    logger.warn("Redis not configured. Agent queue disabled. Set REDIS_URL or REDIS_HOST to enable.");
    return null;
  }

  try {
    agentQueue = new Queue<AgentJobData, AgentJobResult>(QUEUE_NAME, {
      connection: getRedisConnection(),
      defaultJobOptions: {
        removeOnComplete: { count: 200 },
        removeOnFail:     { count: 100 },
        attempts: 2,
        backoff: { type: "exponential", delay: 2000 },
      },
    });

    agentQueueEvents = new QueueEvents(QUEUE_NAME, { connection: getRedisConnection() });
    await agentQueue.waitUntilReady();
    logger.info("Agent queue initialized successfully");
    return agentQueue;
  } catch (error) {
    logger.error("Failed to initialize agent queue", { error: String(error) });
    return null;
  }
}

export function getAgentQueue(): Queue<AgentJobData, AgentJobResult> | null {
  return agentQueue;
}

export function getAgentQueueEvents(): QueueEvents | null {
  return agentQueueEvents;
}

export async function dispatchAgentJob(data: AgentJobData): Promise<{ jobId: string | null; queued: boolean }> {
  if (!agentQueue) {
    logger.warn(`Agent queue unavailable — job ${data.jobType}:${data.scanId} will run in-process`);
    return { jobId: null, queued: false };
  }

  try {
    const job = await agentQueue.add(data.jobType, data, {
      jobId: `${data.jobType}:${data.scanId}`,
      priority: getJobPriority(data.jobType),
    });
    logger.info(`Dispatched agent job: ${data.jobType} [${job.id}]`);
    return { jobId: job.id ?? null, queued: true };
  } catch (error) {
    logger.error("Failed to dispatch agent job", { error: String(error) });
    return { jobId: null, queued: false };
  }
}

export async function getAgentJobStatus(scanId: string, jobType: AgentJobType) {
  if (!agentQueue) return null;
  try {
    const job = await agentQueue.getJob(`${jobType}:${scanId}`);
    if (!job) return null;
    const state    = await job.getState();
    const progress = typeof job.progress === "number" ? job.progress : 0;
    return { state, progress, result: job.returnvalue, failedReason: job.failedReason };
  } catch {
    return null;
  }
}

export async function cancelAgentJob(scanId: string, jobType: AgentJobType): Promise<boolean> {
  if (!agentQueue) return false;
  try {
    const job = await agentQueue.getJob(`${jobType}:${scanId}`);
    if (job) {
      await job.remove();
      logger.info(`Cancelled job ${jobType}:${scanId}`);
      return true;
    }
    return false;
  } catch {
    return false;
  }
}

export async function getQueueMetrics() {
  if (!agentQueue) return null;
  const [waiting, active, completed, failed, delayed] = await Promise.all([
    agentQueue.getWaitingCount(),
    agentQueue.getActiveCount(),
    agentQueue.getCompletedCount(),
    agentQueue.getFailedCount(),
    agentQueue.getDelayedCount(),
  ]);
  return { waiting, active, completed, failed, delayed };
}

export async function getJobByBullmqId(jobId: string) {
  if (!agentQueue) return null;
  try {
    const job = await agentQueue.getJob(jobId);
    if (!job) return null;
    const state    = await job.getState();
    const progress = typeof job.progress === "number" ? job.progress : 0;
    return {
      id: job.id,
      name: job.name,
      state,
      progress,
      result: job.returnvalue,
      failedReason: job.failedReason,
      data: job.data,
      timestamp: job.timestamp,
    };
  } catch {
    return null;
  }
}

function getJobPriority(jobType: AgentJobType): number {
  const priorities: Partial<Record<AgentJobType, number>> = {
    interdiction:      1,
    sentinel_check:    1,
    ash_restore:       1,
    sequential_scan:   5,
    shadow_logic:      5,
    ai_red_team:       5,
    rl_exploiter:      5,
    compliance_report: 10,
    report_generate:   10,
    attack_chain:      10,
    threat_intel:      10,
  };
  return priorities[jobType] ?? 7;
}
