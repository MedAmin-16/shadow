/**
 * server/queue.ts — canonical queue entry-point for Shadow Twin
 *
 * Wraps the BullMQ agentQueue and provides a single clean interface used
 * by server/index.ts and any VPS deployment tooling.  Import from here,
 * not from the internal src/queues/* paths.
 */

export {
  initAgentQueue   as initQueue,
  getAgentQueue    as getQueue,
  dispatchAgentJob as dispatchJob,
  getAgentJobStatus as getJobStatus,
  cancelAgentJob   as cancelJob,
  getQueueMetrics,
  getJobByBullmqId as getJobById,
  getAgentQueueEvents as getQueueEvents,
} from "./src/queues/agentQueue";

export { queueManager } from "./src/services/QueueManager";
export type { AgentJobData, AgentJobResult, AgentJobType } from "./src/types/agentJobs";
export { AGENT_JOB_TYPES, AGENT_DISPLAY_NAMES, AGENT_JOB_CONCURRENCY } from "./src/types/agentJobs";
