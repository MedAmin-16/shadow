/**
 * server/worker.ts — canonical worker entry-point for Shadow Twin
 *
 * Wraps the BullMQ agentWorker and its in-process fallback.  Import from
 * here instead of the internal src/workers/* paths.
 */

export {
  initAgentWorker  as initWorker,
  getAgentWorker   as getWorker,
  runJobInProcess,
} from "./src/workers/agentWorker";
