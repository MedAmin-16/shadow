import { scanService } from "./scanService";
import { sequentialPipeline } from "../agents/sequentialPipeline";

export interface ScanTask {
  scanId: number;
  targetUrl: string;
  userId: string;
}

type TaskHandler = (task: ScanTask) => Promise<void>;

/**
 * TaskOrchestrator
 *
 * A lightweight in-process queue for autonomous scan jobs.
 * `addTask` enqueues a job and returns immediately so the HTTP layer can
 * respond 202 to the client without waiting for the scan to finish.
 *
 * Worker execution is intentionally fire-and-forget from the caller's
 * perspective; failures are caught and recorded in the database so nothing
 * is silently lost.
 *
 * Replace `defaultHandler` with your real scanning pipeline (nuclei, dalfox,
 * subfinder …) as you build out the engine.  The orchestrator itself is
 * pipeline-agnostic.
 */
export class TaskOrchestrator {
  private queue: ScanTask[] = [];
  private running = false;
  private handler: TaskHandler;

  constructor(handler?: TaskHandler) {
    this.handler = handler ?? defaultHandler;
  }

  /**
   * Enqueues a scan job.  Safe to call from route handlers — returns
   * immediately and schedules processing in the next event-loop tick.
   */
  addTask(task: ScanTask): void {
    this.queue.push(task);
    console.info(
      `[TaskOrchestrator] Task queued — scanId=${task.scanId} target=${task.targetUrl} queue_depth=${this.queue.length}`,
    );
    // Start the drain loop only if it is not already running
    if (!this.running) {
      setImmediate(() => this.drain());
    }
  }

  /** Returns the number of tasks currently waiting in the queue. */
  get pendingCount(): number {
    return this.queue.length;
  }

  // ── Private ───────────────────────────────────────────────────────────────

  private async drain(): Promise<void> {
    if (this.running) return;
    this.running = true;

    while (this.queue.length > 0) {
      const task = this.queue.shift()!;
      await this.executeTask(task);
    }

    this.running = false;
  }

  private async executeTask(task: ScanTask): Promise<void> {
    try {
      await scanService.updateScanStatus(task.scanId, "running");
      console.info(
        `[TaskOrchestrator] Starting scan — scanId=${task.scanId} target=${task.targetUrl}`,
      );

      await this.handler(task);

      await scanService.updateScanStatus(task.scanId, "completed", new Date());
      console.info(
        `[TaskOrchestrator] Scan completed — scanId=${task.scanId}`,
      );
    } catch (err) {
      console.error(
        `[TaskOrchestrator] Scan failed — scanId=${task.scanId}: ${String(err)}`,
      );
      try {
        await scanService.updateScanStatus(task.scanId, "failed", new Date());
        await scanService.logAgentActivity(
          task.scanId,
          "Orchestrator",
          `Fatal error: ${String(err)}`,
        );
      } catch (innerErr) {
        console.error(
          `[TaskOrchestrator] Could not record failure for scanId=${task.scanId}: ${String(innerErr)}`,
        );
      }
    }
  }
}

/**
 * Fallback no-op handler used only in test environments where nuclei is
 * unavailable.  In production and development the singleton below passes
 * `nucleiHandler` to the constructor.
 */
async function defaultHandler(task: ScanTask): Promise<void> {
  await scanService.logAgentActivity(
    task.scanId,
    "Orchestrator",
    `Scan job received for ${task.targetUrl}. No handler configured.`,
  );
}

/** Singleton shared across the application — wired to the sequential intelligence pipeline. */
export const taskOrchestrator = new TaskOrchestrator(sequentialPipeline);
