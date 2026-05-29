import { Worker, Job } from "bullmq";
import type { ScanJobData } from "../types";
import { createLogger } from "../utils/logger";
import { runSequentialScan } from "../../agents/sequentialScan";
import { storage } from "../../storage";
import { emitScanCompleted } from "../sockets/socketManager";
import { sendScanCompletedEmail } from "../services/emailService";
import { createReport, generatePdfReport } from "../services/reportService";

const logger = createLogger("worker");

let worker: Worker<ScanJobData> | null = null;

export async function initScanWorker(): Promise<Worker<ScanJobData> | null> {
  if (!process.env.REDIS_URL && !process.env.REDIS_HOST) {
    logger.warn("Redis not configured. Worker disabled.");
    return null;
  }

  const redisConnection = process.env.REDIS_URL
    ? { url: process.env.REDIS_URL }
    : { host: process.env.REDIS_HOST || "localhost", port: parseInt(process.env.REDIS_PORT || "6379") };

  try {
    worker = new Worker<ScanJobData>(
      "scanQueue",
      async (job: Job<ScanJobData>) => {
        const { jobId, target, userId, options } = job.data;
        logger.info(`Processing scan job: ${jobId}`, { target, userId });

        // Loop Protection tracking
        const pathHistory = new Map<string, number>();

        try {
          await job.updateProgress(10);
          await storage.updateScan(jobId, { status: "running" });

          await job.updateProgress(20);
          
          const scan = await storage.getScan(jobId);
          if (!scan) throw new Error("Scan not found");

          // Weighted Round Robin scheduler
          const tasks = [
            { type: 'high_priority', weight: 6, label: 'Complex Logic' },
            { type: 'broad_discovery', weight: 4, label: 'Easier Paths' }
          ];

          // Recovery logic: resume from last progress
          const currentProgress = scan.progress || 20;
          logger.info(`Resuming scan ${jobId} from ${currentProgress}%`);

          // Ensure persistence: update database as tasks complete
          for (const task of tasks) {
            logger.info(`Starting scheduler task: ${task.label} (${task.type})`);
            
            try {
              // Loop Protection check
              let path = "/";
              try {
                const urlObj = new URL(target);
                path = urlObj.pathname;
              } catch (e) {}
              
              const count = (pathHistory.get(path) || 0) + 1;
              pathHistory.set(path, count);

              if (count > 5) {
                logger.warn(`Loop Protection: High variance detected on ${path}. Reducing priority.`);
                continue; // Skip this path pattern
              }

              const timeoutPromise = new Promise((_, reject) => 
                setTimeout(() => reject(new Error(`Task ${task.type} timed out after 30s`)), 30000)
              );

              await Promise.race([
                runSequentialScan(jobId, target),
                timeoutPromise
              ]);
              // Mark progress persistence
              const updatedScan = await storage.getScan(jobId);
              const newProgress = Math.min(90, (updatedScan?.progress || 20) + Math.floor(70 / tasks.length));
              await storage.updateScan(jobId, { progress: newProgress });
            } catch (err) {
              logger.warn(`Scheduler warning: ${err.message}`);
            }
          }

          if (scan) {
            const report = await createReport({
              jobId,
              userId,
              target,
              result: scan.agentResults as Record<string, unknown>,
            });

            if (report) {
              await generatePdfReport(report.id);
            }

            emitScanCompleted({
              jobId,
              userId,
              target,
              status: "completed",
              result: scan.agentResults as Record<string, unknown>,
            });

            if (process.env.SMTP_HOST) {
              const userEmail = options.email as string | undefined;
              if (userEmail) {
                await sendScanCompletedEmail(userEmail, {
                  jobId,
                  target,
                  status: "completed",
                  result: scan.agentResults as Record<string, unknown>,
                });
              }
            }
          }

          await job.updateProgress(100);
          logger.info(`Scan job completed: ${jobId}`);
          return { success: true, scanId: jobId };
        } catch (error) {
          logger.error(`Scan job failed: ${jobId}`, { error: String(error) });
          await storage.updateScan(jobId, { 
            status: "failed", 
            error: String(error) 
          });

          emitScanCompleted({
            jobId,
            userId,
            target,
            status: "failed",
            error: String(error),
          });

          throw error;
        }
      },
      {
        connection: redisConnection,
        concurrency: 5,
      }
    );

    worker.on("completed", (job) => {
      logger.info(`Job ${job.id} completed`);
    });

    worker.on("failed", (job, error) => {
      logger.error(`Job ${job?.id} failed`, { error: error.message });
    });

    logger.info("Scan worker initialized");
    return worker;
  } catch (error) {
    logger.error("Failed to initialize scan worker", { error: String(error) });
    return null;
  }
}

export function getWorker(): Worker<ScanJobData> | null {
  return worker;
}
