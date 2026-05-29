import nodemailer from "nodemailer";
import { db } from "../../db";
import { reportSchedulesTable, scansTable, users } from "../../../shared/schema";
import { eq, and, lt } from "drizzle-orm";
import { executiveReportService } from "./executiveReportService";
import { attackChainerService } from "./attackChainer";

export class ReportSchedulerService {
  private transporter: nodemailer.Transporter | null = null;

  constructor() {
    const smtpHost = process.env.SMTP_HOST;
    const smtpPort = parseInt(process.env.SMTP_PORT || "587");
    const smtpUser = process.env.SMTP_USER;
    const smtpPass = process.env.SMTP_PASS;

    if (smtpHost && smtpUser && smtpPass) {
      this.transporter = nodemailer.createTransport({
        host: smtpHost,
        port: smtpPort,
        secure: smtpPort === 465,
        auth: {
          user: smtpUser,
          pass: smtpPass,
        },
      });
    }
  }

  async processPendingSchedules() {
    console.log("[ReportScheduler] Checking for pending reports...");
    const now = new Date();
    try {
      const pending = await db.select().from(reportSchedulesTable).where(
        and(
          eq(reportSchedulesTable.isActive, true),
          lt(reportSchedulesTable.nextRunAt, now)
        )
      );

      for (const schedule of pending) {
        try {
          await this.deliverReport(schedule);
          await this.updateNextRun(schedule);
        } catch (error) {
          console.error(`[ReportScheduler] Failed to deliver report for schedule ${schedule.id}:`, error);
        }
      }
    } catch (error) {
      console.error("[ReportScheduler] Error processing pending schedules:", error);
    }
  }

  private async deliverReport(schedule: any) {
    const [scan] = await db.select().from(scansTable).where(eq(scansTable.id, schedule.scanId)).limit(1);
    if (!scan) throw new Error("Scan not found");

    const chains = await attackChainerService.getAttackChainsForScan(schedule.scanId, schedule.userId);
    const criticalChains = chains.filter(c => c.severity === "critical");
    const highChains = chains.filter(c => c.severity === "high");
    const mediumChains = chains.filter(c => c.severity === "medium");

    const pdfBuffer = await executiveReportService.generateExecutiveReport({
      scanId: schedule.scanId,
      scanDate: new Date(scan.startedAt || new Date()),
      totalChains: chains.length,
      criticalChains,
      highChains,
      mediumChains,
    });

    if (this.transporter) {
      const recipients = schedule.recipients.split(",").map((s: string) => s.trim());
      await this.transporter.sendMail({
        from: '"ShadowTwin Security" <reports@shadowtwin.ai>',
        to: recipients,
        subject: `Executive Risk Report - ${scan.target}`,
        text: `Please find the attached Executive Risk Report for ${scan.target}.`,
        attachments: [
          {
            filename: `executive-risk-report-${schedule.scanId.substring(0, 8)}.pdf`,
            content: pdfBuffer,
          },
        ],
      });
      console.log(`[ReportScheduler] Emailed report to ${schedule.recipients}`);
    } else {
      console.log("[ReportScheduler] SMTP not configured. Skipping email delivery.");
    }
  }

  private async updateNextRun(schedule: any) {
    const now = new Date();
    let nextRun = new Date(now);

    if (schedule.frequency === "daily") {
      nextRun.setDate(now.getDate() + 1);
    } else if (schedule.frequency === "weekly") {
      nextRun.setDate(now.getDate() + 7);
    } else if (schedule.frequency === "monthly") {
      nextRun.setMonth(now.getMonth() + 1);
    }

    await db.update(reportSchedulesTable)
      .set({ 
        lastSentAt: now,
        nextRunAt: nextRun 
      })
      .where(eq(reportSchedulesTable.id, schedule.id));
  }
}

export const reportSchedulerService = new ReportSchedulerService();
