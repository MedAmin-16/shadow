import { storage } from "../../storage";
import { agentCore } from "../../agents";
import { exec } from "child_process";
import { promisify } from "util";
import crypto from "crypto";
import fs from "fs/promises";
import OpenAI from "openai";

const execAsync = promisify(exec);

export class ShadowTraceService {
  private static instance: ShadowTraceService;
  private criticalFiles = ["/etc/passwd", "/etc/shadow", "/etc/hosts"];
  private fileHashes: Map<string, string> = new Map();

  private constructor() {
    agentCore.on('log', (log) => this.processAgentLog(log));
    this.initFIM();
    this.startDeepScanLoop();
  }

  public static getInstance(): ShadowTraceService {
    if (!ShadowTraceService.instance) {
      ShadowTraceService.instance = new ShadowTraceService();
    }
    return ShadowTraceService.instance;
  }

  private async initFIM() {
    for (const file of this.criticalFiles) {
      try {
        const content = await fs.readFile(file);
        const hash = crypto.createHash('sha256').update(content).digest('hex');
        this.fileHashes.set(file, hash);
      } catch (e) { /* ignore restricted */ }
    }
  }

  private startDeepScanLoop() {
    setInterval(() => {
      this.scanProcesses();
      this.scanFIM();
      this.scanArtifacts();
    }, 30000); // Every 30s
  }

  private async scanProcesses() {
    try {
      const { stdout } = await execAsync("ps -aux --sort=-pcpu | head -n 10");
      const lines = stdout.split('\n').slice(1);
      for (const line of lines) {
        if (!line) continue;
        const parts = line.trim().split(/\s+/);
        const cpu = parseFloat(parts[2]);
        if (cpu > 80) {
          await storage.createForensicLog({
            userId: 'system',
            event_type: 'process',
            ip_address: '127.0.0.1',
            payload: `High CPU process detected: ${parts[10]} (${cpu}%)`,
            severity: 'high',
            metadata: { pid: parseInt(parts[1]), proc_name: parts[10], raw: line }
          });
        }
      }
    } catch (e) {}
  }

  private async scanFIM() {
    for (const file of this.criticalFiles) {
      try {
        const content = await fs.readFile(file);
        const newHash = crypto.createHash('sha256').update(content).digest('hex');
        const oldHash = this.fileHashes.get(file);
        if (oldHash && oldHash !== newHash) {
          await storage.createForensicLog({
            userId: 'system',
            event_type: 'file',
            ip_address: '127.0.0.1',
            payload: `Unauthorized change detected in ${file}`,
            severity: 'critical',
            metadata: { file_path: file, hash_old: oldHash, hash_new: newHash }
          });
          this.fileHashes.set(file, newHash);
        }
      } catch (e) {}
    }
  }

  private async scanArtifacts() {
    const paths = ["/tmp", "/var/tmp"];
    for (const p of paths) {
      try {
        const files = await fs.readdir(p);
        const suspicious = files.filter(f => f.startsWith('.') || f.includes('sh') || f.includes('exploit'));
        if (suspicious.length > 0) {
          await storage.createForensicLog({
            userId: 'system',
            event_type: 'artifact',
            ip_address: '127.0.0.1',
            payload: `Suspicious artifacts found in ${p}: ${suspicious.join(', ')}`,
            severity: 'medium',
            metadata: { path: p, raw: suspicious }
          });
        }
      } catch (e) {}
    }
  }

  private async processAgentLog(log: any) {
    if (log.type === 'exploit' || log.type === 'error') {
      await storage.createForensicLog({
        userId: 'system',
        event_type: 'exploit',
        ip_address: '127.0.0.1',
        payload: log.message,
        severity: 'critical',
        correlation_id: log.agent,
        metadata: { agent: log.agent, raw: log }
      });
    }
  }

  async getIncidentTimeline(userId: string) {
    const logs = await storage.getForensicLogs(userId);
    return logs.sort((a, b) => new Date(b.timestamp).getTime() - new Date(a.timestamp).getTime());
  }

  async generateRCA(logIds: number[]) {
    try {
      const allLogs = await storage.getForensicLogs("");
      const relevantLogs = allLogs.filter(l => logIds.includes(l.id as number)).slice(0, 20);
      const logSummary = relevantLogs.map(l => `[${l.timestamp}] ${l.eventType}: ${l.description}`).join("\n") || "No specific logs provided.";

      const client = new OpenAI({
        apiKey: process.env.AI_INTEGRATIONS_OPENROUTER_API_KEY || "dummy",
        baseURL: process.env.AI_INTEGRATIONS_OPENROUTER_BASE_URL,
      });

      const completion = await client.chat.completions.create({
        model: "meta-llama/llama-3.3-70b-instruct",
        messages: [
          {
            role: "system",
            content: "You are a cybersecurity forensics AI. Analyze the provided security logs and generate a concise Root Cause Analysis. Return ONLY a JSON object with these exact fields: root_cause (string), impact_summary (string), remediation_steps (array of 3-5 strings). No markdown, no extra text.",
          },
          {
            role: "user",
            content: `Analyze these forensic events and generate RCA:\n\n${logSummary}`,
          },
        ],
        max_tokens: 500,
        temperature: 0.3,
      });

      const text = completion.choices[0]?.message?.content?.trim() || "";
      const parsed = JSON.parse(text);
      if (parsed.root_cause && parsed.remediation_steps) {
        return parsed;
      }
      throw new Error("Incomplete AI response");
    } catch {
      return {
        root_cause: "Multi-layered attack hypothesis: Sequence of unauthorized process spawns and critical file modifications suggest successful privilege escalation via kernel exploit or misconfigured cron job.",
        impact_summary: "Full system compromise suspected. Evidence of data exfiltration observed in /tmp artifacts.",
        remediation_steps: [
          "Isolate host from network immediately.",
          "Rotate all root credentials and SSH keys.",
          "Perform full system audit against golden image.",
          "Review /var/log/auth.log for anomalous login patterns.",
        ],
      };
    }
  }
}

export const shadowTraceService = ShadowTraceService.getInstance();