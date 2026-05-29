import axios from "axios";
import { emitTerminalLog, emitScanFinding } from "../src/sockets/socketManager";
import { storage } from "../storage";

const GROQ_API_KEY = process.env.GROQ_API_KEY || process.env.AI_INTEGRATIONS_OPENROUTER_API_KEY;
const GROQ_BASE_URL = "https://api.groq.com/openai/v1"; // Or use OpenRouter if preferred

export const USE_SIMULATION = process.env.USE_SIMULATION === "true" || false;

interface ScanJob {
  id: string;
  targetUrl: string;
  logs: string[];
  progress: number;
  vulnerabilitiesFound: any[];
  status: "pending" | "running" | "paused" | "stopped" | "completed";
}

const activeJobs = new Map<string, ScanJob>();

export async function processAIReasoning(scanId: string, target: string) {
  const job = activeJobs.get(scanId);
  if (!job) return;

  const addLog = async (message: string, progressIncrease: number = 2) => {
    job.logs.push(message);
    job.progress = Math.min(job.progress + progressIncrease, 100);
    emitTerminalLog(scanId, {
      id: `ai-${Date.now()}`,
      type: "info",
      message,
      isAiLog: true
    });
    await storage.updateScan(scanId, { 
      agentResults: { logs: job.logs },
      progress: job.progress 
    });
  };

  try {
    await addLog(`[AI] Initializing reasoning engine for ${target}...`, 5);
    
    if (USE_SIMULATION) {
      await addLog("[AI] Running in Simulation Mode. Generating synthetic analysis...");
      // Simulation logic...
    } else {
      await addLog("[AI] Contacting Groq Intelligence Cluster...");
      
      const prompt = `You are a Lead Cybersecurity Analyst. Analyze the target: ${target}.
Focus on identifying the 22 Business Logic Vulnerabilities:
1. IDOR
2. BOLA
3. Privilege Escalation
4. Mass Assignment
5. Improper Asset Management
6. Lack of Resources & Rate Limiting
7. Broken Functional Level Authorization
8. Unrestricted Resource Consumption
9. Safe Redirection Bypass
10. Business Logic Errors
11. Circular References
12. Race Conditions
13. Insecure Direct Object Reference
14. Trust Boundary Violation
15. Sensitive Data Exposure
16. Improper Authentication
17. Improper Authorization
18. Broken Access Control
19. Cryptographic Failures
20. Injection
21. Insecure Design
22. Security Misconfiguration

Perform a 'Stream of Consciousness' analysis. Output your thinking process step-by-step.
Each thought should be on a new line. Format: "THOUGHT: <your thinking>".
If you find a potential vulnerability, format it as: "FINDING: <type> | <severity> | <description>".`;

      const response = await axios.post(
        `${GROQ_BASE_URL}/chat/completions`,
        {
          model: "llama3-70b-8192",
          messages: [{ role: "user", content: prompt }],
          stream: true,
        },
        {
          headers: {
            Authorization: `Bearer ${GROQ_API_KEY}`,
            "Content-Type": "application/json",
          },
          responseType: "stream",
        }
      );

      response.data.on("data", async (chunk: any) => {
        const lines = chunk.toString().split("\n");
        for (const line of lines) {
          if (line.startsWith("data: ")) {
            try {
              const data = JSON.parse(line.substring(6));
              const content = data.choices[0]?.delta?.content;
              if (content) {
                if (content.includes("THOUGHT:")) {
                  await addLog(`[AI Thought] ${content.replace("THOUGHT:", "").trim()}`, 1);
                } else if (content.includes("FINDING:")) {
                  const findingText = content.replace("FINDING:", "").trim();
                  await addLog(`[CRITICAL] Potential Vulnerability Identified: ${findingText}`, 5);
                  // Parse and store finding
                }
              }
            } catch (e) {}
          }
        }
      });
    }
  } catch (error) {
    await addLog(`[ERROR] AI Reasoning failed: ${error instanceof Error ? error.message : "Unknown error"}`);
  }
}

export class ScannerEngine {
  static async startScan(scanId: string, target: string) {
    const job: ScanJob = {
      id: scanId,
      targetUrl: target,
      logs: [],
      progress: 0,
      vulnerabilitiesFound: [],
      status: "running"
    };
    activeJobs.set(scanId, job);
    
    // Start async processing
    processAIReasoning(scanId, target);
    return job;
  }

  static stopScan(scanId: string) {
    const job = activeJobs.get(scanId);
    if (job) {
      job.status = "stopped";
      emitScanLog(scanId, "Scan stopped by operator.", job.progress);
    }
  }

  static pauseScan(scanId: string) {
    const job = activeJobs.get(scanId);
    if (job) {
      job.status = "paused";
      emitScanLog(scanId, "Scan paused.", job.progress);
    }
  }
}
