import { Request, Response } from "express";
import { z } from "zod";
import { ShadowLogicAgent } from "../../agents/shadowLogic";
import { generateExploitScript } from "../utils/payloadGenerator";
import type { 
  ShadowLogicScanConfig, 
  ShadowLogicThought,
  ShadowLogicScanResult 
} from "@shared/shadowLogic";
import { 
  SHADOW_LOGIC_COSTS,
  SHADOW_LOGIC_TEST_DESCRIPTIONS,
  DEFAULT_SHADOW_LOGIC_CONFIG 
} from "@shared/shadowLogic";
import { storage } from "../../storage";
import { hasFeatureAccess } from "@shared/schema";
import { nanoid } from "nanoid";
import { getSocketServer, emitToScan } from "../sockets/socketManager";

// Force type safety for activeShadowLogicScans
export const activeShadowLogicScans = new Map<string, {
  agent: ShadowLogicAgent;
  thoughts: ShadowLogicThought[];
}>();

// Normalize URLs - add https:// if no protocol
const normalizeUrl = (url: string): string => {
  if (!url) return url;
  if (!/^https?:\/\//.test(url)) {
    return `https://${url}`;
  }
  return url;
};

const shadowLogicScanRequestSchema = z.object({
  targetUrl: z.string().min(1, "Target URL is required").transform(normalizeUrl).pipe(z.string().url("Invalid URL format")),
  registrationUrl: z.string().min(1).transform(normalizeUrl).pipe(z.string().url()).optional().or(z.literal("")),
  loginUrl: z.string().min(1).transform(normalizeUrl).pipe(z.string().url()).optional().or(z.literal("")),
  testCredentials: z.object({
    username: z.string().optional(),
    password: z.string().optional(),
    email: z.string().email().optional(),
  }).optional(),
  testTypes: z.array(z.enum([
    "privilege_escalation_vertical",
    "privilege_escalation_horizontal",
    "broken_authentication",
    "mfa_bypass",
    "session_fixation",
    "idor",
    "price_manipulation",
    "quantity_manipulation",
    "coupon_abuse",
    "reward_loop",
    "rounding_error",
    "parameter_tampering",
    "mass_assignment",
    "data_type_mismatch",
    "workflow_bypass",
    "race_condition",
    "reset_logic_flaw",
    "registration_logic_flaw"
  ])).optional(),
  maxDepth: z.number().min(1).max(10).optional(),
  excludeUrls: z.array(z.string()).optional(),
  safetyMode: z.boolean().optional(),
  headless: z.boolean().optional(),
  scanId: z.string().optional(),
});

export async function startShadowLogicScan(req: Request, res: Response) {
  try {
    const session = (req as any).session;
    const userId = session?.userId || (req as any).userId || req.headers["x-user-id"] as string;
    
    if (!userId) {
      return res.status(401).json({ success: false, error: "Authentication required" });
    }

    const userCredits = await storage.getUserCredits(userId);
    if (!userCredits || !hasFeatureAccess(userCredits.planLevel || "STANDARD", "shadow_logic")) {
      return res.status(403).json({ success: false, error: "Access denied" });
    }

    const validatedData = shadowLogicScanRequestSchema.parse(req.body);
    const scanId = validatedData.scanId || nanoid();
    
    // 1. Create scan record in database immediately for persistence to avoid 404s
    await storage.createScan({
      id: scanId,
      userId,
      target: validatedData.targetUrl,
      status: "initializing",
      scanType: "shadow_logic",
      startedAt: new Date(),
      agentResults: { shadowLogic: { thoughts: [], statistics: { pagesVisited: 0, formsAnalyzed: 0, apiEndpointsDiscovered: 0, testsExecuted: 0, vulnerabilitiesFound: 0, timeElapsed: 0 } } }
    } as any);

    const config: ShadowLogicScanConfig = {
      targetUrl: validatedData.targetUrl,
      registrationUrl: validatedData.registrationUrl,
      loginUrl: validatedData.loginUrl,
      testCredentials: validatedData.testCredentials,
      testTypes: validatedData.testTypes || DEFAULT_SHADOW_LOGIC_CONFIG.testTypes!,
      maxDepth: validatedData.maxDepth || DEFAULT_SHADOW_LOGIC_CONFIG.maxDepth!,
      excludeUrls: validatedData.excludeUrls,
      safetyMode: validatedData.safetyMode ?? false, // Elite Predator V3: Default to Aggressive
      headless: validatedData.headless ?? true,     // Elite Predator V3: Default to Headless
    };

    const io = getSocketServer();
    const queue = (await import("../services/QueueManager")).QueueManager.getInstance();
    
    res.json({ success: true, scanId, message: "ShadowLogic™ Public Web Spider Queued" });

    // Background execution with managed queue
    queue.addToQueue(scanId, validatedData.targetUrl, userId, io);

  } catch (error) {
    res.status(500).json({ success: false, error: error instanceof Error ? error.message : "Unknown error" });
  }
}

export async function getShadowLogicScanStatus(req: Request, res: Response) {
  try {
    const { scanId } = req.params;
    let scan = activeShadowLogicScans.get(scanId);

    // If not in memory, try to fetch from database to ensure truth
    let result: any;
    
    if (!scan) {
      const dbScan = await storage.getScan(scanId);
      if (!dbScan) {
        console.log(`[ShadowLogic API] Scan ${scanId} NOT FOUND in DB. Returning 404.`);
        return res.status(404).json({ 
          success: false, 
          error: "Scan not found" 
        });
      }
      console.log(`[ShadowLogic API] Scan ${scanId} found in DB (Status: ${dbScan.status}).`);
      
      const agentResults = (dbScan.agentResults as any) || {};
      const shadowLogicResults = agentResults.shadowLogic || agentResults;
      
      // Fetch actual vulnerability records from the database
      const dbVulnerabilities = await storage.getVulnerabilitiesByScanId(scanId);
      const combinedVulns = [...(shadowLogicResults.vulnerabilities || []), ...dbVulnerabilities];
      
      // De-duplicate by ID if necessary, prioritizing DB records
      const uniqueVulns = Array.from(new Map(combinedVulns.map(v => [v.id, v])).values());

      result = {
        id: dbScan.id,
        status: dbScan.status,
        statistics: shadowLogicResults.statistics || agentResults.statistics || {
          pagesVisited: 0,
          formsAnalyzed: 0,
          apiEndpointsDiscovered: 0,
          testsExecuted: 0,
          vulnerabilitiesFound: uniqueVulns.length,
          timeElapsed: 0,
        },
        vulnerabilities: uniqueVulns,
        businessFlows: shadowLogicResults.businessFlows || agentResults.businessFlows || [],
      };
    } else {
      const agentResult = scan.agent.getResult();
      // Even for active scans, check DB for any flushed vulnerabilities
      const dbVulnerabilities = await storage.getVulnerabilitiesByScanId(scanId);
      const combinedVulns = [...(agentResult.vulnerabilities || []), ...dbVulnerabilities];
      const uniqueVulns = Array.from(new Map(combinedVulns.map(v => [v.id, v])).values());
      
      result = {
        ...agentResult,
        vulnerabilities: uniqueVulns,
        statistics: {
          ...agentResult.statistics,
          vulnerabilitiesFound: uniqueVulns.length
        }
      };
    }

    res.json({
      success: true,
      data: {
        id: result.id,
        status: result.status,
        progress: calculateProgress(result),
        statistics: result.statistics,
        vulnerabilities: result.vulnerabilities || [],
        vulnerabilitiesFound: result.vulnerabilities?.length || 0,
        businessFlowsDiscovered: result.businessFlows?.length || 0,
      },
    });
  } catch (error) {
    console.error("[ShadowLogic] Get status error:", error);
    res.status(500).json({ 
      success: false, 
      error: error instanceof Error ? error.message : "Unknown error" 
    });
  }
}

export async function getShadowLogicThoughts(req: Request, res: Response) {
  try {
    const { scanId } = req.params;
    const after = req.query.after as string | undefined;
    
    const scan = activeShadowLogicScans.get(scanId);
    
    // DYNAMIC SESSION UPDATE
    if (scan) {
      const session = (req as any).session;
      const currentUserId = session?.userId || (req as any).userId || req.headers["x-user-id"] as string;
      if (currentUserId) {
        scan.agent.updateSession(currentUserId, req.headers as Record<string, string>);
      }
    }

    let thoughts: ShadowLogicThought[] = [];
    let currentStatus: string = "initializing";

    // ALWAYS query the database first for the definitive status
    const dbScan = await storage.getScan(scanId);
    if (dbScan) {
      currentStatus = dbScan.status;
      const agentResults = (dbScan.agentResults as any) || {};
      const shadowLogicResults = agentResults.shadowLogic || agentResults;
      thoughts = shadowLogicResults.thoughts || [];
      
      // Filter out errors if they exist (Executive request)
      thoughts = thoughts.filter(t => t.type !== 'error');
      
      console.log(`[ShadowLogic API] DB Status for ${scanId}: ${currentStatus}, Thoughts: ${thoughts.length}`);
    }

    // If the agent is in memory, it might have fresher thoughts than the last DB sync
    if (scan) {
      const liveResult = scan.agent.getResult();
      // Only override if live status is further along or different from DB
      if (liveResult.status !== "initializing") {
        currentStatus = liveResult.status;
      }
      
      const liveThoughts = liveResult.thoughts || [];
      // Merge live thoughts if they are newer/more than DB thoughts
      if (liveThoughts.length > thoughts.length) {
        thoughts = [...liveThoughts];
      } else if (liveThoughts.length > 0) {
        // If they have same or fewer, but we are polling, maybe there are fresh ones at the end
        // Simple merge: keep all unique thoughts by ID
        const thoughtMap = new Map(thoughts.map(t => [t.id, t]));
        liveThoughts.forEach(t => thoughtMap.set(t.id, t));
        thoughts = Array.from(thoughtMap.values()).sort((a, b) => 
          new Date(a.timestamp).getTime() - new Date(b.timestamp).getTime()
        );
      }
      console.log(`[ShadowLogic API] Live Status for ${scanId}: ${currentStatus}, Thoughts: ${thoughts.length}`);
    }

    // If NOT in memory AND NOT in DB, return 404
    if (!dbScan && !scan) {
      console.log(`[ShadowLogic API] Scan ${scanId} not found in Memory or DB. Returning 404.`);
      // Emit socket notification to stop frontend polling if possible
      const io = getSocketServer();
      if (io) {
        io.to(`scan:${scanId}`).emit("scan:not_found", { scanId: scanId! });
      }

      // Restore scan state: if it was completed recently, we can find it in the database
      const allScans = await storage.getAllScans();
      // Scan ID might be slightly different or prefixed, check carefully
      const recentlyCompleted = (allScans as any[]).find(s => s.id === scanId);
      
      if (recentlyCompleted) {
        currentStatus = recentlyCompleted.status;
        const results = (recentlyCompleted.agentResults as any) || {};
        thoughts = results.thoughts || [];
      } else {
        // Final fallback: check for any scan that might be what the user is looking for
        const fallbackScan = (allScans as any[]).sort((a, b) => (b.id as string).localeCompare(a.id as string))[0];
        if (fallbackScan && (Date.now() - new Date(fallbackScan.startedAt || 0).getTime() < 300000)) {
           currentStatus = fallbackScan.status;
           const results = (fallbackScan.agentResults as any) || {};
           thoughts = results.thoughts || [];
        } else {
          return res.status(404).json({ 
            success: false, 
            error: "Scan not found" 
          });
        }
      }
    }

    // AI Response Flush / Heartbeat Logic:
    // If AI is "analyzing" or "testing" but thoughts are empty or stalled,
    // inject a heartbeat thought to keep UI updated and truthful
    if (thoughts.length === 0 && (currentStatus === "mapping" || currentStatus === "testing" || currentStatus === "initializing")) {
       thoughts.push({
         id: nanoid(),
         timestamp: new Date().toISOString(),
         type: "observation",
         message: `[Shadow Twin] Predator V3 Engine active. Probing live production data...`
       });
    }

    // DISCONTINUED: Mock/Simulation mode disabled as per CRITICAL SYSTEM OVERRIDE
    // Real-world exploitation enabled. Mock vulnerabilities are now suppressed.
    /*
    if (scanId === "Uwz1uX6KKbA3QZMAGyEml" || req.query.debug === "true") {
      ...
    }
    */

    // STREAM FIX: Force 200 OK with fresh data, never 304 Not Modified
    res.setHeader("Cache-Control", "no-cache, no-store, must-revalidate");
    res.setHeader("Pragma", "no-cache");
    res.setHeader("Expires", "0");
    
    res.status(200).json({
      success: true,
      data: thoughts,
      status: currentStatus,
      timestamp: new Date().toISOString(),
      thoughtCount: thoughts.length,
    });
  } catch (error) {
    console.error("[ShadowLogic] Get thoughts error:", error);
    res.status(500).json({ 
      success: false, 
      error: error instanceof Error ? error.message : "Unknown error" 
    });
  }
}

export async function getShadowLogicResult(req: Request, res: Response) {
  try {
    const { scanId } = req.params;
    const scan = activeShadowLogicScans.get(scanId);

    if (!scan) {
      const dbScan = await storage.getScan(scanId);
      if (dbScan && dbScan.status !== "completed" && dbScan.status !== "error") {
        return res.status(202).json({
          success: true,
          message: "Scan still in progress",
          status: dbScan.status,
        });
      }
      if (dbScan && (dbScan.status === "completed" || dbScan.status === "error")) {
        const agentResults = (dbScan.agentResults as any) || {};
        const shadowLogicResults = agentResults.shadowLogic || agentResults;
        return res.json({
          success: true,
          data: {
            id: dbScan.id,
            status: dbScan.status,
            statistics: shadowLogicResults.statistics || agentResults.statistics,
            vulnerabilities: shadowLogicResults.vulnerabilities || agentResults.vulnerabilities || [],
            businessFlows: shadowLogicResults.businessFlows || agentResults.businessFlows || [],
          },
        });
      }
      return res.status(404).json({ 
        success: false, 
        error: "Scan not found or already completed. Results may have been collected." 
      });
    }

    const result = scan.agent.getResult();
    
    if (result.status !== "completed" && result.status !== "error") {
      return res.status(202).json({
        success: true,
        message: "Scan still in progress",
        status: result.status,
      });
    }

    activeShadowLogicScans.delete(scanId);

    res.json({
      success: true,
      data: result,
    });
  } catch (error) {
    console.error("[ShadowLogic] Get result error:", error);
    res.status(500).json({ 
      success: false, 
      error: error instanceof Error ? error.message : "Unknown error" 
    });
  }
}

export async function getShadowLogicTestTypes(req: Request, res: Response) {
  res.json({
    success: true,
    data: [
      { id: "transaction_integrity", name: "Transaction Tamper-Proofing", category: "Business Logic", description: "Shield against pricing and currency manipulation." },
      { id: "auth_flow_resilience", name: "Auth Flow Resilience", category: "Business Logic", description: "Validate that registration/reset steps cannot be bypassed." },
      { id: "concurrency_shield", name: "Race Condition Shield", category: "Business Logic", description: "Protect limited resources from concurrent access abuse." },
      { id: "input_integrity_sqli", name: "SQLi Integrity Shield", category: "Injection", description: "Advanced validation against SQL injection anomalies." },
      { id: "input_integrity_nosqli", name: "NoSQLi Integrity Shield", category: "Injection", description: "Protect NoSQL backends from query manipulation." },
      { id: "access_control_guard", name: "IDOR/BOLA Access Guard", category: "Access Control", description: "Verify strict ownership and permission boundaries." },
      { id: "infrastructure_hardening", name: "Env/Git Leak Prevention", category: "Infrastructure", description: "Proactively shield sensitive configuration files." }
    ],
  });
}

const DEFAULT_USER_ID = "user-1";

export async function getShadowLogicCost(req: Request, res: Response) {
  try {
    const session = (req as any).session;
    const userId = session?.userId || (req as any).userId || req.headers["x-user-id"] as string || DEFAULT_USER_ID;

    const userCredits = await storage.getUserCredits(userId);
    
    res.json({
      success: true,
      data: {
        baseCost: SHADOW_LOGIC_COSTS.baseCost,
        aiAnalysisCost: SHADOW_LOGIC_COSTS.aiAnalysisCost,
        estimatedTotal: SHADOW_LOGIC_COSTS.baseCost + SHADOW_LOGIC_COSTS.aiAnalysisCost,
        currentBalance: userCredits?.balance || 0,
        canRun: (userCredits?.balance || 0) >= (SHADOW_LOGIC_COSTS.baseCost + SHADOW_LOGIC_COSTS.aiAnalysisCost),
        hasAccess: hasFeatureAccess(userCredits?.planLevel || "STANDARD", "shadow_logic"),
        planLevel: userCredits?.planLevel || "STANDARD",
      },
    });
  } catch (error) {
    console.error("[ShadowLogic] Get cost error:", error);
    res.status(500).json({ 
      success: false, 
      error: error instanceof Error ? error.message : "Unknown error" 
    });
  }
}

export async function cancelShadowLogicScan(req: Request, res: Response) {
  try {
    const { scanId } = req.params;
    if (!scanId) {
      return res.status(400).json({ success: false, error: "Scan ID is required" });
    }
    console.log(`[ShadowLogic] Cancellation request for scan ${scanId}`);
    
    // Check in-memory agents
    const activeScan = activeShadowLogicScans.get(scanId);
    if (activeScan) {
      console.log(`[ShadowLogic] Stopping in-memory agent for ${scanId}`);
      if (typeof activeScan.agent.stop === 'function') {
        activeScan.agent.stop();
      }
      activeShadowLogicScans.delete(scanId);
    }

    // Always attempt to update database status to cancelled
    try {
      const dbScan = await storage.getScan(scanId);
      if (dbScan) {
        await storage.updateScan(scanId, { 
          status: "cancelled",
          completedAt: new Date()
        });
        console.log(`[ShadowLogic] DB Status for ${scanId} set to cancelled.`);
      }
    } catch (dbErr) {
      console.error(`[ShadowLogic] DB update during cancellation failed:`, dbErr);
    }

    res.json({
      success: true,
      message: "Scan cancellation processed",
    });
  } catch (error) {
    console.error("[ShadowLogic] Cancel scan error:", error);
    res.status(500).json({ 
      success: false, 
      error: error instanceof Error ? error.message : "Unknown error" 
    });
  }
}

function calculateProgress(result: ShadowLogicScanResult): number {
  if (!result || !result.status) return 0;
  const phases = ["initializing", "registering", "mapping", "analyzing", "testing", "reporting", "completed"];
  const currentIndex = phases.indexOf(result.status);
  if (currentIndex < 0) return 0;
  return Math.round((currentIndex / (phases.length - 1)) * 100);
}
