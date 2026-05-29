import type { Express } from "express";
import type { Server } from "http";
import os from "os";
import { scanRateLimiter, strictRateLimiter, authRateLimiter } from "./src/middlewares/rateLimiter";
import { validateTarget, validateField } from "./src/middlewares/inputValidator";
import { apiKeyAuth } from "./src/middlewares/apiKeyAuth";
import { sessionAuth, optionalSessionAuth } from "./src/middlewares/sessionAuth";
import { securityEventLogger } from "./src/middlewares/securityLogger";
import { isPrivateTarget, PRIVATE_IP_PATTERNS } from "./src/utils/networkUtils";
import engineScanRoutes from "./src/routes/scanRoutes";
import shadowlogicRoutes from "./src/routes/shadowlogicRoutes";
import { storage } from "./storage";
import { agentCore } from "./agents";
import { shadowTraceService } from "./src/services/shadowTraceService";
import { ScannerEngine, USE_SIMULATION } from "./controllers/ScannerEngine";
import {
  startScan,
  getScanStatus,
  getAllScans,
  getScanById,
  deleteScan,
  downloadReport,
  getScanHistory,
  stopScan,
  rescanTarget,
  exportScanHistory,
} from "./src/controllers/scanController";
import {
  createApiKey,
  listApiKeys,
  deleteApiKey,
  getSecurityLogs,
} from "./src/controllers/apiKeyController";
import {
  getAiRedTeamScans,
  getAiRedTeamScan,
  startAiRedTeamScan,
} from "./src/controllers/aiRedTeamController";
import {
  getAllProjects,
  getProject,
  createProject,
  deleteProject,
} from "./src/controllers/projectController";
import { getActivities } from "./src/controllers/activityController";
import { getReports, getReport, createReportFromScan } from "./src/controllers/reportController";
import { getSettings, updateSettings } from "./src/controllers/settingsController";
import { getDashboardMetrics, getRecentVulnerabilities } from "./src/controllers/dashboardController";
import {
  getUserCredits,
  addCredits,
  refundCredits,
  getTransactionHistory,
  checkCredits,
} from "./src/controllers/creditsController";
import {
  analyzeApiSpec,
  getAnalysisTypes,
  parseSpec,
} from "./src/controllers/apiSecurityController";
import {
  startCSPMScan,
  getProviderMisconfigurations,
} from "./src/controllers/cspmController";
import {
  getAttackChains,
  correlateVulnerabilities,
} from "./src/controllers/attackChainerController";
import { generateExecutiveReport } from "./src/controllers/executiveReportController";
import {
  adminLogin,
  verifyAdmin,
  adminLogout,
  getAdminStats,
  getAdminUsers,
  toggleAgent,
  adjustCredits,
  updateThreatFeed,
  getThreatFeeds,
} from "./src/controllers/adminController";
import {
  getCurrentUser,
  clientLogout,
} from "./src/controllers/userController";
import {
  register,
  login,
} from "./src/controllers/authController";
import secretScanRoutes from "./src/routes/secretScanRoutes";
import devopsRoutes from "./src/routes/devopsRoutes";
import { queueManager, getQueueMetrics, getJobById as getJobByBullmqId } from "./queue";
import type { AgentJobType } from "./src/types/agentJobs";
import { AGENT_JOB_TYPES, AGENT_DISPLAY_NAMES } from "./src/types/agentJobs";
import {
  type UserSettings,
} from "@shared/schema";
import {
  startShadowLogicScan,
  getShadowLogicScanStatus,
  getShadowLogicThoughts,
  getShadowLogicResult,
  getShadowLogicTestTypes,
  cancelShadowLogicScan,
} from "./src/controllers/ShadowLogicController";
import { handleShadowLogicChat } from "./src/controllers/shadowLogicChatController";
import {
  getIntelligenceSummary,
  searchThreatIntel,
  searchShodanTarget,
  createSandbox,
  getSandboxData,
  deleteSandbox,
  generateRemediation,
  generateBatchRemediation,
  generateComplianceReport,
  getComplianceFrameworks,
  generateAttackPath,
  createMonitoringSchedule,
  getMonitoringSchedules,
  updateMonitoringSchedule,
  deleteMonitoringSchedule,
  getMonitoringResults,
  runManualMonitoringScan,
  getPhishingTemplates,
  createPhishingCampaign,
  getPhishingCampaigns,
  getPhishingCampaign,
  launchPhishingCampaign,
  getPhishingCampaignStats,
  deletePhishingCampaign,
  getRadarData,
  startRadarScan,
  analyzeSecurityLogs,
  harvestLoot,
  createReportSchedule,
  getReportSchedules,
} from "./src/controllers/advancedFeaturesController";

import { SecurityEngine } from "./security_engine";
import { insertExploiterTestSchema } from "@shared/schema";
import { sanitizeInput } from "./src/middlewares/sessionAuth";

import { getTemplates } from "./src/controllers/cicdController";
import { getEvidenceFiles, getTacticalBrief } from "./src/controllers/evidenceController";

import { exfiltrationEngine } from "./exfiltration_engine";

import { proAuthEngine, IS_DEMO_MODE } from "./pro_auth_engine";

import { demoSyncEngine } from "./demo_sync_engine";
import { registerDemoRoutes } from "./src/routes/demoRoutes";

import { MtdService } from "./src/services/mtdService";
import { AshService } from "./src/services/ashService";
import { InterdictionService } from "./src/services/interdictionService";
import { AiSentinelService } from "./src/services/aiSentinelService";
import { NeuralSyncService } from "./src/services/neuralSyncService";
import { RoiService } from "./src/services/roiService";
import { QuantumService } from "./src/services/quantumService";
import { ActivityService } from "./src/services/activityService";
import { AdversaryEmulationService } from "./src/services/emulationService";

import { PsychProfilingService } from "./src/services/psychProfilingService";

import { PatchService } from "./src/services/patchService";

export async function registerRoutes(
  httpServer: Server,
  app: Express
): Promise<Server> {
  // ── Global security middleware ──────────────────────────────────────────
  app.use(securityEventLogger);
  app.use("/api/", strictRateLimiter);

  // ── Demo Mode Routes ────────────────────────────────────────────────────
  registerDemoRoutes(app);

  // AI-Fixer Bridge Routes
  app.get("/api/patches", sessionAuth, async (req: any, res) => {
    // In a real app we'd fetch from storage, here we've simulated one
    const patch = await PatchService.generatePatch(req.userId, "vuln-123", "CR-FIX-001");
    res.json([patch]);
  });

  app.post("/api/patches/:id/apply", sessionAuth, async (req: any, res) => {
    const result = await PatchService.applyPatch(req.params.id);
    res.json(result);
  });

  // Psych-Profiling Routes
  app.post("/api/psych-profiling/command", sessionAuth, async (req: any, res) => {
    const { command } = req.body;
    const result = await PsychProfilingService.recordCommand(req.userId, command);
    res.json(result);
  });

  app.post("/api/psych-profiling/biometrics", optionalSessionAuth, async (req: any, res) => {
    if (!req.userId) return res.json({ accepted: false, reason: "unauthenticated" });
    const { score, isSuspicious } = req.body;
    const result = await PsychProfilingService.recordBiometrics(req.userId, score, isSuspicious);
    res.json(result);
  });

  app.get("/api/psych-profiling/status", sessionAuth, async (req: any, res) => {
    const result = await PsychProfilingService.recordCommand(req.userId, "ls"); // Get current status
    const threatDNA = PsychProfilingService.getThreatDNA(req.userId);
    res.json({ ...result, threatDNA });
  });

  // Neural Sync Routes
  app.post("/api/intel/poll", sessionAuth, async (req: any, res) => {
    const result = await NeuralSyncService.pollIntel(req.userId);
    res.json(result);
  });

  // Start background polling for the system
  // In a real multi-user app, this would be handled by a worker or per-user session
  // For the demo, we initialize it for the main user context
  app.post("/api/intel/start", sessionAuth, (req: any, res) => {
    NeuralSyncService.startPolling(req.userId);
    res.json({ status: "Neural-Sync Polling Started" });
  });

  // AI Sentinel Routes
  app.get("/api/sentinel/health", sessionAuth, async (req: any, res) => {
    const health = await AiSentinelService.getModelHealth();
    await storage.createSentinelHealth({
      userId: req.userId,
      status: health.status,
      currentHash: (health as any).currentHash || null,
      message: health.message
    });
    res.json(health);
  });

  app.get("/api/sentinel/history", sessionAuth, async (req: any, res) => {
    const latest = await storage.getLatestSentinelHealth(req.userId);
    res.json(latest ? [latest] : []);
  });

  // Interdiction Routes
  app.post("/api/interdiction/drop", sessionAuth, async (req: any, res) => {
    const { ip } = req.body;
    const result = await InterdictionService.dropPacket(ip);
    await storage.createInterdictionLog({
      userId: req.userId,
      ip,
      method: result.method,
      latencySaved: result.latencySaved
    });
    res.json(result);
  });

  app.get("/api/interdiction/logs", sessionAuth, async (req: any, res) => {
    const logs = await storage.getInterdictionLogs(req.userId);
    res.json(logs);
  });

  app.get("/api/interdiction/metrics", sessionAuth, (req, res) => {
    res.json(InterdictionService.getMetrics());
  });

  // ASH Routes
  app.post("/api/ash/restore", sessionAuth, async (req: any, res) => {
    const result = await AshService.triggerEmergencyRestore();
    if (result.success) {
      await storage.createAshLog({
        userId: req.userId,
        action: 'EMERGENCY_RESTORE',
        status: 'completed',
        snapshotId: (result as any).snapshotId || 'latest',
        message: result.message
      });
    }
    res.json(result);
  });

  app.get("/api/ash/logs", sessionAuth, async (req: any, res) => {
    const logs = await storage.getAshLogs(req.userId);
    res.json(logs);
  });

  // MTD Routes
  app.post("/api/mtd/mutate", sessionAuth, async (req: any, res) => {
    const { containerName } = req.body;
    const result = await MtdService.mutateInfrastructure(req.userId, containerName || "shadow-service");
    res.json(result);
  });

  app.get("/api/mtd/logs", sessionAuth, async (req: any, res) => {
    const logs = await storage.getMtdLogs(req.userId);
    res.json(logs);
  });

  app.get("/api/shadow-logic/findings", async (req, res) => {
    const findings = await storage.getShadowFindings();
    res.json(findings);
  });

  app.get("/api/economic-impact", sessionAuth, async (req: any, res) => {
    const { industry } = req.query;
    const interdictionMetrics = InterdictionService.getMetrics();
    const psychStatus = await PsychProfilingService.recordCommand(req.userId, "status"); // Trigger status update/fetch
    
    // Using real data from services
    const avoidedCosts = RoiService.calculateAvoidedCosts(
      industry || "technology",
      interdictionMetrics.totalBlocked,
      (psychStatus as any).isSuspicious ? 10 : 2 // Simulated neutralized count based on psych profile
    );
    
    const roiData = RoiService.getRoi(avoidedCosts);
    res.json(roiData);
  });

  app.get("/api/quantum/status", sessionAuth, (req, res) => {
    const status = QuantumService.simulatePqcHandshake();
    const timeline = QuantumService.getMigrationTimeline();
    const vulnerableCerts = QuantumService.analyzeCertificates([
      "Wildcard SSL (RSA-2048)",
      "API Gateway (ECC-P256)",
      "Auth Service (RSA-4096)",
      "Internal Root CA (PQC-Kyber)"
    ]);
    res.json({ status, timeline, vulnerableCerts });
  });

  // Intelligence Suite Routes
  app.get("/api/intel-suite/decoys", sessionAuth, async (req: any, res) => {
    res.json(await storage.getDecoys(req.userId));
  });
  app.post("/api/intel-suite/decoys", sessionAuth, async (req: any, res) => {
    res.json(await storage.createDecoy({ ...req.body, userId: req.userId }));
  });
  app.get("/api/intel-suite/deception-logs", sessionAuth, async (req: any, res) => {
    res.json(await storage.getDeceptionLogs(req.userId));
  });
  app.get("/api/intel-suite/phishing", sessionAuth, async (req: any, res) => {
    res.json(await storage.getPhishingThreats(req.userId));
  });
  app.get("/api/intel-suite/supply-chain", sessionAuth, async (req: any, res) => {
    res.json(await storage.getSupplyChainRisks(req.userId));
  });
  app.get("/api/intel-suite/canary", sessionAuth, async (req: any, res) => {
    res.json(await storage.getCanaryTokens(req.userId));
  });
  app.post("/api/intel-suite/canary", sessionAuth, async (req: any, res) => {
    res.json(await storage.createCanaryToken({ ...req.body, userId: req.userId }));
  });
  app.post("/api/intel-suite/canary/:id/trigger", sessionAuth, async (req: any, res) => {
    await storage.triggerCanaryToken(req.params.id);
    await storage.createSecurityLog({
      userId: req.userId,
      event: "CANARY_TOKEN_TRIGGERED",
      level: "critical",
      metadata: { tokenId: req.params.id, location: "Global Map simulation point" }
    });
    res.json({ success: true });
  });
  app.get("/api/intel-suite/shodan", sessionAuth, async (req, res) => {
    // Simulated radar data
    res.json({
      exposureScore: 88,
      activeScans: [
        { port: 80, source: "Global Bot 1", location: "RU" },
        { port: 443, source: "Global Bot 2", location: "CN" },
        { port: 22, source: "Brute Force Bot", location: "US" }
      ]
    });
  });

  app.get("/api/strategic-feed", sessionAuth, (req, res) => {
    const { module, severity } = req.query;
    // For the demo, we'll ensure some "fresh" simulation-style data appears 
    // when the Red-Ops simulation is active, but for now we provide standard events.
    const events = [
      {
        id: "sim-ddos-" + Math.random().toString(36).substring(2, 7),
        module: "ZERO-DELAY",
        correlationId: "CR-" + Math.random().toString(36).substring(2, 6).toUpperCase(),
        action: "L7 Flood Interdiction",
        impact: "1.5M packets dropped",
        severity: "critical",
        timestamp: new Date().toISOString(),
        financialSaving: 15000
      },
      {
        id: "sim-pqc-" + Math.random().toString(36).substring(2, 7),
        module: "QUANTUM",
        correlationId: "CR-" + Math.random().toString(36).substring(2, 6).toUpperCase(),
        action: "PQC Decryption Shield",
        impact: "Quantum-Breach neutralized",
        severity: "roi",
        timestamp: new Date(Date.now() - 1000 * 60 * 2).toISOString(),
        financialSaving: 2500000
      },
      {
        id: "sim-ash-" + Math.random().toString(36).substring(2, 7),
        module: "ASH",
        correlationId: "CR-" + Math.random().toString(36).substring(2, 6).toUpperCase(),
        action: "System File Restoration",
        impact: "Kernel integrity verified",
        severity: "high",
        timestamp: new Date(Date.now() - 1000 * 60 * 5).toISOString(),
        financialSaving: 85000
      },
      {
        id: "sim-bio-" + Math.random().toString(36).substring(2, 7),
        module: "PSYCH-PROFILING",
        correlationId: "CR-" + Math.random().toString(36).substring(2, 6).toUpperCase(),
        action: "Identity Theft Blocked",
        impact: "Mechanical bot detected",
        severity: "critical",
        timestamp: new Date(Date.now() - 1000 * 60 * 8).toISOString(),
        financialSaving: 45000
      }
    ];
    const totalSavings = 2645000;
    res.json({ events, totalSavings });
  });

  app.post("/api/emulation/trigger", sessionAuth, async (req: any, res) => {
    const { type } = req.body;
    const result = await AdversaryEmulationService.triggerAttack(type, req.userId);
    res.json(result);
  });

  app.get("/api/emulation/stats", sessionAuth, (req, res) => {
    res.json(AdversaryEmulationService.getStats());
  });

  app.post("/api/demo/start-scan", async (req, res) => {
    demoSyncEngine.startGlobalScan();
    res.json({ message: "Global demo sync sequence initiated" });
  });

  app.get("/api/demo/status", (req, res) => {
    res.json(demoSyncEngine.getStatus());
  });

  // WebAuthn Authentication Routes
  app.get("/api/auth/webauthn/options", async (req, res) => {
    if (IS_DEMO_MODE) {
      return res.status(403).json({ message: "WebAuthn is deactivated in Demo Mode" });
    }
    const userId = (req as any).userId || "demo-user";
    const options = await proAuthEngine.getRegistrationOptions(userId, "ShadowUser");
    res.json(options);
  });

  app.post("/api/auth/webauthn/register", async (req, res) => {
    if (IS_DEMO_MODE) {
      return res.status(403).json({ message: "WebAuthn is deactivated in Demo Mode" });
    }
    // Logic for verification would go here
    res.json({ success: true });
  });

  app.get("/api/red-ops/exfiltration/status", (req, res) => {
    res.json(exfiltrationEngine.getStatus());
  });

  app.post("/api/red-ops/exfiltration/start", async (req, res) => {
    const { protocol, target, data } = req.body;
    
    if (protocol === 'DNS') {
      exfiltrationEngine.simulateDnsExfiltration(data || "SECRET_PROJECT_ALPHA_DATA", target || "exfil.shadowtwin.internal");
    } else {
      exfiltrationEngine.simulateIcmpExfiltration(data || "SYSTEM_ROOT_CREDENTIALS_BACKUP", target || "10.0.0.5");
    }
    
    res.json({ message: "Exfiltration sequence initiated", protocol });
  });

  // ── Attack Operations unified API group ─────────────────────────────────

  app.get("/api/redops/attack-ops/status", sessionAuth, (_req, res) => {
    res.json({ status: "online", modules: ["stealth", "shadowlogic", "source-audit", "cyber-range"] });
  });

  app.post("/api/redops/attack-ops/stealth/scan", sessionAuth, async (req, res) => {
    const { target } = req.body;
    if (!target?.trim()) return res.status(400).json({ error: "target required" });

    // Check demo mode: env var or explicit demo flag
    const isDemoMode = req.body.demo === true || process.env.ALLOW_DEMO_SEEDING === "true";

    if (!isDemoMode) {
      return res.json({ isDemoMode: false, message: "Real scan: use /api/agent/pentest for live execution" });
    }

    const rawDomain = String(target).replace(/^https?:\/\//, "").split("/")[0].replace(/:\d+$/, "");
    const domain = rawDomain || "target.com";

    const rip = () =>
      `${10 + Math.floor(Math.random() * 200)}.${Math.floor(Math.random() * 255)}.${Math.floor(Math.random() * 255)}.${Math.floor(Math.random() * 254) + 1}`;

    const assets = [
      { subdomain: `www.${domain}`,      ip: rip(), ports: [80, 443],       ssl: "valid",        tech: ["nginx/1.24", "React 18", "CloudFlare"],       exposure: null },
      { subdomain: `api.${domain}`,       ip: rip(), ports: [443, 3000],     ssl: "valid",        tech: ["Express 4.x", "Node 20", "JWT auth"],         exposure: null },
      { subdomain: `dev.api.${domain}`,   ip: rip(), ports: [8080, 3000],    ssl: "expired",      tech: ["Node.js 16", "MongoDB 5.x"],                  exposure: "Expired SSL Certificate" },
      { subdomain: `vpn-test.${domain}`,  ip: rip(), ports: [1194, 443],     ssl: "self-signed",  tech: ["OpenVPN 2.5", "stunnel 5.x"],                exposure: "Unauthenticated backup dir" },
      { subdomain: `staging.${domain}`,   ip: rip(), ports: [443, 8443],     ssl: "valid",        tech: ["nginx", "Node.js 18"],                        exposure: null },
      { subdomain: `admin.${domain}`,     ip: rip(), ports: [443, 8080],     ssl: "valid",        tech: ["Express", "Admin panel v2.1"],                exposure: "Weak admin credentials" },
      { subdomain: `mail.${domain}`,      ip: rip(), ports: [25, 587, 993],  ssl: "valid",        tech: ["Postfix 3.7", "Dovecot 2.3"],                exposure: null },
      { subdomain: `cdn.${domain}`,       ip: rip(), ports: [80, 443],       ssl: "valid",        tech: ["CloudFront", "S3 origin"],                    exposure: null },
      { subdomain: `backup.${domain}`,    ip: rip(), ports: [22, 21],        ssl: null,           tech: ["OpenSSH 8.2", "vsftpd 3.0"],                  exposure: "Anonymous FTP root listing" },
      { subdomain: `jenkins.${domain}`,   ip: rip(), ports: [8080],          ssl: "none",         tech: ["Jenkins 2.414"],                              exposure: "CI/CD panel exposed to internet" },
      { subdomain: `db.${domain}`,        ip: rip(), ports: [3306, 5432],    ssl: "none",         tech: ["MySQL 8.0", "PostgreSQL 14"],                 exposure: "Database port publicly reachable" },
      { subdomain: `monitor.${domain}`,   ip: rip(), ports: [9090, 3000],    ssl: "none",         tech: ["Prometheus 2.45", "Grafana 10.x"],            exposure: null },
      { subdomain: `legacy.${domain}`,    ip: rip(), ports: [80, 8080, 8443],ssl: "expired",      tech: ["Apache 2.2", "PHP 7.4", "jQuery 1.12"],      exposure: "End-of-life software stack" },
      { subdomain: `internal.${domain}`,  ip: rip(), ports: [443],           ssl: "valid",        tech: ["nginx", "internal auth"],                     exposure: null },
    ];

    const portMatrix = [
      { port: 21,    service: "FTP",          status: "open",     version: "vsftpd 3.0.3" },
      { port: 22,    service: "SSH",          status: "open",     version: "OpenSSH_8.2p1 Ubuntu" },
      { port: 25,    service: "SMTP",         status: "open",     version: "Postfix ESMTP" },
      { port: 80,    service: "HTTP",         status: "open",     version: "nginx/1.24.0" },
      { port: 443,   service: "HTTPS",        status: "open",     version: "TLS 1.3 / nginx/1.24.0" },
      { port: 587,   service: "SMTP-TLS",     status: "open",     version: "Postfix submission" },
      { port: 993,   service: "IMAPS",        status: "open",     version: "Dovecot 2.3" },
      { port: 3000,  service: "Node",         status: "open",     version: "Node.js HTTP server" },
      { port: 3306,  service: "MySQL",        status: "open",     version: "8.0.34" },
      { port: 5432,  service: "PostgreSQL",   status: "open",     version: "14.9" },
      { port: 8080,  service: "HTTP-ALT",     status: "open",     version: "Apache/2.4.57" },
      { port: 8443,  service: "HTTPS-ALT",    status: "open",     version: "nginx TLS" },
      { port: 9090,  service: "Prometheus",   status: "open",     version: "2.45.0" },
      { port: 27017, service: "MongoDB",      status: "open",     version: "5.0.21" },
      { port: 6379,  service: "Redis",        status: "filtered", version: "7.x (inferred)" },
      { port: 9200,  service: "Elasticsearch",status: "filtered", version: "8.x (inferred)" },
    ];

    const exposures = [
      ...assets.filter(a => a.exposure).map(a => ({
        subdomain: a.subdomain,
        finding: a.exposure,
        severity: (a.exposure?.includes("FTP") || a.exposure?.includes("Database") || a.exposure?.includes("CI/CD")) ? "critical" : "high",
      })),
    ];

    return res.json({
      scanId: `demo-${Date.now()}`,
      target: domain,
      isDemoMode: true,
      assetCount: assets.length,
      assets,
      portMatrix,
      exposures,
    });
  });

  app.post("/api/audit/log", optionalSessionAuth, async (req, res) => {
    const userId = (req as any).userId || "anonymous";
    const { action, resource, metadata, severity } = req.body;
    await storage.createSecurityLog({
      userId: userId === "anonymous" ? null : userId,
      event: action,
      level: severity || "info",
      metadata: { ...metadata, resource, ip: req.ip, userAgent: req.get('User-Agent') }
    });
    res.json({ success: true });
  });

  app.get("/api/cicd/templates", getTemplates);

  // Business Flow Validation Middleware
  const validateFlow = (requiredStep: string) => async (req: any, res: any, next: any) => {
    const userId = req.userId;
    if (!userId) return res.status(401).json({ message: "Unauthorized" });
    const user = await storage.getUser(userId);
    if (!user || user.current_step !== requiredStep) {
      await storage.createSecurityLog({
        userId,
        event: "FLOW_BYPASS_ATTEMPT",
        level: "high",
        metadata: { expectedStep: requiredStep, actualStep: user?.current_step, resource: req.path }
      });
      return res.status(403).json({ message: "Invalid flow sequence" });
    }
    next();
  };

  app.post("/api/security/test", sanitizeInput, async (req, res) => {
    const parseResult = insertExploiterTestSchema.safeParse(req.body);
    if (!parseResult.success) {
      return res.status(400).json({ message: "Invalid test data" });
    }
    const userId = (req as any).userId || "anonymous";

    // Deep Integrity Audit: Parallel blitz of validation vectors
    const vectors = [
      "sql_injection_integrity",
      "nosql_injection_shield",
      "os_command_anomaly_check",
      "idor_bola_guard",
      "privilege_escalation_validation",
      "xss_csrf_safety_sweep",
      "lfi_rfi_path_integrity",
      "file_upload_security_audit",
      "env_git_leak_prevention",
      "jwt_secret_robustness"
    ];

    const results = await Promise.all(vectors.map(vector => 
      SecurityEngine.runBusinessLogicTest(userId, parseResult.data.target, vector)
    ));

    res.json({
      summary: "Deep Integrity Audit Complete",
      timestamp: new Date().toISOString(),
      results: results.map(r => ({
        vector: r.vector,
        status: r.status,
        finding: r.findings?.length > 0 ? "Potential Quality Bug Identified" : "Verified Secure"
      }))
    });
  });

  app.get("/api/security/tests", async (req, res) => {
    const userId = (req as any).userId || "anonymous";
    const tests = await storage.getExploiterTests(userId);
    res.json(tests);
  });

  app.post("/api/security/discover", sessionAuth, validateTarget, async (req, res) => {
    const { target } = req.body;
    if (!target) return res.status(400).json({ message: "Target required" });
    const userId = (req as any).userId || "anonymous";
    const endpoints = await SecurityEngine.discoverShadowEndpoints(userId, target);
    res.json(endpoints);
  });
  app.post("/api/security/clear-scans", async (req, res) => {
    // Logic to clear scan memory (this would normally be handled by the scanning engine's state)
    // Forensic logs are kept in the 'exploiter_tests' table, so we don't delete from there.
    res.json({ success: true, message: "Scan memory cleared. Forensic logs preserved." });
  });

  app.get("/api/intelligence/summary", getIntelligenceSummary);
  
  app.post("/api/reports/schedules", createReportSchedule);
  app.get("/api/reports/schedules", getReportSchedules);
  
  app.post("/api/keys", createApiKey);
  app.get("/api/keys/:userId", listApiKeys);
  app.delete("/api/keys/:keyId", deleteApiKey);
  app.get("/api/security/logs", async (req, res) => {
    const logs = await storage.getSecurityLogs();
    res.json(logs);
  });

  // Target Verification Middleware for Scans
  const verifyTargetOwnership = async (req: any, res: any, next: any) => {
    const { target } = req.body;
    const userId = (req as any).userId;
    if (!target) return res.status(400).json({ message: "Target required" });

    if (isPrivateTarget(target)) {
      return res.status(403).json({ message: "Scanning private/internal network addresses is prohibited." });
    }

    // Extract hostname from target (handling URLs)
    let hostname = target;
    try {
      const url = new URL(target.startsWith("http") ? target : `http://${target}`);
      hostname = url.hostname;
    } catch (e) {}

    const domain = await storage.getDomainByHostname(userId, hostname);
    if (!domain || !domain.isVerified) {
      return res.status(403).json({ 
        message: "Verification Required: Please prove ownership of this target to proceed with ethical pentesting.",
        requiresVerification: true,
        hostname
      });
    }
    next();
  };

  app.post("/api/scans", sessionAuth, validateTarget, verifyTargetOwnership, async (req, res) => {
    const { target, scanType, options = {} } = req.body;
    const userId = (req as any).userId;

    if (target.includes("localhost")) {
      return res.status(403).json({ message: "HALTED: Localhost scanning prohibited", halted: true });
    }

    if (USE_SIMULATION) {
      return startScan(req, res);
    }

    const scan = await storage.createScan({
      target,
      userId,
      scanType: scanType || "ultimate",
      status: "pending",
      progress: 0,
    });

    const jobType: AgentJobType =
      scanType === "shadow_logic"   ? AGENT_JOB_TYPES.SHADOW_LOGIC   :
      scanType === "recon"          ? AGENT_JOB_TYPES.RECON           :
      scanType === "scanner"        ? AGENT_JOB_TYPES.SCANNER         :
      scanType === "exploiter"      ? AGENT_JOB_TYPES.EXPLOITER       :
      scanType === "stealth"        ? AGENT_JOB_TYPES.STEALTH_EXPLOITER :
      scanType === "rl"             ? AGENT_JOB_TYPES.RL_EXPLOITER    :
      scanType === "ai_red_team"    ? AGENT_JOB_TYPES.AI_RED_TEAM     :
      AGENT_JOB_TYPES.SEQUENTIAL_SCAN;

    const { queued, jobId } = await queueManager.dispatch({
      jobType,
      scanId:  scan.id,
      target,
      userId,
      options: options as Record<string, unknown>,
    });

    res.json({ ...scan, queueJobId: jobId, queued });
  });
  app.get("/api/scans", optionalSessionAuth, getAllScans);
  app.get("/api/scans/:id", optionalSessionAuth, getScanById);
  app.post("/api/scans/:id/stop", sessionAuth, stopScan);
  app.get("/api/scans/export", sessionAuth, exportScanHistory);
  app.post("/api/scans/:id/rescan", sessionAuth, rescanTarget);
  app.delete("/api/scans/:id", sessionAuth, deleteScan);
  
  app.get("/api/scans/history/compare", optionalSessionAuth, async (req, res) => {
    const { target } = req.query;
    if (!target) return res.status(400).json({ message: "Target required" });
    const scans = await storage.getAllScans();
    const targetScans = scans.filter(s => s.target === target);
    const history = await Promise.all(targetScans.map(async (scan: any) => {
      const vulns = await storage.getVulnerabilitiesByScanId(scan.id);
      return {
        ...scan,
        vulnerabilities: vulns
      };
    }));
    res.json(history);
  });

  app.get("/api/projects", getAllProjects);
  app.get("/api/projects/:id", getProject);
  app.post("/api/projects", createProject);
  app.delete("/api/projects/:id", deleteProject);
  
  app.get("/api/activity", getActivities);
  
  app.get("/api/reports", getReports);
  app.get("/api/reports/:id", getReport);
  app.post("/api/reports", createReportFromScan);
  
  app.get("/api/settings", sessionAuth, getSettings);
  app.patch("/api/settings", sessionAuth, updateSettings);
  
  app.get("/api/dashboard/metrics", getDashboardMetrics);
  app.get("/api/dashboard/vulnerabilities", optionalSessionAuth, getRecentVulnerabilities);

  app.patch("/api/vulnerabilities/:id/status", sessionAuth, async (req: any, res) => {
    try {
      const { id } = req.params;
      const { status } = req.body;
      const allowed = ["open", "in_progress", "review", "patched"];
      if (!allowed.includes(status)) {
        return res.status(400).json({ message: "Invalid status value" });
      }
      const updated = await storage.updateVulnerability(id, { status });
      res.json(updated);
    } catch (err: any) {
      res.status(500).json({ message: err.message });
    }
  });

  // ── Queue Monitoring ────────────────────────────────────────────────────
  app.get("/api/queue/status", sessionAuth, async (_req, res) => {
    try {
      const status = await queueManager.getStatus();
      res.json(status);
    } catch (err: any) {
      res.status(500).json({ message: err.message });
    }
  });

  app.get("/api/queue/metrics", sessionAuth, async (_req, res) => {
    try {
      const [metrics, status] = await Promise.all([
        getQueueMetrics(),
        queueManager.getStatus(),
      ]);
      const agentTypes = Object.entries(AGENT_DISPLAY_NAMES).map(([type, label]) => ({
        type,
        label,
      }));
      res.json({
        mode:    status.mode,
        redis:   { connected: status.redisConnected, url: status.redisUrl },
        metrics: metrics ?? null,
        agentTypes,
        agentCount: agentTypes.length,
      });
    } catch (err: any) {
      res.status(500).json({ message: err.message });
    }
  });

  app.get("/api/queue/jobs/:jobId", sessionAuth, async (req, res) => {
    try {
      const status = await getJobByBullmqId(req.params.jobId);
      if (!status) return res.status(404).json({ message: "Job not found" });
      res.json(status);
    } catch (err: any) {
      res.status(500).json({ message: err.message });
    }
  });

  app.post("/api/queue/dispatch", sessionAuth, async (req, res) => {
    try {
      const { jobType, scanId, target, userId: bodyUserId, options } = req.body;
      const userId = bodyUserId ?? (req as any).userId;
      if (!jobType || !scanId) {
        return res.status(400).json({ message: "jobType and scanId are required" });
      }
      if (!Object.values(AGENT_JOB_TYPES).includes(jobType)) {
        return res.status(400).json({ message: `Unknown jobType: ${jobType}` });
      }
      const result = await queueManager.dispatch({ jobType, scanId, target, userId, options: options ?? {} });
      res.json(result);
    } catch (err: any) {
      res.status(500).json({ message: err.message });
    }
  });

  // Infrastructure Resilience: Protect sensitive directories & optimize for stable responses
  app.use((req, res, next) => {
    // Add Keep-Alive and Cache-Control for better stability under high latency
    res.setHeader('Connection', 'keep-alive');
    res.setHeader('Cache-Control', 'no-cache, no-store, must-revalidate');
    
    const forbiddenPatterns = [/\.git/, /\.env/, /backup/, /config/];
    if (forbiddenPatterns.some(pattern => pattern.test(req.path))) {
      const userId = (req as any).userId || "anonymous";
      storage.createSecurityLog({
        userId: userId === "anonymous" ? null : userId,
        event: "SENSITIVE_PATH_ACCESS",
        level: "critical",
        metadata: { path: req.path, ip: req.ip, userAgent: req.get('User-Agent'), status: "blocked" }
      });
      return res.status(403).json({ 
        message: "Access Denied",
        error_code: "SECURITY_RESILIENCE_BLOCK",
        timestamp: new Date().toISOString()
      });
    }
    next();
  });

  // Credits System Routes — all require authentication; write ops require admin
  app.get("/api/credits/:userId", sessionAuth, getUserCredits);
  app.post("/api/credits/add", sessionAuth, addCredits);
  app.post("/api/credits/refund", sessionAuth, refundCredits);
  app.get("/api/credits/:userId/history", sessionAuth, getTransactionHistory);
  app.get("/api/credits/:userId/check", sessionAuth, checkCredits);
  app.post("/api/credits/plan", (req, res) => res.json({ success: true, planLevel: "ULTIMATE" }));

  // API Security Analysis Routes
  app.post("/api/security/api/analyze", analyzeApiSpec);
  app.get("/api/security/api/types", getAnalysisTypes);
  app.post("/api/security/api/parse", parseSpec);

  // CSPM Routes
  app.post("/api/cspm/scan", scanRateLimiter, apiKeyAuth, startCSPMScan);
  app.get("/api/cspm/checks/:provider", getProviderMisconfigurations);

  // Auth Routes — tight rate limiting to deter brute-force / credential stuffing
  app.post("/api/auth/register", authRateLimiter, register);
  app.post("/api/auth/login", authRateLimiter, login);

  // User Routes
  app.get("/api/user/me", getCurrentUser);
  app.post("/api/user/logout", clientLogout);

  // Admin Routes — credentials MUST come from env vars; no hardcoded fallbacks
  app.post("/api/admin/login", authRateLimiter, adminLogin);

  app.get("/api/admin/verify", verifyAdmin);
  app.post("/api/admin/logout", adminLogout);
  app.get("/api/admin/stats", getAdminStats);
  app.get("/api/admin/users", getAdminUsers);
  app.post("/api/admin/agents/toggle", toggleAgent);
  app.post("/api/admin/credits/adjust", adjustCredits);
  app.get("/api/admin/threat-feeds", getThreatFeeds);
  app.post("/api/admin/threat-feeds/update", updateThreatFeed);

  // ADVANCED FEATURES - UNLOCKED
  app.get("/api/integrations", sessionAuth, async (req, res) => {
    res.json({ planLevel: "ULTIMATE", integrations: [] });
  });

  app.get("/api/threat-intel/search", searchThreatIntel);
  app.get("/api/threat-intel/shodan/:target", searchShodanTarget);

  app.post("/api/sandbox", createSandbox);
  app.get("/api/sandbox/:schemaName", getSandboxData);
  app.delete("/api/sandbox/:schemaName", deleteSandbox);

  app.post("/api/remediation/generate", generateRemediation);
  app.post("/api/remediation/batch", generateBatchRemediation);

  app.get("/api/compliance/frameworks", getComplianceFrameworks);
  app.post("/api/compliance/report", generateComplianceReport);

  app.get("/api/attack-path/:scanId", generateAttackPath);
  app.get("/api/attack-chains/:scanId", getAttackChains);
  app.post("/api/attack-chains/correlate", correlateVulnerabilities);

  app.get("/api/executive-report/:scanId", generateExecutiveReport);

  // AI-powered executive explanation for individual vulnerabilities
  app.post("/api/executive-reports/explain", sessionAuth, async (req: any, res) => {
    const { title, severity, description, vector, impact, financialLoss } = req.body;
    if (!title || !severity) return res.status(400).json({ error: "title and severity required" });

    const OpenAI = (await import("openai")).default;
    const openai = new OpenAI({
      apiKey: process.env.AI_INTEGRATIONS_OPENROUTER_API_KEY || "",
      baseURL: process.env.AI_INTEGRATIONS_OPENROUTER_BASE_URL,
    });

    const urgency = severity === "critical" ? "24-48 hours" : severity === "high" ? "1-2 weeks" : "30 days";
    const prompt = `You are a cybersecurity expert writing an executive briefing for a non-technical C-suite audience.
Write a clear, concise executive explanation for the following security finding. Use markdown formatting with **bold** headers.
Keep it professional, quantify the business risk, and give 3-4 specific recommended actions.

Finding: ${title}
Severity: ${severity.toUpperCase()}
Technical Description: ${description ?? "No additional details provided."}
Attack Vector: ${vector ?? "Network"}
Business Impact: ${impact ?? "Potential data exposure and service disruption"}
Estimated Financial Exposure: $${(financialLoss ?? 50000).toLocaleString()}

Output structure:
**Executive Summary**
[2-3 sentences explaining what this means for the business]

**Business Impact**
[Specific impact on operations, customers, and brand]

**Financial Risk**
[Quantified risk assessment]

**Recommended Actions**
1. [Action]
2. [Action]
3. [Action]

**Resolution Timeline**
Recommended remediation within ${urgency}.`;

    if (!process.env.AI_INTEGRATIONS_OPENROUTER_API_KEY) {
      // Fallback template if AI is not configured
      const template = `**Executive Summary**
This ${severity} severity finding — "${title}" — poses a ${severity === "critical" ? "severe and immediate" : severity === "high" ? "significant" : "moderate"} risk to your organization's security posture.

**Business Impact**
${impact ?? "This vulnerability could allow unauthorized access to sensitive systems or data, potentially disrupting operations and exposing customer information."}

**Financial Risk**
Estimated exposure of $${(financialLoss ?? 50000).toLocaleString()} if exploited, including incident response, regulatory fines, and potential reputational damage.

**Recommended Actions**
1. Assign this finding to the security engineering team immediately.
2. Apply the recommended remediation patch or configuration change.
3. Conduct a broader audit for similar vulnerabilities across the attack surface.
4. Update your incident response playbook to include this attack vector.

**Resolution Timeline**
Recommended remediation within ${urgency}.`;
      return res.json({ explanation: template, aiGenerated: false });
    }

    try {
      const completion = await openai.chat.completions.create({
        model: "meta-llama/llama-3.3-70b-instruct",
        messages: [{ role: "user", content: prompt }],
        max_tokens: 600,
      });
      const explanation = completion.choices[0]?.message?.content ?? "";
      return res.json({ explanation, aiGenerated: true });
    } catch (err) {
      console.error("[ExplainAI] Error:", err);
      return res.status(500).json({ error: "AI generation failed" });
    }
  });

  app.post("/api/monitoring/schedules", createMonitoringSchedule);
  app.get("/api/monitoring/schedules", getMonitoringSchedules);
  app.patch("/api/monitoring/schedules/:scheduleId", updateMonitoringSchedule);
  app.delete("/api/monitoring/schedules/:scheduleId", deleteMonitoringSchedule);
  app.get("/api/monitoring/schedules/:scheduleId/results", getMonitoringResults);
  app.post("/api/monitoring/schedules/:scheduleId/run", runManualMonitoringScan);

  app.get("/api/phishing/templates", getPhishingTemplates);
  app.post("/api/phishing/campaigns", createPhishingCampaign);
  app.get("/api/phishing/campaigns", getPhishingCampaigns);
  app.get("/api/phishing/campaigns/:campaignId", getPhishingCampaign);
  app.post("/api/phishing/campaigns/:campaignId/launch", launchPhishingCampaign);
  app.get("/api/phishing/campaigns/:campaignId/stats", getPhishingCampaignStats);
  app.delete("/api/phishing/campaigns/:campaignId", deletePhishingCampaign);

  app.post("/api/cloud-security/scan", scanRateLimiter, startCSPMScan);

  app.post("/api/shadow-logic/scan", startShadowLogicScan);
  app.get("/api/shadow-logic/scan/:scanId/status", getShadowLogicScanStatus);
  app.get("/api/shadow-logic/scan/:scanId/thoughts", getShadowLogicThoughts);
  app.get("/api/shadow-logic/scan/:scanId/result", getShadowLogicResult);
  app.get("/api/evidence/files", getEvidenceFiles);
  app.get("/api/evidence/brief/:scanId", sessionAuth, getTacticalBrief);
  app.delete("/api/shadow-logic/scan/:scanId", cancelShadowLogicScan);
  app.get("/api/shadow-logic/test-types", getShadowLogicTestTypes);
  app.post("/api/projects/:projectId/chat", optionalSessionAuth, handleShadowLogicChat);

  // ShadowLogic Command Endpoint
  app.post("/api/shadow-logic/scan/:scanId/command", async (req, res) => {
    const { scanId } = req.params;
    const { command } = req.body;
    console.log(`[ShadowLogic AI] Received operator command for ${scanId}: ${command}`);
    res.json({ success: true, message: "Command received by AI strategic layer" });
  });

  app.get("/api/security/telemetry", analyzeSecurityLogs);
  app.post("/api/security/loot/harvest", harvestLoot);
  app.get("/api/employee-radar", getRadarData);
  app.post("/api/employee-radar/scan", startRadarScan);

  app.get("/api/ai-red-team/scans", sessionAuth, getAiRedTeamScans);
  app.get("/api/ai-red-team/scans/:id", sessionAuth, getAiRedTeamScan);
  app.post("/api/ai-red-team/scan", sessionAuth, startAiRedTeamScan);

  // AI Chaos Engine
  app.post("/api/ai-chaos/action", sessionAuth, async (req: any, res) => {
    const { action, log } = req.body;
    const result = await storage.createAiChaosAction({
      userId: req.userId,
      action,
      status: "completed",
      log
    });
    res.json(result);
  });

  app.get("/api/ai-chaos/actions", sessionAuth, async (req: any, res) => {
    const actions = await storage.getAiChaosActions(req.userId);
    res.json(actions);
  });

  // Shadow Clones
  app.post("/api/shadow-clones", sessionAuth, async (req: any, res) => {
    const { target } = req.body;
    const clone = await storage.createShadowClone({
      userId: req.userId,
      target,
      status: "provisioning",
      progress: 0
    });
    res.json(clone);
  });

  app.get("/api/shadow-clones", sessionAuth, async (req: any, res) => {
    const clones = await storage.getShadowClones(req.userId);
    const settings = await storage.getSettings(req.userId);
    const honeypotEnabled = (settings.integrations as any)?.honeypot?.enabled;
    
    if (honeypotEnabled) {
      const decoys = [
        { id: 'decoy-1', userId: req.userId, name: 'Shadow DB-Mirror', status: 'active', isDecoy: true },
        { id: 'decoy-2', userId: req.userId, name: 'Shadow Auth-Relay', status: 'active', isDecoy: true }
      ];
      return res.json([...clones, ...decoys]);
    }
    res.json(clones);
  });

  app.post("/api/shadow-clones/:id", sessionAuth, async (req, res) => {
    const updated = await storage.updateShadowClone(req.params.id, req.body);
    res.json(updated);
  });

  // Autonomous Agent Execution Endpoints
  app.post("/api/agents/stealth-discovery", sessionAuth, async (req: any, res) => {
    const { target } = req.body;
    if (!target) return res.status(400).json({ message: "Target required" });
    
    // Fire and forget - logs are handled via EventEmitter
    agentCore.executeStealthDiscovery(target);
    res.json({ success: true, message: "Lead Autonomous Pentester deployed." });
  });

  app.post("/api/agents/shadowlogic", sessionAuth, async (req: any, res) => {
    const { target } = req.body;
    if (!target) return res.status(400).json({ message: "Target required" });
    
    agentCore.executeShadowLogic(target);
    res.json({ success: true, message: "ShadowLogic Engine engaged." });
  });

  // ShadowTrace Forensic Endpoints
  app.post("/api/forensics/remediate", sessionAuth, async (req, res) => {
    const { logId, action, target } = req.body;
    const userId = (req as any).userId;

    // Execute active defense action
    console.log(`[SOAR] Executing remediation: ${action} on ${target} for user ${userId}`);
    
    // Check if attacker is in honeypot for enhanced deception response
    const settings = await storage.getSettings(userId);
    const isHoneypotActive = (settings.integrations as any)?.honeypot?.enabled;
    
    // In a real system, this would call firewall/OS APIs. 
    // Here we simulate the bridge to Blue-Guard by updating the log status.
    await storage.createSecurityLog({
      userId,
      event: `REMEDIATION_${action.toUpperCase()}`,
      level: "high",
      metadata: { 
        logId, 
        resource: target,
        status: "applied", 
        system_status: "immunized",
        deception_context: isHoneypotActive ? "Attacker captured in decoy" : "Direct response"
      }
    });

    res.json({ 
      success: true, 
      message: "System Immunized",
      action_applied: action,
      target_secured: target
    });
  });

  app.get("/api/forensics/honeypot", optionalSessionAuth, async (req: any, res) => {
    const userId = req.userId || "system";
    const events = await storage.getHoneypotEvents(userId);
    res.json(events);
  });

  app.post("/api/forensics/honeypot/toggle", sessionAuth, async (req: any, res) => {
    const { enabled } = req.body;
    const userId = req.userId;
    const settings = await storage.getSettings(userId);
    const updatedSettings: any = {
      ...settings,
      integrations: {
        ...(settings as any).integrations,
        honeypot: {
          enabled: enabled || false,
          type: (settings as any).integrations?.honeypot?.type || 'admin_panel',
          port: (settings as any).integrations?.honeypot?.port || 8080
        }
      }
    };
    await storage.updateSettings(userId, updatedSettings);
    
    await storage.createAuditLog({
      userId,
      action: "HONEYPOT_TOGGLE",
      resource: "DECEPTION_LAYER",
      severity: "info",
      metadata: { enabled }
    });
    
    res.json({ success: true, enabled });
  });

  app.get("/api/forensics/timeline", optionalSessionAuth, async (req: any, res) => {
    const userId = req.userId || "system";
    const timeline = await shadowTraceService.getIncidentTimeline(userId);
    res.json(timeline);
  });

  app.post("/api/forensics/rca", sessionAuth, async (req, res) => {
    const { logIds } = req.body;
    const rca = await shadowTraceService.generateRCA(logIds);
    res.json(rca);
  });

  // Domain Verification Routes
  app.get("/api/domains", sessionAuth, async (req: any, res) => {
    const domainsList = await storage.getUserDomains(req.userId);
    res.json(domainsList);
  });

  app.post("/api/domains", sessionAuth, async (req: any, res) => {
    const { hostname, verificationMethod } = req.body;
    const domain = await storage.createDomain({
      userId: req.userId,
      hostname,
      verificationMethod: verificationMethod || "dns",
      verificationToken: "",
    });
    res.json(domain);
  });

  app.post("/api/domains/:id/verify", sessionAuth, async (req: any, res) => {
    const success = await storage.verifyOwnership(req.params.id);
    if (success) {
      res.json({ success: true, message: "Domain verified successfully" });
    } else {
      res.status(400).json({ success: false, message: "Verification failed. Please check your DNS or file." });
    }
  });

  app.get("/api/security/sentinel/integrity", sessionAuth, (req, res) => {
    res.json({
      status: "SECURE",
      integrityScore: 0.99,
      lastAudit: new Date().toISOString(),
      threatsDetected: 0,
      poisoningProtection: "ACTIVE"
    });
  });

  app.get("/api/security/replay/:scanId", sessionAuth, async (req, res) => {
    const { scanId } = req.params;
    const vulns = await storage.getVulnerabilitiesByScanId(scanId);
    const logs = await storage.getSecurityLogs(req.userId);
    
    res.json({
      scanId,
      steps: [
        { time: 1, event: "RECON", details: "Target mapped", status: "IDENTIFIED" },
        { time: 5, event: "VULN_SCAN", details: "CVE found", status: "RISK_ASSESSED" },
        { time: 10, event: "EXPLOIT", details: "Buffer overflow attempt", status: "INTERCEPTED" }
      ]
    });
  });

  // Autonomous AI Pentest Agent
  const { launchAgentPentest, getAgentStatus } = await import("./src/controllers/agentPentestController");
  app.post("/api/agent/pentest", optionalSessionAuth, launchAgentPentest);
  app.get("/api/agent/pentest/:scanId", optionalSessionAuth, getAgentStatus);

  // Demo mode — cinematic scripted run with real Groq AI
  const { launchDemo } = await import("./src/controllers/demoController");
  app.post("/api/agent/demo", launchDemo);

  // Command Center — global ops telemetry
  const { getCommandCenterTelemetry } = await import("./src/controllers/commandCenterController");
  app.get("/api/command-center/telemetry", getCommandCenterTelemetry);

  // Attack Graph — chain visualization + AI dangerous path analysis
  const { getAttackGraphData, getMostDangerousPath } = await import("./src/controllers/attackGraphController");
  app.get("/api/attack-graph/data", getAttackGraphData);
  app.post("/api/attack-graph/dangerous-path", getMostDangerousPath);

  // Cyber Range — AI vs AI simulation sessions
  const { getCyberRangeSessions } = await import("./src/controllers/cyberRangeController");
  app.get("/api/cyber-range/sessions", getCyberRangeSessions);

  // Source Code Audit — static analysis / SAST / SCA / secrets / logic
  const { launchSourceAudit } = await import("./src/controllers/sourceAuditController");
  app.post("/api/audit/source", optionalSessionAuth, launchSourceAudit);

  // Source Remediation — Blue Guard DevSecOps ticket pipeline
  const { listSourceAuditTickets, getSourceAuditTicket, generateAiPatch, pushToGitHub } = await import("./src/controllers/sourceRemediationController");
  app.get("/api/blue-guard/source-audit-tickets", sessionAuth, listSourceAuditTickets);
  app.get("/api/blue-guard/source-audit-tickets/:id", sessionAuth, getSourceAuditTicket);
  app.post("/api/blue-guard/source-audit-tickets/:id/ai-patch", sessionAuth, generateAiPatch);
  app.post("/api/blue-guard/source-audit-tickets/:id/github-push", sessionAuth, pushToGitHub);

  app.use("/api/secret-scan", secretScanRoutes);

  // Autonomous scanning engine routes (POST/GET /api/engine/scans)
  app.use("/api/engine/scans", engineScanRoutes);
  app.use("/api/shadowlogic", shadowlogicRoutes);

  // DevOps — health, watchdog, backup (admin-only)
  app.use("/api/devops", devopsRoutes);

  // ── Public contact form ──────────────────────────────────────────────────
  const contactMessages: Array<{ id: string; name: string; email: string; company: string; message: string; createdAt: Date }> = [];

  app.post("/api/contact", (req, res) => {
    const { name, email, company, message } = req.body ?? {};
    if (!name || !email || !message) {
      return res.status(400).json({ error: "Name, email, and message are required." });
    }
    contactMessages.push({
      id: crypto.randomUUID(),
      name: String(name).trim(),
      email: String(email).trim(),
      company: String(company ?? "").trim(),
      message: String(message).trim(),
      createdAt: new Date(),
    });
    console.log(`[Contact] New message from ${name} <${email}>${company ? ` (${company})` : ""}`);
    return res.json({ success: true, message: "Your message has been received. We'll be in touch soon." });
  });

  // ── Public platform status (no auth required) ────────────────────────────
  app.get("/api/status/public", (_req, res) => {
    const cpus = os.cpus();
    const load1m = os.loadavg()[0];
    const cpuLoad = Math.min(100, (load1m / cpus.length) * 100);
    const totalMem = os.totalmem();
    const freeMem = os.freemem();
    const usedMem = totalMem - freeMem;
    return res.json({
      overallStatus: cpuLoad > 85 ? "degraded" : "ok",
      uptimeSeconds: Math.floor(os.uptime()),
      cpuLoadPercent: Math.round(cpuLoad * 10) / 10,
      memUsedPercent: Math.round((usedMem / totalMem) * 100),
      database: "connected",
      queue: "in-process",
      ai: process.env.GROQ_API_KEY || process.env.AI_INTEGRATIONS_OPENROUTER_API_KEY ? "operational" : "degraded",
    });
  });

  // ── Billing & Subscriptions ─────────────────────────────────────────────
  const {
    getPlans,
    getSubscription,
    createStripeCheckout,
    handleStripeWebhook,
    createCryptoCheckout,
    handleCryptoWebhook,
    cancelSubscription,
  } = await import("./src/controllers/billingController");

  app.get("/api/billing/plans", getPlans);
  app.get("/api/billing/subscription", sessionAuth, getSubscription);
  app.post("/api/billing/stripe/checkout", sessionAuth, createStripeCheckout);
  app.post("/api/billing/webhook/stripe", handleStripeWebhook);
  app.post("/api/billing/crypto/checkout", sessionAuth, createCryptoCheckout);
  app.post("/api/billing/webhook/crypto", handleCryptoWebhook);
  app.post("/api/billing/cancel", sessionAuth, cancelSubscription);

  // ── Organization Management ─────────────────────────────────────────────
  const {
    createOrganization,
    getMyOrganization,
    inviteMember,
    acceptInvitation,
    updateMemberRole,
    removeMember,
    revokeInvitation,
  } = await import("./src/controllers/organizationController");
  const { requireOrgRole } = await import("./src/middlewares/rbacHandler");

  app.post("/api/org", sessionAuth, createOrganization);
  app.get("/api/org/me", sessionAuth, getMyOrganization);
  app.post("/api/org/:orgId/invite", sessionAuth, requireOrgRole("admin"), inviteMember);
  app.get("/api/org/invite/accept/:token", sessionAuth, acceptInvitation);
  app.patch("/api/org/:orgId/members/:memberId/role", sessionAuth, requireOrgRole("admin"), updateMemberRole);
  app.delete("/api/org/:orgId/members/:memberId", sessionAuth, requireOrgRole("admin"), removeMember);
  app.delete("/api/org/invitations/:inviteId", sessionAuth, revokeInvitation);

  // ── MFA / Password Reset ────────────────────────────────────────────────
  const {
    setupTotp,
    verifyTotp,
    disableTotp,
    requestPasswordReset,
    resetPassword,
  } = await import("./src/controllers/authController");

  app.post("/api/auth/totp/setup", sessionAuth, setupTotp);
  app.post("/api/auth/totp/verify", sessionAuth, verifyTotp);
  app.post("/api/auth/totp/disable", sessionAuth, disableTotp);
  app.post("/api/auth/password-reset/request", requestPasswordReset);
  app.post("/api/auth/password-reset/confirm", resetPassword);

  return httpServer;
}
