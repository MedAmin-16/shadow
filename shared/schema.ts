import { pgTable, text, varchar, integer, timestamp, jsonb, serial, boolean, pgEnum } from "drizzle-orm/pg-core";
import { createInsertSchema } from "drizzle-zod";
import { z } from "zod";
import { sql } from "drizzle-orm";

export const users = pgTable("users", {
  id: varchar("id").primaryKey().default(sql`gen_random_uuid()`),
  email: varchar("email", { length: 255 }).notNull().unique(),
  username: varchar("username", { length: 100 }).notNull().unique(),
  password_hash: varchar("password_hash", { length: 255 }).notNull(),
  full_name: varchar("full_name", { length: 255 }),
  avatar_url: text("avatar_url"),
  settings: jsonb("settings").$type<UserSettings>(),
  status: varchar("status", { length: 50 }).default("active"),
  email_verified: boolean("email_verified").default(false),
  two_factor_enabled: boolean("two_factor_enabled").default(false),
  totp_secret: varchar("totp_secret", { length: 255 }),
  totp_verified: boolean("totp_verified").default(false),
  current_step: varchar("current_step", { length: 50 }).default("start"),
  session_integrity_token: varchar("session_integrity_token", { length: 255 }),
  isAdmin: boolean("is_admin").default(false),
  created_at: timestamp("created_at").notNull().defaultNow(),
  updated_at: timestamp("updated_at").notNull().defaultNow(),
});

export const userCreditsTable = pgTable("user_credits", {
  userId: varchar("user_id").primaryKey().references(() => users.id),
  balance: integer("balance").notNull().default(0),
  planLevel: varchar("plan_level", { length: 50 }).notNull().default("FREE"),
  created_at: timestamp("created_at").notNull().defaultNow(),
  updated_at: timestamp("updated_at").notNull().defaultNow(),
});

export const scansTable = pgTable("scans", {
  id: varchar("id").primaryKey().default(sql`gen_random_uuid()`),
  userId: varchar("user_id").notNull().references(() => users.id),
  target: text("target").notNull(),
  scanType: varchar("scan_type", { length: 50 }).notNull(),
  status: varchar("status", { length: 50 }).notNull(),
  progress: integer("progress").notNull().default(0),
  startedAt: timestamp("started_at").notNull().defaultNow(),
  completedAt: timestamp("completed_at"),
  results: jsonb("results"),
});

export const vulnerabilitiesTable = pgTable("vulnerabilities", {
  id: varchar("id").primaryKey().default(sql`gen_random_uuid()`),
  scanId: varchar("scan_id").notNull().references(() => scansTable.id),
  userId: varchar("user_id").notNull().references(() => users.id),
  title: text("title").notNull(),
  description: text("description"),
  severity: varchar("severity", { length: 20 }).notNull(),
  status: varchar("status", { length: 20 }).notNull().default("open"),
  discoveredAt: timestamp("discovered_at").notNull().defaultNow(),
  remediatedAt: timestamp("remediated_at"),
  vector: text("vector"),
  impact: text("impact"),
  remediation: text("remediation"),
  financialLoss: integer("financial_loss").default(0),
  legalClause: text("legal_clause"),
  blueResponse: text("blue_response"),
});

export const projectsTable = pgTable("projects", {
  id: varchar("id").primaryKey().default(sql`gen_random_uuid()`),
  name: varchar("name", { length: 255 }).notNull(),
  userId: varchar("user_id").notNull().references(() => users.id),
  description: text("description"),
  created_at: timestamp("created_at").notNull().defaultNow(),
});

export const reportsTable = pgTable("reports", {
  id: varchar("id").primaryKey().default(sql`gen_random_uuid()`),
  scanId: varchar("scan_id").notNull().references(() => scansTable.id),
  userId: varchar("user_id").notNull().references(() => users.id),
  type: varchar("type", { length: 50 }).notNull(),
  date: timestamp("date").notNull().defaultNow(),
  content: text("content"),
});

export const creditTransactionsTable = pgTable("credit_transactions", {
  id: serial("id").primaryKey(),
  userId: varchar("user_id").notNull().references(() => users.id),
  amount: integer("amount").notNull(),
  transaction_type: varchar("transaction_type", { length: 50 }).notNull(),
  description: text("description"),
  timestamp: timestamp("timestamp").notNull().defaultNow(),
});

export const shadowFindingsTable = pgTable("shadow_findings", {
  id: varchar("id").primaryKey().default(sql`gen_random_uuid()`),
  scanId: varchar("scan_id").notNull().references(() => scansTable.id),
  target: text("target").notNull(),
  type: varchar("type", { length: 100 }).notNull(),
  severity: varchar("severity", { length: 20 }).notNull(),
  evidence: text("evidence"),
  discoveredAt: timestamp("discovered_at").notNull().defaultNow(),
});

export const aiRedTeamScansTable = pgTable("ai_red_team_scans", {
  id: varchar("id").primaryKey().default(sql`gen_random_uuid()`),
  userId: varchar("user_id").notNull().references(() => users.id),
  target: text("target").notNull(),
  status: varchar("status", { length: 50 }).notNull(),
  startedAt: timestamp("started_at").notNull().defaultNow(),
  results: jsonb("results"),
});

export const aiChaosEngineTable = pgTable("ai_chaos_engine", {
  id: varchar("id").primaryKey().default(sql`gen_random_uuid()`),
  userId: varchar("user_id").notNull().references(() => users.id),
  action: text("action").notNull(),
  target: text("target").notNull(),
  result: text("result"),
  createdAt: timestamp("created_at").notNull().defaultNow(),
});

export const shadowCloneTable = pgTable("shadow_clones", {
  id: varchar("id").primaryKey().default(sql`gen_random_uuid()`),
  userId: varchar("user_id").notNull().references(() => users.id),
  name: varchar("name", { length: 255 }).notNull(),
  status: varchar("status", { length: 50 }).notNull(),
  createdAt: timestamp("created_at").notNull().defaultNow(),
});

export const honeypotEventsTable = pgTable("honeypot_events", {
  id: varchar("id").primaryKey().default(sql`gen_random_uuid()`),
  userId: varchar("user_id").notNull().references(() => users.id),
  eventType: varchar("event_type", { length: 100 }).notNull(),
  sourceIp: varchar("source_ip", { length: 50 }),
  timestamp: timestamp("timestamp").notNull().defaultNow(),
  data: jsonb("data"),
});

export const shadowAuditTable = pgTable("shadow_audit", {
  id: varchar("id").primaryKey().default(sql`gen_random_uuid()`),
  userId: varchar("user_id").notNull().references(() => users.id),
  action: text("action").notNull(),
  resource: text("resource"),
  severity: varchar("severity", { length: 20 }),
  metadata: jsonb("metadata"),
  timestamp: timestamp("timestamp").notNull().defaultNow(),
});

export const auditLogsTable = shadowAuditTable;

export const reportSchedulesTable = pgTable("report_schedules", {
  id: varchar("id").primaryKey().default(sql`gen_random_uuid()`),
  userId: varchar("user_id").notNull().references(() => users.id),
  scanId: varchar("scan_id").notNull().references(() => scansTable.id),
  frequency: varchar("frequency", { length: 20 }).notNull(),
  recipients: text("recipients").notNull(),
  isActive: boolean("is_active").default(true),
  lastSentAt: timestamp("last_sent_at"),
  nextRunAt: timestamp("next_run_at"),
});

export const apiKeysTable = pgTable("api_keys", {
  id: varchar("id").primaryKey().default(sql`gen_random_uuid()`),
  userId: varchar("user_id").notNull().references(() => users.id),
  key: varchar("key", { length: 255 }).notNull().unique(),
  name: varchar("name", { length: 100 }),
  isActive: boolean("is_active").notNull().default(true),
  createdAt: timestamp("created_at").notNull().defaultNow(),
  lastUsedAt: timestamp("last_used_at"),
});

export const phishingCampaignsTable = pgTable("phishing_campaigns", {
  id: varchar("id").primaryKey().default(sql`gen_random_uuid()`),
  userId: varchar("user_id").notNull().references(() => users.id),
  name: varchar("name", { length: 255 }).notNull(),
  status: varchar("status", { length: 50 }).notNull(),
  templateId: varchar("template_id"),
  targets: jsonb("targets"),
  stats: jsonb("stats"),
  createdAt: timestamp("created_at").notNull().defaultNow(),
});

export const monitoringSchedulesTable = pgTable("monitoring_schedules", {
  id: varchar("id").primaryKey().default(sql`gen_random_uuid()`),
  userId: varchar("user_id").notNull().references(() => users.id),
  target: text("target").notNull(),
  frequency: varchar("frequency", { length: 50 }).notNull(),
  lastRunAt: timestamp("last_run_at"),
  nextRunAt: timestamp("next_run_at"),
  isActive: boolean("is_active").default(true),
});

export const complianceReportsTable = pgTable("compliance_reports", {
  id: varchar("id").primaryKey().default(sql`gen_random_uuid()`),
  userId: varchar("user_id").notNull().references(() => users.id),
  scanId: varchar("scan_id").references(() => scansTable.id),
  framework: varchar("framework", { length: 100 }).notNull(),
  status: varchar("status", { length: 50 }).notNull(),
  score: integer("score"),
  data: jsonb("data"),
  createdAt: timestamp("created_at").notNull().defaultNow(),
});

export const sandboxesTable = pgTable("sandboxes", {
  id: varchar("id").primaryKey().default(sql`gen_random_uuid()`),
  userId: varchar("user_id").notNull().references(() => users.id),
  name: varchar("name", { length: 255 }).notNull(),
  status: varchar("status", { length: 50 }).notNull(),
  config: jsonb("config"),
  createdAt: timestamp("created_at").notNull().defaultNow(),
});

export const exploiterTestsTable = pgTable("exploiter_tests", {
  id: varchar("id").primaryKey().default(sql`gen_random_uuid()`),
  userId: varchar("user_id").notNull().references(() => users.id),
  target: text("target").notNull(),
  vector: varchar("vector", { length: 100 }).notNull(),
  status: varchar("status", { length: 50 }).notNull(),
  findings: jsonb("findings"),
  timestamp: timestamp("timestamp").notNull().defaultNow(),
});

export const threatIntelTable = pgTable("threat_intel", {
  id: varchar("id").primaryKey().default(sql`gen_random_uuid()`),
  query: text("query").notNull(),
  results: jsonb("results"),
  createdAt: timestamp("created_at").notNull().defaultNow(),
});

export const employeeRiskRadarTable = pgTable("employee_risk_radar", {
  id: varchar("id").primaryKey().default(sql`gen_random_uuid()`),
  userId: varchar("user_id").notNull().references(() => users.id),
  employeeName: varchar("employee_name", { length: 255 }).notNull(),
  riskScore: integer("risk_score").notNull(),
  lastScanAt: timestamp("last_scan_at").notNull().defaultNow(),
});

export const leakedEmailsTable = pgTable("leaked_emails", {
  id: varchar("id").primaryKey().default(sql`gen_random_uuid()`),
  email: varchar("email", { length: 255 }).notNull(),
  source: varchar("source", { length: 255 }),
  leakedAt: timestamp("leaked_at"),
});

export const apiSecuritySpecsTable = pgTable("api_security_specs", {
  id: varchar("id").primaryKey().default(sql`gen_random_uuid()`),
  userId: varchar("user_id").notNull().references(() => users.id),
  name: varchar("name", { length: 255 }).notNull(),
  spec: text("spec").notNull(),
  analysis: jsonb("analysis"),
  createdAt: timestamp("created_at").notNull().defaultNow(),
});

export const securityLogsTable = pgTable("security_logs", {
  id: varchar("id").primaryKey().default(sql`gen_random_uuid()`),
  userId: varchar("user_id").references(() => users.id),
  event: text("event").notNull(),
  level: varchar("level", { length: 20 }).notNull(),
  metadata: jsonb("metadata"),
  timestamp: timestamp("timestamp").notNull().defaultNow(),
});

export const cloudAssetsTable = pgTable("cloud_assets", {
  id: varchar("id").primaryKey().default(sql`gen_random_uuid()`),
  userId: varchar("user_id").notNull().references(() => users.id),
  provider: varchar("provider", { length: 50 }).notNull(),
  assetType: varchar("asset_type", { length: 100 }).notNull(),
  config: jsonb("config"),
  status: varchar("status", { length: 50 }),
});

export const domains = pgTable("domains", {
  id: varchar("id").primaryKey().default(sql`gen_random_uuid()`),
  userId: varchar("user_id").notNull().references(() => users.id),
  hostname: varchar("hostname", { length: 255 }).notNull(),
  isVerified: boolean("is_verified").default(false),
  verificationToken: varchar("verification_token", { length: 255 }),
  verifiedAt: timestamp("verified_at"),
  createdAt: timestamp("created_at").notNull().defaultNow(),
});

export type UserSettings = {
  notifications: { email: boolean; criticalAlerts: boolean; weeklyReports: boolean; scanComplete: boolean };
  profile: { name: string; email: string };
  company: { name: string; website: string };
};

export type User = typeof users.$inferSelect;
export type InsertUser = typeof users.$inferInsert;
export type UserCredits = typeof userCreditsTable.$inferSelect;
export type DbScan = typeof scansTable.$inferSelect;
export type InsertScan = typeof scansTable.$inferInsert;
export type Vulnerability = typeof vulnerabilitiesTable.$inferSelect;
export type InsertVulnerability = typeof vulnerabilitiesTable.$inferInsert;
export type Project = typeof projectsTable.$inferSelect & { assetCount: number; lastScanDate: string; securityScore: number };
export type InsertProject = typeof projectsTable.$inferInsert;
export type Report = typeof reportsTable.$inferSelect;
export type Activity = { id: string; type: string; message: string; timestamp: string; userId: string };
export type Domain = typeof domains.$inferSelect;
export type InsertDomain = typeof domains.$inferInsert;
export type ShadowFinding = typeof shadowFindingsTable.$inferSelect;
export type InsertShadowFinding = typeof shadowFindingsTable.$inferInsert;
export type AiRedTeamScan = typeof aiRedTeamScansTable.$inferSelect;
export type InsertAiRedTeamScan = typeof aiRedTeamScansTable.$inferInsert;
export type AiChaosEngine = typeof aiChaosEngineTable.$inferSelect;
export type InsertAiChaosEngine = typeof aiChaosEngineTable.$inferInsert;
export type ShadowClone = typeof shadowCloneTable.$inferSelect;
export type InsertShadowClone = typeof shadowCloneTable.$inferInsert;
export type HoneypotEvent = typeof honeypotEventsTable.$inferSelect;
export type InsertHoneypotEvent = typeof honeypotEventsTable.$inferInsert;
export type ForensicLog = { id: string; userId: string; action: string; timestamp: Date };
export type InsertForensicLog = { userId: string; action: string; timestamp?: Date };

export const insertUserSchema = createInsertSchema(users);
export const insertScanSchema = createInsertSchema(scansTable);
export const insertVulnerabilitySchema = createInsertSchema(vulnerabilitiesTable);
export const insertProjectSchema = createInsertSchema(projectsTable);
export const insertDomainSchema = createInsertSchema(domains);
export const insertShadowFindingSchema = createInsertSchema(shadowFindingsTable);
export const insertAiRedTeamScanSchema = createInsertSchema(aiRedTeamScansTable);
export const insertAiChaosEngineSchema = createInsertSchema(aiChaosEngineTable);
export const insertShadowCloneSchema = createInsertSchema(shadowCloneTable);
export const insertHoneypotEventSchema = createInsertSchema(honeypotEventsTable);
export const insertReportScheduleSchema = createInsertSchema(reportSchedulesTable);
export const insertApiKeysSchema = createInsertSchema(apiKeysTable);
export const insertPhishingCampaignSchema = createInsertSchema(phishingCampaignsTable);
export const insertMonitoringScheduleSchema = createInsertSchema(monitoringSchedulesTable);
export const insertComplianceReportSchema = createInsertSchema(complianceReportsTable);
export const insertSandboxSchema = createInsertSchema(sandboxesTable);
export const insertExploiterTestSchema = createInsertSchema(exploiterTestsTable);
export const insertThreatIntelSchema = createInsertSchema(threatIntelTable);
export const insertEmployeeRiskRadarSchema = createInsertSchema(employeeRiskRadarTable);
export const insertLeakedEmailSchema = createInsertSchema(leakedEmailsTable);
export const insertApiSecuritySpecSchema = createInsertSchema(apiSecuritySpecsTable);
export const insertSecurityLogSchema = createInsertSchema(securityLogsTable);
export const mtdLogsTable = pgTable("mtd_logs", {
  id: varchar("id").primaryKey().default(sql`gen_random_uuid()`),
  userId: varchar("user_id").notNull().references(() => users.id),
  containerId: text("container_id").notNull(),
  oldPort: integer("old_port"),
  newPort: integer("new_port"),
  oldIp: text("old_ip"),
  newIp: text("new_ip"),
  timestamp: timestamp("timestamp").notNull().defaultNow(),
  status: varchar("status", { length: 50 }).notNull(),
});

export type MtdLog = typeof mtdLogsTable.$inferSelect;
export type InsertMtdLog = typeof mtdLogsTable.$inferInsert;
export const ashLogsTable = pgTable("ash_logs", {
  id: varchar("id").primaryKey().default(sql`gen_random_uuid()`),
  userId: varchar("user_id").notNull().references(() => users.id),
  action: text("action").notNull(),
  status: varchar("status", { length: 50 }).notNull(),
  snapshotId: text("snapshot_id"),
  message: text("message"),
  timestamp: timestamp("timestamp").notNull().defaultNow(),
});

export const interdictionLogsTable = pgTable("interdiction_logs", {
  id: varchar("id").primaryKey().default(sql`gen_random_uuid()`),
  userId: varchar("user_id").notNull().references(() => users.id),
  ip: varchar("ip", { length: 50 }).notNull(),
  method: varchar("method", { length: 20 }).notNull(), // XDP or iptables
  latencySaved: varchar("latency_saved", { length: 20 }),
  timestamp: timestamp("timestamp").notNull().defaultNow(),
});

export const sentinelHealthTable = pgTable("sentinel_health", {
  id: varchar("id").primaryKey().default(sql`gen_random_uuid()`),
  userId: varchar("user_id").notNull().references(() => users.id),
  status: varchar("status", { length: 50 }).notNull(),
  currentHash: text("current_hash"),
  message: text("message"),
  timestamp: timestamp("timestamp").notNull().defaultNow(),
});

export type AshLog = typeof ashLogsTable.$inferSelect;
export type InsertAshLog = typeof ashLogsTable.$inferInsert;
export const insertAshLogSchema = createInsertSchema(ashLogsTable);

export type InterdictionLog = typeof interdictionLogsTable.$inferSelect;
export type InsertInterdictionLog = typeof interdictionLogsTable.$inferInsert;
export const insertInterdictionLogSchema = createInsertSchema(interdictionLogsTable);

export type SentinelHealth = typeof sentinelHealthTable.$inferSelect;
export type InsertSentinelHealth = typeof sentinelHealthTable.$inferInsert;
export const insertSentinelHealthSchema = createInsertSchema(sentinelHealthTable);

export const decoysTable = pgTable("decoys", {
  id: varchar("id").primaryKey().default(sql`gen_random_uuid()`),
  userId: varchar("user_id").notNull().references(() => users.id),
  name: varchar("name", { length: 255 }).notNull(),
  type: varchar("type", { length: 50 }).notNull(), // API, DB
  status: varchar("status", { length: 50 }).notNull().default("active"),
  createdAt: timestamp("created_at").notNull().defaultNow(),
});

export const deceptionLogsTable = pgTable("deception_logs", {
  id: varchar("id").primaryKey().default(sql`gen_random_uuid()`),
  userId: varchar("user_id").notNull().references(() => users.id),
  decoyId: varchar("decoy_id").notNull().references(() => decoysTable.id),
  command: text("command").notNull(),
  sourceIp: varchar("source_ip", { length: 50 }),
  correlationId: varchar("correlation_id", { length: 100 }),
  timestamp: timestamp("timestamp").notNull().defaultNow(),
});

export const phishingThreatsTable = pgTable("phishing_threats", {
  id: varchar("id").primaryKey().default(sql`gen_random_uuid()`),
  userId: varchar("user_id").notNull().references(() => users.id),
  suspiciousLink: text("suspicious_link").notNull(),
  payloadOrigin: varchar("payload_origin", { length: 255 }),
  severity: varchar("severity", { length: 20 }).notNull(),
  status: varchar("status", { length: 50 }).notNull().default("flagged"),
  timestamp: timestamp("timestamp").notNull().defaultNow(),
});

export const supplyChainRisksTable = pgTable("supply_chain_risks", {
  id: varchar("id").primaryKey().default(sql`gen_random_uuid()`),
  userId: varchar("user_id").notNull().references(() => users.id),
  packageName: varchar("package_name", { length: 255 }).notNull(),
  version: varchar("version", { length: 50 }),
  riskType: varchar("risk_type", { length: 50 }).notNull(), // Zero-day, Vulnerable
  description: text("description"),
  timestamp: timestamp("timestamp").notNull().defaultNow(),
});

export const canaryTokensTable = pgTable("canary_tokens", {
  id: varchar("id").primaryKey().default(sql`gen_random_uuid()`),
  userId: varchar("user_id").notNull().references(() => users.id),
  name: varchar("name", { length: 255 }).notNull(),
  type: varchar("type", { length: 50 }).notNull(), // Document, URL
  token: varchar("token", { length: 255 }).notNull().unique(),
  status: varchar("status", { length: 50 }).notNull().default("active"),
  lastTriggeredAt: timestamp("last_triggered_at"),
  createdAt: timestamp("created_at").notNull().defaultNow(),
});

export type Decoy = typeof decoysTable.$inferSelect;
export type InsertDecoy = typeof decoysTable.$inferInsert;
export type DeceptionLog = typeof deceptionLogsTable.$inferSelect;
export type InsertDeceptionLog = typeof deceptionLogsTable.$inferInsert;
export type PhishingThreat = typeof phishingThreatsTable.$inferSelect;
export type InsertPhishingThreat = typeof phishingThreatsTable.$inferInsert;
export type SupplyChainRisk = typeof supplyChainRisksTable.$inferSelect;
export type InsertSupplyChainRisk = typeof supplyChainRisksTable.$inferInsert;
export type CanaryToken = typeof canaryTokensTable.$inferSelect;
export type InsertCanaryToken = typeof canaryTokensTable.$inferInsert;

export const insertDecoySchema = createInsertSchema(decoysTable);
export const insertDeceptionLogSchema = createInsertSchema(deceptionLogsTable);
export const insertPhishingThreatSchema = createInsertSchema(phishingThreatsTable);
export const insertSupplyChainRiskSchema = createInsertSchema(supplyChainRisksTable);
export const insertCanaryTokenSchema = createInsertSchema(canaryTokensTable);

export const updateSettingsSchema = z.object({
  notifications: z.object({
    email: z.boolean(),
    criticalAlerts: z.boolean(),
    weeklyReports: z.boolean(),
    scanComplete: z.boolean(),
  }).optional(),
  profile: z.object({
    name: z.string(),
    email: z.string().email(),
  }).optional(),
  company: z.object({
    name: z.string(),
    website: z.string().url(),
  }).optional(),
});

export const hasFeatureAccess = (userId: string, feature: string) => {
  return true; // Simplified for this implementation
};

export const patchesTable = pgTable("patches", {
  id: varchar("id").primaryKey().default(sql`gen_random_uuid()`),
  userId: varchar("user_id").notNull().references(() => users.id),
  vulnerabilityId: text("vulnerability_id").notNull(),
  correlationId: text("correlation_id"),
  status: varchar("status", { length: 50 }).notNull().default("pending"), 
  detectedFlaw: text("detected_flaw").notNull(),
  suggestedFix: text("suggested_fix").notNull(),
  beforeCode: text("before_code"),
  afterCode: text("after_code"),
  isAutoPatched: boolean("is_auto_patched").default(false),
  createdAt: timestamp("created_at").notNull().defaultNow(),
  appliedAt: timestamp("applied_at"),
});

export const insertPatchSchema = createInsertSchema(patchesTable);
export type Patch = typeof patchesTable.$inferSelect;
export type InsertPatch = typeof patchesTable.$inferInsert;

export const sourceAuditTicketsTable = pgTable("source_audit_tickets", {
  id: varchar("id").primaryKey().default(sql`gen_random_uuid()`),
  scanId: varchar("scan_id", { length: 255 }).notNull(),
  userId: varchar("user_id").notNull().references(() => users.id),
  severity: varchar("severity", { length: 20 }).notNull(),
  filePath: text("file_path").notNull(),
  lineNumber: integer("line_number"),
  codeSnippet: text("code_snippet"),
  vulnType: varchar("vuln_type", { length: 255 }).notNull(),
  title: text("title").notNull(),
  description: text("description"),
  aiExplanation: text("ai_explanation"),
  aiSteps: jsonb("ai_steps").$type<string[]>(),
  originalCode: text("original_code"),
  patchedCode: text("patched_code"),
  githubRepo: varchar("github_repo", { length: 255 }),
  githubBranch: varchar("github_branch", { length: 255 }),
  githubPrUrl: text("github_pr_url"),
  githubCommitSha: varchar("github_commit_sha", { length: 255 }),
  status: varchar("status", { length: 30 }).notNull().default("open"),
  createdAt: timestamp("created_at").notNull().defaultNow(),
  resolvedAt: timestamp("resolved_at"),
});

export type SourceAuditTicket = typeof sourceAuditTicketsTable.$inferSelect;
export type InsertSourceAuditTicket = typeof sourceAuditTicketsTable.$inferInsert;

// ─── Autonomous Scanning Engine ────────────────────────────────────────────

export const engineScanStatusEnum = pgEnum("engine_scan_status", [
  "pending",
  "running",
  "completed",
  "failed",
]);

export const scanResultSeverityEnum = pgEnum("scan_result_severity", [
  "critical",
  "high",
  "medium",
  "low",
  "info",
]);

/** Core scan record created when the autonomous engine queues a new job. */
export const engineScansTable = pgTable("engine_scans", {
  id: serial("id").primaryKey(),
  userId: varchar("user_id").notNull().references(() => users.id),
  targetUrl: text("target_url").notNull(),
  status: engineScanStatusEnum("status").notNull().default("pending"),
  startedAt: timestamp("started_at").defaultNow(),
  completedAt: timestamp("completed_at"),
});

/** Normalised findings produced by the scanning engine for a given scan. */
export const scanResultsTable = pgTable("scan_results", {
  id: serial("id").primaryKey(),
  scanId: integer("scan_id").notNull().references(() => engineScansTable.id),
  vulnerabilityName: text("vulnerability_name").notNull(),
  severity: scanResultSeverityEnum("severity").notNull(),
  description: text("description"),
  evidence: jsonb("evidence").$type<{ request?: string; response?: string; [key: string]: unknown }>(),
  solution: text("solution"),
});

/** Structured log stream emitted by each agent during a scan job. */
export const scanLogsTable = pgTable("scan_logs", {
  id: serial("id").primaryKey(),
  scanId: integer("scan_id").notNull().references(() => engineScansTable.id),
  agentName: text("agent_name").notNull(),
  logMessage: text("log_message").notNull(),
  timestamp: timestamp("timestamp").notNull().defaultNow(),
});

// Insert schemas
export const insertEngineScanSchema = createInsertSchema(engineScansTable).omit({ id: true });
export const insertScanResultSchema = createInsertSchema(scanResultsTable).omit({ id: true });
export const insertScanLogSchema = createInsertSchema(scanLogsTable).omit({ id: true });

// Select / insert types
export type EngineScan = typeof engineScansTable.$inferSelect;
export type InsertEngineScan = z.infer<typeof insertEngineScanSchema>;
export type ScanResult = typeof scanResultsTable.$inferSelect;
export type InsertScanResult = z.infer<typeof insertScanResultSchema>;
export type ScanLog = typeof scanLogsTable.$inferSelect;
export type InsertScanLog = z.infer<typeof insertScanLogSchema>;

// ─── Enterprise Multi-Tenancy & Monetization ───────────────────────────────

export const orgRoleEnum = pgEnum("org_role", ["owner", "admin", "member", "viewer"]);
export const subscriptionStatusEnum = pgEnum("subscription_status", ["active", "trialing", "canceled", "expired"]);
export const subscriptionTierEnum = pgEnum("subscription_tier", ["pro", "ultimate"]);
export const paymentMethodEnum = pgEnum("payment_method", ["stripe", "crypto"]);

export const organizationsTable = pgTable("organizations", {
  id: varchar("id").primaryKey().default(sql`gen_random_uuid()`),
  name: varchar("name", { length: 255 }).notNull(),
  slug: varchar("slug", { length: 100 }).notNull().unique(),
  billingEmail: varchar("billing_email", { length: 255 }),
  logoUrl: text("logo_url"),
  maxSeats: integer("max_seats").notNull().default(5),
  ownerId: varchar("owner_id").notNull().references(() => users.id),
  createdAt: timestamp("created_at").notNull().defaultNow(),
  updatedAt: timestamp("updated_at").notNull().defaultNow(),
});

export const organizationMembersTable = pgTable("organization_members", {
  id: varchar("id").primaryKey().default(sql`gen_random_uuid()`),
  organizationId: varchar("organization_id").notNull().references(() => organizationsTable.id, { onDelete: "cascade" }),
  userId: varchar("user_id").notNull().references(() => users.id, { onDelete: "cascade" }),
  role: orgRoleEnum("role").notNull().default("member"),
  joinedAt: timestamp("joined_at").notNull().defaultNow(),
});

export const invitationsTable = pgTable("invitations", {
  id: varchar("id").primaryKey().default(sql`gen_random_uuid()`),
  organizationId: varchar("organization_id").notNull().references(() => organizationsTable.id, { onDelete: "cascade" }),
  email: varchar("email", { length: 255 }).notNull(),
  role: orgRoleEnum("role").notNull().default("member"),
  token: varchar("token", { length: 255 }).notNull().unique(),
  invitedBy: varchar("invited_by").notNull().references(() => users.id),
  expiresAt: timestamp("expires_at").notNull(),
  acceptedAt: timestamp("accepted_at"),
  createdAt: timestamp("created_at").notNull().defaultNow(),
});

export const subscriptionsTable = pgTable("subscriptions", {
  id: varchar("id").primaryKey().default(sql`gen_random_uuid()`),
  organizationId: varchar("organization_id").notNull().references(() => organizationsTable.id, { onDelete: "cascade" }),
  status: subscriptionStatusEnum("status").notNull().default("trialing"),
  tier: subscriptionTierEnum("tier").notNull(),
  paymentMethod: paymentMethodEnum("payment_method").notNull(),
  stripeCustomerId: varchar("stripe_customer_id", { length: 255 }),
  stripeSubscriptionId: varchar("stripe_subscription_id", { length: 255 }),
  cryptoWalletAddress: varchar("crypto_wallet_address", { length: 255 }),
  cryptoTxHash: varchar("crypto_tx_hash", { length: 255 }),
  scanQuotaMonthly: integer("scan_quota_monthly").notNull().default(100),
  scanQuotaUsed: integer("scan_quota_used").notNull().default(0),
  expiresAt: timestamp("expires_at"),
  createdAt: timestamp("created_at").notNull().defaultNow(),
  updatedAt: timestamp("updated_at").notNull().defaultNow(),
});

export const passwordResetTokensTable = pgTable("password_reset_tokens", {
  id: varchar("id").primaryKey().default(sql`gen_random_uuid()`),
  userId: varchar("user_id").notNull().references(() => users.id, { onDelete: "cascade" }),
  tokenHash: varchar("token_hash", { length: 255 }).notNull(),
  expiresAt: timestamp("expires_at").notNull(),
  usedAt: timestamp("used_at"),
  createdAt: timestamp("created_at").notNull().defaultNow(),
});

export type Organization = typeof organizationsTable.$inferSelect;
export type InsertOrganization = typeof organizationsTable.$inferInsert;
export type OrganizationMember = typeof organizationMembersTable.$inferSelect;
export type InsertOrganizationMember = typeof organizationMembersTable.$inferInsert;
export type Invitation = typeof invitationsTable.$inferSelect;
export type InsertInvitation = typeof invitationsTable.$inferInsert;
export type Subscription = typeof subscriptionsTable.$inferSelect;
export type InsertSubscription = typeof subscriptionsTable.$inferInsert;
export type PasswordResetToken = typeof passwordResetTokensTable.$inferSelect;

export const insertOrganizationSchema = createInsertSchema(organizationsTable).omit({ id: true, createdAt: true, updatedAt: true });
export const insertOrganizationMemberSchema = createInsertSchema(organizationMembersTable).omit({ id: true, joinedAt: true });
export const insertInvitationSchema = createInsertSchema(invitationsTable).omit({ id: true, createdAt: true });
export const insertSubscriptionSchema = createInsertSchema(subscriptionsTable).omit({ id: true, createdAt: true, updatedAt: true });
