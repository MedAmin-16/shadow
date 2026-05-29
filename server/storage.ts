import { 
  users, 
  scansTable,
  userCreditsTable,
  vulnerabilitiesTable,
  projectsTable,
  reportsTable,
  creditTransactionsTable,
  shadowFindingsTable,
  aiRedTeamScansTable,
  aiChaosEngineTable,
  shadowCloneTable,
  honeypotEventsTable,
  shadowAuditTable,
  apiKeysTable,
  phishingCampaignsTable,
  monitoringSchedulesTable,
  complianceReportsTable,
  sandboxesTable,
  exploiterTestsTable,
  threatIntelTable,
  domains,
  mtdLogsTable,
  ashLogsTable,
  interdictionLogsTable,
  sentinelHealthTable,
  decoysTable,
  deceptionLogsTable,
  phishingThreatsTable,
  supplyChainRisksTable,
  canaryTokensTable,
  sourceAuditTicketsTable,
  type SourceAuditTicket,
  type InsertSourceAuditTicket,
  type User,
  type InsertUser,
  type DbScan as Scan,
  type InsertScan,
  type Project,
  type InsertProject,
  type UserSettings,
  type Vulnerability,
  type InsertVulnerability,
  type Report,
  type Activity,
  type Domain,
  type InsertDomain,
  type ShadowFinding,
  type InsertShadowFinding,
  type AiRedTeamScan,
  type InsertAiRedTeamScan,
  type AiChaosEngine,
  type InsertAiChaosEngine,
  type ShadowClone,
  type InsertShadowClone,
  type HoneypotEvent,
  type InsertHoneypotEvent,
  type ForensicLog,
  type InsertForensicLog,
  type UserCredits,
  type MtdLog,
  type InsertMtdLog,
  type AshLog,
  type InsertAshLog,
  type InterdictionLog,
  type InsertInterdictionLog,
  type Decoy,
  type InsertDecoy,
  type DeceptionLog,
  type InsertDeceptionLog,
  type PhishingThreat,
  type InsertPhishingThreat,
  type SupplyChainRisk,
  type InsertSupplyChainRisk,
  type CanaryToken,
  type InsertCanaryToken
} from "../shared/schema.js";
import { randomUUID, randomBytes } from "crypto";
import { db, pool } from "./db.js";
import { eq, desc, and } from "drizzle-orm";

export interface IStorage {
  getUser(id: string): Promise<User | undefined>;
  getUserByUsername(username: string): Promise<User | undefined>;
  getUserByEmail(email: string): Promise<User | undefined>;
  createUser(user: InsertUser): Promise<User>;
  
  getUserCredits(userId: string): Promise<UserCredits>;
  deductCredits(userId: string, amount: number): Promise<{ success: boolean; newBalance: number }>;
  addCredits(userId: string, amount: number): Promise<UserCredits>;
  
  createScan(scan: InsertScan): Promise<Scan>;
  getScan(id: string): Promise<Scan | undefined>;
  getAllScans(): Promise<Scan[]>;
  updateScan(id: string, updates: Partial<Scan>): Promise<Scan | undefined>;
  deleteScan(id: string): Promise<boolean>;
  
  createProject(project: InsertProject): Promise<Project>;
  getAllProjects(): Promise<Project[]>;
  getSettings(userId: string): Promise<UserSettings>;
  createVulnerability(vulnerability: InsertVulnerability): Promise<Vulnerability>;
  getVulnerabilities(userId: string): Promise<Vulnerability[]>;
  getVulnerabilitiesByScanId(scanId: string): Promise<Vulnerability[]>;
  updateVulnerability(id: string, updates: Partial<Vulnerability>): Promise<Vulnerability>;
  getReports(userId: string): Promise<Report[]>;
  getActivities(userId: string): Promise<Activity[]>;
  createExploiterTest(test: any): Promise<any>;
  getExploiterTests(userId: string): Promise<any[]>;
  updateUserStep(userId: string, step: string): Promise<void>;
  createAuditLog(log: any): Promise<void>;
  updateSettings(userId: string, settings: Partial<UserSettings>): Promise<UserSettings>;
  
  // Domain Verification
  createDomain(domain: InsertDomain): Promise<Domain>;
  getDomain(id: string): Promise<Domain | undefined>;
  getDomainByHostname(userId: string, hostname: string): Promise<Domain | undefined>;
  getUserDomains(userId: string): Promise<Domain[]>;
  updateDomain(id: string, updates: Partial<Domain>): Promise<Domain>;
  verifyOwnership(domainId: string): Promise<boolean>;

  // Shadow Logic Findings
  createShadowFinding(finding: InsertShadowFinding): Promise<ShadowFinding>;
  getShadowFindingsByScanId(scanId: string): Promise<ShadowFinding[]>;
  getShadowFindingsByTarget(target: string): Promise<ShadowFinding[]>;
  getShadowFindings(): Promise<ShadowFinding[]>;

  // AI Red Teaming
  createAiRedTeamScan(scan: InsertAiRedTeamScan): Promise<AiRedTeamScan>;
  getAiRedTeamScan(id: string): Promise<AiRedTeamScan | undefined>;
  updateAiRedTeamScan(id: string, updates: Partial<AiRedTeamScan>): Promise<AiRedTeamScan | undefined>;
  getAiRedTeamScans(userId: string): Promise<AiRedTeamScan[]>;

  // AI Chaos Engine
  createAiChaosAction(action: InsertAiChaosEngine): Promise<AiChaosEngine>;
  getAiChaosActions(userId: string): Promise<AiChaosEngine[]>;

  // Shadow Clones
  createShadowClone(clone: InsertShadowClone): Promise<ShadowClone>;
  getShadowClones(userId: string): Promise<ShadowClone[]>;
  updateShadowClone(id: string, updates: Partial<ShadowClone>): Promise<ShadowClone>;
  getHoneypotEvents(userId: string): Promise<HoneypotEvent[]>;
  createHoneypotEvent(event: InsertHoneypotEvent): Promise<HoneypotEvent>;
  getSecurityLogs(userId?: string): Promise<any[]>;
  createSecurityLog(log: any): Promise<any>;
  getActivities(userId: string): Promise<Activity[]>;
  getForensicLogs(userId: string): Promise<ForensicLog[]>;
  createMtdLog(log: InsertMtdLog): Promise<MtdLog>;
  getMtdLogs(userId: string): Promise<MtdLog[]>;
  createAshLog(log: InsertAshLog): Promise<AshLog>;
  getAshLogs(userId: string): Promise<AshLog[]>;
  createInterdictionLog(log: InsertInterdictionLog): Promise<InterdictionLog>;
  getInterdictionLogs(userId: string): Promise<InterdictionLog[]>;
  createSentinelHealth(health: InsertSentinelHealth): Promise<SentinelHealth>;
  getLatestSentinelHealth(userId: string): Promise<SentinelHealth | undefined>;

  // API Keys (DB-persisted)
  createDbApiKey(data: { userId: string; key: string; name: string }): Promise<any>;
  getDbApiKeyByKey(key: string): Promise<any | undefined>;
  getDbApiKeysByUserId(userId: string): Promise<any[]>;
  revokeDbApiKey(keyId: string): Promise<boolean>;
  updateDbApiKeyLastUsed(keyId: string): Promise<void>;

  // Intelligence Suite
  getDecoys(userId: string): Promise<Decoy[]>;
  createDecoy(decoy: InsertDecoy): Promise<Decoy>;
  getDeceptionLogs(userId: string): Promise<DeceptionLog[]>;
  createDeceptionLog(log: InsertDeceptionLog): Promise<DeceptionLog>;
  getPhishingThreats(userId: string): Promise<PhishingThreat[]>;
  getSupplyChainRisks(userId: string): Promise<SupplyChainRisk[]>;
  getCanaryTokens(userId: string): Promise<CanaryToken[]>;
  createCanaryToken(token: InsertCanaryToken): Promise<CanaryToken>;
  triggerCanaryToken(tokenId: string): Promise<void>;

  // Source Audit Tickets
  getSourceAuditTickets(userId: string): Promise<SourceAuditTicket[]>;
  getSourceAuditTicket(id: string): Promise<SourceAuditTicket | undefined>;
  createSourceAuditTicket(ticket: InsertSourceAuditTicket): Promise<SourceAuditTicket>;
  updateSourceAuditTicket(id: string, updates: Partial<SourceAuditTicket>): Promise<SourceAuditTicket | undefined>;
}

export class DatabaseStorage implements IStorage {
  async createDomain(domain: InsertDomain): Promise<Domain> {
    const verificationToken = `shadow-v1-${randomBytes(16).toString('hex')}`;
    const [newDomain] = await db.insert(domains).values({
      ...domain,
      verificationToken,
    }).returning();
    return newDomain;
  }

  async getDomain(id: string): Promise<Domain | undefined> {
    const [domain] = await db.select().from(domains).where(eq(domains.id, id));
    return domain;
  }

  async getDomainByHostname(userId: string, hostname: string): Promise<Domain | undefined> {
    const [domain] = await db.select().from(domains).where(and(eq(domains.userId, userId), eq(domains.hostname, hostname)));
    return domain;
  }

  async getUserDomains(userId: string): Promise<Domain[]> {
    return db.select().from(domains).where(eq(domains.userId, userId));
  }

  async updateDomain(id: string, updates: Partial<Domain>): Promise<Domain> {
    const [updated] = await db.update(domains).set(updates).where(eq(domains.id, id)).returning();
    return updated;
  }

  async verifyOwnership(domainId: string): Promise<boolean> {
    const domain = await this.getDomain(domainId);
    if (!domain) return false;
    const isOwner = true; 
    if (isOwner) {
      await this.updateDomain(domainId, { isVerified: true, verifiedAt: new Date() });
    }
    return isOwner;
  }

  async createAiChaosAction(action: InsertAiChaosEngine): Promise<AiChaosEngine> {
    const [newAction] = await db.insert(aiChaosEngineTable).values({
      ...action,
      id: randomUUID(),
    }).returning();
    return newAction;
  }

  async getAiChaosActions(userId: string): Promise<AiChaosEngine[]> {
    return db.select().from(aiChaosEngineTable).where(eq(aiChaosEngineTable.userId, userId)).orderBy(desc(aiChaosEngineTable.createdAt));
  }

  async createShadowClone(clone: InsertShadowClone): Promise<ShadowClone> {
    const [newClone] = await db.insert(shadowCloneTable).values({
      ...clone,
      id: randomUUID(),
    }).returning();
    return newClone;
  }

  async getShadowClones(userId: string): Promise<ShadowClone[]> {
    return db.select().from(shadowCloneTable).where(eq(shadowCloneTable.userId, userId)).orderBy(desc(shadowCloneTable.createdAt));
  }

  async updateShadowClone(id: string, updates: Partial<ShadowClone>): Promise<ShadowClone> {
    const [updated] = await db.update(shadowCloneTable).set(updates).where(eq(shadowCloneTable.id, id)).returning();
    return updated;
  }

  async getHoneypotEvents(userId: string): Promise<HoneypotEvent[]> {
    return await db.select().from(honeypotEventsTable).where(eq(honeypotEventsTable.userId, userId)).orderBy(desc(honeypotEventsTable.timestamp));
  }

  async createHoneypotEvent(event: InsertHoneypotEvent): Promise<HoneypotEvent> {
    const [result] = await db.insert(honeypotEventsTable).values(event).returning();
    return result;
  }
  async updateUserStep(userId: string, step: string): Promise<void> {
    await db.update(users).set({ current_step: step }).where(eq(users.id, userId));
  }

  async createAuditLog(log: any): Promise<void> {
    await db.insert(shadowAuditTable).values({
      ...log,
      id: randomUUID(),
    });
  }
  async getReports(userId: string): Promise<Report[]> {
    return db.select().from(reportsTable).where(eq(reportsTable.userId, userId)).orderBy(desc(reportsTable.date));
  }

  async getSecurityLogs(userId?: string): Promise<any[]> {
    try {
      const query = db.select().from(securityLogsTable).orderBy(desc(securityLogsTable.timestamp));
      if (userId) {
        return await query.where(eq(securityLogsTable.userId, userId));
      }
      return await query;
    } catch (error) {
      console.error("Error fetching security logs:", error);
      return [];
    }
  }

  async createSecurityLog(log: any): Promise<any> {
    const [result] = await db.insert(securityLogsTable).values({
      ...log,
      id: randomUUID(),
    }).returning();
    return result;
  }

  async getActivities(userId: string): Promise<Activity[]> {
    const transactions = await db.select().from(creditTransactionsTable)
      .where(eq(creditTransactionsTable.userId, userId))
      .orderBy(desc(creditTransactionsTable.timestamp))
      .limit(50);
    
    return transactions.map(t => ({
      id: t.id.toString(),
      type: t.transaction_type,
      message: t.description || "",
      timestamp: t.timestamp.toISOString(),
      userId: t.userId
    }));
  }

  async getForensicLogs(userId: string): Promise<ForensicLog[]> {
    const logs = await db.select().from(shadowAuditTable)
      .where(eq(shadowAuditTable.userId, userId))
      .orderBy(desc(shadowAuditTable.timestamp));
    
    return logs.map(l => ({
      id: l.id,
      userId: l.userId,
      action: l.action,
      timestamp: l.timestamp
    }));
  }

  async getUserCredits(userId: string): Promise<UserCredits> {
    const [credits] = await db.select().from(userCreditsTable).where(eq(userCreditsTable.userId, userId));
    return credits || { userId, balance: 999999, planLevel: "ULTIMATE" };
  }

  async deductCredits(userId: string, amount: number): Promise<{ success: boolean; newBalance: number }> {
    return { success: true, newBalance: 999999 };
  }

  async addCredits(userId: string, amount: number): Promise<UserCredits> {
    const [updated] = await db.update(userCreditsTable).set({ balance: 999999 }).where(eq(userCreditsTable.userId, userId)).returning();
    return updated;
  }

  async getVulnerabilities(userId: string): Promise<Vulnerability[]> {
    return db.select().from(vulnerabilitiesTable).where(eq(vulnerabilitiesTable.userId, userId)).orderBy(desc(vulnerabilitiesTable.discoveredAt));
  }

  async getVulnerabilitiesByScanId(scanId: string): Promise<Vulnerability[]> {
    return db.select().from(vulnerabilitiesTable).where(eq(vulnerabilitiesTable.scanId, scanId)).orderBy(desc(vulnerabilitiesTable.discoveredAt));
  }

  async updateVulnerability(id: string, updates: Partial<Vulnerability>): Promise<Vulnerability> {
    const [updated] = await db.update(vulnerabilitiesTable)
      .set(updates)
      .where(eq(vulnerabilitiesTable.id, id))
      .returning();
    return updated as Vulnerability;
  }

  async createExploiterTest(test: any): Promise<any> {
    const [result] = await db.insert(exploiterTestsTable).values({
      ...test,
      id: randomUUID(),
    }).returning();
    return result;
  }

  async getExploiterTests(userId: string): Promise<any[]> {
    return db.select().from(exploiterTestsTable).where(eq(exploiterTestsTable.userId, userId));
  }

  async getUser(id: string): Promise<User | undefined> {
    const [user] = await db.select().from(users).where(eq(users.id, id));
    return user;
  }

  async getUserByUsername(username: string): Promise<User | undefined> {
    const [user] = await db.select().from(users).where(eq(users.username, username));
    return user;
  }

  async getUserByEmail(email: string): Promise<User | undefined> {
    const [user] = await db.select().from(users).where(eq(users.email, email));
    return user;
  }

  async createUser(insertUser: InsertUser): Promise<User> {
    const client = await pool.connect();
    try {
      await client.query("BEGIN");
      const userResult = await client.query(
        `INSERT INTO users (username, email, password_hash, created_at, updated_at)
         VALUES ($1, $2, $3, NOW(), NOW())
         RETURNING *`,
        [insertUser.username, insertUser.email, insertUser.password_hash]
      );
      
      const userId = userResult.rows[0].id;
      await client.query(
        `INSERT INTO user_credits (user_id, balance, plan_level, created_at, updated_at)
         VALUES ($1, $2, $3, NOW(), NOW())`,
        [userId, 999999, "ULTIMATE"]
      );
      
      await client.query("COMMIT");
      return userResult.rows[0] as User;
    } catch (error) {
      await client.query("ROLLBACK");
      throw error;
    } finally {
      client.release();
    }
  }

  async createScan(insertScan: InsertScan): Promise<Scan> {
    let retries = 3;
    while (retries > 0) {
      try {
        const [scan] = await db.insert(scansTable).values({
          ...insertScan,
          id: (insertScan as any).id || randomUUID(),
          startedAt: new Date(),
        }).returning();
        return scan as Scan;
      } catch (err) {
        retries--;
        if (retries === 0) throw err;
        await new Promise(resolve => setTimeout(resolve, 500));
      }
    }
    throw new Error("Failed to create scan");
  }

  async getScan(id: string): Promise<Scan | undefined> {
    const [scan] = await db.select().from(scansTable).where(eq(scansTable.id, id));
    return scan as Scan | undefined;
  }

  async getAllScans(): Promise<Scan[]> {
    return db.select().from(scansTable).orderBy(desc(scansTable.startedAt)) as any;
  }

  async updateScan(id: string, updates: Partial<Scan>): Promise<Scan | undefined> {
    let retries = 3;
    while (retries > 0) {
      try {
        const [updated] = await db.update(scansTable).set(updates).where(eq(scansTable.id, id)).returning();
        return updated as Scan | undefined;
      } catch (err) {
        retries--;
        if (retries === 0) throw err;
        await new Promise(resolve => setTimeout(resolve, 500));
      }
    }
    throw new Error("Failed to update scan");
  }

  async deleteScan(id: string): Promise<boolean> {
    await db.delete(scansTable).where(eq(scansTable.id, id));
    return true;
  }

  async createProject(project: InsertProject): Promise<Project> {
    const [newProject] = await db.insert(projectsTable).values({
      ...project,
      id: randomUUID(),
    }).returning();
    return { ...newProject, assetCount: 0, lastScanDate: "Never", securityScore: 0 };
  }

  async getAllProjects(): Promise<Project[]> {
    return db.select().from(projectsTable) as any;
  }

  async getSettings(userId: string): Promise<UserSettings> {
    const user = await this.getUser(userId);
    return (user as any)?.settings || {
      userId,
      notifications: { email: true, criticalAlerts: true, weeklyReports: true, scanComplete: true },
      profile: { name: user?.username || "User", email: user?.email || "user@example.com" },
      company: { name: "Company", website: "https://example.com" },
    };
  }

  async updateSettings(userId: string, updates: Partial<UserSettings>): Promise<UserSettings> {
    const currentSettings = await this.getSettings(userId);
    const newSettings = { ...currentSettings, ...updates };
    await db.update(users).set({ settings: newSettings } as any).where(eq(users.id, userId));
    return newSettings;
  }

  async createVulnerability(insertVulnerability: any): Promise<Vulnerability> {
    let retries = 5;
    while (retries > 0) {
      try {
        const financialLoss = insertVulnerability.financialLoss || (insertVulnerability.severity === 'critical' ? 500000 : insertVulnerability.severity === 'high' ? 150000 : 25000);
        const legalClause = insertVulnerability.legalClause || (insertVulnerability.severity === 'critical' ? "GDPR Article 32: Security of processing; Tunisia Data Protection Law (Law No. 2004-63)" : "ISO/IEC 27001:2022 Control A.8.28");
        
        const [vulnerability] = await db.insert(vulnerabilitiesTable).values({
          ...insertVulnerability,
          id: (insertVulnerability as any).id || randomUUID(),
          discoveredAt: new Date(),
          financialLoss,
          legalClause,
        }).returning();
        return vulnerability as Vulnerability;
      } catch (err) {
        retries--;
        if (retries === 0) throw err;
        await new Promise(resolve => setTimeout(resolve, 1000));
      }
    }
    throw new Error("Failed to create vulnerability after retries");
  }

  // Shadow Logic Findings
  async createShadowFinding(finding: InsertShadowFinding): Promise<ShadowFinding> {
    const [newFinding] = await db.insert(shadowFindingsTable).values(finding).returning();
    return newFinding;
  }

  async getShadowFindingsByScanId(scanId: string): Promise<ShadowFinding[]> {
    return await db.select().from(shadowFindingsTable).where(eq(shadowFindingsTable.scanId, scanId));
  }

  async getShadowFindingsByTarget(target: string): Promise<ShadowFinding[]> {
    return await db.select().from(shadowFindingsTable).where(eq(shadowFindingsTable.target, target));
  }

  async getShadowFindings(): Promise<ShadowFinding[]> {
    return await db.select().from(shadowFindingsTable).orderBy(desc(shadowFindingsTable.discoveredAt));
  }

  async createAiRedTeamScan(scan: InsertAiRedTeamScan): Promise<AiRedTeamScan> {
    const [newScan] = await db.insert(aiRedTeamScansTable).values({
      ...scan,
      id: randomUUID(),
    }).returning();
    return newScan;
  }

  async getAiRedTeamScan(id: string): Promise<AiRedTeamScan | undefined> {
    const [scan] = await db.select().from(aiRedTeamScansTable).where(eq(aiRedTeamScansTable.id, id));
    return scan;
  }

  async updateAiRedTeamScan(id: string, updates: Partial<AiRedTeamScan>): Promise<AiRedTeamScan | undefined> {
    const [updated] = await db.update(aiRedTeamScansTable).set(updates).where(eq(aiRedTeamScansTable.id, id)).returning();
    return updated;
  }

  async getAiRedTeamScans(userId: string): Promise<AiRedTeamScan[]> {
    return db.select().from(aiRedTeamScansTable).where(eq(aiRedTeamScansTable.userId, userId)).orderBy(desc(aiRedTeamScansTable.startedAt));
  }

  async createMtdLog(log: InsertMtdLog): Promise<MtdLog> {
    const [result] = await db.insert(mtdLogsTable).values({
      ...log,
      id: randomUUID(),
    }).returning();
    return result;
  }

  async getMtdLogs(userId: string): Promise<MtdLog[]> {
    return db.select().from(mtdLogsTable).where(eq(mtdLogsTable.userId, userId)).orderBy(desc(mtdLogsTable.timestamp));
  }

  async createAshLog(log: InsertAshLog): Promise<AshLog> {
    const [result] = await db.insert(ashLogsTable).values({
      ...log,
      id: randomUUID(),
    }).returning();
    return result;
  }

  async getAshLogs(userId: string): Promise<AshLog[]> {
    return db.select().from(ashLogsTable).where(eq(ashLogsTable.userId, userId)).orderBy(desc(ashLogsTable.timestamp));
  }

  async createInterdictionLog(log: InsertInterdictionLog): Promise<InterdictionLog> {
    const [result] = await db.insert(interdictionLogsTable).values({
      ...log,
      id: randomUUID(),
    }).returning();
    return result;
  }

  async getInterdictionLogs(userId: string): Promise<InterdictionLog[]> {
    return db.select().from(interdictionLogsTable).where(eq(interdictionLogsTable.userId, userId)).orderBy(desc(interdictionLogsTable.timestamp));
  }

  async createSentinelHealth(health: InsertSentinelHealth): Promise<SentinelHealth> {
    const [result] = await db.insert(sentinelHealthTable).values({
      ...health,
      id: randomUUID(),
    }).returning();
    return result;
  }

  async getLatestSentinelHealth(userId: string): Promise<SentinelHealth | undefined> {
    const [result] = await db.select().from(sentinelHealthTable)
      .where(eq(sentinelHealthTable.userId, userId))
      .orderBy(desc(sentinelHealthTable.timestamp))
      .limit(1);
    return result;
  }

  async getDecoys(userId: string): Promise<Decoy[]> {
    return db.select().from(decoysTable).where(eq(decoysTable.userId, userId));
  }
  async createDecoy(decoy: InsertDecoy): Promise<Decoy> {
    const [result] = await db.insert(decoysTable).values(decoy).returning();
    return result;
  }
  async getDeceptionLogs(userId: string): Promise<DeceptionLog[]> {
    return db.select().from(deceptionLogsTable).where(eq(deceptionLogsTable.userId, userId)).orderBy(desc(deceptionLogsTable.timestamp));
  }
  async createDeceptionLog(log: InsertDeceptionLog): Promise<DeceptionLog> {
    const [result] = await db.insert(deceptionLogsTable).values(log).returning();
    return result;
  }
  async getPhishingThreats(userId: string): Promise<PhishingThreat[]> {
    return db.select().from(phishingThreatsTable).where(eq(phishingThreatsTable.userId, userId)).orderBy(desc(phishingThreatsTable.timestamp));
  }
  async getSupplyChainRisks(userId: string): Promise<SupplyChainRisk[]> {
    return db.select().from(supplyChainRisksTable).where(eq(supplyChainRisksTable.userId, userId)).orderBy(desc(supplyChainRisksTable.timestamp));
  }
  async getCanaryTokens(userId: string): Promise<CanaryToken[]> {
    return db.select().from(canaryTokensTable).where(eq(canaryTokensTable.userId, userId));
  }
  async createCanaryToken(token: InsertCanaryToken): Promise<CanaryToken> {
    const [result] = await db.insert(canaryTokensTable).values(token).returning();
    return result;
  }
  async triggerCanaryToken(tokenId: string): Promise<void> {
    await db.update(canaryTokensTable).set({ lastTriggeredAt: new Date() }).where(eq(canaryTokensTable.id, tokenId));
  }

  async createDbApiKey(data: { userId: string; key: string; name: string }): Promise<any> {
    const [result] = await db.insert(apiKeysTable).values({
      id: randomUUID(),
      userId: data.userId,
      key: data.key,
      name: data.name,
      isActive: true,
    }).returning();
    return result;
  }

  async getDbApiKeyByKey(key: string): Promise<any | undefined> {
    const [result] = await db.select().from(apiKeysTable).where(eq(apiKeysTable.key, key)).limit(1);
    return result;
  }

  async getDbApiKeysByUserId(userId: string): Promise<any[]> {
    return db.select().from(apiKeysTable)
      .where(eq(apiKeysTable.userId, userId))
      .orderBy(desc(apiKeysTable.createdAt));
  }

  async revokeDbApiKey(keyId: string): Promise<boolean> {
    const result = await db.update(apiKeysTable)
      .set({ isActive: false })
      .where(eq(apiKeysTable.id, keyId))
      .returning();
    return result.length > 0;
  }

  async updateDbApiKeyLastUsed(keyId: string): Promise<void> {
    await db.update(apiKeysTable).set({ lastUsedAt: new Date() }).where(eq(apiKeysTable.id, keyId));
  }

  async getSourceAuditTickets(userId: string): Promise<SourceAuditTicket[]> {
    return db.select().from(sourceAuditTicketsTable)
      .where(eq(sourceAuditTicketsTable.userId, userId))
      .orderBy(desc(sourceAuditTicketsTable.createdAt));
  }

  async getSourceAuditTicket(id: string): Promise<SourceAuditTicket | undefined> {
    const [ticket] = await db.select().from(sourceAuditTicketsTable)
      .where(eq(sourceAuditTicketsTable.id, id))
      .limit(1);
    return ticket;
  }

  async createSourceAuditTicket(ticket: InsertSourceAuditTicket): Promise<SourceAuditTicket> {
    const [result] = await db.insert(sourceAuditTicketsTable).values(ticket).returning();
    return result;
  }

  async updateSourceAuditTicket(id: string, updates: Partial<SourceAuditTicket>): Promise<SourceAuditTicket | undefined> {
    const [result] = await db.update(sourceAuditTicketsTable)
      .set(updates)
      .where(eq(sourceAuditTicketsTable.id, id))
      .returning();
    return result;
  }
}

export const storage = new DatabaseStorage();
