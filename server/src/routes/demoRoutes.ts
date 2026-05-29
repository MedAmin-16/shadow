/**
 * DEMO MODE API ROUTES
 * Serves pre-computed demo data for the unified demonstration workflow.
 * All routes are prefixed with /api/demo/
 */

import type { Express } from "express";
import { IS_DEMO_MODE } from "../../pro_auth_engine";
import { getDemoMetrics, getDemoAttackChains } from "../../demo_data_seeder";
import { storage } from "../../storage";
import { db } from "../../db";
import {
  scansTable,
  vulnerabilitiesTable,
  securityLogsTable,
  patchesTable,
  complianceReportsTable,
  shadowFindingsTable,
  aiRedTeamScansTable,
} from "../../../shared/schema";
import { eq, desc, and, or, inArray } from "drizzle-orm";

const DEMO_SCAN_IDS_COMPLETED = Array.from({ length: 25 }, (_, i) => `demo-scan-completed-${String(i + 1).padStart(3, "0")}`);
const DEMO_SCAN_IDS_ACTIVE = Array.from({ length: 12 }, (_, i) => `demo-scan-active-${String(i + 1).padStart(3, "0")}`);

export function registerDemoRoutes(app: Express): void {

  // ── Status ────────────────────────────────────────────────────────────────
  app.get("/api/demo/status", (_req, res) => {
    res.json({
      enabled: IS_DEMO_MODE,
      version: "2.0",
      story: "Discovery → Exploitation → Detection → Investigation → Remediation → Executive Reporting",
      badge: "DEMO MODE",
    });
  });

  // ── Aggregated Metrics (Command Center) ───────────────────────────────────
  app.get("/api/demo/metrics", (_req, res) => {
    res.json(getDemoMetrics());
  });

  // ── All Scans (Red Ops) ────────────────────────────────────────────────────
  app.get("/api/demo/scans", async (_req, res) => {
    try {
      const allDemoIds = [...DEMO_SCAN_IDS_COMPLETED, ...DEMO_SCAN_IDS_ACTIVE];
      const scans = await db
        .select()
        .from(scansTable)
        .where(inArray(scansTable.id, allDemoIds))
        .orderBy(desc(scansTable.startedAt));
      res.json(scans);
    } catch {
      res.json([]);
    }
  });

  // ── Vulnerabilities (Red Ops + Blue Guard) ────────────────────────────────
  app.get("/api/demo/vulnerabilities", async (_req, res) => {
    try {
      const vulns = await db
        .select()
        .from(vulnerabilitiesTable)
        .where(inArray(vulnerabilitiesTable.scanId, DEMO_SCAN_IDS_COMPLETED))
        .orderBy(desc(vulnerabilitiesTable.discoveredAt));
      res.json(vulns);
    } catch {
      res.json([]);
    }
  });

  // ── Attack Chains (Red Ops) ────────────────────────────────────────────────
  app.get("/api/demo/attack-chains", (_req, res) => {
    res.json(getDemoAttackChains());
  });

  // ── Loot Vault (Red Ops) ───────────────────────────────────────────────────
  app.get("/api/demo/loot", async (_req, res) => {
    try {
      const loot = await db
        .select()
        .from(shadowFindingsTable)
        .where(inArray(shadowFindingsTable.scanId, DEMO_SCAN_IDS_COMPLETED))
        .orderBy(desc(shadowFindingsTable.discoveredAt));
      res.json(loot);
    } catch {
      res.json([]);
    }
  });

  // ── Security Alerts (Blue Guard SOC) ──────────────────────────────────────
  app.get("/api/demo/alerts", async (_req, res) => {
    try {
      const alerts = await db
        .select()
        .from(securityLogsTable)
        .where(eq(securityLogsTable.userId, "demo-admin-user"))
        .orderBy(desc(securityLogsTable.timestamp))
        .limit(40);
      res.json(alerts);
    } catch {
      res.json([]);
    }
  });

  // ── Remediation Tickets (Blue Guard) ──────────────────────────────────────
  app.get("/api/demo/patches", async (_req, res) => {
    try {
      const patches = await db
        .select()
        .from(patchesTable)
        .where(eq(patchesTable.userId, "demo-admin-user"))
        .orderBy(desc(patchesTable.createdAt));
      res.json(patches);
    } catch {
      res.json([]);
    }
  });

  // ── Executive Reports (Blue Guard + Command Center) ───────────────────────
  app.get("/api/demo/reports", async (_req, res) => {
    try {
      const reports = await db
        .select()
        .from(complianceReportsTable)
        .where(eq(complianceReportsTable.userId, "demo-admin-user"))
        .orderBy(desc(complianceReportsTable.createdAt));
      res.json(reports);
    } catch {
      res.json([]);
    }
  });

  // ── Active Investigations / AI Red Team (Blue Guard) ─────────────────────
  app.get("/api/demo/investigations", async (_req, res) => {
    try {
      const investigations = await db
        .select()
        .from(aiRedTeamScansTable)
        .where(eq(aiRedTeamScansTable.userId, "demo-admin-user"))
        .orderBy(desc(aiRedTeamScansTable.startedAt));
      res.json(investigations);
    } catch {
      res.json([]);
    }
  });

  // ── Strategic Activity Feed (Command Center) ──────────────────────────────
  app.get("/api/demo/activity-feed", async (_req, res) => {
    try {
      const [alerts, patches, vulns] = await Promise.all([
        db.select().from(securityLogsTable)
          .where(eq(securityLogsTable.userId, "demo-admin-user"))
          .orderBy(desc(securityLogsTable.timestamp)).limit(15),
        db.select().from(patchesTable)
          .where(eq(patchesTable.userId, "demo-admin-user"))
          .orderBy(desc(patchesTable.createdAt)).limit(10),
        db.select().from(vulnerabilitiesTable)
          .where(inArray(vulnerabilitiesTable.scanId, DEMO_SCAN_IDS_COMPLETED))
          .orderBy(desc(vulnerabilitiesTable.discoveredAt)).limit(15),
      ]);

      const feed = [
        ...alerts.map(a => ({
          id: a.id,
          type: "alert",
          icon: a.level === "critical" ? "⚠️" : a.level === "high" ? "🔴" : "🟡",
          message: a.event,
          level: a.level,
          timestamp: a.timestamp,
          workspace: "Blue Guard",
          source: (a.metadata as any)?.source || "SIEM",
        })),
        ...patches.map(p => ({
          id: p.id,
          type: "remediation",
          icon: p.status === "applied" ? "✅" : "🔧",
          message: `Remediation ${p.status === "applied" ? "applied" : "in progress"}: ${p.detectedFlaw}`,
          level: "info",
          timestamp: p.createdAt,
          workspace: "Blue Guard",
          source: p.isAutoPatched ? "AutoPatch Engine" : "SOC Analyst",
        })),
        ...vulns.map(v => ({
          id: v.id,
          type: "vulnerability",
          icon: v.severity === "critical" ? "💀" : v.severity === "high" ? "🔴" : "🟠",
          message: `[Red Ops] ${v.severity.toUpperCase()}: ${v.title} discovered on ${v.scanId?.replace("demo-scan-completed-", "scan #")}`,
          level: v.severity,
          timestamp: v.discoveredAt,
          workspace: "Red Ops",
          source: "ShadowLogic AI",
        })),
      ].sort((a, b) => new Date(b.timestamp).getTime() - new Date(a.timestamp).getTime())
        .slice(0, 30);

      res.json(feed);
    } catch {
      res.json([]);
    }
  });

  // ── Correlation Story (Discovery → ... → Reporting) ──────────────────────
  app.get("/api/demo/story", (_req, res) => {
    res.json({
      stages: [
        {
          id: "discovery",
          label: "Discovery",
          icon: "🔍",
          description: "25 completed scans mapped 37 enterprise assets. ShadowLogic identified 40 attack vectors.",
          status: "completed",
          workspace: "Red Ops",
          metrics: { scans: 25, assets: 37, vectors: 40 },
        },
        {
          id: "exploitation",
          label: "Exploitation",
          description: "15 attack chains validated. Loot Vault populated with 15 critical credentials and secrets.",
          icon: "⚔️",
          status: "completed",
          workspace: "Red Ops",
          metrics: { chains: 15, loot: 15, rce: 3 },
        },
        {
          id: "detection",
          label: "Detection",
          description: "Blue Guard intercepted 40 security alerts. Honeypots captured 15 attacker interactions.",
          icon: "🚨",
          status: "completed",
          workspace: "Blue Guard",
          metrics: { alerts: 40, honeypot: 15, interdicted: 8 },
        },
        {
          id: "investigation",
          label: "Investigation",
          description: "10 active incident investigations. SOC timelines correlated across Red Ops findings.",
          icon: "🔬",
          status: "active",
          workspace: "Blue Guard",
          metrics: { investigations: 10, correlated: 8, mtdRotations: 8 },
        },
        {
          id: "remediation",
          label: "Remediation",
          description: "25 remediation tickets issued. 18 patches applied (13 auto-patched). 7 in progress.",
          icon: "🛡️",
          status: "active",
          workspace: "Blue Guard",
          metrics: { tickets: 25, applied: 18, autoPatched: 13 },
        },
        {
          id: "reporting",
          label: "Executive Reporting",
          description: "8 executive reports generated covering GDPR, PCI-DSS, ISO 27001, SOC 2, and NIST CSF.",
          icon: "📊",
          status: "completed",
          workspace: "Command Center",
          metrics: { reports: 8, frameworks: 5, score: 62 },
        },
      ],
      correlations: [
        {
          trigger: "Red Ops discovered SQL Injection (CRITICAL)",
          effect: "Blue Guard created incident SOC-2024-1042",
          commandCenter: "Risk score updated: +12 points",
          report: "GDPR non-compliance finding added to Q4 report",
        },
        {
          trigger: "Red Ops discovered exposed AWS credentials",
          effect: "Blue Guard created credential compromise alert",
          commandCenter: "Threat posture elevated to HIGH",
          report: "Executive brief updated with cloud exposure risk",
        },
        {
          trigger: "Red Ops confirmed K8s API internet exposure",
          effect: "Blue Guard triggered emergency MTD rotation",
          commandCenter: "Active operations count +1",
          report: "ISO 27001 gap identified in A.13.1 Network Controls",
        },
      ],
    });
  });
}
