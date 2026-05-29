/**
 * DecisionEngine
 *
 * Reads SharedContext after DiscoveryPhase and returns an ordered
 * StrategyKey[] for the AnalysisPhase to execute.
 *
 * Design:
 *  - Pure function (no I/O, no side effects) — easy to unit-test.
 *  - Explicit if/switch blocks for each rule family.
 *  - New rules are additive — add a block without touching existing ones.
 *
 * ┌──────────────── Rule families ────────────────────────────────────────────┐
 * │  R1  CMS detected (WordPress / Drupal / Joomla …) → nuclei_cms           │
 * │  R2  API surface / GraphQL                         → nuclei_api           │
 * │  R3  Known CVE-prone server software               → nuclei_cves          │
 * │  R4  Subdomains / live hosts found                 → nuclei_default       │
 * │  R5  Any live host                                 → brute_dirs (ffuf)    │
 * │  R6  DB backend detected (MySQL / Postgres …)      → exploit_sqli         │
 * │  R7  Form inputs detected                          → exploit_xss (dalfox) │
 * │  R8  Fallback (nothing detected)                   → nuclei_default       │
 * └───────────────────────────────────────────────────────────────────────────┘
 *
 * Execution order:
 *   port_scan → brute_dirs → nuclei_cms → nuclei_cves → nuclei_api →
 *   nuclei_default → exploit_sqli → exploit_xss
 */

import type { SharedContext, StrategyKey, TechProfile } from "./sharedContext";
import { DB_TECHS } from "./workers/detectionWorker";

// ─── Helpers ──────────────────────────────────────────────────────────────────

function hasTech(techs: TechProfile[], keyword: string): boolean {
  const kw = keyword.toLowerCase();
  return techs.some((t) =>
    t.technologies.some((tech) => tech.toLowerCase().includes(kw)),
  );
}

function anyWordPress(techs: TechProfile[]): boolean {
  return techs.some((t) => t.isWordPress);
}

function anyApiSurface(techs: TechProfile[]): boolean {
  return techs.some((t) => t.hasJsonApi);
}

function anyDbBackend(techs: TechProfile[]): boolean {
  return techs.some(
    (t) => t.dbBackend !== undefined || [...DB_TECHS].some((db) => hasTech([t], db)),
  );
}

function anyForms(techs: TechProfile[]): boolean {
  return techs.some((t) => t.hasForms);
}

// ─── Public types ─────────────────────────────────────────────────────────────

export interface DecisionReason {
  strategy: StrategyKey;
  reason: string;
}

export interface DecisionResult {
  strategies: StrategyKey[];
  reasons: DecisionReason[];
}

// ─── Engine ───────────────────────────────────────────────────────────────────

export function runDecisionEngine(ctx: SharedContext): DecisionResult {
  const selected = new Set<StrategyKey>();
  const reasons: DecisionReason[] = [];

  const techs = ctx.discovery.technologies;
  const subdomainCount = ctx.discovery.subdomains.length;
  const liveHostCount  = ctx.discovery.liveHosts.length;

  function add(strategy: StrategyKey, reason: string): void {
    if (!selected.has(strategy)) {
      selected.add(strategy);
      reasons.push({ strategy, reason });
    }
  }

  // ── R1: CMS detection ────────────────────────────────────────────────────
  if (anyWordPress(techs)) {
    add("nuclei_cms",
      "WordPress detected — running CMS-targeted nuclei templates.");
  } else {
    const cms = ["drupal", "joomla", "magento", "prestashop", "typo3"]
      .find((c) => hasTech(techs, c));
    if (cms) {
      add("nuclei_cms",
        `${cms} CMS detected — running CMS-targeted nuclei templates.`);
    }
  }

  // ── R2: API surface ──────────────────────────────────────────────────────
  if (anyApiSurface(techs)) {
    add("nuclei_api",
      "JSON API / GraphQL endpoint detected — running API misconfiguration templates.");
  }

  // ── R3: CVE-prone server software ────────────────────────────────────────
  const cveServers = ["apache", "nginx", "iis", "tomcat", "weblogic", "jboss", "litespeed"];
  const matchedServer = cveServers.find((s) => hasTech(techs, s));
  if (matchedServer) {
    add("nuclei_cves",
      `${matchedServer} server detected — running CVE-focused nuclei templates.`);
  }

  // ── R4: Subdomains / live surface found ───────────────────────────────────
  if (subdomainCount > 0 || liveHostCount > 0) {
    add("nuclei_default",
      `${subdomainCount} subdomain(s) / ${liveHostCount} live host(s) — full nuclei sweep.`);
  }

  // ── R5: Directory brute-force on any live host ────────────────────────────
  if (liveHostCount > 0 || subdomainCount > 0) {
    add("brute_dirs",
      `${liveHostCount} live host(s) found — running ffuf directory discovery.`);
  }

  // ── R6: Database backend detected → SQL injection testing ────────────────
  if (anyDbBackend(techs)) {
    const dbName = techs.find((t) => t.dbBackend)?.dbBackend ?? "database";
    add("exploit_sqli",
      `${dbName} backend detected — running sqlmap SQL injection tests.`);
  } else {
    // Also trigger sqli if MySQL/Postgres keywords appear in tech list
    const dbKw = ["mysql", "postgres", "mssql", "oracle", "sqlite"]
      .find((db) => hasTech(techs, db));
    if (dbKw) {
      add("exploit_sqli",
        `${dbKw} marker in technology fingerprint — running sqlmap SQL injection tests.`);
    }
  }

  // ── R7: Form inputs detected → XSS testing ───────────────────────────────
  if (anyForms(techs)) {
    add("exploit_xss",
      "HTML form inputs detected — running dalfox XSS probing.");
  }

  // ── R8: Fallback ──────────────────────────────────────────────────────────
  if (selected.size === 0) {
    add("nuclei_default",
      "No specific signals — running default nuclei sweep on root target.");
  }

  // ── Execution order ───────────────────────────────────────────────────────
  const EXECUTION_ORDER: StrategyKey[] = [
    "brute_dirs",
    "nuclei_cms",
    "nuclei_cves",
    "nuclei_api",
    "nuclei_default",
    "exploit_sqli",
    "exploit_xss",
  ];

  const ordered = EXECUTION_ORDER.filter((s) => selected.has(s));

  return { strategies: ordered, reasons };
}
