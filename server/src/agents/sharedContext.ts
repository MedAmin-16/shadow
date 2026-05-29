/**
 * SharedContext
 *
 * The single mutable object that flows through every phase of a sequential
 * scan pipeline.  Workers READ from it to understand what was already found
 * and WRITE to it so subsequent workers can act on their discoveries.
 */

// ─── Technology fingerprint produced by the Detection worker ────────────────

export interface TechProfile {
  host: string;
  statusCode: number;
  technologies: string[];
  serverHeader?: string;
  poweredBy?: string;
  isWordPress: boolean;
  hasJsonApi: boolean;
  /** Detected database backend (e.g. "MySQL", "PostgreSQL"). */
  dbBackend?: string;
  /** Whether the page contains HTML form elements. */
  hasForms: boolean;
}

// ─── Phase audit entry ───────────────────────────────────────────────────────

export interface PhaseRecord {
  phase: string;
  worker: string;
  startedAt: string;
  finishedAt: string;
  durationMs: number;
  status: "ok" | "failed" | "skipped";
  summary: string;
}

// ─── Discovery phase results ─────────────────────────────────────────────────

export interface DiscoveryResults {
  subdomains: string[];
  liveHosts: string[];
  technologies: TechProfile[];
  /** Open TCP ports per host: { "host": [80, 443, 8080] } */
  openPorts: Record<string, number[]>;
  /** Paths discovered by directory brute-force per host: { "host": ["/admin", ...] } */
  discoveredPaths: Record<string, string[]>;
}

// ─── Strategy keys ───────────────────────────────────────────────────────────

export type StrategyKey =
  | "nuclei_cms"
  | "nuclei_api"
  | "nuclei_default"
  | "nuclei_cves"
  | "dalfox_xss"
  // New in this sprint:
  | "port_scan"      // TCP port discovery (Node net.connect)
  | "brute_dirs"     // ffuf directory brute force
  | "exploit_sqli"   // sqlmap SQL injection
  | "exploit_xss";   // dalfox XSS exploit

// ─── Analysis phase results ──────────────────────────────────────────────────

export interface AnalysisResults {
  vulnerabilitiesReported: number;
  toolsExecuted: StrategyKey[];
}

// ─── Root context type ───────────────────────────────────────────────────────

export interface SharedContext {
  scanId: number;
  targetUrl: string;
  userId: string;
  discovery: DiscoveryResults;
  selectedStrategies: StrategyKey[];
  analysis: AnalysisResults;
  phases: PhaseRecord[];
}

// ─── Factory ─────────────────────────────────────────────────────────────────

export function createSharedContext(
  scanId: number,
  targetUrl: string,
  userId: string,
): SharedContext {
  return {
    scanId,
    targetUrl,
    userId,
    discovery: {
      subdomains: [],
      liveHosts: [],
      technologies: [],
      openPorts: {},
      discoveredPaths: {},
    },
    selectedStrategies: [],
    analysis: {
      vulnerabilitiesReported: 0,
      toolsExecuted: [],
    },
    phases: [],
  };
}

// ─── Helpers ─────────────────────────────────────────────────────────────────

export function recordPhase(
  ctx: SharedContext,
  phase: string,
  worker: string,
  startedAt: Date,
  status: PhaseRecord["status"],
  summary: string,
): void {
  const finishedAt = new Date();
  ctx.phases.push({
    phase,
    worker,
    startedAt: startedAt.toISOString(),
    finishedAt: finishedAt.toISOString(),
    durationMs: finishedAt.getTime() - startedAt.getTime(),
    status,
    summary,
  });
}
