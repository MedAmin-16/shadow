export const AGENT_JOB_TYPES = {
  // ── Offensive / Red Ops ──────────────────────────────────────────────────
  SEQUENTIAL_SCAN:      "sequential_scan",
  RECON:                "recon",
  SCANNER:              "scanner",
  EXPLOITER:            "exploiter",
  STEALTH_EXPLOITER:    "stealth_exploiter",
  RL_EXPLOITER:         "rl_exploiter",
  PROPHET:              "prophet",
  AUTONOMOUS_DEFENSE:   "autonomous_defense",
  SHADOW_LOGIC:         "shadow_logic",
  AI_RED_TEAM:          "ai_red_team",
  AI_CHAOS:             "ai_chaos",
  SANDBOX_ANALYSIS:     "sandbox_analysis",
  SECRET_SCAN:          "secret_scan",
  API_SECURITY:         "api_security",
  WORDLIST_GENERATE:    "wordlist_generate",

  // ── Defensive / Blue Guard ────────────────────────────────────────────────
  SENTINEL_CHECK:       "sentinel_check",
  INTERDICTION:         "interdiction",
  ASH_RESTORE:          "ash_restore",
  MTD_MUTATE:           "mtd_mutate",
  PATCH_APPLY:          "patch_apply",
  HONEYPOT_ANALYZE:     "honeypot_analyze",
  CANARY_DEPLOY:        "canary_deploy",

  // ── Intelligence ──────────────────────────────────────────────────────────
  THREAT_INTEL:         "threat_intel",
  EMPLOYEE_RISK:        "employee_risk",
  SUPPLY_CHAIN_SCAN:    "supply_chain_scan",
  EMULATION:            "emulation",

  // ── Governance & Compliance ───────────────────────────────────────────────
  COMPLIANCE_REPORT:    "compliance_report",
  PHISHING_CAMPAIGN:    "phishing_campaign",
  REPORT_GENERATE:      "report_generate",
  ATTACK_CHAIN:         "attack_chain",
  CICD_SCAN:            "cicd_scan",
} as const;

export type AgentJobType = typeof AGENT_JOB_TYPES[keyof typeof AGENT_JOB_TYPES];

export interface AgentJobData {
  jobType:  AgentJobType;
  scanId:   string;
  userId:   string;
  target?:  string;
  options:  Record<string, unknown>;
}

export interface AgentJobResult {
  success:  boolean;
  scanId:   string;
  jobType:  AgentJobType;
  output?:  Record<string, unknown>;
  error?:   string;
}

export const AGENT_JOB_CONCURRENCY: Partial<Record<AgentJobType, number>> = {
  sequential_scan:   2,
  shadow_logic:      3,
  ai_red_team:       2,
  rl_exploiter:      1,
  prophet:           2,
  compliance_report: 5,
  threat_intel:      5,
  report_generate:   5,
  attack_chain:      5,
  secret_scan:       3,
  employee_risk:     3,
};

export const AGENT_DISPLAY_NAMES: Record<AgentJobType, string> = {
  sequential_scan:   "Full Sequential Scan",
  recon:             "Reconnaissance",
  scanner:           "Vulnerability Scanner",
  exploiter:         "Exploit Engine",
  stealth_exploiter: "Stealth Exploiter",
  rl_exploiter:      "RL Exploit Engine (Level 7)",
  prophet:           "Prophet — Causal & Financial Analysis",
  autonomous_defense:"Autonomous Defense Deployment",
  shadow_logic:      "Shadow Logic — Business Logic Scanner",
  ai_red_team:       "AI Red Team",
  ai_chaos:          "AI Chaos Engine",
  sandbox_analysis:  "Sandbox Exploit Verification",
  secret_scan:       "Secret & Credential Scanner",
  api_security:      "API Security Analyzer",
  wordlist_generate: "Wordlist Intelligence Generator",
  sentinel_check:    "Sentinel Integrity Monitor",
  interdiction:      "Threat Interdiction",
  ash_restore:       "Autonomous System Hardening",
  mtd_mutate:        "Moving Target Defense",
  patch_apply:       "Patch Application",
  honeypot_analyze:  "Honeypot Analyzer",
  canary_deploy:     "Canary Token Deployment",
  threat_intel:      "Threat Intelligence Feed",
  employee_risk:     "Employee Risk Radar",
  supply_chain_scan: "Supply Chain Risk Scanner",
  emulation:         "Adversary Emulation",
  compliance_report: "Compliance Report Generator",
  phishing_campaign: "Phishing Simulation",
  report_generate:   "Report Generator",
  attack_chain:      "Attack Chain Analyzer",
  cicd_scan:         "CI/CD Pipeline Security Scan",
};
