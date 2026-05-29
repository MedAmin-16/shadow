export type ShadowLogicTestType = 
  // Identity & Access Management (The Gatekeeper Family)
  | "privilege_escalation_vertical"
  | "privilege_escalation_horizontal"
  | "broken_authentication"
  | "mfa_bypass"
  | "session_fixation"
  | "idor"
  
  // Financial & Transactional (The Money Family)
  | "price_manipulation"
  | "quantity_manipulation"
  | "coupon_abuse"
  | "reward_loop"
  | "rounding_error"
  
  // Input & Data Integrity (The Data Family)
  | "parameter_tampering"
  | "mass_assignment"
  | "data_type_mismatch"
  
  // Process & Workflow (The Flow Family)
  | "workflow_bypass"
  | "race_condition"
  | "reset_logic_flaw"
  | "registration_logic_flaw"
  | "zero_day_logic_flaw"
  | "server_anomaly";

export type VulnerabilityFamily = 
  | "gatekeeper"
  | "money"
  | "data"
  | "flow";

export const VULNERABILITY_FAMILIES: Record<VulnerabilityFamily, { name: string; description: string }> = {
  gatekeeper: {
    name: "Identity & Access Management (The Gatekeeper Family)",
    description: "Flaws in how the application identifies users and manages their permissions."
  },
  money: {
    name: "Financial & Transactional (The Money Family)",
    description: "Logic errors that impact pricing, currency, or financial rewards."
  },
  data: {
    name: "Input & Data Integrity (The Data Family)",
    description: "Vulnerabilities arising from trusting client-side data or improper field mapping."
  },
  flow: {
    name: "Process & Workflow (The Flow Family)",
    description: "Bypasses or timing attacks that break intended business processes."
  }
};

export const TEST_TYPE_TO_FAMILY: Record<ShadowLogicTestType, VulnerabilityFamily> = {
  privilege_escalation_vertical: "gatekeeper",
  privilege_escalation_horizontal: "gatekeeper",
  broken_authentication: "gatekeeper",
  mfa_bypass: "gatekeeper",
  session_fixation: "gatekeeper",
  idor: "gatekeeper",
  price_manipulation: "money",
  quantity_manipulation: "money",
  coupon_abuse: "money",
  reward_loop: "money",
  rounding_error: "money",
  parameter_tampering: "data",
  mass_assignment: "data",
  data_type_mismatch: "data",
  workflow_bypass: "flow",
  race_condition: "flow",
  reset_logic_flaw: "flow",
  registration_logic_flaw: "flow",
  zero_day_logic_flaw: "flow",
  server_anomaly: "flow"
};

export type ShadowLogicPhase = 
  | "initializing"
  | "registering"
  | "mapping"
  | "analyzing"
  | "testing"
  | "exploiting"
  | "autonomous_exploitation"
  | "final_loot_secured"
  | "reporting"
  | "completed"
  | "error";

export type ThoughtType = 
  | "observation"
  | "reasoning"
  | "action"
  | "discovery"
  | "warning"
  | "success"
  | "error";

export interface ShadowLogicThought {
  id: string;
  timestamp: string;
  type: ThoughtType;
  message: string;
  details?: string;
  screenshot?: string;
}

export interface BusinessFlowNode {
  id: string;
  url: string;
  title: string;
  type: "page" | "form" | "action" | "api_call" | "redirect";
  method?: string;
  parameters?: Record<string, string>;
  nextNodes: string[];
}

export interface BusinessFlow {
  id: string;
  name: string;
  description: string;
  nodes: BusinessFlowNode[];
  startNodeId: string;
  endNodeId: string;
  criticalNodes: string[];
}

export interface HackerProof {
  step1_normalRequest: {
    method: string;
    url: string;
    headers: Record<string, string>;
    body?: string;
  };
  step2_maliciousManipulation: {
    description: string;
    modifiedParameter: string;
    originalValue: string;
    injectedValue: string;
  };
  step3_unexpectedResponse: {
    statusCode: number;
    responseHeaders: Record<string, string>;
    responseBody: string;
    proofIndicator: string;
  };
  whyItWorked: string;
  exploitSeverity: "instant_compromise" | "confirmed_bypass" | "likely_vulnerable";
}

export interface BusinessLogicVulnerability {
  id: string;
  type: ShadowLogicTestType;
  severity: "critical" | "high" | "medium" | "low" | "info";
  title: string;
  description: string;
  affectedFlow: string;
  affectedEndpoint: string;
  evidence: {
    originalRequest?: string;
    modifiedRequest?: string;
    originalResponse?: string;
    exploitedResponse?: string;
    screenshot?: string;
    summary?: string;
  };
  poc?: string;
  payload?: string;
  reproduction_steps?: string[];
  impact: string;
  financialImpact?: number;
  remediation: string;
  cweId?: string;
  cvssScore?: number;
  hackerProof?: HackerProof;
  verifiedExploit: boolean;
  watermark?: string;
  timestamp?: string;
}

export interface ShadowLogicScanConfig {
  targetUrl: string;
  registrationUrl?: string;
  loginUrl?: string;
  testCredentials?: {
    username?: string;
    password?: string;
    email?: string;
  };
  altTestCredentials?: {
    username?: string;
    password?: string;
    email?: string;
  };
  testTypes: ShadowLogicTestType[];
  maxDepth: number;
  excludeUrls?: string[];
  safetyMode: boolean;
  headless: boolean;
}

export interface AttackChain {
  id: string;
  name: string;
  steps: {
    vulnId: string;
    action: string;
    result: string;
  }[];
  businessImpact: string;
  severity: "critical" | "high";
}

export interface ShadowLogicScanResult {
  id: string;
  scanId?: string;
  userId: string;
  targetUrl: string;
  status: ShadowLogicPhase;
  startedAt: string;
  completedAt?: string;
  businessFlows: BusinessFlow[];
  vulnerabilities: BusinessLogicVulnerability[];
  attackChains: AttackChain[];
  thoughts: ShadowLogicThought[];
  statistics: {
    pagesVisited: number;
    formsAnalyzed: number;
    apiEndpointsDiscovered: number;
    testsExecuted: number;
    vulnerabilitiesFound: number;
    timeElapsed: number;
  };
  error?: string;
  creditCost: number;
}

export interface ShadowLogicLiveUpdate {
  scanId: string;
  type: "thought" | "phase_change" | "vulnerability" | "flow_discovered" | "completed" | "error" | "shadow_event";
  data: ShadowLogicThought | ShadowLogicPhase | BusinessLogicVulnerability | BusinessFlow | ShadowLogicScanResult | string | any;
  timestamp: string;
}

export const SHADOW_LOGIC_COSTS = {
  baseCost: 250,
  perFlowCost: 25,
  perVulnCost: 10,
  aiAnalysisCost: 50,
} as const;

export const SHADOW_LOGIC_TEST_DESCRIPTIONS: Record<ShadowLogicTestType, { name: string; description: string; riskLevel: string }> = {
  privilege_escalation_vertical: {
    name: "Vertical Privilege Escalation",
    description: "Attempts to access higher privilege functions or admin areas",
    riskLevel: "Critical"
  },
  privilege_escalation_horizontal: {
    name: "Horizontal Privilege Escalation",
    description: "Attempts to access resources of other users with same privilege level",
    riskLevel: "High"
  },
  broken_authentication: {
    name: "Broken Authentication",
    description: "Tests for weaknesses in login and session management",
    riskLevel: "Critical"
  },
  mfa_bypass: {
    name: "MFA Bypass",
    description: "Attempts to circumvent multi-factor authentication requirements",
    riskLevel: "High"
  },
  session_fixation: {
    name: "Session Fixation",
    description: "Tests if session identifiers can be pre-set by an attacker",
    riskLevel: "Medium"
  },
  idor: {
    name: "IDOR (Insecure Direct Object Reference)",
    description: "Tests accessing other users' resources by modifying IDs",
    riskLevel: "High"
  },
  price_manipulation: {
    name: "Price Manipulation",
    description: "Attempts to modify prices during checkout or cart operations",
    riskLevel: "Critical"
  },
  quantity_manipulation: {
    name: "Quantity Manipulation", 
    description: "Tests for negative quantity or zero-cost order exploits",
    riskLevel: "High"
  },
  coupon_abuse: {
    name: "Coupon Abuse",
    description: "Tests for unlimited use or stacking of discount codes",
    riskLevel: "Medium"
  },
  reward_loop: {
    name: "Reward Loop",
    description: "Tests for infinite loops in loyalty or reward point systems",
    riskLevel: "High"
  },
  rounding_error: {
    name: "Rounding Error",
    description: "Exploits precision issues in financial calculations",
    riskLevel: "Medium"
  },
  parameter_tampering: {
    name: "Parameter Tampering",
    description: "Modifies hidden or client-side parameters in requests",
    riskLevel: "Medium"
  },
  mass_assignment: {
    name: "Mass Assignment",
    description: "Attempts to update sensitive fields through bulk attribute updates",
    riskLevel: "High"
  },
  data_type_mismatch: {
    name: "Data Type Mismatch",
    description: "Tests how the application handles unexpected data types in input",
    riskLevel: "Low"
  },
  workflow_bypass: {
    name: "Workflow Bypass",
    description: "Attempts to skip mandatory steps in business processes",
    riskLevel: "High"
  },
  race_condition: {
    name: "Race Condition",
    description: "Tests for time-of-check/time-of-use vulnerabilities",
    riskLevel: "High"
  },
  reset_logic_flaw: {
    name: "Reset Logic Flaw",
    description: "Tests for vulnerabilities in password reset flows",
    riskLevel: "Critical"
  },
  registration_logic_flaw: {
    name: "Registration Logic Flaw",
    description: "Tests for vulnerabilities in user registration processes",
    riskLevel: "High"
  },
  zero_day_logic_flaw: {
    name: "0-Day Logic Flaw",
    description: "Undiscovered, polymorphic business logic vulnerability identified by AI research",
    riskLevel: "Critical"
  },
  server_anomaly: {
    name: "Server Anomaly",
    description: "Unexpected server behavior or disclosure during error states",
    riskLevel: "Medium"
  }
};

export const DEFAULT_SHADOW_LOGIC_CONFIG: Partial<ShadowLogicScanConfig> = {
  maxDepth: 15,
  safetyMode: false,
  headless: true,
  testTypes: [
    "price_manipulation",
    "quantity_manipulation", 
    "privilege_escalation_vertical",
    "idor",
    "workflow_bypass",
    "parameter_tampering",
    "broken_authentication",
    "mass_assignment",
    "race_condition"
  ]
};
