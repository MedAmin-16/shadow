/**
 * agentState.ts
 *
 * Shared graph state flowing through all nodes of the multi-agent pentest system.
 * Every node receives this state and returns a partial update to be merged in.
 */

export interface AgentFinding {
  id: string;
  severity: "critical" | "high" | "medium" | "low";
  title: string;
  description: string;
  phase: string;
  timestamp: string;
  confirmed_by?: "tool" | "ai_hypothesis";
}

export type SupervisorDecision =
  | "RECON"
  | "VULN"
  | "EXPLOIT"
  | "END"
  | "CYCLE_RECON"
  | "CYCLE_VULN";

export type AgentMode = "recon" | "probe" | "scan" | "full";

export interface MultiAgentState {
  // Identity
  scanId: string;
  target: string;
  mode: AgentMode;

  // Progress tracking
  progress: number;
  cycleCount: number;

  // Worker completion flags
  reconComplete: boolean;
  vulnComplete: boolean;
  exploitComplete: boolean;

  // Intelligence accumulation
  context: string;
  findings: AgentFinding[];

  // Routing signal from supervisor
  supervisorDecision: SupervisorDecision;

  // Internal graph metadata (set by agentGraph.ts)
  _currentNode?: string;
  _iter?: number;
}

export function makeInitialState(
  scanId: string,
  target: string,
  mode: AgentMode
): MultiAgentState {
  return {
    scanId,
    target,
    mode,
    progress: 0,
    cycleCount: 0,
    reconComplete: false,
    vulnComplete: false,
    exploitComplete: false,
    context: "",
    findings: [],
    supervisorDecision: "RECON",
  };
}
