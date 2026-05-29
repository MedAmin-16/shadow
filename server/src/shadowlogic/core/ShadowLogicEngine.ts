/**
 * ShadowLogicEngine.ts — SHADOWLOGIC ENGINE
 *
 * The autonomous reasoning loop.
 *
 * Architecture:
 *   ┌──────────────────────────────────────────────────────┐
 *   │                  ShadowLogicEngine                   │
 *   │                                                      │
 *   │   while (running && !terminal) {                     │
 *   │     action  = reasoningAgent.suggestNextAction(state)│
 *   │     result  = executeAction(action)                  │
 *   │     applyResultToState(result, state)                │
 *   │     emitEvent(iteration, action, result, snapshot)   │
 *   │     await delay(config.iterationDelayMs)             │
 *   │   }                                                  │
 *   └──────────────────────────────────────────────────────┘
 *
 * Action execution is handled by a registry of ActionHandler functions.
 * External code registers handlers via registerHandler() before calling start().
 * This makes the engine fully decoupled — it never imports any tool directly.
 *
 * ISOLATION: No imports from scanService, scanRoutes, sequentialPipeline,
 * database, or any Drizzle ORM.  The engine is self-contained.
 */

import { EventEmitter } from "events";
import { WorldState, ScopeConfig, Goal } from "./WorldState.js";
import type { WorldStateSnapshot } from "./WorldState.js";
import { ReasoningAgent } from "./ReasoningAgent.js";
import type { ActionType, ProposedAction } from "./ReasoningAgent.js";

// ─── Engine configuration ─────────────────────────────────────────────────────

export interface EngineConfig {
  /** Maximum reasoning iterations before the engine halts automatically. */
  maxIterations:      number;
  /** Millisecond delay between iteration steps (throttle / human pacing). */
  iterationDelayMs:   number;
  /** Safety ceiling on findings — engine halts if this many findings accumulate. */
  maxFindings:        number;
  /** Maximum nodes the knowledge graph may contain. Mirrors ScopeConfig.maxNodes. */
  maxNodes:           number;
  /** Whether to emit verbose iteration-level events. */
  verbose:            boolean;
}

export const DEFAULT_CONFIG: EngineConfig = {
  maxIterations:    100,
  iterationDelayMs: 500,
  maxFindings:      200,
  maxNodes:         500,
  verbose:          true,
};

// ─── Action execution contract ────────────────────────────────────────────────

export interface ActionResult {
  /** Whether the action produced the expected outcome. */
  success:      boolean;
  /** Free-form structured data returned by the handler. */
  data:          Record<string, unknown>;
  /** Error message if success=false. */
  error?:        string;
  /**
   * Human-readable descriptions of mutations applied to WorldState.
   * The handler writes these; the engine logs them.
   */
  stateChanges: string[];
  /** Optional duration measurement in milliseconds. */
  durationMs?:  number;
}

/** Typed handler registered for a specific ActionType. */
export type ActionHandler = (
  action: ProposedAction,
  state:  WorldState,
) => Promise<ActionResult>;

// ─── Engine events ────────────────────────────────────────────────────────────

export interface IterationEvent {
  iteration: number;
  action:    ProposedAction;
  result:    ActionResult;
  snapshot:  WorldStateSnapshot;
  elapsedMs: number;
}

export interface EngineStatusPayload {
  status:    EngineStatus;
  iteration: number;
  snapshot:  WorldStateSnapshot;
  reason?:   string;
}

// ─── Engine status ────────────────────────────────────────────────────────────

export type EngineStatus =
  | "idle"       // Created but not started
  | "running"    // Reasoning loop is active
  | "paused"     // Loop suspended — can be resumed
  | "stopped"    // Graceful stop requested
  | "completed"  // All goals terminal — halted naturally
  | "error";     // Unrecoverable error — must be recreated

// ─── ShadowLogicEngine ───────────────────────────────────────────────────────

/**
 * ShadowLogicEngine
 *
 * Instantiate, register action handlers, seed WorldState with initial goals
 * and scope, then call start().
 *
 * Events emitted (via Node.js EventEmitter):
 *   "status"    — EngineStatusPayload — emitted on status transitions
 *   "iteration" — IterationEvent      — emitted after each loop step
 *   "log"       — string              — debug / info messages
 *   "finding"   — Finding             — emitted when a new finding is added
 */
export class ShadowLogicEngine extends EventEmitter {

  private readonly config:         EngineConfig;
  private readonly reasoningAgent: ReasoningAgent;
  private readonly handlers:       Map<ActionType, ActionHandler>;
  private readonly log:            string[];

  private state?:     WorldState;
  private status:     EngineStatus  = "idle";
  private iteration:  number        = 0;
  private stopFlag:   boolean       = false;
  private pauseFlag:  boolean       = false;

  constructor(config: Partial<EngineConfig> = {}) {
    super();
    this.config          = { ...DEFAULT_CONFIG, ...config };
    this.reasoningAgent  = new ReasoningAgent();
    this.handlers        = new Map();
    this.log             = [];

    // Register built-in no-op handlers for meta-actions
    this.registerBuiltinHandlers();
  }

  // ── Handler registration ───────────────────────────────────────────────────

  /**
   * Register a handler for a specific action type.
   *
   * The handler receives the full ProposedAction and the current WorldState.
   * It should mutate WorldState to record discoveries, then return an
   * ActionResult describing what changed.
   *
   * @example
   * engine.registerHandler("probe_host", async (action, state) => {
   *   const host = state.getNode(action.target!);
   *   const res = await fetch(`https://${host.label}`);
   *   state.addNode("endpoint", "/login", { statusCode: res.status });
   *   return { success: true, data: { status: res.status }, stateChanges: ["added endpoint /login"] };
   * });
   */
  registerHandler(type: ActionType, handler: ActionHandler): this {
    this.handlers.set(type, handler);
    return this;
  }

  hasHandler(type: ActionType): boolean {
    return this.handlers.has(type);
  }

  // ── Engine lifecycle ───────────────────────────────────────────────────────

  /**
   * Initialise WorldState and begin the reasoning loop.
   *
   * @param scope    - Scope configuration (allowed hosts, node cap, etc.)
   * @param seedGoals - Initial goals to seed into the WorldState.
   *
   * Resolves when the engine halts (all goals terminal, iteration cap reached,
   * or stop() called externally).
   */
  async start(
    scope:      ScopeConfig,
    seedGoals?: Array<{
      objective:    string;
      description:  string;
      priority:     number;
      category?:    string;
    }>,
  ): Promise<void> {
    if (this.status === "running") {
      throw new Error("Engine is already running. Call stop() first.");
    }

    this.state     = new WorldState(scope);
    this.iteration = 0;
    this.stopFlag  = false;
    this.pauseFlag = false;

    // Seed initial goals
    if (seedGoals) {
      for (const g of seedGoals) {
        this.state.addGoal(
          g.objective,
          g.description,
          g.priority,
          g.category ?? "general",
        );
      }
    }

    this.transitionStatus("running");
    this.emit("log", `[ShadowLogicEngine] Starting — maxIterations=${this.config.maxIterations}`);

    try {
      await this.reasoningLoop();
    } catch (err) {
      this.transitionStatus("error", `Unhandled error: ${String(err)}`);
      throw err;
    }
  }

  /**
   * Request a graceful stop.  The current iteration will complete before
   * the loop exits.
   */
  stop(): void {
    this.stopFlag = true;
    this.emit("log", "[ShadowLogicEngine] Stop requested — will halt after current iteration.");
  }

  /** Pause execution between iterations.  Call resume() to continue. */
  pause(): void {
    this.pauseFlag = true;
    this.transitionStatus("paused", "Paused by caller.");
  }

  resume(): void {
    if (this.status !== "paused") return;
    this.pauseFlag = false;
    this.transitionStatus("running");
  }

  // ── State accessors ────────────────────────────────────────────────────────

  getStatus(): EngineStatus { return this.status; }
  getIteration(): number    { return this.iteration; }
  getLog(): readonly string[] { return this.log; }

  getWorldState(): WorldState | undefined { return this.state; }

  getSnapshot(): WorldStateSnapshot | null {
    return this.state?.snapshot() ?? null;
  }

  /** Returns a copy of all pending/active goals. */
  getGoals(): Goal[] {
    return [...(this.state?.activeGoals ?? [])];
  }

  // ── Reasoning loop ────────────────────────────────────────────────────────

  private async reasoningLoop(): Promise<void> {
    const state = this.state!;

    while (true) {
      // ── Safety valves ─────────────────────────────────────────────────
      if (this.stopFlag) {
        this.transitionStatus("stopped", "Stop requested.");
        break;
      }

      if (this.iteration >= this.config.maxIterations) {
        this.transitionStatus("stopped", `Iteration cap (${this.config.maxIterations}) reached.`);
        break;
      }

      if (state.findings.length >= this.config.maxFindings) {
        this.transitionStatus("stopped", `Finding cap (${this.config.maxFindings}) reached.`);
        break;
      }

      if (state.allGoalsTerminal()) {
        this.transitionStatus("completed", "All goals are terminal.");
        break;
      }

      // ── Pause handling ────────────────────────────────────────────────
      if (this.pauseFlag) {
        await this.delay(200);
        continue;
      }

      this.iteration++;
      const iterStart = Date.now();

      // ── Step 1: Consult ReasoningAgent ────────────────────────────────
      const action = this.reasoningAgent.suggestNextAction(state);

      this.logEvent(
        `[i=${this.iteration}] Action selected: ${action.type}` +
        (action.target ? ` → target=${action.target}` : "") +
        ` (EV=${action.expectedValue.toFixed(3)}) — ${action.rationale}`,
      );

      // ── Step 2: Scope guard ───────────────────────────────────────────
      if (action.target) {
        const targetNode = state.getNode(action.target);
        if (targetNode && !state.isInScope(targetNode.label)) {
          this.logEvent(
            `[i=${this.iteration}] OUT OF SCOPE — skipping action on "${targetNode.label}"`,
          );
          state.markNodeExhausted(action.target);
          continue;
        }
      }

      // ── Step 3: Execute action ────────────────────────────────────────
      const result = await this.executeAction(action, state);

      const elapsedMs = Date.now() - iterStart;

      // ── Step 4: Apply meta-action effects ─────────────────────────────
      this.applyMetaActions(action, state);

      // ── Step 5: Emit iteration event ──────────────────────────────────
      const snapshot = state.snapshot();
      const event: IterationEvent = {
        iteration: this.iteration,
        action,
        result,
        snapshot,
        elapsedMs,
      };
      this.emit("iteration", event);

      if (this.config.verbose) {
        const changeLog = result.stateChanges.length
          ? ` Changes: [${result.stateChanges.join(" | ")}]`
          : "";
        this.logEvent(
          `[i=${this.iteration}] Result: ${result.success ? "OK" : "FAIL"}` +
          (result.error ? ` — ${result.error}` : "") +
          `${changeLog}`,
        );
      }

      // ── Step 6: Throttle ──────────────────────────────────────────────
      if (this.config.iterationDelayMs > 0) {
        await this.delay(this.config.iterationDelayMs);
      }
    }
  }

  // ── Action execution ──────────────────────────────────────────────────────

  private async executeAction(
    action: ProposedAction,
    state:  WorldState,
  ): Promise<ActionResult> {
    const handler = this.handlers.get(action.type);

    if (!handler) {
      this.logEvent(
        `[ShadowLogicEngine] No handler registered for action type "${action.type}" — skipping.`,
      );
      return {
        success:      false,
        data:          {},
        error:        `No handler for "${action.type}".`,
        stateChanges: [],
      };
    }

    try {
      const t0     = Date.now();
      const result = await handler(action, state);
      result.durationMs = Date.now() - t0;

      // Emit findings added by the handler
      const prevCount = state.findings.length;
      // (Handler has already mutated state — we detect new findings by count delta)
      const newFindings = state.findings.slice(prevCount);
      for (const f of newFindings) {
        this.emit("finding", f);
      }

      return result;
    } catch (err) {
      const msg = `Handler "${action.type}" threw: ${String(err)}`;
      this.logEvent(`[ERROR] ${msg}`);
      return {
        success:      false,
        data:          {},
        error:        msg,
        stateChanges: [],
      };
    }
  }

  // ── Meta-action effects ───────────────────────────────────────────────────

  /**
   * Handle structural actions (mark_goal_complete, mark_goal_blocked,
   * spawn_subgoal) that modify the goal list rather than the knowledge graph.
   */
  private applyMetaActions(action: ProposedAction, state: WorldState): void {
    const goalId = action.advancesGoal;
    if (!goalId) return;

    switch (action.type) {
      case "mark_goal_complete":
        state.updateGoalStatus(goalId, "completed", action.rationale);
        this.logEvent(`[Goal] Completed: ${goalId}`);
        break;

      case "mark_goal_blocked":
        state.updateGoalStatus(goalId, "blocked", action.rationale);
        this.logEvent(`[Goal] Blocked: ${goalId}`);
        break;

      case "spawn_subgoal": {
        const { objective, priority, description } = action.parameters as {
          objective:   string;
          priority:    number;
          description?: string;
        };
        if (objective && priority) {
          const sub = state.addGoal(
            objective,
            description ?? `Sub-goal spawned by "${goalId}"`,
            priority,
            "spawned",
            [goalId],
          );
          this.logEvent(`[Goal] Spawned sub-goal: ${sub.objective} (priority ${sub.priority})`);
        }
        break;
      }

      default:
        // Mark the goal as "active" when the engine first works on it
        state.updateGoalStatus(goalId, "active");
        break;
    }
  }

  // ── Built-in handlers ─────────────────────────────────────────────────────

  /**
   * Register lightweight built-in handlers for meta-actions that need no
   * external tool execution.
   */
  private registerBuiltinHandlers(): void {
    const noopHandler: ActionHandler = async () => ({
      success:      true,
      data:          {},
      stateChanges: [],
    });

    this.handlers.set("mark_goal_complete", noopHandler);
    this.handlers.set("mark_goal_blocked",  noopHandler);
    this.handlers.set("idle",               noopHandler);

    this.handlers.set("spawn_subgoal", async (action, _state) => ({
      success:      true,
      data:          { spawnedObjective: action.parameters["objective"] },
      stateChanges: [`spawned sub-goal: ${action.parameters["objective"]}`],
    }));
  }

  // ── Internal helpers ──────────────────────────────────────────────────────

  private transitionStatus(next: EngineStatus, reason?: string): void {
    this.status = next;
    const payload: EngineStatusPayload = {
      status:    next,
      iteration: this.iteration,
      snapshot:  this.state?.snapshot() ?? {
        timestamp:      new Date(),
        nodeCount:      0,
        edgeCount:      0,
        goalSummary:    { total: 0, completed: 0, active: 0, pending: 0 },
        findingSummary: { critical: 0, high: 0, medium: 0, low: 0, info: 0 },
        topGoal:        null,
      },
      reason,
    };
    this.emit("status", payload);
    this.logEvent(`[Status] → ${next}${reason ? `: ${reason}` : ""}`);
  }

  private logEvent(message: string): void {
    const line = `[${new Date().toISOString()}] ${message}`;
    this.log.push(line);
    this.emit("log", line);
  }

  private delay(ms: number): Promise<void> {
    return new Promise((resolve) => setTimeout(resolve, ms));
  }

  // ── Graph export ─────────────────────────────────────────────────────────

  /**
   * exportGraph()
   *
   * Serialises the current KnowledgeGraph into a D3.js-compatible adjacency
   * structure.  Each node is enriched with:
   *
   *   risk_score    — 0–10 integer derived from finding severity weights
   *                   (Critical×10 + High×5 + Medium×2 + Low×1, capped at 10)
   *   is_vulnerable — true if one or more findings reference this node
   *   color_group   — "vulnerable" | "logic_test" | "info" — drives UI colour
   *
   * Returns a plain JSON-serialisable object suitable for both D3 force graphs
   * and react-force-graph-2d.
   */
  exportGraph(): GraphExport {
    const state = this.state;

    if (!state) {
      return {
        nodes:       [],
        links:       [],
        snapshot:    null,
        generatedAt: new Date().toISOString(),
        engineStatus: this.status,
      };
    }

    // Build a lookup: nodeId → set of finding severities
    const findingsBySeverity: Record<string, string[]> = {};
    for (const f of state.findings) {
      if (!findingsBySeverity[f.affectedNode]) {
        findingsBySeverity[f.affectedNode] = [];
      }
      findingsBySeverity[f.affectedNode].push(f.severity);
    }

    const SEV_WEIGHT: Record<string, number> = {
      critical: 10, high: 5, medium: 2, low: 1, info: 0,
    };

    const nodes: GraphNode[] = Array.from(state.knowledgeGraph.nodes.values()).map((n) => {
      const severities = findingsBySeverity[n.id] ?? [];
      const rawScore   = severities.reduce((acc, s) => acc + (SEV_WEIGHT[s] ?? 0), 0);
      const riskScore  = Math.min(10, rawScore);
      const isVulnerable = severities.some((s) => ["critical", "high", "medium"].includes(s));

      // Colour group drives the frontend node colour
      let colorGroup: "vulnerable" | "logic_test" | "info";
      if (isVulnerable || riskScore >= 5) {
        colorGroup = "vulnerable";
      } else if (
        n.type === "parameter" ||
        n.type === "endpoint"  ||
        (n.properties["paramClass"] !== undefined)
      ) {
        colorGroup = "logic_test";
      } else {
        colorGroup = "info";
      }

      return {
        id:           n.id,
        label:        n.label,
        type:         n.type,
        weight:       n.confidence,
        risk_score:   riskScore,
        is_vulnerable: isVulnerable,
        color_group:  colorGroup,
        exhausted:    n.exhausted,
        param_class:  n.properties["paramClass"] as string | undefined,
        flow_name:    n.properties["flowName"]   as string | undefined,
        flow_step:    n.properties["flowStep"]   as number | undefined,
        properties:   n.properties,
      };
    });

    const links: GraphLink[] = state.knowledgeGraph.edges.map((e) => ({
      source: e.source,
      target: e.target,
      type:   e.type,
      weight: e.weight,
    }));

    return {
      nodes,
      links,
      snapshot:     state.snapshot(),
      generatedAt:  new Date().toISOString(),
      engineStatus: this.status,
    };
  }
}

// ─── Graph export types ───────────────────────────────────────────────────────

export interface GraphNode {
  id:            string;
  label:         string;
  type:          string;
  weight:        number;
  risk_score:    number;
  is_vulnerable: boolean;
  color_group:   "vulnerable" | "logic_test" | "info";
  exhausted:     boolean;
  param_class?:  string;
  flow_name?:    string;
  flow_step?:    number;
  properties:    Record<string, unknown>;
}

export interface GraphLink {
  source: string;
  target: string;
  type:   string;
  weight: number;
}

export interface GraphExport {
  nodes:        GraphNode[];
  links:        GraphLink[];
  snapshot:     import("./WorldState.js").WorldStateSnapshot | null;
  generatedAt:  string;
  engineStatus: EngineStatus;
}
