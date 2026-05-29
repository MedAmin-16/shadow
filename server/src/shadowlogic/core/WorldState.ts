/**
 * WorldState.ts — SHADOWLOGIC ENGINE
 *
 * The central data model for the autonomous reasoning engine.
 *
 * Stores three interconnected structures:
 *   1. KnowledgeGraph  — typed nodes and directed edges describing everything
 *                        the engine knows about the target environment.
 *   2. activeGoals     — priority-ordered list of reasoning objectives.
 *   3. findings        — confirmed security issues discovered during operation.
 *
 * ISOLATION: This module has zero imports from the scan pipeline, scanService,
 * database, or any external I/O layer.  It is pure in-memory state.
 */

import { randomUUID } from "crypto";

// ─── Node types ───────────────────────────────────────────────────────────────

export type NodeType =
  | "host"        // An HTTP/HTTPS reachable host
  | "technology"  // A detected software component (framework, CMS, DB, server)
  | "credential"  // A captured or inferred credential / API key
  | "endpoint"    // A discovered HTTP path / API endpoint
  | "service"     // A running network service (port + protocol)
  | "domain"      // A DNS name / subdomain entry
  | "parameter";  // A form field, query param, or header value under test

export interface KnowledgeNode {
  id:            string;
  type:          NodeType;
  label:         string;
  /** Arbitrary structured properties — e.g. { statusCode, serverHeader, openPorts[] }. */
  properties:    Record<string, unknown>;
  /** 0–1 confidence that this node accurately represents reality. */
  confidence:    number;
  discoveredAt:  Date;
  /** Whether this node has already been fully processed by the reasoning engine. */
  exhausted:     boolean;
}

// ─── Edge types ───────────────────────────────────────────────────────────────

export type EdgeType =
  | "runs_on"           // technology → host
  | "exposes"           // host → endpoint
  | "authenticated_by"  // endpoint → credential
  | "depends_on"        // service → technology
  | "communicates_with" // host ↔ host
  | "resolves_to"       // domain → host
  | "has_parameter"     // endpoint → parameter
  | "vulnerable_to";    // node → finding

export interface KnowledgeEdge {
  id:         string;
  source:     string;   // KnowledgeNode.id
  target:     string;   // KnowledgeNode.id
  type:       EdgeType;
  /** 0–1 strength of the relationship — higher = more certain. */
  weight:     number;
  properties: Record<string, unknown>;
  createdAt:  Date;
}

// ─── Knowledge graph ──────────────────────────────────────────────────────────

export interface KnowledgeGraph {
  /** Node store — O(1) lookup by id. */
  nodes: Map<string, KnowledgeNode>;
  edges: KnowledgeEdge[];
}

// ─── Goals ───────────────────────────────────────────────────────────────────

export type GoalStatus =
  | "pending"    // Created but not yet attempted
  | "active"     // Currently being pursued by the engine
  | "completed"  // Fully achieved
  | "blocked"    // Cannot proceed — missing prerequisite
  | "failed";    // Attempted and unable to achieve

export interface Goal {
  id:           string;
  /** Human-readable slug (e.g. 'enumerate-auth', 'find-rce', 'map-attack-surface'). */
  objective:    string;
  /** Natural-language description of what achieving this goal means. */
  description:  string;
  /** 1–10, higher = higher priority.  Engine always picks the highest pending goal. */
  priority:     number;
  status:       GoalStatus;
  createdAt:    Date;
  startedAt?:   Date;
  completedAt?: Date;
  /** IDs of sub-goals that must complete before this goal is attempted. */
  prerequisites: string[];
  /** Optional tag for grouping (e.g. 'recon', 'exploit', 'enumerate'). */
  category:     string;
  /** Free-form notes appended by the engine during execution. */
  notes:        string[];
}

// ─── Findings ─────────────────────────────────────────────────────────────────

export type FindingSeverity = "critical" | "high" | "medium" | "low" | "info";

export interface Finding {
  id:           string;
  title:        string;
  description:  string;
  severity:     FindingSeverity;
  /** ID of the KnowledgeNode this finding is attached to. */
  affectedNode: string;
  /** Raw evidence: request snippets, response excerpts, tool output, etc. */
  evidence:     Record<string, unknown>;
  discoveredAt: Date;
  /** Whether a mitigation has been suggested and logged. */
  mitigated:    boolean;
  /** Suggested fix — populated by the ReasoningAgent. */
  mitigation?:  string;
  /** Which goal iteration produced this finding. */
  sourceGoal?:  string;
}

// ─── Scope definition ─────────────────────────────────────────────────────────

export interface ScopeConfig {
  /** Allowed target patterns — the engine will refuse to act outside these. */
  allowedHosts:    string[];
  /** Explicitly excluded paths or hostnames. */
  excludedPaths:   string[];
  /** Maximum nodes the graph may contain before the engine halts expansion. */
  maxNodes:        number;
  /** Maximum concurrent actions (not yet enforced — reserved for async mode). */
  maxConcurrency:  number;
}

// ─── Snapshot (serialisable read-only view of WorldState) ────────────────────

export interface WorldStateSnapshot {
  timestamp:     Date;
  nodeCount:     number;
  edgeCount:     number;
  goalSummary:   { total: number; completed: number; active: number; pending: number };
  findingSummary: { critical: number; high: number; medium: number; low: number; info: number };
  topGoal:       string | null;
}

// ─── WorldState ───────────────────────────────────────────────────────────────

/**
 * WorldState
 *
 * Mutable, in-memory representation of everything the ShadowLogic engine
 * knows about a target.  All mutations go through the public methods so the
 * class can enforce invariants and keep internal bookkeeping consistent.
 */
export class WorldState {
  knowledgeGraph: KnowledgeGraph;
  activeGoals:    Goal[];
  findings:       Finding[];
  scope:          ScopeConfig;

  constructor(scope: ScopeConfig) {
    this.knowledgeGraph = { nodes: new Map(), edges: [] };
    this.activeGoals    = [];
    this.findings       = [];
    this.scope          = scope;
  }

  // ── Node operations ────────────────────────────────────────────────────────

  /**
   * Add or merge a node into the graph.
   *
   * If a node with the same label and type already exists, the incoming
   * properties are merged into it and confidence is averaged — preventing
   * duplicate nodes from bloating the graph.
   */
  addNode(
    type:       NodeType,
    label:      string,
    properties: Record<string, unknown> = {},
    confidence  = 1.0,
  ): KnowledgeNode {
    const existing = this.findNodeByLabel(type, label);
    if (existing) {
      existing.properties  = { ...existing.properties, ...properties };
      existing.confidence  = (existing.confidence + Math.min(1, confidence)) / 2;
      return existing;
    }

    const node: KnowledgeNode = {
      id:           randomUUID(),
      type,
      label,
      properties,
      confidence:   Math.min(1, Math.max(0, confidence)),
      discoveredAt: new Date(),
      exhausted:    false,
    };

    this.knowledgeGraph.nodes.set(node.id, node);
    return node;
  }

  getNode(id: string): KnowledgeNode | undefined {
    return this.knowledgeGraph.nodes.get(id);
  }

  findNodeByLabel(type: NodeType, label: string): KnowledgeNode | undefined {
    for (const n of Array.from(this.knowledgeGraph.nodes.values())) {
      if (n.type === type && n.label === label) return n;
    }
    return undefined;
  }

  getNodesByType(type: NodeType): KnowledgeNode[] {
    return Array.from(this.knowledgeGraph.nodes.values()).filter((n) => n.type === type);
  }

  markNodeExhausted(nodeId: string): void {
    const n = this.knowledgeGraph.nodes.get(nodeId);
    if (n) n.exhausted = true;
  }

  // ── Edge operations ────────────────────────────────────────────────────────

  addEdge(
    sourceId:   string,
    targetId:   string,
    type:       EdgeType,
    weight      = 1.0,
    properties: Record<string, unknown> = {},
  ): KnowledgeEdge | null {
    if (
      !this.knowledgeGraph.nodes.has(sourceId) ||
      !this.knowledgeGraph.nodes.has(targetId)
    ) {
      return null;
    }

    // Deduplicate: same source, target, type
    const dup = this.knowledgeGraph.edges.find(
      (e) => e.source === sourceId && e.target === targetId && e.type === type,
    );
    if (dup) {
      dup.weight = Math.min(1, (dup.weight + weight) / 2);
      return dup;
    }

    const edge: KnowledgeEdge = {
      id:         randomUUID(),
      source:     sourceId,
      target:     targetId,
      type,
      weight:     Math.min(1, Math.max(0, weight)),
      properties,
      createdAt:  new Date(),
    };

    this.knowledgeGraph.edges.push(edge);
    return edge;
  }

  getEdgesFrom(nodeId: string): KnowledgeEdge[] {
    return this.knowledgeGraph.edges.filter((e) => e.source === nodeId);
  }

  getEdgesTo(nodeId: string): KnowledgeEdge[] {
    return this.knowledgeGraph.edges.filter((e) => e.target === nodeId);
  }

  getEdgesFor(nodeId: string): KnowledgeEdge[] {
    return this.knowledgeGraph.edges.filter(
      (e) => e.source === nodeId || e.target === nodeId,
    );
  }

  // ── Goal operations ────────────────────────────────────────────────────────

  /**
   * Register a new goal.  Duplicate objectives (same string) are silently
   * ignored to prevent the goal list from growing unbounded.
   */
  addGoal(
    objective:     string,
    description:   string,
    priority:      number,
    category       = "general",
    prerequisites: string[] = [],
  ): Goal {
    const existing = this.activeGoals.find((g) => g.objective === objective);
    if (existing) return existing;

    const goal: Goal = {
      id:            randomUUID(),
      objective,
      description,
      priority:      Math.min(10, Math.max(1, priority)),
      status:        "pending",
      createdAt:     new Date(),
      prerequisites,
      category,
      notes:         [],
    };

    this.activeGoals.push(goal);
    this.activeGoals.sort((a, b) => b.priority - a.priority);
    return goal;
  }

  updateGoalStatus(goalId: string, status: GoalStatus, note?: string): void {
    const goal = this.activeGoals.find((g) => g.id === goalId);
    if (!goal) return;

    goal.status = status;
    if (status === "active"    && !goal.startedAt)   goal.startedAt   = new Date();
    if (status === "completed" && !goal.completedAt) goal.completedAt = new Date();
    if (note) goal.notes.push(`[${new Date().toISOString()}] ${note}`);
  }

  appendGoalNote(goalId: string, note: string): void {
    const goal = this.activeGoals.find((g) => g.id === goalId);
    if (goal) goal.notes.push(`[${new Date().toISOString()}] ${note}`);
  }

  /**
   * Returns the highest-priority goal that is pending and whose prerequisites
   * are all completed.  Returns null if no actionable goal exists.
   */
  getTopPendingGoal(): Goal | null {
    const completedIds = new Set(
      this.activeGoals.filter((g) => g.status === "completed").map((g) => g.id),
    );

    return (
      this.activeGoals.find(
        (g) =>
          g.status === "pending" &&
          g.prerequisites.every((pid) => completedIds.has(pid)),
      ) ?? null
    );
  }

  /** Currently running goal (at most one in synchronous mode). */
  getActiveGoal(): Goal | null {
    return this.activeGoals.find((g) => g.status === "active") ?? null;
  }

  allGoalsTerminal(): boolean {
    return this.activeGoals.every(
      (g) => g.status === "completed" || g.status === "failed" || g.status === "blocked",
    );
  }

  // ── Finding operations ─────────────────────────────────────────────────────

  addFinding(
    title:        string,
    description:  string,
    severity:     FindingSeverity,
    affectedNode: string,
    evidence:     Record<string, unknown>,
    mitigation?:  string,
    sourceGoal?:  string,
  ): Finding {
    // Deduplicate by title + affectedNode
    const dup = this.findings.find(
      (f) => f.title === title && f.affectedNode === affectedNode,
    );
    if (dup) return dup;

    const finding: Finding = {
      id:           randomUUID(),
      title,
      description,
      severity,
      affectedNode,
      evidence,
      discoveredAt: new Date(),
      mitigated:    !!mitigation,
      mitigation,
      sourceGoal,
    };

    this.findings.push(finding);
    return finding;
  }

  getFindingsBySeverity(severity: FindingSeverity): Finding[] {
    return this.findings.filter((f) => f.severity === severity);
  }

  // ── Scope checks ───────────────────────────────────────────────────────────

  /**
   * Returns true if the given hostname or URL is within the declared scope.
   * Uses exact-match and wildcard-prefix matching (*.example.com).
   */
  isInScope(target: string): boolean {
    const host = this.extractHost(target);
    return this.scope.allowedHosts.some((pattern) => {
      if (pattern.startsWith("*.")) {
        const suffix = pattern.slice(1); // ".example.com"
        return host.endsWith(suffix) || host === pattern.slice(2);
      }
      return host === pattern;
    });
  }

  private extractHost(target: string): string {
    try {
      const u = new URL(target.includes("://") ? target : `https://${target}`);
      return u.hostname;
    } catch {
      return target;
    }
  }

  nodeCapReached(): boolean {
    return this.knowledgeGraph.nodes.size >= this.scope.maxNodes;
  }

  // ── Snapshot ───────────────────────────────────────────────────────────────

  snapshot(): WorldStateSnapshot {
    const severityCounts = (sev: FindingSeverity) =>
      this.findings.filter((f) => f.severity === sev).length;

    const topGoal = this.getActiveGoal() ?? this.getTopPendingGoal();

    return {
      timestamp: new Date(),
      nodeCount:  this.knowledgeGraph.nodes.size,
      edgeCount:  this.knowledgeGraph.edges.length,
      goalSummary: {
        total:     this.activeGoals.length,
        completed: this.activeGoals.filter((g) => g.status === "completed").length,
        active:    this.activeGoals.filter((g) => g.status === "active").length,
        pending:   this.activeGoals.filter((g) => g.status === "pending").length,
      },
      findingSummary: {
        critical: severityCounts("critical"),
        high:     severityCounts("high"),
        medium:   severityCounts("medium"),
        low:      severityCounts("low"),
        info:     severityCounts("info"),
      },
      topGoal: topGoal?.objective ?? null,
    };
  }
}
