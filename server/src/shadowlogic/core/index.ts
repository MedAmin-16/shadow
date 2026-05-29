export { WorldState }        from "./WorldState.js";
export { ReasoningAgent }    from "./ReasoningAgent.js";
export { ShadowLogicEngine, DEFAULT_CONFIG } from "./ShadowLogicEngine.js";

export type {
  NodeType, KnowledgeNode, EdgeType, KnowledgeEdge,
  KnowledgeGraph, GoalStatus, Goal, FindingSeverity,
  Finding, ScopeConfig, WorldStateSnapshot,
} from "./WorldState.js";

export type {
  ActionType, ProposedAction,
} from "./ReasoningAgent.js";

export type {
  EngineConfig, ActionResult, ActionHandler,
  IterationEvent, EngineStatusPayload, EngineStatus,
} from "./ShadowLogicEngine.js";
