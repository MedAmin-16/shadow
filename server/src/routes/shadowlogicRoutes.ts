/**
 * shadowlogicRoutes.ts
 *
 * Exposes the ShadowLogic ENGINE KnowledgeGraph via HTTP.
 *
 *   GET /api/shadowlogic/graph    — D3-compatible graph export (auth required)
 *   GET /api/shadowlogic/snapshot — WorldState metadata summary
 */

import { Router } from "express";
import { sessionAuth } from "../middlewares/sessionAuth";
import { shadowLogicManager } from "../shadowlogic/shadowLogicManager";

const router = Router();

/**
 * GET /api/shadowlogic/graph
 *
 * Returns the full KnowledgeGraph serialised as:
 *   { nodes: GraphNode[], links: GraphLink[], snapshot, generatedAt, engineStatus }
 *
 * Nodes include risk_score (0–10), is_vulnerable, color_group, and all
 * business-logic metadata (param_class, flow_name, flow_step).
 *
 * The frontend polls this endpoint (default: every 2 s) to produce a
 * real-time living graph of the attack surface.
 */
router.get("/graph", sessionAuth, (_req, res) => {
  try {
    const graph = shadowLogicManager.getGraphExport();
    res.json(graph);
  } catch (err) {
    console.error("[ShadowLogicRoutes] /graph error:", String(err));
    res.status(500).json({ error: "Failed to export knowledge graph." });
  }
});

/**
 * GET /api/shadowlogic/snapshot
 *
 * Lightweight metadata-only endpoint — no node/edge data.
 * Useful for status polling without transferring the full graph.
 */
router.get("/snapshot", sessionAuth, (_req, res) => {
  try {
    const graph = shadowLogicManager.getGraphExport();
    res.json({
      snapshot:     graph.snapshot,
      generatedAt:  graph.generatedAt,
      engineStatus: graph.engineStatus,
      nodeCount:    graph.nodes.length,
      linkCount:    graph.links.length,
      vulnerableCount: graph.nodes.filter((n) => n.is_vulnerable).length,
    });
  } catch (err) {
    console.error("[ShadowLogicRoutes] /snapshot error:", String(err));
    res.status(500).json({ error: "Failed to fetch snapshot." });
  }
});

export default router;
