/**
 * SequentialPipeline
 *
 * Full "Sequential Intelligence" scan flow:
 *
 *   DiscoveryPhase
 *     1. reconWorker      — subfinder + httpx → subdomains + live hosts
 *     2. detectionWorker  — tech fingerprinting → TechProfile[]
 *
 *   DecisionEngine
 *     Reads SharedContext → returns ordered StrategyKey[]
 *
 *   AnalysisPhase — routed by strategy key:
 *     brute_dirs           → bruteWorker   (ffuf directory discovery)
 *     nuclei_cms | nuclei_api | nuclei_cves | nuclei_default
 *                          → vulnWorker    (nuclei with template tags)
 *     exploit_sqli         → exploitWorker (sqlmap)
 *     exploit_xss          → exploitWorker (dalfox)
 */

import { createSharedContext, recordPhase } from "./sharedContext";
import { runDecisionEngine } from "./decisionEngine";
import { reconWorker }      from "./workers/reconWorker";
import { detectionWorker }  from "./workers/detectionWorker";
import { bruteWorker }      from "./workers/bruteWorker";
import { vulnWorker }       from "./workers/vulnWorker";
import { exploitWorker }    from "./workers/exploitWorker";
import { scanService }      from "../services/scanService";
import type { ScanTask }    from "../services/taskOrchestrator";
import type { StrategyKey } from "./sharedContext";

const NUCLEI_STRATEGIES = new Set<StrategyKey>([
  "nuclei_cms", "nuclei_api", "nuclei_cves", "nuclei_default",
]);

export async function sequentialPipeline(task: ScanTask): Promise<void> {
  const { scanId, targetUrl, userId } = task;
  const ctx = createSharedContext(scanId, targetUrl, userId);
  const pipelineStart = new Date();

  await scanService.logAgentActivity(scanId, "SequentialPipeline",
    `Pipeline started — target: ${targetUrl}`);

  // ── DISCOVERY PHASE ─────────────────────────────────────────────────────

  await scanService.logAgentActivity(scanId, "SequentialPipeline",
    "▶ Phase 1/3: Discovery");

  await reconWorker(ctx);
  await detectionWorker(ctx);

  await scanService.logAgentActivity(scanId, "SequentialPipeline",
    `Discovery complete — ` +
    `${ctx.discovery.subdomains.length} subdomain(s), ` +
    `${ctx.discovery.liveHosts.length} live host(s), ` +
    `${ctx.discovery.technologies.length} tech profile(s), ` +
    `DB markers: ${ctx.discovery.technologies.filter((t) => t.dbBackend).length}, ` +
    `Forms: ${ctx.discovery.technologies.filter((t) => t.hasForms).length}`);

  // ── DECISION ENGINE ──────────────────────────────────────────────────────

  const { strategies, reasons } = runDecisionEngine(ctx);
  ctx.selectedStrategies = strategies;

  await scanService.logAgentActivity(scanId, "DecisionEngine",
    `Selected ${strategies.length} strategy/strategies: [${strategies.join(", ")}]`);

  for (const r of reasons) {
    await scanService.logAgentActivity(scanId, "DecisionEngine",
      `  → [${r.strategy}] ${r.reason}`);
  }

  // ── ANALYSIS PHASE ───────────────────────────────────────────────────────

  await scanService.logAgentActivity(scanId, "SequentialPipeline",
    "▶ Phase 2/3: Analysis");

  for (const strategy of strategies) {
    try {
      if (strategy === "brute_dirs") {
        await bruteWorker(ctx);

      } else if (NUCLEI_STRATEGIES.has(strategy) || strategy === "dalfox_xss") {
        // nuclei_* and dalfox_xss are all handled by vulnWorker
        await vulnWorker(ctx, strategy);

      } else if (strategy === "exploit_sqli") {
        await exploitWorker(ctx, "exploit_sqli");

      } else if (strategy === "exploit_xss") {
        await exploitWorker(ctx, "exploit_xss");

      } else {
        await scanService.logAgentActivity(scanId, "SequentialPipeline",
          `[WARN] Unknown strategy "${strategy}" — skipped`);
      }
    } catch (err) {
      const msg = `Strategy "${strategy}" threw an unhandled error: ${String(err)}`;
      console.error(`[SequentialPipeline] ${msg}`);
      await scanService.logAgentActivity(scanId, "SequentialPipeline", msg).catch(() => {});
    }
  }

  // ── SUMMARY ──────────────────────────────────────────────────────────────

  await scanService.logAgentActivity(scanId, "SequentialPipeline",
    "▶ Phase 3/3: Summary");

  const durationMs = Date.now() - pipelineStart.getTime();
  const summary =
    `Pipeline complete in ${Math.round(durationMs / 1_000)}s — ` +
    `${ctx.analysis.vulnerabilitiesReported} finding(s) from ` +
    `[${ctx.analysis.toolsExecuted.join(", ")}].`;

  recordPhase(ctx, "pipeline", "SequentialPipeline", pipelineStart, "ok", summary);

  await scanService.logAgentActivity(scanId, "SequentialPipeline", summary);

  await scanService.logAgentActivity(scanId, "SequentialPipeline",
    `Context snapshot: ${JSON.stringify({
      subdomains:              ctx.discovery.subdomains.length,
      liveHosts:               ctx.discovery.liveHosts.length,
      techProfiles:            ctx.discovery.technologies.length,
      discoveredPaths:         Object.values(ctx.discovery.discoveredPaths)
                                     .reduce((a, b) => a + b.length, 0),
      strategiesSelected:      ctx.selectedStrategies,
      toolsExecuted:           ctx.analysis.toolsExecuted,
      vulnerabilitiesReported: ctx.analysis.vulnerabilitiesReported,
      phasesCompleted:         ctx.phases.length,
    })}`);
}
