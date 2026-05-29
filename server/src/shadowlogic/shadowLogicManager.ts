/**
 * shadowLogicManager.ts
 *
 * Process-level singleton that owns the ShadowLogicEngine instance and
 * exposes the exportGraph() call to the HTTP layer.
 *
 * On first import it seeds a demo KnowledgeGraph so the visualisation
 * is populated immediately — even before a real scan is started.
 * Real scan data can be layered on top at any time.
 */

import { ShadowLogicEngine, DEFAULT_CONFIG } from "./core/ShadowLogicEngine.js";
import type { GraphExport } from "./core/ShadowLogicEngine.js";
import { WorldState } from "./core/WorldState.js";
import type { ScopeConfig } from "./core/WorldState.js";

const DEMO_SCOPE: ScopeConfig = {
  allowedHosts:   ["demo.example.com", "*.demo.example.com"],
  excludedPaths:  [],
  maxNodes:       500,
  maxConcurrency: 1,
};

class ShadowLogicManager {
  private readonly engine: ShadowLogicEngine;
  private demoState: WorldState;

  constructor() {
    this.engine    = new ShadowLogicEngine({ ...DEFAULT_CONFIG, verbose: false });
    this.demoState = new WorldState(DEMO_SCOPE);
    this.seedDemoGraph();
  }

  /**
   * Seed a representative e-commerce checkout business flow so the graph
   * visualisation shows meaningful data immediately.
   */
  private seedDemoGraph(): void {
    const s = this.demoState;

    // ── Hosts ─────────────────────────────────────────────────────────────
    const hostNode = s.addNode("host", "demo.example.com", {
      statusCode: 200, serverHeader: "nginx/1.24",
    }, 1.0);

    // ── Domains ───────────────────────────────────────────────────────────
    const domainNode = s.addNode("domain", "example.com", {}, 1.0);
    s.addEdge(domainNode.id, hostNode.id, "resolves_to", 1.0);

    // ── Technology stack ──────────────────────────────────────────────────
    const phpNode    = s.addNode("technology", "PHP 8.1",         { category: "runtime" }, 0.9);
    const wooNode    = s.addNode("technology", "WooCommerce 8.x", { category: "cms"     }, 0.85);
    const mysqlNode  = s.addNode("technology", "MySQL 8.0",       { category: "database"}, 0.75);

    s.addEdge(phpNode.id,   hostNode.id,   "runs_on",    0.9);
    s.addEdge(wooNode.id,   hostNode.id,   "runs_on",    0.85);
    s.addEdge(mysqlNode.id, wooNode.id,    "depends_on", 0.75);

    // ── Checkout flow endpoints (5-step flow) ─────────────────────────────
    const cartEp     = s.addNode("endpoint", "/cart",             { path: "/cart",             flowName: "checkout", flowStep: 1, observed: true  }, 1.0);
    const checkoutEp = s.addNode("endpoint", "/checkout",         { path: "/checkout",         flowName: "checkout", flowStep: 2, observed: true  }, 1.0);
    const couponEp   = s.addNode("endpoint", "/checkout/coupon",  { path: "/checkout/coupon",  flowName: "checkout", flowStep: 3, observed: false }, 0.9);
    const paymentEp  = s.addNode("endpoint", "/checkout/payment", { path: "/checkout/payment", flowName: "checkout", flowStep: 4, observed: false }, 0.95);
    const confirmEp  = s.addNode("endpoint", "/checkout/confirm", { path: "/checkout/confirm", flowName: "checkout", flowStep: 5, observed: false }, 0.9);

    s.addEdge(hostNode.id,   cartEp.id,     "exposes", 1.0);
    s.addEdge(hostNode.id,   checkoutEp.id, "exposes", 1.0);
    s.addEdge(hostNode.id,   couponEp.id,   "exposes", 0.9);
    s.addEdge(hostNode.id,   paymentEp.id,  "exposes", 0.95);
    s.addEdge(hostNode.id,   confirmEp.id,  "exposes", 0.9);

    // ── Auth / account endpoints ──────────────────────────────────────────
    const loginEp   = s.addNode("endpoint", "/login",         { path: "/login",         flowName: "auth", flowStep: 1, observed: true }, 1.0);
    const profileEp = s.addNode("endpoint", "/account/orders",{ path: "/account/orders",flowName: "auth", flowStep: 2, observed: true }, 0.9);
    const adminEp   = s.addNode("endpoint", "/wp-admin",      { path: "/wp-admin",      flowName: "admin",flowStep: 1, observed: true }, 0.8);

    s.addEdge(hostNode.id, loginEp.id,   "exposes", 1.0);
    s.addEdge(hostNode.id, profileEp.id, "exposes", 0.9);
    s.addEdge(hostNode.id, adminEp.id,   "exposes", 0.8);

    // ── Business logic parameters ─────────────────────────────────────────

    // discount_code — VULNERABLE (stacking test failed)
    const couponParam = s.addNode("parameter", "coupon_code", {
      paramClass:    "discount_code",
      location:      "body",
      observedValue: "SAVE10",
      testsRun:      ["stack"],
    }, 0.95);
    s.addEdge(couponEp.id, couponParam.id, "has_parameter", 1.0);

    // price — VULNERABLE (client-controlled)
    const priceParam = s.addNode("parameter", "line_total", {
      paramClass:    "price",
      location:      "body",
      observedValue: "49.99",
    }, 0.9);
    s.addEdge(paymentEp.id, priceParam.id, "has_parameter", 1.0);

    // order_id — IDOR surface
    const orderIdParam = s.addNode("parameter", "order_id", {
      paramClass:    "object_id",
      location:      "query",
      observedValue: "1042",
    }, 1.0);
    s.addEdge(profileEp.id, orderIdParam.id, "has_parameter", 1.0);

    // quantity — negative qty surface
    const qtyParam = s.addNode("parameter", "quantity", {
      paramClass:    "quantity",
      location:      "body",
      observedValue: "1",
    }, 0.9);
    s.addEdge(cartEp.id, qtyParam.id, "has_parameter", 1.0);

    // user_id — horizontal escalation
    const userIdParam = s.addNode("parameter", "user_id", {
      paramClass:    "object_id",
      location:      "cookie",
      observedValue: "bdd9c3f7",
    }, 0.85);
    s.addEdge(profileEp.id, userIdParam.id, "has_parameter", 0.85);

    // role — vertical escalation
    const roleParam = s.addNode("parameter", "role", {
      paramClass:    "role_tier",
      location:      "cookie",
      observedValue: "customer",
    }, 0.8);
    s.addEdge(loginEp.id, roleParam.id, "has_parameter", 0.8);

    // ── Findings (vulnerabilities confirmed) ──────────────────────────────
    s.addFinding(
      "Coupon Stacking — Unlimited Discount",
      "The coupon_code parameter accepts array input [code, code, code]. Submitting the same " +
      "SAVE10 code 5 times reduced the order total by 50% instead of 10%. No server-side " +
      "per-order usage count enforced.",
      "high",
      couponParam.id,
      {
        request:  "POST /checkout/coupon  body: {coupon_code: ['SAVE10','SAVE10','SAVE10','SAVE10','SAVE10']}",
        response: "200 OK  {discount_total: '24.99', original: '49.99'}",
      },
      "Enforce coupon uniqueness per order in the database before applying the discount. " +
      "Never trust client-submitted discount totals — always recompute server-side.",
    );

    s.addFinding(
      "Client-Controlled Price Parameter",
      "The line_total field in the payment request body is read by the server and used " +
      "directly as the charge amount. Submitting line_total=0.01 charged £0.01 for a £49.99 product.",
      "critical",
      priceParam.id,
      {
        request:  "POST /checkout/payment  body: {line_total: '0.01', currency: 'GBP'}",
        response: "200 OK  {charged: '0.01', status: 'payment_complete'}",
      },
      "Remove line_total from the client request surface entirely. Always fetch the canonical " +
      "price from the server-side product catalogue keyed on cart session — never trust the client.",
    );

    s.addFinding(
      "IDOR on Order Details — Horizontal Access",
      "Incrementing order_id in the query parameter (/account/orders?order_id=1041) returns " +
      "another user's full order details including name, address, and last-4 card digits.",
      "critical",
      orderIdParam.id,
      {
        request:  "GET /account/orders?order_id=1041",
        response: "200 OK  {customer: 'Alice Smith', address: '12 Oak St', card_last4: '4242'}",
      },
      "Authorise every order lookup against the authenticated user's ID in the database, " +
      "not just authentication status. Return 403 for any order not owned by the session user.",
    );

    // Mark vulnerable nodes' edges
    s.addEdge(couponParam.id,  couponEp.id,  "vulnerable_to", 0.95);
    s.addEdge(priceParam.id,   paymentEp.id, "vulnerable_to", 1.0);
    s.addEdge(orderIdParam.id, profileEp.id, "vulnerable_to", 1.0);

    // ── Goals (seeded but not running) ────────────────────────────────────
    // Phase 0 always runs first to gate Phase 1 attack selection
    s.addGoal("phase0-dom-profile",         "Phase 0: passive DOM profile — detect attack surface signals", 10, "recon");
    // Phase 1: attack goals (priority 5–9, run after Phase 0 filtering)
    s.addGoal("map-business-flows",         "Map all workflow sequences",                  9, "recon");
    s.addGoal("bypass-pricing",             "Manipulate checkout pricing parameters",      8, "exploit");
    s.addGoal("access-other-user-data",     "IDOR test on order and account endpoints",    8, "exploit");
    s.addGoal("abuse-discount-system",      "Coupon stacking and reuse testing",           7, "exploit");
    s.addGoal("escalate-privileges",        "Access /wp-admin as a customer-role session", 7, "exploit");
    s.addGoal("bypass-otp",                 "OTP/2FA bypass via navigation skip or brute-force", 7, "exploit");
    s.addGoal("bypass-lockout",             "Account lockout bypass via header rotation",  6, "exploit");
    s.addGoal("exploit-session-fixation",   "Session fixation on login — test ID regeneration", 6, "exploit");
    s.addGoal("duplicate-orders",           "Race condition on /checkout/confirm",         6, "exploit");
    s.addGoal("exploit-race-conditions",    "Concurrent checkout submission burst",        6, "exploit");
    s.addGoal("exploit-reward-concurrency", "Parallel reward redemption TOCTOU exploit",   5, "exploit");
    s.addGoal("flood-sms-gateway",          "SMS gateway flood via unrate-limited phone input", 5, "exploit");
    s.addGoal("test-workflow-state-skipping","Skip directly to /checkout/payment (step 4)", 5, "exploit");
  }

  /** Return the D3-compatible graph export from the live engine (if running)
   *  or from the seeded demo WorldState. */
  getGraphExport(): GraphExport {
    // If the engine has been started and has state, use real data
    const liveExport = this.engine.exportGraph();
    if (liveExport.nodes.length > 0) return liveExport;

    // Fall back to demo WorldState
    return this.buildExportFromState(this.demoState);
  }

  private buildExportFromState(state: WorldState): GraphExport {
    const SEVERITY_WEIGHT: Record<string, number> = {
      critical: 10, high: 5, medium: 2, low: 1, info: 0,
    };

    const findingsBySeverity: Record<string, string[]> = {};
    for (const f of state.findings) {
      if (!findingsBySeverity[f.affectedNode]) findingsBySeverity[f.affectedNode] = [];
      findingsBySeverity[f.affectedNode].push(f.severity);
    }

    const nodes = Array.from(state.knowledgeGraph.nodes.values()).map((n) => {
      const sevs       = findingsBySeverity[n.id] ?? [];
      const rawScore   = sevs.reduce((a, s) => a + (SEVERITY_WEIGHT[s] ?? 0), 0);
      const riskScore  = Math.min(10, rawScore);
      const isVuln     = sevs.some((s) => ["critical", "high", "medium"].includes(s));

      const colorGroup: "vulnerable" | "logic_test" | "info" =
        isVuln || riskScore >= 5
          ? "vulnerable"
          : n.type === "parameter" || n.type === "endpoint"
          ? "logic_test"
          : "info";

      return {
        id:            n.id,
        label:         n.label,
        type:          n.type,
        weight:        n.confidence,
        risk_score:    riskScore,
        is_vulnerable: isVuln,
        color_group:   colorGroup,
        exhausted:     n.exhausted,
        param_class:   n.properties["paramClass"] as string | undefined,
        flow_name:     n.properties["flowName"]   as string | undefined,
        flow_step:     n.properties["flowStep"]   as number | undefined,
        properties:    n.properties,
      };
    });

    const links = state.knowledgeGraph.edges.map((e) => ({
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
      engineStatus: "idle",
    };
  }

  getEngine(): ShadowLogicEngine {
    return this.engine;
  }
}

export const shadowLogicManager = new ShadowLogicManager();
