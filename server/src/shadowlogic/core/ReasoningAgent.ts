/**
 * ReasoningAgent.ts — SHADOWLOGIC ENGINE (Business Logic Auditor)
 *
 * This agent is a Logic Auditor, not a technical scanner.
 * It does NOT fuzz inputs for SQLi or XSS.
 * It maps application business flows and attempts to BREAK them through
 * state manipulation, flow skipping, semantic parameter abuse, and
 * privilege boundary testing.
 *
 * Core concepts:
 *   • BusinessFlow   — A named multi-step workflow (e.g., Checkout, Registration)
 *   • FlowStep       — One step within a flow, with an order index
 *   • LogicTest      — A semantic test applied to a flow step or business parameter
 *   • StateTransition — An attempt to skip or reorder workflow states
 *
 * ISOLATION: No imports from scanService, sequentialPipeline, or any DB layer.
 */

import type { WorldState, Goal, KnowledgeNode } from "./WorldState.js";

// ─── Business Logic Action types ──────────────────────────────────────────────

export type ActionType =
  // ── Phase 0 — Context-Aware DOM Profiling ──
  | "phase0_dom_profile"        // Passive DOM scan; populates DomProfile; gates Phase 1 vectors

  // ── Flow mapping (passive / observational) ──
  | "map_business_flows"        // Enumerate and record all discoverable workflow sequences
  | "observe_flow_step"         // Passively observe one step of a business flow
  | "identify_business_params"  // Locate and classify business-logic parameters
                                //   (order_id, discount_code, quantity, user_id, plan_id…)
  // ── State transition attacks ──
  | "test_forced_browsing"      // Access a later flow step directly, skipping prerequisites
  | "test_state_skip"           // Submit step N+2 payload while in step N
  | "test_idor"                 // Substitute another user's object ID and verify response
  // ── Business rule abuse ──
  | "test_price_manipulation"   // Alter price/total/unit_cost during checkout
  | "test_negative_quantity"    // Submit quantity ≤ 0 to invert charges or extract items
  | "test_coupon_stacking"      // Apply the same or multiple discount codes on one order
  | "test_coupon_invalid_reuse" // Resubmit an already-consumed discount code
  | "test_duplicate_order"      // Re-submit a completed order to duplicate fulfilment
  | "test_referral_abuse"       // Self-referral or circular referral chain to earn credits
  | "test_race_condition"       // Concurrent requests to exploit non-atomic business ops
  | "test_reward_concurrency"   // Concurrent reward/points redemption to over-spend balance
  // ── Authentication attacks ──
  | "test_otp_bypass"           // Skip or brute-force OTP / 2FA verification step
  | "test_account_lockout_bypass" // Circumvent brute-force lockout via IP rotation / headers
  | "test_session_fixation"     // Force victim to use attacker-controlled session before login
  | "test_sms_gateway_flood"    // Abuse SMS send endpoint to flood number or exhaust quota
  // ── Privilege and access control ──
  | "test_privilege_escalation" // Access admin or higher-tier functionality as a low-priv user
  | "test_horizontal_escalation"// Access peer user's resources (different user, same role)
  | "test_role_parameter_tamper"// Modify role / plan / tier parameter in a request
  // ── Meta / control ──
  | "spawn_subgoal"             // Derive a new business-logic goal from current context
  | "mark_goal_complete"        // Signal this goal is satisfied
  | "mark_goal_blocked"         // Signal this goal cannot be pursued further
  | "idle";                     // No viable action

// ─── Business parameter taxonomy ─────────────────────────────────────────────

/**
 * The semantic class of a business-logic parameter — drives test selection.
 * Stored in KnowledgeNode.properties["paramClass"].
 */
export type BusinessParamClass =
  | "object_id"       // user_id, order_id, product_id, invoice_id — IDOR surface
  | "discount_code"   // coupon, promo, voucher — abuse / stacking surface
  | "quantity"        // qty, amount, count — negative / zero / overflow surface
  | "price"           // price, total, unit_cost — manipulation surface
  | "role_tier"       // role, plan, tier, subscription_level — escalation surface
  | "flow_step_token" // step, page, state, flow_id — forced browsing surface
  | "referral_code"   // ref, affiliate_id, referral — abuse surface
  | "session_token"   // token, session_id — fixation / reuse surface
  | "timestamp"       // expires_at, valid_until — expiry bypass surface
  | "unknown";        // Unclassified — lower priority

// ─── Proposed action contract ────────────────────────────────────────────────

export interface ProposedAction {
  type:          ActionType;
  /** Primary target: a KnowledgeNode id (endpoint, parameter, flow step). */
  target?:       string;
  /** Typed, structured test parameters. */
  parameters:    Record<string, unknown>;
  /** Human-readable rationale explaining the security hypothesis being tested. */
  rationale:     string;
  /** Expected value: 0–1 (probability × business impact). */
  expectedValue: number;
  /** The goal this action advances. */
  advancesGoal?: string;
  /**
   * The specific logic hypothesis being tested — what the auditor
   * expects to find if the vulnerability is present.
   */
  hypothesis?:   string;
}

// ─── Scoring constants ────────────────────────────────────────────────────────

const EV = {
  // Base expected values per action type
  MAP_FLOWS:               0.90,
  OBSERVE_STEP:            0.70,
  IDENTIFY_PARAMS:         0.85,
  FORCED_BROWSING:         0.88,
  STATE_SKIP:              0.85,
  IDOR:                    0.92,
  PRICE_MANIPULATION:      0.88,
  NEGATIVE_QUANTITY:       0.80,
  COUPON_STACKING:         0.82,
  COUPON_REUSE:            0.78,
  DUPLICATE_ORDER:         0.85,
  REFERRAL_ABUSE:          0.72,
  RACE_CONDITION:          0.83,
  REWARD_CONCURRENCY:      0.80,
  PRIVILEGE_ESCALATION:    0.95,
  HORIZONTAL_ESCALATION:   0.92,
  ROLE_TAMPER:             0.90,
  // Phase 0 & auth cluster
  PHASE0_DOM_PROFILE:      0.95,  // Always highest — must run before any attack
  OTP_BYPASS:              0.91,
  ACCOUNT_LOCKOUT_BYPASS:  0.84,
  SESSION_FIXATION:        0.82,
  SMS_GATEWAY_FLOOD:       0.70,
  SPAWN_SUBGOAL:           0.50,
  MARK_COMPLETE:           1.00,
  IDLE:                    0.00,

  // Modifiers
  UNEXPLORED_BONUS:        +0.12,
  OBJECT_ID_BONUS:         +0.15,  // IDOR surface is high-value
  ROLE_PARAM_BONUS:        +0.18,  // Privilege escalation surface
  AUTH_SURFACE_BONUS:      +0.14,  // Confirmed auth form present
  HIGH_PRIORITY_BONUS:     +0.10,
  EXHAUSTED_PENALTY:       -0.90,
  LOW_CONFIDENCE_PENALTY:  -0.20,
} as const;

// ─── Helpers ──────────────────────────────────────────────────────────────────

function firstUnexhausted(
  state: WorldState,
  type:  Parameters<WorldState["getNodesByType"]>[0],
): KnowledgeNode | undefined {
  return state.getNodesByType(type).find((n) => !n.exhausted);
}

/**
 * Find parameter nodes matching a specific business class.
 * Uses KnowledgeNode.properties["paramClass"].
 */
function paramsByClass(state: WorldState, cls: BusinessParamClass): KnowledgeNode[] {
  return state
    .getNodesByType("parameter")
    .filter((n) => !n.exhausted && n.properties["paramClass"] === cls);
}

/**
 * Find endpoint nodes that belong to a named business flow.
 * Uses KnowledgeNode.properties["flowName"].
 */
function endpointsInFlow(state: WorldState, flowName: string): KnowledgeNode[] {
  return state
    .getNodesByType("endpoint")
    .filter((n) => n.properties["flowName"] === flowName);
}

/**
 * Infer business flows already mapped in the knowledge graph.
 * Returns unique flow names found across all endpoint nodes.
 */
function knownFlows(state: WorldState): string[] {
  const flows = new Set<string>();
  for (const n of state.getNodesByType("endpoint")) {
    const f = n.properties["flowName"];
    if (typeof f === "string" && f) flows.add(f);
  }
  return Array.from(flows);
}

/**
 * Check whether flow mapping has been done — i.e., at least one endpoint
 * node in the graph carries a flowName property.
 */
function hasFlowMap(state: WorldState): boolean {
  return state.getNodesByType("endpoint").some(
    (n) => typeof n.properties["flowName"] === "string",
  );
}

/**
 * Find flow steps with an order index so we can detect skippable steps.
 * Returns steps sorted by flowStep index (ascending).
 */
function flowSteps(state: WorldState, flowName: string): KnowledgeNode[] {
  return endpointsInFlow(state, flowName)
    .filter((n) => typeof n.properties["flowStep"] === "number")
    .sort(
      (a, b) =>
        (a.properties["flowStep"] as number) -
        (b.properties["flowStep"] as number),
    );
}

// ─── Goal-specific selectors ──────────────────────────────────────────────────

type ActionSelector = (state: WorldState, goal: Goal) => ProposedAction | null;

const SELECTORS: Record<string, ActionSelector> = {

  // ── Prerequisite: map all flows before attacking them ─────────────────────

  "map-business-flows": (state, goal) => {
    if (!hasFlowMap(state)) {
      const host = firstUnexhausted(state, "host");
      return {
        type:          "map_business_flows",
        target:        host?.id,
        parameters:    { hostLabel: host?.label },
        rationale:     "No business flows mapped yet. Crawling application to discover workflows.",
        hypothesis:    "The application exposes multi-step workflows (checkout, registration, password-reset) that can be identified by URL patterns and form sequences.",
        expectedValue: EV.MAP_FLOWS + EV.UNEXPLORED_BONUS,
        advancesGoal:  goal.id,
      };
    }

    // Progressively observe unmapped steps in each known flow
    const flows = knownFlows(state);
    for (const flow of flows) {
      const steps = flowSteps(state, flow);
      const unobserved = steps.find(
        (s) => !s.properties["observed"] && !s.exhausted,
      );
      if (unobserved) {
        return {
          type:       "observe_flow_step",
          target:     unobserved.id,
          parameters: { flowName: flow, stepIndex: unobserved.properties["flowStep"] },
          rationale:  `Observing step ${unobserved.properties["flowStep"]} of "${flow}" flow to understand state requirements.`,
          hypothesis: "Each step may require specific server-side state (session tokens, prior step completion) that can be tested for enforcement.",
          expectedValue: EV.OBSERVE_STEP,
          advancesGoal:  goal.id,
        };
      }
    }

    return {
      type:         "mark_goal_complete",
      parameters:   {},
      rationale:    "All discovered business flows and their steps have been observed and mapped.",
      expectedValue: EV.MARK_COMPLETE,
      advancesGoal: goal.id,
    };
  },

  // ── Identify injectable business-logic parameters ─────────────────────────

  "identify-business-params": (state, goal) => {
    const unclassified = state
      .getNodesByType("parameter")
      .filter((n) => !n.exhausted && n.properties["paramClass"] === undefined);

    if (unclassified.length > 0) {
      return {
        type:       "identify_business_params",
        target:     unclassified[0].id,
        parameters: {
          paramLabel: unclassified[0].label,
          candidates: unclassified.map((n) => ({ id: n.id, label: n.label })),
        },
        rationale:
          `${unclassified.length} unclassified parameter(s) found. Classifying into business semantic classes ` +
          "(object_id, discount_code, quantity, price, role_tier, flow_step_token…).",
        hypothesis:
          "Parameters with business semantics (order_id, coupon, qty, plan) each have distinct abuse surfaces distinct from technical injection.",
        expectedValue: EV.IDENTIFY_PARAMS,
        advancesGoal:  goal.id,
      };
    }

    if (!hasFlowMap(state)) {
      return {
        type:         "spawn_subgoal",
        parameters:   {
          objective:   "map-business-flows",
          priority:    9,
          description: "Map flows before classifying parameters.",
        },
        rationale:    "No flow map yet. Spawning flow-mapping sub-goal to discover parameters in context.",
        expectedValue: EV.SPAWN_SUBGOAL,
        advancesGoal: goal.id,
      };
    }

    return {
      type:         "mark_goal_complete",
      parameters:   {},
      rationale:    "All discovered parameters have been classified by business semantic class.",
      expectedValue: EV.MARK_COMPLETE,
      advancesGoal: goal.id,
    };
  },

  // ── Forced browsing / workflow state skipping ─────────────────────────────

  "test-workflow-state-skipping": (state, goal) => {
    const flows = knownFlows(state);

    for (const flow of flows) {
      const steps = flowSteps(state, flow);

      // Look for a step with index ≥ 2 that has not been force-browsed
      const target = steps.find(
        (s) =>
          (s.properties["flowStep"] as number) >= 2 &&
          !s.properties["forceBrowseTested"] &&
          !s.exhausted,
      );

      if (target) {
        const stepIdx = target.properties["flowStep"] as number;
        return {
          type:       "test_forced_browsing",
          target:     target.id,
          parameters: {
            flowName:    flow,
            stepIndex:   stepIdx,
            skipFromStep: 1,
            path:        target.properties["path"] ?? target.label,
          },
          rationale:
            `Attempting to access step ${stepIdx} of "${flow}" directly, skipping steps 1–${stepIdx - 1}.`,
          hypothesis:
            `If the server relies solely on client-side navigation order rather than server-side ` +
            `state validation, step ${stepIdx} (${target.label}) will be accessible without completing prior steps.`,
          expectedValue: EV.FORCED_BROWSING + EV.UNEXPLORED_BONUS,
          advancesGoal:  goal.id,
        };
      }

      // Also test submitting a step-N+2 payload while in step N
      const skipTarget = steps.find(
        (s) =>
          !s.properties["stateSkipTested"] &&
          !s.exhausted &&
          (s.properties["flowStep"] as number) > 1,
      );

      if (skipTarget) {
        return {
          type:       "test_state_skip",
          target:     skipTarget.id,
          parameters: {
            flowName:      flow,
            targetStep:    skipTarget.properties["flowStep"],
            submittingFrom: (skipTarget.properties["flowStep"] as number) - 2,
          },
          rationale:
            `Submitting step ${skipTarget.properties["flowStep"]} form data while still in step ` +
            `${(skipTarget.properties["flowStep"] as number) - 2} of "${flow}".`,
          hypothesis:
            "If the server processes step-N form data without confirming step N-1 was legitimately completed, the business rule can be skipped.",
          expectedValue: EV.STATE_SKIP,
          advancesGoal:  goal.id,
        };
      }
    }

    if (!hasFlowMap(state)) {
      return {
        type:         "spawn_subgoal",
        parameters:   { objective: "map-business-flows", priority: 10, description: "Flow map needed for state-skip testing." },
        rationale:    "No flows mapped yet. Flow mapping is a prerequisite for state-skip testing.",
        expectedValue: EV.SPAWN_SUBGOAL,
        advancesGoal: goal.id,
      };
    }

    return {
      type:         "mark_goal_complete",
      parameters:   {},
      rationale:    "All discoverable flow steps have been tested for forced browsing and state skipping.",
      expectedValue: EV.MARK_COMPLETE,
      advancesGoal: goal.id,
    };
  },

  // ── IDOR / horizontal access control ──────────────────────────────────────

  "access-other-user-data": (state, goal) => {
    const objectIdParams = paramsByClass(state, "object_id");

    if (objectIdParams.length > 0) {
      const param = objectIdParams[0];
      const parentEdge = state.getEdgesTo(param.id).find((e) => e.type === "has_parameter");
      return {
        type:       "test_idor",
        target:     param.id,
        parameters: {
          paramLabel:  param.label,
          currentValue: param.properties["observedValue"],
          parentEndpoint: parentEdge?.source,
          strategy:    "sequential_increment",  // also: "uuid_bruteforce", "user_swap"
        },
        rationale:
          `Parameter "${param.label}" is an object identifier. Testing whether substituting ` +
          `another user's ID exposes their data without authorisation check.`,
        hypothesis:
          `If the server authorises by authentication alone (not ownership), substituting ` +
          `a peer's ${param.label} will return their private data (IDOR — CWE-639).`,
        expectedValue: EV.IDOR + EV.OBJECT_ID_BONUS,
        advancesGoal:  goal.id,
      };
    }

    const flowStepParams = paramsByClass(state, "flow_step_token");
    if (flowStepParams.length > 0) {
      const param = flowStepParams[0];
      return {
        type:       "test_horizontal_escalation",
        target:     param.id,
        parameters: { paramLabel: param.label, currentValue: param.properties["observedValue"] },
        rationale:
          `Flow token "${param.label}" may encode user context. Testing cross-user access via token manipulation.`,
        hypothesis:
          "Flow/session tokens that embed user identity without HMAC can be forged to access another user's workflow state.",
        expectedValue: EV.HORIZONTAL_ESCALATION,
        advancesGoal:  goal.id,
      };
    }

    if (!hasFlowMap(state)) {
      return {
        type:         "spawn_subgoal",
        parameters:   { objective: "map-business-flows", priority: 10, description: "Identify object IDs through flow mapping." },
        rationale:    "Object IDs not yet located. Mapping flows will surface them.",
        expectedValue: EV.SPAWN_SUBGOAL,
        advancesGoal: goal.id,
      };
    }

    return {
      type:         "mark_goal_complete",
      parameters:   {},
      rationale:    "All object-id and flow-token parameters have been tested for IDOR.",
      expectedValue: EV.MARK_COMPLETE,
      advancesGoal: goal.id,
    };
  },

  // ── Pricing bypass ────────────────────────────────────────────────────────

  "bypass-pricing": (state, goal) => {
    // Priority 1: direct price parameter manipulation
    const priceParams = paramsByClass(state, "price");
    if (priceParams.length > 0) {
      const param = priceParams[0];
      return {
        type:       "test_price_manipulation",
        target:     param.id,
        parameters: {
          paramLabel:    param.label,
          observedValue: param.properties["observedValue"],
          testValues:    [0, -1, 0.001, 999999],
          technique:     "direct_param_override",
        },
        rationale:
          `Price parameter "${param.label}" detected. Attempting to override the server-side ` +
          `price by submitting client-controlled values (0, negative, fractional).`,
        hypothesis:
          "If the server trusts the client-submitted price rather than recalculating from the product catalogue, an attacker can purchase for free or receive a refund.",
        expectedValue: EV.PRICE_MANIPULATION + EV.UNEXPLORED_BONUS,
        advancesGoal:  goal.id,
      };
    }

    // Priority 2: discount code stacking
    const couponParams = paramsByClass(state, "discount_code");
    if (couponParams.length > 0) {
      const param = couponParams[0];
      return {
        type:       "test_coupon_stacking",
        target:     param.id,
        parameters: {
          paramLabel:   param.label,
          strategy:     "stack_same_code",  // also: "stack_different_codes", "array_injection"
          stackCount:   5,
          testArrayForm: true,
        },
        rationale:
          `Discount code parameter "${param.label}" found. Testing: applying the same code multiple times, submitting as an array [code, code], stacking with other codes.`,
        hypothesis:
          "If the uniqueness check is client-side only, or the server checks code validity but not per-order usage count, the discount can be applied multiple times to reach 0 or negative price.",
        expectedValue: EV.COUPON_STACKING + EV.UNEXPLORED_BONUS,
        advancesGoal:  goal.id,
      };
    }

    // Priority 3: negative quantity
    const qtyParams = paramsByClass(state, "quantity");
    if (qtyParams.length > 0) {
      const param = qtyParams[0];
      return {
        type:       "test_negative_quantity",
        target:     param.id,
        parameters: {
          paramLabel: param.label,
          testValues: [-1, -100, 0, -0.5],
        },
        rationale:
          `Quantity parameter "${param.label}" detected. Submitting negative values to invert ` +
          `the order total or trigger a refund without a return.`,
        hypothesis:
          "If the total is computed as price × quantity without a floor check, a negative quantity produces a negative total, potentially converting a charge into a credit.",
        expectedValue: EV.NEGATIVE_QUANTITY + EV.UNEXPLORED_BONUS,
        advancesGoal:  goal.id,
      };
    }

    // Fallback: need params — spawn identification sub-goal
    if (
      paramsByClass(state, "price").length === 0 &&
      paramsByClass(state, "discount_code").length === 0 &&
      paramsByClass(state, "quantity").length === 0
    ) {
      return {
        type:         "spawn_subgoal",
        parameters:   { objective: "identify-business-params", priority: 9, description: "Locate pricing parameters." },
        rationale:    "No pricing parameters located yet. Spawning parameter identification sub-goal.",
        expectedValue: EV.SPAWN_SUBGOAL,
        advancesGoal: goal.id,
      };
    }

    return {
      type:         "mark_goal_complete",
      parameters:   {},
      rationale:    "All pricing, coupon, and quantity parameters have been tested for business logic bypass.",
      expectedValue: EV.MARK_COMPLETE,
      advancesGoal: goal.id,
    };
  },

  // ── Discount / coupon abuse ───────────────────────────────────────────────

  "abuse-discount-system": (state, goal) => {
    const couponParams = paramsByClass(state, "discount_code");

    if (couponParams.length > 0) {
      const param = couponParams[0];
      const tested = (param.properties["testsRun"] as string[] | undefined) ?? [];

      // Test sequence: stack → reuse → invalid → expired
      if (!tested.includes("stack")) {
        return {
          type:       "test_coupon_stacking",
          target:     param.id,
          parameters: {
            paramLabel: param.label,
            strategy:   "stack_same_code",
            stackCount: 5,
          },
          rationale:
            `Applying discount code "${param.label}" five times in the same order to test stacking enforcement.`,
          hypothesis:
            "If the server only validates code format (not per-order usage), repeated application will multiply the discount, potentially reaching £0.",
          expectedValue: EV.COUPON_STACKING,
          advancesGoal:  goal.id,
        };
      }

      if (!tested.includes("reuse")) {
        return {
          type:       "test_coupon_invalid_reuse",
          target:     param.id,
          parameters: {
            paramLabel:      param.label,
            reuseStrategy:   "replay_consumed_code",
            submissionCount: 3,
          },
          rationale:
            `Re-submitting an already-consumed discount code to test whether server-side invalidation persists across sessions.`,
          hypothesis:
            "If invalidation state is stored client-side (cookie/localStorage) rather than server-side (database flag), a code can be reused after a session reset.",
          expectedValue: EV.COUPON_REUSE,
          advancesGoal:  goal.id,
        };
      }

      return {
        type:         "mark_goal_complete",
        parameters:   {},
        rationale:    "Discount stacking, reuse, and timing tests completed.",
        expectedValue: EV.MARK_COMPLETE,
        advancesGoal: goal.id,
      };
    }

    return {
      type:         "spawn_subgoal",
      parameters:   { objective: "identify-business-params", priority: 8, description: "Find discount code parameters." },
      rationale:    "No discount parameters found. Spawning parameter identification.",
      expectedValue: EV.SPAWN_SUBGOAL,
      advancesGoal: goal.id,
    };
  },

  // ── Duplicate order / free fulfilment ─────────────────────────────────────

  "duplicate-orders": (state, goal) => {
    const orderIdParams = paramsByClass(state, "object_id").filter((n) =>
      /order|invoice|transaction|receipt/i.test(n.label),
    );

    if (orderIdParams.length > 0) {
      const param = orderIdParams[0];
      return {
        type:       "test_duplicate_order",
        target:     param.id,
        parameters: {
          paramLabel:  param.label,
          strategy:    "replay_confirmation_request",
          orderValue:  param.properties["observedValue"],
          techniques:  ["replay", "race_condition", "idempotency_bypass"],
        },
        rationale:
          `Order ID "${param.label}" detected. Replaying the order confirmation endpoint ` +
          `multiple times to test idempotency enforcement.`,
        hypothesis:
          "If the order confirmation endpoint lacks idempotency keys or server-side duplicate detection, replaying the request will trigger duplicate fulfilment without a second payment.",
        expectedValue: EV.DUPLICATE_ORDER + EV.OBJECT_ID_BONUS,
        advancesGoal:  goal.id,
      };
    }

    // Test race condition on checkout completion
    const checkoutSteps = state.getNodesByType("endpoint").filter(
      (n) => /checkout|confirm|complete|pay/i.test(n.label) && !n.exhausted,
    );

    if (checkoutSteps.length > 0) {
      return {
        type:       "test_race_condition",
        target:     checkoutSteps[0].id,
        parameters: {
          endpoint:    checkoutSteps[0].label,
          concurrency: 10,
          strategy:    "parallel_checkout_submit",
          window:      "sub-100ms",
        },
        rationale:
          `Sending ${10} simultaneous checkout-complete requests to exploit a race condition window before server-side deduplication runs.`,
        hypothesis:
          "If the payment success handler is not atomic (check-then-act without a DB transaction or distributed lock), two concurrent requests can both pass the 'payment verified' check before either writes the 'used' flag, resulting in dual fulfilment.",
        expectedValue: EV.RACE_CONDITION + EV.UNEXPLORED_BONUS,
        advancesGoal:  goal.id,
      };
    }

    return {
      type:         "spawn_subgoal",
      parameters:   { objective: "map-business-flows", priority: 9, description: "Map checkout flow to find order confirmation steps." },
      rationale:    "Checkout flow not yet mapped. Spawning flow-mapping sub-goal.",
      expectedValue: EV.SPAWN_SUBGOAL,
      advancesGoal: goal.id,
    };
  },

  // ── Privilege escalation (vertical) ──────────────────────────────────────

  "escalate-privileges": (state, goal) => {
    // Priority 1: role/tier parameter tampering
    const roleParams = paramsByClass(state, "role_tier");
    if (roleParams.length > 0) {
      const param = roleParams[0];
      return {
        type:       "test_role_parameter_tamper",
        target:     param.id,
        parameters: {
          paramLabel:    param.label,
          currentValue:  param.properties["observedValue"],
          targetValues:  ["admin", "superuser", "staff", "internal", "root", "1", "true"],
          location:      param.properties["location"] ?? "body",  // body | header | cookie | query
        },
        rationale:
          `Role/plan parameter "${param.label}" detected. Substituting admin-tier values ` +
          `to test whether the server enforces authorisation server-side or trusts the client.`,
        hypothesis:
          "If the server reads the user's role from a client-controlled parameter (request body, cookie, JWT claim without signature check) instead of the server-side session, an attacker can self-assign admin privileges.",
        expectedValue: EV.ROLE_TAMPER + EV.ROLE_PARAM_BONUS,
        advancesGoal:  goal.id,
      };
    }

    // Priority 2: direct access to admin flow steps
    const adminEndpoints = state.getNodesByType("endpoint").filter(
      (n) =>
        !n.exhausted &&
        /admin|dashboard|manage|internal|staff|superuser|backoffice|control/i.test(
          String(n.properties["path"] ?? n.label),
        ),
    );

    if (adminEndpoints.length > 0) {
      const ep = adminEndpoints[0];
      return {
        type:       "test_forced_browsing",
        target:     ep.id,
        parameters: {
          path:       ep.properties["path"] ?? ep.label,
          authState:  "low_privilege_session",
          method:     "GET",
        },
        rationale:
          `Admin endpoint "${ep.label}" discovered. Accessing it with a low-privilege session ` +
          `to test whether the server enforces role-based access control.`,
        hypothesis:
          "If the admin path is protected only by front-end route guards (not server-side middleware), a logged-in non-admin user can navigate directly to it.",
        expectedValue: EV.PRIVILEGE_ESCALATION + EV.UNEXPLORED_BONUS,
        advancesGoal:  goal.id,
      };
    }

    // Priority 3: test whether flow steps enforce role at each step
    const flows = knownFlows(state);
    for (const flow of flows) {
      const steps = flowSteps(state, flow);
      const unprotectedStep = steps.find(
        (s) => !s.properties["roleCheckTested"] && !s.exhausted,
      );
      if (unprotectedStep) {
        return {
          type:       "test_privilege_escalation",
          target:     unprotectedStep.id,
          parameters: {
            flowName:   flow,
            stepIndex:  unprotectedStep.properties["flowStep"],
            path:       unprotectedStep.properties["path"] ?? unprotectedStep.label,
            testWith:   ["unauthenticated", "low_priv_user"],
          },
          rationale:
            `Testing role enforcement at step ${unprotectedStep.properties["flowStep"]} ` +
            `of "${flow}" flow using a low-privilege and unauthenticated session.`,
          hypothesis:
            "If each step in the flow does not independently verify the user's role (relying on a single gate at the flow entry), later steps are accessible without authorisation.",
          expectedValue: EV.PRIVILEGE_ESCALATION,
          advancesGoal:  goal.id,
        };
      }
    }

    return {
      type:         "spawn_subgoal",
      parameters:   { objective: "map-business-flows", priority: 10, description: "Map flows and surface role parameters." },
      rationale:    "No role parameters or admin endpoints found yet. Mapping flows first.",
      expectedValue: EV.SPAWN_SUBGOAL,
      advancesGoal: goal.id,
    };
  },

  // ── Referral system abuse ─────────────────────────────────────────────────

  "abuse-referral-system": (state, goal) => {
    const referralParams = paramsByClass(state, "referral_code");

    if (referralParams.length > 0) {
      const param = referralParams[0];
      const tested = (param.properties["testsRun"] as string[] | undefined) ?? [];

      if (!tested.includes("self_referral")) {
        return {
          type:       "test_referral_abuse",
          target:     param.id,
          parameters: {
            paramLabel: param.label,
            technique:  "self_referral",
          },
          rationale:
            `Referral code parameter "${param.label}" found. Attempting self-referral ` +
            `(using your own referral code on a second account you control).`,
          hypothesis:
            "If the server does not check that the referrer and referee are different account owners (same email domain, same IP, same device fingerprint), self-referral earns credits without a genuine new user.",
          expectedValue: EV.REFERRAL_ABUSE + EV.UNEXPLORED_BONUS,
          advancesGoal:  goal.id,
        };
      }

      if (!tested.includes("circular_chain")) {
        return {
          type:       "test_referral_abuse",
          target:     param.id,
          parameters: {
            paramLabel: param.label,
            technique:  "circular_chain",
            chainLength: 3,
          },
          rationale:
            "Testing circular referral chain: Account A refers B refers C refers A, generating credits for all parties.",
          hypothesis:
            "If only immediate referrer→referee uniqueness is checked (not graph-level cycle detection), a small ring of accounts can generate unlimited referral credits.",
          expectedValue: EV.REFERRAL_ABUSE,
          advancesGoal:  goal.id,
        };
      }

      return {
        type:         "mark_goal_complete",
        parameters:   {},
        rationale:    "Referral self-use and circular-chain tests complete.",
        expectedValue: EV.MARK_COMPLETE,
        advancesGoal: goal.id,
      };
    }

    return {
      type:         "spawn_subgoal",
      parameters:   { objective: "identify-business-params", priority: 7, description: "Locate referral code parameters." },
      rationale:    "No referral parameters found. Spawning parameter identification.",
      expectedValue: EV.SPAWN_SUBGOAL,
      advancesGoal: goal.id,
    };
  },

  // ── Race condition exploitation ───────────────────────────────────────────

  "exploit-race-conditions": (state, goal) => {
    // Highest value targets: checkout, discount application, credit redemption
    const raceTargets = state.getNodesByType("endpoint").filter(
      (n) =>
        !n.exhausted &&
        /checkout|pay|confirm|redeem|claim|transfer|withdraw|apply.discount|coupon/i.test(
          String(n.properties["path"] ?? n.label),
        ),
    );

    if (raceTargets.length > 0) {
      const ep = raceTargets[0];
      return {
        type:       "test_race_condition",
        target:     ep.id,
        parameters: {
          endpoint:    ep.properties["path"] ?? ep.label,
          concurrency: 15,
          strategy:    "parallel_burst",
          technique:   "last-write-wins",
          window:      "sub-50ms",
        },
        rationale:
          `High-value endpoint "${ep.label}" is a race condition candidate. Sending ${15} ` +
          `concurrent requests inside the TOCTOU window.`,
        hypothesis:
          "Non-atomic check-then-act patterns (read balance → verify → deduct) allow a parallel burst to pass the check N times before any deduction is written, effectively bypassing the limit N-1 times.",
        expectedValue: EV.RACE_CONDITION + EV.UNEXPLORED_BONUS,
        advancesGoal:  goal.id,
      };
    }

    // Also target coupon/credit endpoints
    const couponParams = paramsByClass(state, "discount_code");
    if (couponParams.length > 0) {
      const param = couponParams[0];
      const parentEdge = state.getEdgesTo(param.id).find((e) => e.type === "has_parameter");
      return {
        type:       "test_race_condition",
        target:     param.id,
        parameters: {
          paramLabel:    param.label,
          parentEndpoint: parentEdge?.source,
          concurrency:   10,
          strategy:      "parallel_coupon_apply",
        },
        rationale:
          `Discount code "${param.label}" applied via concurrent requests to exploit a race window before the 'code used' flag is committed.`,
        hypothesis:
          "If the coupon-validation DB write is not wrapped in a transaction with a unique constraint, 10 parallel requests can all validate the code before any marks it consumed.",
        expectedValue: EV.RACE_CONDITION,
        advancesGoal:  goal.id,
      };
    }

    return {
      type:         "spawn_subgoal",
      parameters:   { objective: "map-business-flows", priority: 9, description: "Locate high-value transactional endpoints for race testing." },
      rationale:    "No transactional endpoints found. Flow mapping needed.",
      expectedValue: EV.SPAWN_SUBGOAL,
      advancesGoal: goal.id,
    };
  },

  // ── OTP / 2FA bypass ─────────────────────────────────────────────────────

  "bypass-otp": (state, goal) => {
    const otpParams = state
      .getNodesByType("parameter")
      .filter((n) => /otp|one.?time|2fa|totp|verification.?code/i.test(n.label) && !n.exhausted);

    if (otpParams.length > 0) {
      const param = otpParams[0];
      return {
        type:       "test_otp_bypass",
        target:     param.id,
        parameters: {
          paramLabel:  param.label,
          techniques:  ["direct_navigation_skip", "integer_brute_force_6digit", "response_manipulation"],
        },
        rationale:
          `OTP parameter "${param.label}" detected. Attempting three bypass techniques: ` +
          `(1) direct navigation past the 2FA step, (2) 6-digit integer brute-force, ` +
          `(3) response manipulation to force a 'verified' server state.`,
        hypothesis:
          "If the server uses a stateless check (validate code, return JWT) rather than a " +
          "server-side session flag, direct navigation to the post-2FA endpoint may succeed.",
        expectedValue: EV.OTP_BYPASS + EV.AUTH_SURFACE_BONUS,
        advancesGoal:  goal.id,
      };
    }

    const authEndpoints = state.getNodesByType("endpoint").filter(
      (n) => !n.exhausted && /login|signin|auth|verify/i.test(String(n.properties["path"] ?? n.label)),
    );

    if (authEndpoints.length > 0) {
      return {
        type:       "observe_flow_step",
        target:     authEndpoints[0].id,
        parameters: { reason: "Looking for OTP/2FA step after initial login" },
        rationale:  "No OTP parameters in graph yet. Observing auth flow to detect 2FA challenge step.",
        hypothesis: "Multi-factor challenge may appear after primary credential validation.",
        expectedValue: EV.OBSERVE_STEP,
        advancesGoal: goal.id,
      };
    }

    return {
      type:         "spawn_subgoal",
      parameters:   { objective: "map-business-flows", priority: 8, description: "Map auth flow to locate 2FA/OTP challenge step." },
      rationale:    "No auth endpoints found. Spawning flow-mapping subgoal.",
      expectedValue: EV.SPAWN_SUBGOAL,
      advancesGoal: goal.id,
    };
  },

  // ── Account lockout bypass ────────────────────────────────────────────────

  "bypass-lockout": (state, goal) => {
    const loginEndpoints = state.getNodesByType("endpoint").filter(
      (n) => !n.exhausted && /login|signin/i.test(String(n.properties["path"] ?? n.label)),
    );

    if (loginEndpoints.length > 0) {
      const ep = loginEndpoints[0];
      return {
        type:       "test_account_lockout_bypass",
        target:     ep.id,
        parameters: {
          endpoint:    ep.properties["path"] ?? ep.label,
          techniques:  [
            "x-forwarded-for_rotation",
            "x-real-ip_spoofing",
            "username_case_variation",
            "null_byte_suffix",
          ],
          burstCount: 50,
        },
        rationale:
          `Login endpoint "${ep.label}" present. Testing whether lockout is enforced per real IP ` +
          `or can be bypassed via X-Forwarded-For header rotation with ${50} attempts.`,
        hypothesis:
          "If lockout state is keyed on the X-Forwarded-For header value rather than the " +
          "real source IP or username, rotating the header value resets the counter.",
        expectedValue: EV.ACCOUNT_LOCKOUT_BYPASS + EV.AUTH_SURFACE_BONUS,
        advancesGoal:  goal.id,
      };
    }

    return {
      type:         "spawn_subgoal",
      parameters:   { objective: "map-business-flows", priority: 7, description: "Locate login endpoint for lockout bypass test." },
      rationale:    "No login endpoints found. Mapping flows first.",
      expectedValue: EV.SPAWN_SUBGOAL,
      advancesGoal: goal.id,
    };
  },

  // ── Session fixation ──────────────────────────────────────────────────────

  "exploit-session-fixation": (state, goal) => {
    const sessionParams = paramsByClass(state, "session_token");

    if (sessionParams.length > 0) {
      const param = sessionParams[0];
      return {
        type:       "test_session_fixation",
        target:     param.id,
        parameters: {
          paramLabel:     param.label,
          observedValue:  param.properties["observedValue"],
          technique:      "pre_auth_session_injection",
          cookieReuse:    true,
        },
        rationale:
          `Session token "${param.label}" observed. Injecting an attacker-controlled session ID ` +
          `before the victim authenticates to test whether the server regenerates the session post-login.`,
        hypothesis:
          "If the session ID is not regenerated upon successful authentication, an attacker " +
          "who forces a victim to use a known session ID gains full authenticated access " +
          "the moment the victim logs in.",
        expectedValue: EV.SESSION_FIXATION + EV.AUTH_SURFACE_BONUS,
        advancesGoal:  goal.id,
      };
    }

    const loginEndpoints = state.getNodesByType("endpoint").filter(
      (n) => !n.exhausted && /login|auth|signin/i.test(String(n.properties["path"] ?? n.label)),
    );

    if (loginEndpoints.length > 0) {
      return {
        type:       "observe_flow_step",
        target:     loginEndpoints[0].id,
        parameters: { reason: "Capturing session token before and after authentication." },
        rationale:  "No session parameter in graph. Observing login flow to capture session ID lifecycle.",
        hypothesis: "The session ID pre- and post-login should differ; if equal, fixation is possible.",
        expectedValue: EV.OBSERVE_STEP,
        advancesGoal: goal.id,
      };
    }

    return {
      type:         "spawn_subgoal",
      parameters:   { objective: "map-business-flows", priority: 7, description: "Map login flow to identify session token lifecycle." },
      rationale:    "No session parameters or auth endpoints. Flow mapping required.",
      expectedValue: EV.SPAWN_SUBGOAL,
      advancesGoal: goal.id,
    };
  },

  // ── SMS gateway flooding ──────────────────────────────────────────────────

  "flood-sms-gateway": (state, goal) => {
    const phoneParams = state
      .getNodesByType("parameter")
      .filter((n) => /phone|mobile|tel|sms/i.test(n.label) && !n.exhausted);

    if (phoneParams.length > 0) {
      const param = phoneParams[0];
      const parentEdge = state.getEdgesTo(param.id).find((e) => e.type === "has_parameter");
      return {
        type:       "test_sms_gateway_flood",
        target:     param.id,
        parameters: {
          paramLabel:      param.label,
          parentEndpoint:  parentEdge?.source,
          victimNumber:    "+14155550000",
          burstCount:      100,
          intervalMs:      50,
          costEstimate:    "~$0.075 per SMS × 100 = $7.50 attacker cost",
        },
        rationale:
          `Phone parameter "${param.label}" found. Sending ${100} SMS requests at ${50}ms ` +
          `intervals to test per-number rate limiting on the SMS gateway.`,
        hypothesis:
          "If rate limiting is applied per authenticated session (not per destination number " +
          "or per source IP), an unauthenticated burst can flood any victim number at negligible cost.",
        expectedValue: EV.SMS_GATEWAY_FLOOD + EV.UNEXPLORED_BONUS,
        advancesGoal:  goal.id,
      };
    }

    return {
      type:         "spawn_subgoal",
      parameters:   { objective: "identify-business-params", priority: 5, description: "Locate phone/SMS input parameters." },
      rationale:    "No phone parameters detected. Searching for SMS surface.",
      expectedValue: EV.SPAWN_SUBGOAL,
      advancesGoal: goal.id,
    };
  },

  // ── Reward concurrency ────────────────────────────────────────────────────

  "exploit-reward-concurrency": (state, goal) => {
    const rewardEndpoints = state.getNodesByType("endpoint").filter(
      (n) =>
        !n.exhausted &&
        /redeem|claim|reward|point|credit|cashback|loyalty/i.test(
          String(n.properties["path"] ?? n.label),
        ),
    );

    if (rewardEndpoints.length > 0) {
      const ep = rewardEndpoints[0];
      return {
        type:       "test_reward_concurrency",
        target:     ep.id,
        parameters: {
          endpoint:    ep.properties["path"] ?? ep.label,
          concurrency: 20,
          strategy:    "parallel_redeem_burst",
          technique:   "non-atomic_decrement",
          window:      "sub-100ms",
        },
        rationale:
          `Reward/points endpoint "${ep.label}" found. Firing ${20} concurrent redemption ` +
          `requests to test whether the balance decrement is atomic.`,
        hypothesis:
          "Non-atomic read-then-decrement allows parallel requests to all read the same " +
          "positive balance before any write, permitting multiple redemptions from a single balance.",
        expectedValue: EV.REWARD_CONCURRENCY + EV.UNEXPLORED_BONUS,
        advancesGoal:  goal.id,
      };
    }

    return {
      type:         "spawn_subgoal",
      parameters:   { objective: "map-business-flows", priority: 6, description: "Locate reward/points redemption endpoints." },
      rationale:    "No reward endpoints found. Mapping flows for reward surface.",
      expectedValue: EV.SPAWN_SUBGOAL,
      advancesGoal: goal.id,
    };
  },

};

// ─── Default fallback selector ────────────────────────────────────────────────

function defaultLogicSelector(state: WorldState, goal: Goal): ProposedAction {
  // Fallback chain: map flows → identify params → observe steps → idle
  if (!hasFlowMap(state)) {
    const host = firstUnexhausted(state, "host");
    return {
      type:          "map_business_flows",
      target:        host?.id,
      parameters:    { hostLabel: host?.label },
      rationale:     `No business flows mapped. Initiating flow discovery for goal "${goal.objective}".`,
      hypothesis:    "The application contains multi-step workflows whose state transitions can be tested for logic flaws.",
      expectedValue: EV.MAP_FLOWS,
      advancesGoal:  goal.id,
    };
  }

  const unclassified = state
    .getNodesByType("parameter")
    .filter((n) => !n.exhausted && n.properties["paramClass"] === undefined);

  if (unclassified.length > 0) {
    return {
      type:          "identify_business_params",
      target:        unclassified[0].id,
      parameters:    { paramLabel: unclassified[0].label },
      rationale:     "Unclassified parameters present. Classifying before selecting attack.",
      hypothesis:    "Classifying parameters by semantic class will reveal the appropriate logic test.",
      expectedValue: EV.IDENTIFY_PARAMS,
      advancesGoal:  goal.id,
    };
  }

  return {
    type:          "idle",
    parameters:    {},
    rationale:     `No applicable logic test found for goal "${goal.objective}".`,
    expectedValue: EV.IDLE,
    advancesGoal:  goal.id,
  };
}

// ─── ReasoningAgent ───────────────────────────────────────────────────────────

/**
 * ReasoningAgent — Business Logic Auditor
 *
 * Stateless.  suggestNextAction() scores every goal-specific action selector
 * and returns the highest expected-value test given the current WorldState.
 *
 * It does NOT test for SQLi, XSS, or any other technical injection class.
 * Its scope is exclusively:
 *   • Business flow enumeration and state-transition testing
 *   • IDOR / horizontal access control
 *   • Pricing, coupon, and quantity logic bypass
 *   • Vertical privilege escalation via parameter or flow manipulation
 *   • Race conditions in transactional business operations
 *   • Referral and promotional system abuse
 */
export class ReasoningAgent {

  /**
   * Evaluate the WorldState and return the highest expected-value business
   * logic test to execute next.
   */
  suggestNextAction(state: WorldState): ProposedAction {
    const goal = state.getActiveGoal() ?? state.getTopPendingGoal();

    if (!goal) {
      return {
        type:          "idle",
        parameters:    {},
        rationale:     "No actionable business-logic goals in WorldState.",
        expectedValue: EV.IDLE,
      };
    }

    const selector = SELECTORS[goal.objective];
    const action   = selector
      ? selector(state, goal)
      : defaultLogicSelector(state, goal);

    if (!action) {
      return defaultLogicSelector(state, goal);
    }

    // Apply EV modifiers
    let ev = action.expectedValue;
    if (goal.priority >= 8) ev += EV.HIGH_PRIORITY_BONUS;

    if (action.target) {
      const node = state.getNode(action.target);
      if (node) {
        if (node.exhausted)        ev += EV.EXHAUSTED_PENALTY;
        if (node.confidence < 0.5) ev += EV.LOW_CONFIDENCE_PENALTY;
      }
    }

    return { ...action, expectedValue: Math.max(0, Math.min(1, ev)) };
  }

  /**
   * Return all candidate actions ranked by expected value — for debugging
   * which logic test the agent would choose for a given WorldState.
   */
  rankAllActions(state: WorldState): ProposedAction[] {
    const goal = state.getActiveGoal() ?? state.getTopPendingGoal();
    if (!goal) return [];

    const actions: ProposedAction[] = [];
    for (const [objective, selector] of Object.entries(SELECTORS)) {
      const fakeGoal = { ...goal, objective };
      const action   = selector(state, fakeGoal);
      if (action) actions.push(action);
    }
    actions.push(defaultLogicSelector(state, goal));
    return actions.sort((a, b) => b.expectedValue - a.expectedValue);
  }
}
