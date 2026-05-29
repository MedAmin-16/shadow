/**
 * logicMatrices.ts — SHADOWLOGIC SWARM CONFIGURATION
 *
 * Canonical registry of all 22 business logic vulnerability classes.
 * Each matrix declares its cluster membership, required DOM signals for
 * Phase 0 context-aware filtering, and metadata for LLM context injection.
 *
 * Phase 0 — Context-Aware Profiling & Filtering (Anti-False-Positives):
 *   Before any attack is launched, a passive DOM profile pass checks which
 *   structural signals are present in the live target. Matrices whose required
 *   signals are absent are disabled and logged as GUARDRAIL events.
 *   This prevents the LLM from fabricating or reporting vulnerability types
 *   that cannot possibly exist in the current target's DOM surface.
 */

// ─── Cluster taxonomy ─────────────────────────────────────────────────────────

export type LogicCluster =
  | "PAYMENT"   // Checkout, pricing, cart, coupon flows
  | "AUTH"      // Authentication, sessions, OTP, account security
  | "ACCESS"    // Authorisation, privilege, IDOR
  | "STATE"     // Workflow state machines, multi-step flows
  | "DATA"      // Parameter and field manipulation
  | "FILES"     // File upload and path traversal
  | "INFRA"     // Rate-limit abuse, SMS flooding, resource exhaustion
  | "REWARDS";  // Referral systems, loyalty programs, promotional abuse

// ─── DOM signal taxonomy ──────────────────────────────────────────────────────

/**
 * DomSignal — structural indicator detected in the target page's DOM.
 * Phase 0 maps these to clusters to determine which matrices are valid.
 */
export type DomSignal =
  | "HAS_CHECKOUT"       // Cart / checkout / buy-now structures present
  | "HAS_PRICE_FIELDS"   // Elements with price / cost / total class or data attr
  | "HAS_COUPON_INPUT"   // Coupon / promo / discount code input fields
  | "HAS_QUANTITY_INPUT" // Quantity / qty selector inputs
  | "HAS_AUTH_FORMS"     // Login / register / sign-in forms
  | "HAS_OTP_INPUT"      // One-time password / 2FA input fields
  | "HAS_REGISTRATION"   // User registration / sign-up form
  | "HAS_FILE_UPLOAD"    // <input type="file"> or drag-drop upload areas
  | "HAS_REFERRAL_FIELD" // Referral / affiliate code input
  | "HAS_USER_OBJECTS"   // Resource URLs with numeric/uuid IDs (IDOR surface)
  | "HAS_MULTI_STEP"     // Wizard / step indicator / progress bar
  | "HAS_PHONE_INPUT";   // Phone number input (SMS gateway surface)

// ─── Logic Matrix definition ──────────────────────────────────────────────────

export interface LogicMatrix {
  /** Stable numeric index (1–22). Used in UI pill: [VECTOR 07/22: ...]. */
  index:       number;
  /** Machine-readable identifier — matches ActionType / UI display. */
  id:          string;
  /** Human display name. */
  name:        string;
  /** Attack cluster this matrix belongs to. */
  cluster:     LogicCluster;
  /** Impact severity if the vulnerability is confirmed. */
  severity:    "critical" | "high" | "medium";
  /**
   * DOM signals required for this matrix to be applicable.
   * If NONE of the required signals are detected in Phase 0, the matrix
   * is suppressed and a GUARDRAIL log is emitted.
   * Empty array = always applicable (structural, not DOM-gated).
   */
  requires:    DomSignal[];
  /** Short description of the attack surface. */
  description: string;
  /** LLM constraint injected when this matrix is active. */
  llmConstraint: string;
}

// ─── The 22 Canonical Logic Matrices ─────────────────────────────────────────

export const LOGIC_MATRICES: LogicMatrix[] = [
  // ── PAYMENT cluster ───────────────────────────────────────────────────────

  {
    index:    1,
    id:       "PRICE_MANIPULATION",
    name:     "Price Manipulation",
    cluster:  "PAYMENT",
    severity: "critical",
    requires: ["HAS_CHECKOUT", "HAS_PRICE_FIELDS"],
    description: "Override client-submitted price/total parameters at checkout",
    llmConstraint: "Only report if a price or total field is present in a checkout flow and the server returns success on a manipulated value.",
  },
  {
    index:    2,
    id:       "NEGATIVE_QUANTITY",
    name:     "Negative Quantity",
    cluster:  "PAYMENT",
    severity: "critical",
    requires: ["HAS_CHECKOUT", "HAS_QUANTITY_INPUT"],
    description: "Submit qty ≤ 0 to invert order totals or generate credits",
    llmConstraint: "Only applicable when a quantity/amount input is present in a transactional flow.",
  },
  {
    index:    3,
    id:       "COUPON_ABUSE",
    name:     "Coupon Stacking",
    cluster:  "PAYMENT",
    severity: "high",
    requires: ["HAS_COUPON_INPUT"],
    description: "Apply same discount code N times or stack multiple codes",
    llmConstraint: "Only report if a coupon or promo code input exists and server accepts array or repeat submissions.",
  },
  {
    index:    4,
    id:       "COUPON_REUSE",
    name:     "Coupon Reuse",
    cluster:  "PAYMENT",
    severity: "high",
    requires: ["HAS_COUPON_INPUT"],
    description: "Replay already-consumed discount codes across sessions",
    llmConstraint: "Only report if coupon redemption state is stored client-side or not validated per-session on the server.",
  },
  {
    index:    5,
    id:       "DUPLICATE_ORDER",
    name:     "Duplicate Order",
    cluster:  "PAYMENT",
    severity: "high",
    requires: ["HAS_CHECKOUT"],
    description: "Replay order confirmation to trigger duplicate fulfilment",
    llmConstraint: "Report only when a checkout confirmation endpoint is present and lacks idempotency enforcement.",
  },
  {
    index:    6,
    id:       "CONCURRENT_RACE",
    name:     "Concurrent Race",
    cluster:  "PAYMENT",
    severity: "critical",
    requires: ["HAS_CHECKOUT"],
    description: "Parallel burst on transactional endpoint to exploit TOCTOU window",
    llmConstraint: "Only applicable to endpoints that perform check-then-act without atomic DB transactions.",
  },

  // ── AUTH cluster ──────────────────────────────────────────────────────────

  {
    index:    7,
    id:       "OTP_BYPASS",
    name:     "OTP Bypass",
    cluster:  "AUTH",
    severity: "critical",
    requires: ["HAS_OTP_INPUT", "HAS_AUTH_FORMS"],
    description: "Skip or brute-force OTP / 2FA verification step",
    llmConstraint: "Only report if a visible OTP / verification code input is present in the authentication flow.",
  },
  {
    index:    8,
    id:       "ACCOUNT_LOCKOUT_BYPASS",
    name:     "Account Lockout Bypass",
    cluster:  "AUTH",
    severity: "high",
    requires: ["HAS_AUTH_FORMS"],
    description: "Circumvent brute-force lockout via IP rotation, header spoofing",
    llmConstraint: "Only report if a login form exists and rate-limiting / lockout is not enforced server-side.",
  },
  {
    index:    9,
    id:       "SESSION_FIXATION",
    name:     "Session Fixation",
    cluster:  "AUTH",
    severity: "high",
    requires: ["HAS_AUTH_FORMS"],
    description: "Force victim to use attacker-controlled session before login",
    llmConstraint: "Only report if session IDs are not regenerated post-authentication.",
  },
  {
    index:   10,
    id:      "JWT_TAMPER",
    name:    "JWT Token Tampering",
    cluster: "AUTH",
    severity: "critical",
    requires: ["HAS_AUTH_FORMS"],
    description: "Algorithm confusion (RS256→HS256) or signature stripping",
    llmConstraint: "Only report when JWT tokens are detectable in auth responses and alg confusion produces a 200 OK.",
  },

  // ── ACCESS cluster ────────────────────────────────────────────────────────

  {
    index:   11,
    id:      "PRIVILEGE_ESCALATION",
    name:    "Privilege Escalation",
    cluster: "ACCESS",
    severity: "critical",
    requires: [],
    description: "Access admin or higher-tier functionality as a low-privilege user",
    llmConstraint: "Always applicable. Report only if a restricted resource is successfully accessed by a lower-privilege session.",
  },
  {
    index:   12,
    id:      "ROLE_PARAM_TAMPER",
    name:    "Role Parameter Tamper",
    cluster: "ACCESS",
    severity: "critical",
    requires: ["HAS_AUTH_FORMS"],
    description: "Inject admin/superuser into a client-controlled role parameter",
    llmConstraint: "Report only if a role, plan, or tier parameter is present in request body/cookie and the server accepts crafted values.",
  },
  {
    index:   13,
    id:      "IDOR_HORIZONTAL",
    name:    "IDOR — Horizontal Access",
    cluster: "ACCESS",
    severity: "critical",
    requires: ["HAS_USER_OBJECTS"],
    description: "Substitute another user's object ID to access their data",
    llmConstraint: "Only report if numeric or UUID object IDs appear in URL/params and the server returns another user's data without 403.",
  },

  // ── STATE cluster ─────────────────────────────────────────────────────────

  {
    index:   14,
    id:      "WORKFLOW_SKIP",
    name:    "Workflow Step Skip",
    cluster: "STATE",
    severity: "high",
    requires: ["HAS_MULTI_STEP"],
    description: "Submit step N payload while bypassing steps 1 through N-1",
    llmConstraint: "Only report if a multi-step flow exists and server accepts out-of-order step submissions.",
  },
  {
    index:   15,
    id:      "FORCED_BROWSING",
    name:    "Forced Browsing",
    cluster: "STATE",
    severity: "high",
    requires: [],
    description: "Direct navigation to a flow step without completing prerequisites",
    llmConstraint: "Report only when a later flow step URL returns success without prior steps being completed.",
  },
  {
    index:   16,
    id:      "REWARD_CONCURRENCY",
    name:    "Reward Concurrency",
    cluster: "STATE",
    severity: "high",
    requires: ["HAS_CHECKOUT"],
    description: "Concurrent reward/points redemption to over-spend a single balance",
    llmConstraint: "Only applicable when a reward or points redemption endpoint exists without atomic decrement.",
  },

  // ── DATA cluster ──────────────────────────────────────────────────────────

  {
    index:   17,
    id:      "MASS_ASSIGNMENT",
    name:    "Mass Assignment",
    cluster: "DATA",
    severity: "high",
    requires: [],
    description: "Inject unexpected parameters into API requests for privilege gain",
    llmConstraint: "Report only when injected undocumented parameters (isAdmin, role, plan) are reflected in response or produce observable side-effects.",
  },
  {
    index:   18,
    id:      "HIDDEN_FIELD_TAMPER",
    name:    "Hidden Field Tamper",
    cluster: "DATA",
    severity: "medium",
    requires: ["HAS_CHECKOUT"],
    description: "Modify hidden form fields that the server trusts without re-validation",
    llmConstraint: "Only report if a hidden input's submitted value is reflected in business logic output.",
  },
  {
    index:   19,
    id:      "PARAM_POLLUTION",
    name:    "Parameter Pollution",
    cluster: "DATA",
    severity: "medium",
    requires: [],
    description: "Duplicate parameters (HPP) to override server-side deduplication logic",
    llmConstraint: "Report only when duplicate parameter submission produces different or unexpected server behaviour.",
  },

  // ── FILES cluster ─────────────────────────────────────────────────────────

  {
    index:   20,
    id:      "FILE_UPLOAD_BYPASS",
    name:    "File Upload Bypass",
    cluster: "FILES",
    severity: "critical",
    requires: ["HAS_FILE_UPLOAD"],
    description: "Upload disallowed file types via MIME confusion or double extension",
    llmConstraint: "Only applicable when a file upload component is present. Do not report without an observable upload endpoint.",
  },

  // ── INFRA cluster ─────────────────────────────────────────────────────────

  {
    index:   21,
    id:      "SMS_GATEWAY_FLOOD",
    name:    "SMS Gateway Flood",
    cluster: "INFRA",
    severity: "medium",
    requires: ["HAS_PHONE_INPUT"],
    description: "Abuse SMS send endpoint to flood a victim's number or exhaust quota",
    llmConstraint: "Only report if a phone number input connected to an SMS send action is present and lacks per-number rate limiting.",
  },

  // ── REWARDS cluster ───────────────────────────────────────────────────────

  {
    index:   22,
    id:      "REFERRAL_FRAUD",
    name:    "Referral Fraud",
    cluster: "REWARDS",
    severity: "medium",
    requires: ["HAS_REFERRAL_FIELD"],
    description: "Self-referral or circular referral chain to earn credits without genuine users",
    llmConstraint: "Only report if a referral code field is present and self-referral or ring chains are not server-side blocked.",
  },
];

// ─── Cluster → required signals map ──────────────────────────────────────────

const CLUSTER_SIGNALS: Record<LogicCluster, DomSignal[]> = {
  PAYMENT:  ["HAS_CHECKOUT", "HAS_PRICE_FIELDS"],
  AUTH:     ["HAS_AUTH_FORMS"],
  ACCESS:   [],
  STATE:    [],
  DATA:     [],
  FILES:    ["HAS_FILE_UPLOAD"],
  INFRA:    ["HAS_PHONE_INPUT"],
  REWARDS:  ["HAS_REFERRAL_FIELD"],
};

// ─── DOM Profile ──────────────────────────────────────────────────────────────

export interface DomProfile {
  /** All signals detected during Phase 0 DOM profiling pass. */
  detectedSignals: Set<DomSignal>;
  /** Raw HTML snippet count by signal type — for confidence scoring. */
  signalCounts:    Partial<Record<DomSignal, number>>;
  /** Profiling duration in milliseconds. */
  durationMs:      number;
  /** Target URL profiled. */
  targetUrl:       string;
}

// ─── Phase 0 filtering ────────────────────────────────────────────────────────

export interface FilterResult {
  /** Matrices enabled after Phase 0 filtering. */
  enabled:  LogicMatrix[];
  /** Matrices disabled by guardrail. */
  disabled: LogicMatrix[];
  /** Human-readable guardrail log lines to emit to the terminal. */
  guardrailLogs: string[];
}

/**
 * filterMatricesByDomProfile()
 *
 * Core Phase 0 anti-false-positive logic.
 *
 * For each matrix, checks whether at least one of its required DOM signals
 * is present in the profile. Matrices with no requirements always pass.
 * Disabled matrices are logged with a [GUARDRAIL] prefix.
 *
 * The LLM system prompt receives an additional constraint:
 *   "You are strictly forbidden from fabricating or reporting a vulnerability
 *    type if the live DOM state entirely lacks the operational components
 *    associated with that flaw."
 */
export function filterMatricesByDomProfile(profile: DomProfile): FilterResult {
  const enabled:  LogicMatrix[] = [];
  const disabled: LogicMatrix[] = [];
  const guardrailLogs: string[] = [];

  // Group disabled matrices by cluster for aggregate messages
  const disabledByCluster = new Map<LogicCluster, string[]>();

  for (const matrix of LOGIC_MATRICES) {
    if (matrix.requires.length === 0) {
      enabled.push(matrix);
      continue;
    }

    const satisfied = matrix.requires.some(sig => profile.detectedSignals.has(sig));

    if (satisfied) {
      enabled.push(matrix);
    } else {
      disabled.push(matrix);
      const clusterList = disabledByCluster.get(matrix.cluster) ?? [];
      clusterList.push(matrix.id);
      disabledByCluster.set(matrix.cluster, clusterList);
    }
  }

  // Emit aggregate guardrail messages per cluster
  for (const [cluster, ids] of disabledByCluster.entries()) {
    const clusterSignals = CLUSTER_SIGNALS[cluster];
    const sigStr = clusterSignals.length
      ? `(missing: ${clusterSignals.join(", ")})`
      : "";

    let message: string;
    switch (cluster) {
      case "PAYMENT":
        message = `[GUARDRAIL] Non-transactional target profile detected. Safely filtering out payment vectors ${sigStr}: ${ids.join(", ")}`;
        break;
      case "AUTH":
        message = `[GUARDRAIL] No authentication surface detected. Suppressing auth attack cluster ${sigStr}: ${ids.join(", ")}`;
        break;
      case "FILES":
        message = `[GUARDRAIL] No file upload components present. Disabling file-handling vectors: ${ids.join(", ")}`;
        break;
      case "INFRA":
        message = `[GUARDRAIL] No phone input detected. SMS Gateway Flood vector suppressed.`;
        break;
      case "REWARDS":
        message = `[GUARDRAIL] No referral system detected. Referral Fraud vector suppressed.`;
        break;
      default:
        message = `[GUARDRAIL] ${cluster} cluster signals absent. Suppressing: ${ids.join(", ")}`;
    }

    guardrailLogs.push(message);
  }

  if (disabled.length > 0) {
    guardrailLogs.push(
      `[GUARDRAIL] ${disabled.length} vectors suppressed · ${enabled.length}/22 active · ` +
      `LLM constraint enforced: fabrication of absent-surface vulnerabilities is forbidden.`
    );
  } else {
    guardrailLogs.push(`[PHASE-0] Full attack surface confirmed — all 22 vectors active.`);
  }

  return { enabled, disabled, guardrailLogs };
}

/**
 * buildLlmSystemConstraint()
 *
 * Returns the system-prompt addition to inject into Groq/OpenRouter calls
 * after Phase 0 profiling. Lists which matrices are OFF-LIMITS and instructs
 * the model to refuse to fabricate findings for suppressed types.
 */
export function buildLlmSystemConstraint(filterResult: FilterResult): string {
  if (filterResult.disabled.length === 0) {
    return "All 22 business logic vulnerability classes are applicable to this target.";
  }

  const suppressedNames = filterResult.disabled.map(m => m.id).join(", ");
  return (
    `STRICT GUARDRAIL: You are forbidden from reporting or fabricating findings for the ` +
    `following vulnerability classes, as the target's live DOM state entirely lacks the ` +
    `operational components associated with them: ${suppressedNames}. ` +
    `Only report findings for classes where the relevant DOM surface was confirmed active.`
  );
}

/**
 * buildDomProfileFromHtml()
 *
 * Statically infers DomSignals from raw HTML string.
 * Used as a lightweight fallback when Playwright is not available.
 */
export function buildDomProfileFromHtml(html: string, targetUrl: string): DomProfile {
  const t0 = Date.now();
  const lower = html.toLowerCase();
  const detectedSignals = new Set<DomSignal>();
  const signalCounts: Partial<Record<DomSignal, number>> = {};

  const check = (signal: DomSignal, patterns: RegExp[]): void => {
    const count = patterns.reduce((acc, p) => {
      const matches = lower.match(new RegExp(p.source, "g"));
      return acc + (matches?.length ?? 0);
    }, 0);
    if (count > 0) {
      detectedSignals.add(signal);
      signalCounts[signal] = count;
    }
  };

  check("HAS_CHECKOUT",       [/checkout|add-to-cart|buy.now|cart|basket/]);
  check("HAS_PRICE_FIELDS",   [/class=".*price|data-price|name="price|name="total|name="amount/]);
  check("HAS_COUPON_INPUT",   [/coupon|promo.?code|discount.?code|voucher/]);
  check("HAS_QUANTITY_INPUT", [/name="qty|name="quantity|type="number".*qty|qty.*type="number/]);
  check("HAS_AUTH_FORMS",     [/type="password"|action=".*login|action=".*signin|id="login/]);
  check("HAS_OTP_INPUT",      [/otp|one.?time.?password|verification.?code|2fa|totp/]);
  check("HAS_REGISTRATION",   [/action=".*register|action=".*signup|id="register/]);
  check("HAS_FILE_UPLOAD",    [/type="file"|drag.?and.?drop|file.?upload/]);
  check("HAS_REFERRAL_FIELD", [/referral|affiliate|ref.?code|promo.?link/]);
  check("HAS_USER_OBJECTS",   [/\/user\/\d+|\/order\/\d+|\/account\/\d+|id=[0-9a-f\-]{8}/]);
  check("HAS_MULTI_STEP",     [/step-indicator|wizard|progress.?bar|data-step=/]);
  check("HAS_PHONE_INPUT",    [/type="tel"|name="phone|name="mobile|sms.?code/]);

  return {
    detectedSignals,
    signalCounts,
    durationMs: Date.now() - t0,
    targetUrl,
  };
}

// ─── Helpers ──────────────────────────────────────────────────────────────────

/** Look up a matrix by its string ID. */
export function getMatrixById(id: string): LogicMatrix | undefined {
  return LOGIC_MATRICES.find(m => m.id === id);
}

/** Get all matrices in a given cluster. */
export function getMatricesByCluster(cluster: LogicCluster): LogicMatrix[] {
  return LOGIC_MATRICES.filter(m => m.cluster === cluster);
}
