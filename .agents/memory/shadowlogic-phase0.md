---
name: ShadowLogic Phase 0 guardrail design
description: Context-aware DOM profiling that gates Phase 1 attack vectors to prevent false positives
---

Phase 0 runs before any attack vector. It performs a passive DOM scan to detect structural signals (HAS_CHECKOUT, HAS_AUTH_FORMS, HAS_FILE_UPLOAD, etc.). Matrices whose `requires[]` signals are entirely absent are set to `status: "guardrail"` and skipped.

**Why:** Without Phase 0, the LLM fabricates findings for vulnerability classes that cannot exist on the target (e.g., PRICE_MANIPULATION on a pure blog, FILE_UPLOAD_BYPASS on a login page). The guardrail also injects a hard system-prompt constraint forbidding the model from reporting absent-surface vulns.

**How to apply:**
- `filterMatricesByDomProfile()` in `logicMatrices.ts` is the canonical filter function
- `buildLlmSystemConstraint()` returns the system-prompt addition for Groq/OpenRouter calls
- Frontend simulates Phase 0 via `simulateDomProfile()` + `runPhase0()` in `shadowlogic-ops.tsx`
- Real implementation would call `buildDomProfileFromHtml(html, url)` on the fetched page HTML

**Terminal output convention:** Phase 0 events use `[PHASE-0]` prefix (cyan), guardrail suppression uses `[GUARDRAIL]` prefix (amber).
