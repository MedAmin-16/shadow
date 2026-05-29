---
name: ShadowLogic 22-vector registry
description: Where the canonical logic matrices live and how frontend/backend stay in sync
---

The single source of truth for all 22 business logic vulnerability classes is:
`server/src/shadowlogic/core/logicMatrices.ts`

**Why:** Frontend UI pill reads `matrix.id` (machine-readable, all-caps) not `matrix.name` for the `[EVALUATING VECTOR 07/22: OTP_BYPASS]` display. Any rename must touch both files.

**How to apply:** When adding a new vector, add it to `LOGIC_MATRICES` in `logicMatrices.ts` first, then mirror the `id` + `cluster` + `severity` + `requires[]` in the frontend `LOGIC_MATRICES` array in `shadowlogic-ops.tsx`. Also add the corresponding `ActionType` to `ReasoningAgent.ts` and a `SELECTOR` entry.

Cluster colour mapping (frontend): PAYMENT=#f59e0b, AUTH=#60a5fa, ACCESS=#ef4444, STATE=#a78bfa, DATA=#22d3ee, FILES=#f97316, INFRA=#f43f5e, REWARDS=#10b981
