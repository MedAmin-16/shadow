# ShadowTwin

AI-powered cybersecurity platform for autonomous penetration testing, vulnerability discovery, and security intelligence.

## Run & Operate

```bash
npm run dev        # development server (port 5000)
npm run build      # production build → dist/
npm run start      # run production build
npm run db:push    # push schema to PostgreSQL
```

**Required env vars / secrets:**
- `DATABASE_URL` — PostgreSQL connection string (auto-set by Replit DB)
- `SESSION_SECRET` — session signing secret
- `GROQ_API_KEY` — Groq LLM for AI red-team, ShadowLogic chat, chaos engine
- `ADMIN_EMAIL` / `ADMIN_PASSWORD` — admin login credentials (set as env vars)

**Optional:**
- `AI_INTEGRATIONS_OPENROUTER_API_KEY` + `AI_INTEGRATIONS_OPENROUTER_BASE_URL` — OpenRouter for shadow reasoning & RCA
- `OPENAI_API_KEY` — OpenAI for remediation (falls back to mock if missing)
- `REDIS_URL` — upgrades agent queue from in-process → BullMQ (not required)
- `SMTP_*` — email notifications (disabled if not set)

## Stack

- **Runtime:** Node.js 20, TypeScript via `tsx`
- **Frontend:** React 18, Vite 5, Tailwind CSS, Wouter (routing), Socket.IO client
- **Backend:** Express 4, express-session (cookie auth), Socket.IO
- **Database:** PostgreSQL via Drizzle ORM (`shared/schema.ts`)
- **Queue:** BullMQ (Redis) with in-process fallback — 31 agent job types
- **AI:** Groq SDK, OpenAI SDK (OpenRouter-compatible)

## Where things live

- `client/src/` — React frontend
- `server/` — Express backend, agents, services
- `shared/schema.ts` — Drizzle DB schema (source of truth for all tables)
- `server/routes.ts` — all API route registrations
- `server/storage.ts` — DB access layer
- `server/src/middlewares/` — auth, rate limiting, session
- `server/src/controllers/` — route handlers
- `server/queue.ts` / `server/worker.ts` — BullMQ queue layer
- `bin/` — bundled security tools (nuclei, subfinder, dalfox)

## Architecture decisions

- **Session-based auth** (express-session + memorystore) — no external auth provider; sessions keyed by `req.session.userId`
- **In-process queue fallback** — when Redis is absent, 31 agent jobs run via `setImmediate`; setting `REDIS_URL` upgrades to full BullMQ automatically
- **AI clients instantiated lazily** — all Groq/OpenAI clients use factory functions so missing API keys don't crash startup
- **Tools via PATH** — security binaries (nuclei etc.) are in `bin/`; `REPL_ID` detection adds `bin/` to PATH automatically on Replit
- **Vite in middleware mode** — dev server serves frontend through the same Express HTTP server on port 5000

## Product

- **Shadow Scan** — autonomous penetration testing with nuclei/subfinder/dalfox
- **Blue-Guard** — defensive monitoring, AI sentinel, compliance radar
- **ShadowLogic** — AI-powered business logic vulnerability analysis
- **AI Red-Team** — adversarial LLM attack simulation via Groq
- **Forensics / Shadow Trace** — process monitoring, file integrity, RCA
- **Executive Reports** — AI-generated C-suite summaries

## User preferences

- Admin credentials seeded at startup: `admin` / `admin123-change-in-seed` (dev only)

## Gotchas

- `ENCRYPTION_KEY` must be exactly 32 chars if used; not currently enforced at startup
- Redis is optional — app is fully functional without it (in-process mode)
- Rate limiter uses `ipKeyGenerator` from `express-rate-limit` for IPv6 safety
- `PLAYWRIGHT_CHROMIUM_EXECUTABLE_PATH` env var points to Nix-managed Chromium

## Pointers

- DB schema: `shared/schema.ts`
- Agent job types: `server/src/types/agentJobs.ts`
- Queue handlers: `server/src/workers/handlers/`
