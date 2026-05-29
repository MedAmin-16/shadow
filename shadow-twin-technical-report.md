# Shadow Twin — Comprehensive Technical Report
**Prepared for: Startup Label Application**
**Date: April 7, 2026**
**Classification: Confidential — Technical Documentation**

---

## 1. Project Overview

Shadow Twin is a full-stack, AI-augmented cybersecurity and automated penetration testing platform designed for security teams, independent researchers, and enterprise clients. The platform functions as a dual-mode security engine — simultaneously operating as a Red Team offense orchestrator (identifying vulnerabilities through automated attack simulation) and a Blue Team defensive command center (detecting, responding to, and remediating threats in real time).

The name "Shadow Twin" reflects this dual identity: a persistent, intelligent digital shadow that mirrors and probes a target system while a parallel defensive layer watches for adversarial behavior. The application is built for continuous security operations — not one-off point-in-time assessments — with scheduling, monitoring, reporting, and incident replay capabilities built into its core.

---

## 2. Core Architecture

### 2.1 Technology Stack

Shadow Twin is built as a TypeScript-first, full-stack web application. Every layer of the stack — from the database schema to API contracts to the UI — is typed end-to-end, eliminating an entire class of integration bugs at compile time.

| Layer | Technology |
|---|---|
| **Runtime** | Node.js v20 (LTS) |
| **Language** | TypeScript (strict mode, shared across frontend and backend) |
| **Frontend** | React 18, Vite, TanStack Query v5, Wouter (routing), shadcn/ui, Tailwind CSS |
| **Backend** | Express.js with session-based authentication |
| **Database** | PostgreSQL (Replit-managed), Drizzle ORM |
| **Schema Validation** | Zod + drizzle-zod (shared insert schemas) |
| **Real-time** | Socket.IO (live scan streaming, terminal output, events) |
| **AI Integration** | OpenRouter API (OpenAI-compatible), Groq API |
| **Job Queue** | Custom QueueManager (Redis-optional, graceful fallback) |
| **Email** | SMTP-based notification service (pluggable) |

### 2.2 Monorepo Structure

The project uses a single-repository, multi-zone layout with strict separation of concerns:

```
/
├── client/              # React SPA (Vite)
│   ├── src/
│   │   ├── pages/       # Route-level page components
│   │   ├── components/  # Reusable UI components (red ops, blue guard, etc.)
│   │   └── hooks/       # TanStack Query hooks, toast, theme
├── server/              # Express.js API
│   ├── agents/          # Core scanning agents (scanner, exploiter, shadowLogic, reporter)
│   ├── controllers/     # Route handler logic (thin controllers)
│   ├── src/
│   │   ├── services/    # Business logic (40+ service modules)
│   │   ├── controllers/ # Extended controller layer
│   │   ├── routes/      # Modular route files
│   │   ├── sockets/     # Socket.IO event manager
│   │   └── utils/       # Helpers (ANSI cleaner, encryption, humanoid behavior, proxy handler)
│   ├── workers/         # Background scan worker
│   └── utils/           # Target blacklist, password hashing
├── shared/              # Shared TypeScript types (schema, logic, stealth, level7, cspm)
│   ├── schema.ts        # Drizzle table definitions + Zod schemas + inferred types
│   ├── shadowLogic.ts   # Business logic vulnerability taxonomy
│   ├── stealth.ts       # Evasion technique definitions
│   ├── level7.ts        # RL-based exploit engine types and tool capabilities
│   └── advancedFeatures.ts # Threat intel, compliance, phishing, cloud scan schemas
└── drizzle.config.ts    # Database migration configuration
```

### 2.3 Component Interaction Model

The frontend communicates with the backend exclusively through a RESTful JSON API (all routes prefixed `/api/`) and a persistent Socket.IO WebSocket connection for live scan output. The backend is responsible for all data persistence, tool execution, AI inference calls, and scheduling. The frontend holds no business logic — it is a pure presentation and state-management layer.

TanStack Query manages all server state on the client side, with granular cache invalidation keyed by resource type and ID. Mutations flow through `apiRequest` (a typed fetch wrapper) and immediately invalidate the relevant query cache, ensuring UI consistency without polling.

Real-time events (scan progress, terminal output, threat events, honeypot triggers) are pushed from server to client over Socket.IO namespaces, enabling zero-lag live dashboards with no client-initiated polling.

---

## 3. Key Features — Cybersecurity Modules

Shadow Twin integrates over thirty distinct cybersecurity capabilities organized across four operational domains: Offensive (Red Ops), Defensive (Blue Guard), Intelligence, and Governance & Compliance.

### 3.1 Offensive Modules — Red Ops

**1. Automated Vulnerability Scanner**
The primary scanning agent (`server/agents/scanner.ts`) performs multi-phase reconnaissance and vulnerability enumeration against a target URL. It discovers endpoints, maps application structure, and generates a structured findings report with severity classification (Critical, High, Medium, Low, Info).

**2. Shadow Logic — Business Logic Vulnerability Engine**
Shadow Twin's most advanced offensive capability. The Shadow Logic engine (`server/agents/shadowLogic.ts`) autonomously crawls and interacts with web applications as a simulated user, testing for 20 classified business logic vulnerabilities across four families (see Section 4). It captures `HackerProof` evidence — full HTTP request/response pairs — for every confirmed finding.

**3. Level 7 Reinforcement Learning Exploit Engine**
Defined in `shared/level7.ts`, this module applies a Q-learning reinforcement model to tool selection and payload optimization during active exploitation. The engine maintains a state-action Q-table, tracks detection events, and dynamically switches exploit tools (sqlmap, ffuf, nuclei, Burp Intruder emulation, Hydra, Metasploit-equivalent, custom scripts) based on expected reward.

**4. Stealth Discovery & Evasion**
The stealth layer (`shared/stealth.ts`, `server/agents/stealthExploiter.ts`) implements eight configurable evasion techniques: timing jitter, request fragmentation, encoding obfuscation, protocol manipulation, header spoofing, payload polymorphism, traffic mimicry, and decoy request injection. Stealth level is configurable from `passive` to `maximum`.

**5. Attack Chain Analyzer**
The attack chainer (`server/src/services/attackChainer.ts`) identifies sequences of individual vulnerabilities that can be combined into multi-stage exploit chains. Chains are scored by combined severity and business impact.

**6. AI Red Team Autonomous Scans**
An AI-driven red team module (`server/src/controllers/aiRedTeamController.ts`) orchestrates fully autonomous attack sequences, selecting techniques based on target fingerprint and adapting in real time to target responses.

**7. Loot Vault / Evidence Vault**
Discovered credentials, session tokens, sensitive data fragments, and proof-of-concept artifacts are stored in a structured Evidence Vault, accessible through the `EvidenceVault` and `LootVault` UI components.

**8. Phishing Simulation Engine**
The phishing service (`server/src/services/phishing/`) supports three campaign types: credential harvesting, malware download simulation, and security awareness. Full per-recipient tracking is recorded: email sent, opened, link clicked, credentials submitted, and reported.

**9. Sandbox Exploit Verification**
Before classifying a vulnerability as confirmed, findings can be submitted to an isolated sandbox environment (`server/src/services/sandbox/`) for static, dynamic, behavioral, memory, and code emulation analysis. Sandbox results include `exploitConfirmed`, `riskLevel`, and `potentialCollateralDamage` assessment.

**10. Secret Scanning**
The secret scan service (`server/src/services/secretScanService.ts`) detects exposed API keys, tokens, credentials, and secrets within application code, configuration files, and responses.

**11. API Security Analyzer**
The API security module (`server/src/controllers/apiSecurityController.ts`, `server/src/services/apiSecurity/`) accepts OpenAPI/Swagger specifications and performs structured vulnerability analysis against the defined endpoints.

**12. AI Chaos Engine**
A controlled chaos testing module that executes unpredictable, AI-selected attack permutations against a target to discover non-obvious failure modes and zero-day logic flaws.

**13. Humanoid Behavior Simulation**
The `server/src/utils/humanoidBehavior.ts` utility introduces realistic human-like interaction patterns (natural delays, mouse movement simulation, form interaction sequencing) to avoid bot-detection during automated scanning.

**14. Wordlist Intelligence**
The `server/src/services/wordlistIntelligence.ts` service generates and curates context-aware wordlists for directory brute-forcing and credential attacks based on target fingerprinting.

---

### 3.2 Defensive Modules — Blue Guard

**15. Sentinel Core (Integrity Monitor)**
The Sentinel (`server/src/services/aiSentinelService.ts`, `client/src/components/blue-guard/sentinel/SentinelCore.tsx`) continuously hashes and monitors critical application files and system state. It detects unauthorized modifications and logs all health events to the `sentinel_health` table.

**16. Threat Interdiction (XDP/iptables)**
The interdiction service (`server/src/services/interdictionService.ts`) maintains a runtime IP blacklist and provides sub-millisecond threat blocking. The system logs latency savings per block event and supports both XDP kernel-level and iptables rule insertion.

**17. Autonomous System Hardening (ASH)**
The ASH service (`server/src/services/ashService.ts`) applies automated system hardening actions and maintains snapshot-based rollback capability. All actions are logged to the `ash_logs` table with snapshot IDs for audit and reversal.

**18. Moving Target Defense (MTD)**
MTD (`server/src/services/mtdService.ts`) dynamically rotates container port assignments and IP addresses at configurable intervals, making the attack surface unpredictable and forcing attackers to continuously re-enumerate targets.

**19. AI Remediation Bot / Lab**
The remediation engine (`server/src/services/remediationService.ts`, `server/src/services/remediation/`) calls the OpenRouter AI API to generate context-aware remediation suggestions for each confirmed vulnerability. Output includes code-level fixes, configuration changes, estimated remediation effort, and priority ranking.

**20. Patch Management Tracker**
The patch service (`server/src/services/patchService.ts`) tracks the full lifecycle of vulnerability patches: detection, suggested fix generation, before/after code diff, auto-patch flag, and applied timestamp. Auto-patching capability is gated by approval workflow.

**21. Honeypot Network**
The honeypot module (`client/src/components/ShadowTraceHoneypot.tsx`, `server/`-side event handling) deploys decoy services (API decoys, database decoys) that capture attacker interactions. All commands, source IPs, and correlation IDs are stored in the `deception_logs` table.

**22. Canary Token System**
Canary tokens (document and URL types) are deployed as tripwires. The `canary_tokens` table tracks placement, status, and last trigger timestamp. Token activation signals active data exfiltration or unauthorized access.

**23. Incident Replay (Black Ops)**
The Incident Replay module (`client/src/components/blue-guard/black-ops/IncidentReplay.tsx`) reconstructs complete attack timelines from forensic log data, enabling post-incident analysis and Red-vs-Blue retrospectives.

**24. Invisible Fortress (Deception Layer)**
An advanced deception layer (`client/src/components/blue-guard/black-ops/InvisibleFortress.tsx`) creates a convincing decoy environment that misdirects attackers, wastes their time, and collects intelligence on their techniques.

**25. Behavioral ID / Biometric Profiling**
The behavioral identity service (`server/src/services/psychProfilingService.ts`, `client/src/components/blue-guard/BehavioralIDCard.tsx`) builds baseline behavioral profiles for users and detects anomalies — unusual login times, atypical action sequences, geographic anomalies — that may indicate compromised accounts.

---

### 3.3 Intelligence & Threat Context

**26. Threat Intelligence Feed (MITRE ATT&CK / NVD / Shodan)**
The threat intel service (`server/src/services/threatIntel/`) correlates discovered vulnerabilities against live CVE data from NVD, MITRE ATT&CK technique mappings, AlienVault OTX indicators, and Shodan host intelligence. Each finding is enriched with active exploit availability, threat actor attribution, and exploitation likelihood scores.

**27. Global Security Copilot**
An AI chatbot (`client/src/components/GlobalSecurityCopilot.tsx`) backed by the OpenRouter streaming API provides real-time security guidance, CVE lookups, remediation advice, and interactive threat analysis within the application interface.

**28. Employee Risk Radar**
The employee risk module (`server/src/services/employeeRiskRadarService.ts`) computes per-employee risk scores based on behavioral data, access patterns, phishing simulation results, and data exposure indicators. Scores are stored in `employee_risk_radar` and visualized on the Blue Guard dashboard.

**29. Supply Chain Risk Monitor**
The supply chain risk tracker identifies vulnerable third-party packages (by name, version, and risk type — zero-day or known CVE) used within the target environment and surfaces them for remediation prioritization.

**30. Shadow Trace — Forensics & Timeline**
Shadow Trace (`client/src/pages/ShadowTrace.tsx`, `server/src/services/shadowTraceService.ts`) provides deep forensic analysis: full audit log timelines (`shadow_audit`), process inspection, artifact collection, and incident correlation across the entire event history.

**31. Neural Sync Map & Executive Reporting**
The executive reporting suite (`server/src/services/executiveReportService.ts`, `client/src/components/blue-guard/executive/`) generates board-level security posture summaries, ROI calculations for security investments (`server/src/services/roiService.ts`), legal impact assessments, and strategic risk narratives — translating technical findings into financial and business language.

---

## 4. Shadow Logic — The Four-Family Vulnerability Taxonomy

The Shadow Logic scanning engine is the intellectual core of Shadow Twin. Rather than relying purely on signature-based vulnerability databases, it tests for business logic flaws — vulnerabilities that exist not because of a bug, but because of incorrect assumptions about user behavior.

Shadow Logic organizes all 20 test types into four vulnerability families:

### Family 1: The Gatekeeper (Identity & Access Management)
Tests for flaws in authentication and authorization:
- Vertical Privilege Escalation (accessing admin functions as a regular user)
- Horizontal Privilege Escalation (accessing other users' data at the same privilege level)
- Broken Authentication (session weakness, token predictability)
- MFA Bypass (circumventing two-factor authentication)
- Session Fixation (pre-setting session tokens)
- IDOR — Insecure Direct Object Reference (modifying resource IDs in requests)

### Family 2: The Money Family (Financial & Transactional)
Tests for logic errors with financial impact:
- Price Manipulation (modifying cart/checkout prices client-side)
- Quantity Manipulation (negative quantities, zero-cost orders)
- Coupon Abuse (unlimited coupon stacking or reuse)
- Reward Loop (infinite loyalty point accumulation)
- Rounding Error (floating-point precision exploitation in financial calculations)

### Family 3: The Data Family (Input & Data Integrity)
Tests for trust placed in client-controlled data:
- Parameter Tampering (modifying hidden form fields and URL parameters)
- Mass Assignment (bulk-updating sensitive model fields)
- Data Type Mismatch (sending unexpected types to cause parsing errors)

### Family 4: The Flow Family (Process & Workflow)
Tests for bypasses of intended business processes:
- Workflow Bypass (skipping mandatory steps — e.g., skipping payment)
- Race Condition (time-of-check/time-of-use exploitation)
- Reset Logic Flaw (password reset flow vulnerabilities)
- Registration Logic Flaw (account creation bypass vulnerabilities)
- Zero-Day Logic Flaw (AI-discovered, polymorphic, previously unclassified logic vulnerabilities)
- Server Anomaly (unexpected disclosure or behavior during error states)

For every confirmed vulnerability, the engine generates a `HackerProof` artifact containing the verbatim HTTP request, the specific manipulation applied, the server's revealing response, and a plain-English explanation of why the exploit succeeded.

---

## 5. Security & Scanning Safety Controls

Shadow Twin incorporates multiple safeguards to ensure the tool is used responsibly:

### 5.1 Target Blacklisting
All scan requests pass through a target validation layer (`server/utils/targetBlacklist.ts`) before execution. The system blocks:
- **Government domains**: `.gov`, `.mil`, `.gov.uk`, `.gov.au`, and all country equivalents
- **Major financial institutions**: Visa, Mastercard, PayPal, major banks, and investment firms
- **Educational institutions**: `.edu` domains
- **RFC-1918 Private IP Ranges**: `10.x.x.x`, `192.168.x.x`, `172.16–31.x.x`, `127.x.x.x`, and link-local addresses (`169.254.x.x`)

This prevents accidental or malicious scanning of critical infrastructure, private networks, or protected third-party systems.

### 5.2 Target Ownership Verification
Scan initiation (`/api/scans` POST) includes a `verifyTargetOwnership` middleware that confirms the authenticated user has declared ownership of the target domain before allowing any active testing to proceed.

### 5.3 Session Integrity Tokens
User sessions are protected by integrity tokens stored in the `session_integrity_token` field, providing an additional layer of session hijacking protection beyond standard cookie-based authentication.

### 5.4 Credential Encryption
The `server/src/utils/encryption.ts` module handles cryptographic operations for stored credentials, API keys, and sensitive configuration values.

### 5.5 Shadow Audit Log
All privileged actions are recorded to the `shadow_audit` table with user ID, action description, resource, severity classification, and metadata — providing a tamper-evident trail for compliance and incident investigation.

---

## 6. AI Integration & Intelligence Layer

Shadow Twin's intelligence capabilities are powered by a multi-model AI infrastructure:

### 6.1 OpenRouter (Primary AI Gateway)
The primary AI integration uses OpenRouter's OpenAI-compatible API, accessed through Replit's managed AI integration layer. This enables model-agnostic inference — the application can route requests to different LLMs (GPT-4o, Claude 3.5, Llama 3.3 70B, Mixtral, and others) without code changes.

Key AI-powered capabilities:
- Remediation suggestion generation (per vulnerability, with code patches)
- Executive report narrative synthesis
- Global Security Copilot (streaming chat interface)
- Shadow Logic zero-day flaw discovery
- Root cause analysis and causal graph construction

### 6.2 Groq API (High-Speed Inference)
The `ScannerEngine` controller integrates with Groq's inference API for latency-sensitive AI calls during active scanning, where response speed is critical for maintaining scan momentum.

### 6.3 Reinforcement Learning Model
The Level 7 exploit engine implements a Q-learning model entirely in TypeScript — no external ML framework dependency. The Q-table is maintained in memory across a scan session, with `learningRate`, `discountFactor`, and `explorationRate` parameters exposed for configuration. Tool selection decisions are logged with full state-action-reward triples for post-session analysis.

---

## 7. Compliance & Governance

Shadow Twin maps findings directly to major regulatory and security frameworks:

| Framework | Coverage |
|---|---|
| **ISO 27001** | Control-level compliance scoring |
| **GDPR** | Data exposure and processing risk assessment |
| **PCI DSS** | Payment system vulnerability classification |
| **HIPAA** | Healthcare data exposure risk |
| **SOC 2** | Trust service criteria mapping |

The compliance engine (`server/src/services/compliance/`) generates structured reports per framework, with control-by-control `compliant / non_compliant / partial / not_applicable` status, findings summaries, and remediation recommendations. Reports include quantified scores for executive dashboard display.

CI/CD integration (`server/src/services/cicdService.ts`) allows compliance gates to be embedded directly into deployment pipelines, blocking releases that introduce new critical vulnerabilities.

---

## 8. Financial Impact Modeling

Shadow Twin goes beyond technical severity ratings by quantifying the financial risk of each vulnerability:

- **Financial Risk Model**: Monte Carlo simulation, Bayesian inference, decision tree, and Markov chain models compute probabilistic loss scenarios (minimum, maximum, expected loss, 95th/99th percentile Value-at-Risk)
- **ROI Calculator**: The `roiService.ts` module calculates return on security investment — comparing the cost of remediation against modeled breach losses
- **Legal Impact Engine**: The `LegalImpactEngine` component maps vulnerabilities to applicable legal liability clauses, regulatory penalties, and breach notification obligations
- **Breach Metrics**: Real-time breach cost tracking aggregated from active findings

---

## 9. Future Scalability

Shadow Twin's architecture was designed from the ground up to be horizontally extensible:

### 9.1 Modular Service Layer
Every capability is encapsulated as an independent service module in `server/src/services/`. Adding a new scanning capability, intelligence feed, or defensive module requires only: creating a new service file, adding the corresponding database table to `shared/schema.ts`, registering a route in `server/routes.ts`, and building the UI component. No core system modifications are required.

### 9.2 Queue-Based Worker Architecture
The `QueueManager` and `scanWorker` are designed to operate with a Redis-backed job queue. In the current deployment, Redis is optional and the system gracefully degrades to synchronous execution. Connecting a Redis instance immediately enables distributed task processing, scan parallelization across worker nodes, and priority queuing — enabling multi-tenant SaaS scaling without architectural changes.

### 9.3 Multi-Cloud CSPM
The Cloud Security Posture Management module (`shared/cspm.ts`, `server/src/services/cspm/`) supports AWS, Azure, and GCP connectors. Each provider's resources are inventoried, analyzed for misconfigurations, and mapped to compliance frameworks. New cloud providers can be added by implementing the standardized `CloudSecurityFinding` interface.

### 9.4 Plugin-Ready Evasion Engine
The evasion technique registry in `shared/stealth.ts` is a declarative configuration map. New evasion techniques are registered by adding an entry to `EVASION_TECHNIQUES` — the scanning runtime picks them up automatically without modification.

### 9.5 Multi-Tenant Credential & API Key Management
The `api_keys` table and `user_credits` system are architected for a multi-tenant SaaS model. Credit-based feature gating (`hasFeatureAccess`), plan levels (FREE, PRO, ULTIMATE), and per-user API key issuance are all implemented and ready for billing system integration.

### 9.6 Model-Agnostic AI Layer
Because all AI calls route through OpenRouter's OpenAI-compatible interface, any future model (specialized security fine-tunes, local models exposed via Ollama with an OpenAI-compatible endpoint, or new frontier models) can be integrated by changing a single model identifier string — no API integration work required.

---

## 10. Summary

Shadow Twin is a production-grade, AI-augmented automated penetration testing and security operations platform built on a modern TypeScript full-stack. It integrates over thirty cybersecurity modules spanning offensive red-team simulation, autonomous defensive response, real-time threat intelligence, compliance reporting, and executive-level financial risk quantification. Its modular architecture, queue-based worker model, and model-agnostic AI layer position it for rapid feature expansion and enterprise-scale deployment.

---

*This report was generated from direct analysis of the Shadow Twin production codebase. All described modules, services, schemas, and capabilities correspond to implemented code in the repository.*
