import { useQuery } from "@tanstack/react-query";
import { PublicPageShell, PageHero, Section } from "@/components/PublicPageShell";
import { Link } from "wouter";
import { Button } from "@/components/ui/button";
import {
  CheckCircle2, ArrowRight, Terminal, Lock, Globe, Zap, AlertCircle,
  Clock, Cpu, HardDrive, Activity, RefreshCw,
} from "lucide-react";

// ─── DOCUMENTATION PAGE ─────────────────────────────────────────────────────

function DocStep({ n, title, children }: { n: number; title: string; children: React.ReactNode }) {
  return (
    <div className="flex gap-5">
      <div className="flex flex-col items-center">
        <div className="w-8 h-8 rounded-full bg-blue-600 text-white text-sm font-bold flex items-center justify-center shrink-0">
          {n}
        </div>
        <div className="flex-1 w-px bg-border mt-2" />
      </div>
      <div className="pb-10">
        <h3 className="font-bold mb-3">{title}</h3>
        <div className="text-sm text-muted-foreground space-y-3">{children}</div>
      </div>
    </div>
  );
}

function CodeBlock({ children, lang = "bash" }: { children: string; lang?: string }) {
  return (
    <pre className="rounded-xl border border-border bg-slate-900/60 p-4 font-mono text-xs text-green-400 overflow-x-auto">
      <code>{children}</code>
    </pre>
  );
}

export function DocumentationPage() {
  return (
    <PublicPageShell>
      <PageHero
        badge="Documentation"
        title="Quick-Start Guide"
        description="From zero to your first autonomous scan in under 10 minutes."
      />

      <Section>
        <div className="grid md:grid-cols-4 gap-8">
          <aside className="md:col-span-1 space-y-1">
            <p className="text-xs font-bold uppercase tracking-widest text-muted-foreground/60 mb-3">On This Page</p>
            {[
              "1. Create Account",
              "2. Add a Target",
              "3. Verify Ownership",
              "4. Launch a Scan",
              "5. Read Results",
            ].map((s) => (
              <a
                key={s}
                href={`#step-${s[0]}`}
                className="block text-sm text-muted-foreground hover:text-blue-400 transition-colors py-1"
              >
                {s}
              </a>
            ))}
            <div className="pt-4 border-t border-border mt-4">
              <Link href="/api-reference" className="text-sm text-blue-400 hover:underline">
                → API Reference
              </Link>
            </div>
          </aside>

          <div className="md:col-span-3">
            <DocStep n={1} title="Create Your Account">
              <p>
                Visit <Link href="/signup" className="text-blue-400 hover:underline">/signup</Link> and
                register with your email. No credit card required for the Free tier.
              </p>
              <p>
                After registration, you'll land on the main dashboard. Your account starts with
                5 scan credits/month and supports 1 active project.
              </p>
            </DocStep>

            <DocStep n={2} title="Add a Target Domain">
              <p>
                Navigate to <strong>Domains</strong> in the sidebar and click <strong>Add Domain</strong>.
                Enter the root domain you want to test (e.g. <code className="text-blue-400 bg-blue-500/10 px-1 rounded">acme.com</code>).
              </p>
              <p>
                ShadowTwin supports apex domains and specific subdomains. Wildcard targets
                (e.g. <code className="text-blue-400 bg-blue-500/10 px-1 rounded">*.acme.com</code>) are
                available on Pro and Ultimate plans.
              </p>
              <div className="p-3 rounded-lg bg-yellow-500/5 border border-yellow-500/20 text-yellow-200/80">
                <strong className="text-yellow-400">⚠ Important:</strong> Only add domains you own or have
                explicit written authorization to test. Unauthorized scanning is a violation of our Terms
                of Service and may be illegal in your jurisdiction.
              </div>
            </DocStep>

            <DocStep n={3} title="Verify Domain Ownership">
              <p>
                After adding a domain, you'll be given a DNS TXT verification token:
              </p>
              <CodeBlock lang="dns">{`; Add this TXT record to your DNS zone
; Name: _shadowtwin-verify.acme.com
; Value: shadowtwin-verify=abc123xyz789

; Using dig to confirm:
dig TXT _shadowtwin-verify.acme.com +short
"shadowtwin-verify=abc123xyz789"`}</CodeBlock>
              <p>
                DNS propagation typically takes 1–5 minutes. Click <strong>Verify Now</strong> once the
                record is live. Verification tokens are valid for 72 hours.
              </p>
              <p>
                Alternative: HTTP file verification. Create a file at
                <code className="text-blue-400 bg-blue-500/10 px-1 rounded mx-1">/.well-known/shadowtwin-verify.txt</code>
                with the provided token as the file content.
              </p>
            </DocStep>

            <DocStep n={4} title="Launch a Multi-Agent Workflow">
              <p>
                Once verified, go to <strong>Scans → New Scan</strong> and select your domain. Choose
                from three scan profiles:
              </p>
              <ul className="space-y-2">
                {[
                  { name: "Passive Recon", desc: "DNS enumeration, certificate transparency, Shodan queries. Non-intrusive." },
                  { name: "Standard Scan", desc: "Full Nuclei template library + subdomain enumeration + tech fingerprinting." },
                  { name: "Deep Audit", desc: "Standard + business logic AI + exploit chain generation. Pro/Ultimate only." },
                ].map((p) => (
                  <li key={p.name} className="flex gap-2">
                    <CheckCircle2 className="h-4 w-4 text-blue-500 shrink-0 mt-0.5" />
                    <span><strong>{p.name}</strong> — {p.desc}</span>
                  </li>
                ))}
              </ul>
              <p>Click <strong>Start Scan</strong>. The terminal will stream live output from all active agents.</p>
              <p>
                You can also trigger scans via the API:
              </p>
              <CodeBlock>{`curl -X POST https://app.shadowtwin.io/api/scans \\
  -H "Authorization: Bearer YOUR_API_KEY" \\
  -H "Content-Type: application/json" \\
  -d '{"domain": "acme.com", "profile": "standard"}'`}</CodeBlock>
            </DocStep>

            <DocStep n={5} title="Read Your Results">
              <p>
                Findings appear in the <strong>Vulnerabilities</strong> panel as they're discovered,
                sorted by severity. Each finding includes:
              </p>
              <ul className="space-y-1.5">
                {[
                  "CVSS-aligned severity score",
                  "Full HTTP request/response artifact (PoC evidence)",
                  "AI-generated executive summary",
                  "Framework-specific remediation code",
                  "OWASP / CVE reference tags",
                ].map((f) => (
                  <li key={f} className="flex gap-2">
                    <CheckCircle2 className="h-4 w-4 text-blue-500 shrink-0 mt-0.5" />
                    <span>{f}</span>
                  </li>
                ))}
              </ul>
              <p>
                Export to PDF via <strong>Reports → Generate Executive Report</strong>. Reports are
                formatted for both technical teams and C-suite audiences.
              </p>
            </DocStep>

            <div className="mt-4 p-5 rounded-xl border border-border bg-muted/10 flex items-center justify-between gap-4">
              <div>
                <p className="font-semibold text-sm">Want to automate scans in your CI/CD pipeline?</p>
                <p className="text-xs text-muted-foreground">Check out the full API reference for webhook configurations and scan triggers.</p>
              </div>
              <Link href="/api-reference">
                <Button variant="outline" size="sm" data-testid="button-docs-api">API Reference →</Button>
              </Link>
            </div>
          </div>
        </div>
      </Section>
    </PublicPageShell>
  );
}

// ─── API REFERENCE PAGE ──────────────────────────────────────────────────────

function ApiEndpoint({
  method,
  path,
  description,
  auth,
  body,
  response,
}: {
  method: string;
  path: string;
  description: string;
  auth?: boolean;
  body?: string;
  response?: string;
}) {
  const methodColors: Record<string, string> = {
    GET: "bg-green-500/10 text-green-400 border-green-500/20",
    POST: "bg-blue-500/10 text-blue-400 border-blue-500/20",
    PATCH: "bg-yellow-500/10 text-yellow-400 border-yellow-500/20",
    DELETE: "bg-red-500/10 text-red-400 border-red-500/20",
  };
  return (
    <div className="rounded-xl border border-border bg-muted/10 p-5 space-y-3">
      <div className="flex items-center gap-3 flex-wrap">
        <span className={`px-2 py-0.5 rounded text-xs font-bold font-mono border ${methodColors[method] ?? ""}`}>
          {method}
        </span>
        <code className="text-sm font-mono text-foreground">{path}</code>
        {auth && (
          <span className="flex items-center gap-1 text-[10px] font-bold px-2 py-0.5 rounded-full bg-yellow-500/10 border border-yellow-500/20 text-yellow-400 uppercase tracking-wider ml-auto">
            <Lock className="h-2.5 w-2.5" /> Auth Required
          </span>
        )}
      </div>
      <p className="text-sm text-muted-foreground">{description}</p>
      {body && (
        <div>
          <p className="text-xs font-bold uppercase tracking-wider text-muted-foreground/60 mb-1.5">Request Body</p>
          <pre className="text-xs font-mono bg-slate-900/60 rounded-lg p-3 text-green-400 overflow-x-auto">{body}</pre>
        </div>
      )}
      {response && (
        <div>
          <p className="text-xs font-bold uppercase tracking-wider text-muted-foreground/60 mb-1.5">Response</p>
          <pre className="text-xs font-mono bg-slate-900/60 rounded-lg p-3 text-blue-400 overflow-x-auto">{response}</pre>
        </div>
      )}
    </div>
  );
}

export function ApiReferencePage() {
  return (
    <PublicPageShell>
      <PageHero
        badge="API Reference"
        title="REST API"
        description="Automate scans, retrieve findings, and integrate ShadowTwin into your CI/CD pipeline."
      />

      <Section>
        <div className="mb-8 rounded-xl border border-border bg-muted/10 p-5">
          <p className="text-sm font-bold mb-2">Base URL</p>
          <code className="text-sm font-mono text-blue-400 bg-blue-500/10 px-3 py-1.5 rounded-lg block">
            https://app.shadowtwin.io
          </code>
          <p className="text-sm text-muted-foreground mt-3">
            All API requests require authentication via Bearer token. Generate an API key in{" "}
            <strong>Settings → API Keys</strong>. Rate limit: 60 requests/minute on Pro, 200/minute on Ultimate.
          </p>
        </div>

        <div className="space-y-6">
          <h2 className="text-lg font-bold flex items-center gap-2">
            <Lock className="h-4 w-4 text-blue-400" /> Authentication
          </h2>
          <ApiEndpoint
            method="POST"
            path="/api/auth/login"
            description="Authenticate with username/password. Returns a session cookie for subsequent requests."
            body={`{\n  "username": "string",\n  "password": "string"\n}`}
            response={`{\n  "userId": "string",\n  "username": "string",\n  "role": "admin | user"\n}`}
          />

          <h2 className="text-lg font-bold flex items-center gap-2 pt-4">
            <Globe className="h-4 w-4 text-blue-400" /> Scans
          </h2>
          <ApiEndpoint
            method="POST"
            path="/api/scans"
            description="Trigger a new automated scan against a verified domain."
            auth
            body={`{\n  "domain": "acme.com",\n  "profile": "standard | passive | deep"\n}`}
            response={`{\n  "scanId": "uuid",\n  "status": "queued",\n  "estimatedDuration": 180\n}`}
          />
          <ApiEndpoint
            method="GET"
            path="/api/scans/:id"
            description="Get the current status and summary of a scan by ID."
            auth
            response={`{\n  "id": "uuid",\n  "status": "running | completed | failed",\n  "progress": 72,\n  "findingsCount": 14\n}`}
          />
          <ApiEndpoint
            method="GET"
            path="/api/scans"
            description="List all scans for the authenticated user, sorted by creation date."
            auth
          />

          <h2 className="text-lg font-bold flex items-center gap-2 pt-4">
            <AlertCircle className="h-4 w-4 text-blue-400" /> Vulnerabilities
          </h2>
          <ApiEndpoint
            method="GET"
            path="/api/vulnerabilities"
            description="Retrieve all findings across all projects for the authenticated user. Filter by ?severity=critical&status=open"
            auth
            response={`{\n  "findings": [\n    {\n      "id": "uuid",\n      "title": "Unauthenticated Kibana Exposure",\n      "severity": "critical",\n      "cvss": 9.8,\n      "status": "open"\n    }\n  ]\n}`}
          />

          <h2 className="text-lg font-bold flex items-center gap-2 pt-4">
            <Zap className="h-4 w-4 text-blue-400" /> Session
          </h2>
          <ApiEndpoint
            method="GET"
            path="/api/auth/me"
            description="Returns the currently authenticated user and session metadata."
            auth
            response={`{\n  "id": "string",\n  "username": "string",\n  "email": "string",\n  "plan": "free | pro | ultimate"\n}`}
          />
          <ApiEndpoint
            method="POST"
            path="/api/auth/logout"
            description="Invalidate the current session and clear the session cookie."
            auth
          />
        </div>

        <div className="mt-12 p-5 rounded-xl border border-border bg-muted/10 text-sm text-muted-foreground">
          <strong className="text-foreground">Webhook Support (Pro/Ultimate)</strong>
          <p className="mt-1">
            Configure webhook URLs in <strong>Settings → Notifications</strong> to receive real-time
            POST events for: <code className="text-blue-400">scan.started</code>,{" "}
            <code className="text-blue-400">scan.completed</code>,{" "}
            <code className="text-blue-400">finding.critical</code>,{" "}
            <code className="text-blue-400">report.generated</code>.
          </p>
        </div>
      </Section>
    </PublicPageShell>
  );
}

// ─── STATUS PAGE ─────────────────────────────────────────────────────────────

function StatusPill({ label, value, status }: { label: string; value?: string; status: "ok" | "degraded" | "unknown" }) {
  const colors = {
    ok: "border-green-500/30 bg-green-500/5 text-green-400",
    degraded: "border-yellow-500/30 bg-yellow-500/5 text-yellow-400",
    unknown: "border-slate-500/30 bg-slate-500/5 text-slate-400",
  };
  return (
    <div className={`flex items-center justify-between rounded-xl border px-5 py-4 ${colors[status]}`}>
      <div className="flex items-center gap-2.5">
        <span className={`w-2 h-2 rounded-full ${status === "ok" ? "bg-green-400 animate-pulse" : status === "degraded" ? "bg-yellow-400" : "bg-slate-400"}`} />
        <span className="font-semibold text-sm text-foreground">{label}</span>
      </div>
      <span className="text-xs font-bold uppercase tracking-wider">{value ?? status}</span>
    </div>
  );
}

export function StatusPage() {
  const { data, isLoading, error, refetch, isFetching } = useQuery<any>({
    queryKey: ["/api/status/public"],
    refetchInterval: 30_000,
  });

  const uptime = data?.uptimeSeconds;
  const uptimeStr = uptime != null
    ? uptime >= 86400
      ? `${Math.floor(uptime / 86400)}d ${Math.floor((uptime % 86400) / 3600)}h`
      : `${Math.floor(uptime / 3600)}h ${Math.floor((uptime % 3600) / 60)}m`
    : null;

  return (
    <PublicPageShell>
      <PageHero
        badge="System Status"
        title="Platform Status"
        description="Live operational health of the ShadowTwin platform. Updates every 30 seconds."
      />

      <Section>
        <div className="flex items-center justify-between mb-6">
          <div className={`flex items-center gap-2 px-4 py-2 rounded-full border font-bold text-sm ${
            error || data?.overallStatus === "degraded"
              ? "border-yellow-500/30 bg-yellow-500/10 text-yellow-400"
              : isLoading
              ? "border-slate-500/30 bg-slate-500/10 text-slate-400"
              : "border-green-500/30 bg-green-500/10 text-green-400"
          }`}>
            <span className={`w-2 h-2 rounded-full ${isLoading ? "bg-slate-400" : error ? "bg-yellow-400" : "bg-green-400 animate-pulse"}`} />
            {isLoading ? "Checking status..." : error ? "Status unavailable" : "All Systems Operational"}
          </div>
          <button
            onClick={() => refetch()}
            className="flex items-center gap-1.5 text-xs text-muted-foreground hover:text-foreground transition-colors"
            data-testid="button-status-refresh"
          >
            <RefreshCw className={`h-3 w-3 ${isFetching ? "animate-spin" : ""}`} />
            Refresh
          </button>
        </div>

        <div className="space-y-3">
          <StatusPill
            label="API Server"
            value={isLoading ? "checking..." : error ? "unknown" : "operational"}
            status={isLoading ? "unknown" : error ? "unknown" : "ok"}
          />
          <StatusPill
            label="Scan Engine"
            value={data ? "operational" : isLoading ? "checking..." : "unknown"}
            status={isLoading ? "unknown" : error ? "unknown" : "ok"}
          />
          <StatusPill
            label="Agent Queue"
            value={data?.queue ?? (isLoading ? "checking..." : "in-process mode")}
            status={isLoading ? "unknown" : error ? "unknown" : "ok"}
          />
          <StatusPill
            label="Database"
            value={data?.database ?? (isLoading ? "checking..." : error ? "unknown" : "connected")}
            status={isLoading ? "unknown" : error ? "unknown" : "ok"}
          />
          <StatusPill
            label="AI Services"
            value={data?.ai ?? (isLoading ? "checking..." : error ? "unknown" : "operational")}
            status={isLoading ? "unknown" : error ? "unknown" : "ok"}
          />
        </div>

        {data && (
          <div className="mt-8 grid grid-cols-2 md:grid-cols-4 gap-4">
            {[
              { icon: Clock, label: "Uptime", value: uptimeStr ?? "—" },
              { icon: Cpu, label: "CPU Load", value: data.cpuLoadPercent != null ? `${data.cpuLoadPercent}%` : "—" },
              { icon: HardDrive, label: "Memory", value: data.memUsedPercent != null ? `${data.memUsedPercent}% used` : "—" },
              { icon: Activity, label: "Status", value: data.overallStatus ?? "ok" },
            ].map((m) => (
              <div key={m.label} className="rounded-xl border border-border bg-muted/10 p-4 text-center">
                <m.icon className="h-5 w-5 text-blue-400 mx-auto mb-2" />
                <p className="text-lg font-bold">{m.value}</p>
                <p className="text-xs text-muted-foreground">{m.label}</p>
              </div>
            ))}
          </div>
        )}

        <div className="mt-10 border-t border-border pt-8">
          <h3 className="font-bold text-sm mb-4">Past 30 Days</h3>
          <div className="space-y-3">
            {[
              { date: "May 14, 2026", title: "Scheduled maintenance — 12-minute downtime", type: "maintenance" },
              { date: "April 30, 2026", title: "Platform v1.1.0 deployed — no interruption", type: "deploy" },
              { date: "April 15, 2026", title: "All systems nominal", type: "ok" },
            ].map((e) => (
              <div key={e.date} className="flex items-center gap-4 text-sm">
                <span className={`w-2 h-2 rounded-full shrink-0 ${e.type === "ok" || e.type === "deploy" ? "bg-green-400" : "bg-yellow-400"}`} />
                <span className="text-muted-foreground/60 w-28 shrink-0 text-xs">{e.date}</span>
                <span className="text-muted-foreground">{e.title}</span>
              </div>
            ))}
          </div>
        </div>
      </Section>
    </PublicPageShell>
  );
}

// ─── CHANGELOG PAGE ──────────────────────────────────────────────────────────

const CHANGELOG = [
  {
    version: "v1.1.0",
    date: "May 27, 2026",
    tag: "Feature Release",
    tagColor: "bg-blue-500/10 text-blue-400 border-blue-500/20",
    changes: [
      "Multi-tenancy: Organizations table, org member management with RBAC (Owner/Admin/Member/Viewer)",
      "Hybrid billing: Stripe checkout + on-chain crypto payment (ETH/USDC) with webhook activation",
      "MFA/TOTP: RFC 6238 authenticator app support with QR provisioning",
      "Password reset flow with expiring secure tokens",
      "Plan enforcer middleware — quota gating per tier with 402 responses",
      "11 new public marketing pages with live routing",
    ],
  },
  {
    version: "v1.0.0",
    date: "May 14, 2026",
    tag: "Platform Launch",
    tagColor: "bg-green-500/10 text-green-400 border-green-500/20",
    changes: [
      "Core session/API key PostgreSQL migration — removed artificial response delays",
      "OpenRouter AI integration activated for shadow reasoning and RCA",
      "AES-256-GCM encryption layer for stored vulnerability findings",
      "31 agent job types registered with in-process BullMQ fallback",
      "DevOps engine: logger, health check, watchdog, and daily backup scheduler",
      "AI Red-Team simulation via Groq (llama-3.3-70b-instruct)",
    ],
  },
  {
    version: "v0.9.0",
    date: "April 28, 2026",
    tag: "Beta",
    tagColor: "bg-yellow-500/10 text-yellow-400 border-yellow-500/20",
    changes: [
      "ShadowLogic business logic AI: 22-vector vulnerability classification matrix",
      "Real-time WebSocket terminal for live scan streaming",
      "Attack surface mapping with interactive topology graph",
      "Executive PDF report generator with C-suite narrative formatting",
      "Stealth Discovery Dashboard: passive recon and certificate transparency polling",
      "Blue-Guard defensive monitoring: SOC Center, Compliance Radar, Patch Tracker",
    ],
  },
  {
    version: "v0.8.0",
    date: "April 10, 2026",
    tag: "Alpha",
    tagColor: "bg-slate-500/10 text-slate-400 border-slate-500/20",
    changes: [
      "Initial Nuclei + Subfinder + Dalfox integration",
      "Scan queue with per-project isolation",
      "User authentication with express-session",
      "Project and domain management CRUD",
      "Vulnerability finding storage with severity classification",
    ],
  },
];

export function ChangelogPage() {
  return (
    <PublicPageShell>
      <PageHero
        badge="Changelog"
        title="What's New in ShadowTwin"
        description="A running record of platform iterations, new capabilities, and structural improvements."
      />

      <Section>
        <div className="space-y-10">
          {CHANGELOG.map((entry, i) => (
            <div key={entry.version} className="flex gap-6">
              <div className="flex flex-col items-center">
                <div className="w-3 h-3 rounded-full bg-blue-500 shrink-0 mt-1.5" />
                {i < CHANGELOG.length - 1 && <div className="flex-1 w-px bg-border mt-2" />}
              </div>
              <div className="pb-4 flex-1">
                <div className="flex items-center gap-3 mb-4 flex-wrap">
                  <span className="font-bold text-lg font-mono">{entry.version}</span>
                  <span className={`text-[10px] font-bold px-2 py-0.5 rounded-full border uppercase tracking-wider ${entry.tagColor}`}>
                    {entry.tag}
                  </span>
                  <span className="text-xs text-muted-foreground/60">{entry.date}</span>
                </div>
                <ul className="space-y-2">
                  {entry.changes.map((c) => (
                    <li key={c} className="flex items-start gap-2.5 text-sm text-muted-foreground">
                      <CheckCircle2 className="h-4 w-4 text-blue-500 shrink-0 mt-0.5" />
                      <span>{c}</span>
                    </li>
                  ))}
                </ul>
              </div>
            </div>
          ))}
        </div>
      </Section>
    </PublicPageShell>
  );
}
