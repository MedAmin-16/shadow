import { Link } from "wouter";
import { Button } from "@/components/ui/button";
import { Badge } from "@/components/ui/badge";
import { PublicPageShell, PageHero, Section } from "@/components/PublicPageShell";
import {
  Shield, Zap, Brain, Terminal, Target, Search, Lock, Code, ArrowRight,
  CheckCircle2, Network, Layers, CreditCard, Bitcoin, Globe, Building2,
  Key, Database, FileText, Users, Server, Activity,
} from "lucide-react";
import { useQuery } from "@tanstack/react-query";

// ─── Shared sub-components ──────────────────────────────────────────────────

function FeatureBlock({
  icon: Icon,
  title,
  description,
}: {
  icon: React.ElementType;
  title: string;
  description: string;
}) {
  return (
    <div className="flex gap-4 p-5 rounded-xl border border-border bg-muted/10 hover:bg-muted/20 transition-colors">
      <div className="shrink-0 mt-0.5 w-8 h-8 rounded-lg bg-blue-500/10 flex items-center justify-center">
        <Icon className="h-4 w-4 text-blue-500" />
      </div>
      <div>
        <h4 className="font-semibold mb-1 text-sm">{title}</h4>
        <p className="text-sm text-muted-foreground leading-relaxed">{description}</p>
      </div>
    </div>
  );
}

function PricingCard({
  tier,
  price,
  period,
  description,
  features,
  cta,
  href,
  featured,
  badge,
}: {
  tier: string;
  price: string;
  period?: string;
  description: string;
  features: string[];
  cta: string;
  href: string;
  featured?: boolean;
  badge?: string;
}) {
  return (
    <div
      className={`relative flex flex-col rounded-2xl border p-8 ${
        featured
          ? "border-blue-500 bg-blue-500/5 shadow-xl shadow-blue-500/10"
          : "border-border bg-muted/10"
      }`}
    >
      {badge && (
        <div className="absolute -top-3 left-1/2 -translate-x-1/2">
          <span className="px-3 py-1 bg-blue-600 text-white text-xs font-bold rounded-full">{badge}</span>
        </div>
      )}
      <div className="mb-6">
        <p className="text-xs font-bold uppercase tracking-widest text-muted-foreground mb-2">{tier}</p>
        <div className="flex items-end gap-1">
          <span className="text-4xl font-bold">{price}</span>
          {period && <span className="text-muted-foreground mb-1">{period}</span>}
        </div>
        <p className="text-sm text-muted-foreground mt-2">{description}</p>
      </div>
      <ul className="space-y-2.5 flex-1 mb-8">
        {features.map((f) => (
          <li key={f} className="flex items-start gap-2 text-sm">
            <CheckCircle2 className="h-4 w-4 text-blue-500 shrink-0 mt-0.5" />
            <span>{f}</span>
          </li>
        ))}
      </ul>
      <Link href={href}>
        <Button
          className={`w-full font-semibold ${
            featured ? "bg-blue-600 hover:bg-blue-700 text-white" : "variant-outline"
          }`}
          variant={featured ? "default" : "outline"}
          data-testid={`button-pricing-${tier.toLowerCase()}`}
        >
          {cta}
          <ArrowRight className="h-4 w-4 ml-1" />
        </Button>
      </Link>
    </div>
  );
}

// ─── FEATURES PAGE ───────────────────────────────────────────────────────────

export function FeaturesPage() {
  return (
    <PublicPageShell>
      <PageHero
        badge="Platform Capabilities"
        title="Built for the Autonomous Security Era"
        description="ShadowTwin orchestrates fleets of specialized AI agents that attack, analyze, and remediate — continuously, without human bottlenecks."
      />

      <Section>
        <div className="space-y-20">
          {/* Pillar 1 */}
          <div className="grid md:grid-cols-2 gap-10 items-center">
            <div>
              <Badge className="mb-4 bg-blue-500/10 text-blue-400 border-blue-500/20 uppercase tracking-widest text-[10px]">
                AI Orchestration
              </Badge>
              <h2 className="text-3xl font-bold mb-4">AI Swarm Orchestration</h2>
              <p className="text-muted-foreground leading-relaxed mb-6">
                Deploy coordinated swarms of specialized security agents — ReconAgent, VulnScanAgent,
                ExploitAgent, EvasionAgent, and ReportAgent — working in parallel across your entire
                attack surface. Each agent shares memory and escalates findings through a priority queue,
                compressing hours of manual testing into minutes.
              </p>
              <div className="grid grid-cols-1 gap-3">
                <FeatureBlock icon={Brain} title="Shared Agent Memory" description="Agents persist findings and context across sessions, building an evolving threat model of your infrastructure." />
                <FeatureBlock icon={Network} title="Priority-Based Escalation" description="High-severity findings are immediately escalated to the exploit chain, while low-risk signals queue for batch analysis." />
                <FeatureBlock icon={Layers} title="31 Registered Job Types" description="From subdomain fuzzing to business logic abuse — each job type maps to a hardened, sandboxed agent handler." />
              </div>
            </div>
            <div className="rounded-2xl border border-border bg-slate-900/60 p-6 font-mono text-xs text-green-400 space-y-2 overflow-hidden">
              <p className="text-muted-foreground/60">// agent swarm bootstrap</p>
              <p><span className="text-blue-400">const</span> swarm = <span className="text-blue-400">await</span> AgentOrchestrator.<span className="text-yellow-400">spawn</span>&#40;&#123;</p>
              <p className="pl-4">target: <span className="text-orange-400">"api.target.io"</span>,</p>
              <p className="pl-4">agents: [<span className="text-orange-400">"recon"</span>, <span className="text-orange-400">"vuln"</span>, <span className="text-orange-400">"exploit"</span>],</p>
              <p className="pl-4">depth: <span className="text-purple-400">3</span>,</p>
              <p className="pl-4">evasion: <span className="text-purple-400">true</span>,</p>
              <p>&#125;&#41;;</p>
              <p className="mt-4 text-muted-foreground/60">// findings stream in real-time</p>
              <p><span className="text-blue-400">for await</span> (<span className="text-blue-400">const</span> finding <span className="text-blue-400">of</span> swarm.<span className="text-yellow-400">findings</span>&#40;&#41;) &#123;</p>
              <p className="pl-4 text-green-400">✓ <span className="text-white">CVE-2024-3400</span> — Critical SSRF @ /api/proxy</p>
              <p className="pl-4 text-yellow-400">⚠ Business logic bypass @ /checkout</p>
              <p>&#125;</p>
            </div>
          </div>

          <div className="border-t border-border" />

          {/* Pillar 2 */}
          <div className="grid md:grid-cols-2 gap-10 items-center">
            <div className="order-2 md:order-1 rounded-2xl border border-border bg-slate-900/60 p-6 font-mono text-xs space-y-1.5 overflow-hidden">
              <p className="text-muted-foreground/60">$ shadowtwin scan --target api.acme.com --live</p>
              <p className="text-green-400">● Connected to execution stream</p>
              <p className="text-blue-400">[recon] Running subfinder + nuclei passive...</p>
              <p className="text-white">[+] api.acme.com → 3 open ports (443, 8080, 9200)</p>
              <p className="text-white">[+] Elasticsearch 8.2.0 detected on :9200</p>
              <p className="text-yellow-400">[vuln] Testing unauthenticated Kibana access...</p>
              <p className="text-red-400">[!] CRITICAL: Kibana dashboard exposed — no auth</p>
              <p className="text-muted-foreground/60">[exploit] Generating PoC artifact...</p>
              <p className="text-green-400">✓ Report saved → /reports/scan-20260527.pdf</p>
            </div>
            <div className="order-1 md:order-2">
              <Badge className="mb-4 bg-blue-500/10 text-blue-400 border-blue-500/20 uppercase tracking-widest text-[10px]">
                Real-Time Terminal
              </Badge>
              <h2 className="text-3xl font-bold mb-4">Live Execution Engine</h2>
              <p className="text-muted-foreground leading-relaxed mb-6">
                Every agent job streams output in real-time via WebSocket — no polling, no waiting
                for a report to generate. Watch Nuclei templates fire, Dalfox payloads probe XSS
                boundaries, and subfinder enumerate 400 subdomains, all live in your browser terminal.
              </p>
              <div className="grid grid-cols-1 gap-3">
                <FeatureBlock icon={Terminal} title="WebSocket Streaming" description="Sub-100ms latency from agent execution to your terminal via Socket.IO event channels." />
                <FeatureBlock icon={Activity} title="Parallel Job Monitoring" description="Track multiple concurrent scans with per-job progress bars, severity counters, and ETA estimates." />
                <FeatureBlock icon={Zap} title="Instant PoC Artifacts" description="Exploitability is proven with captured HTTP request/response pairs — no manual verification needed." />
              </div>
            </div>
          </div>

          <div className="border-t border-border" />

          {/* Pillar 3 */}
          <div className="grid md:grid-cols-2 gap-10 items-center">
            <div>
              <Badge className="mb-4 bg-blue-500/10 text-blue-400 border-blue-500/20 uppercase tracking-widest text-[10px]">
                Business Logic AI
              </Badge>
              <h2 className="text-3xl font-bold mb-4">22-Vector Business Logic Matrix</h2>
              <p className="text-muted-foreground leading-relaxed mb-6">
                ShadowLogic maps every endpoint against 22 vulnerability vectors spanning OWASP API
                Security Top 10, OWASP LLM Top 10, and proprietary business logic abuse categories.
                Each finding includes a severity score, chain-of-attack narrative, and LLM-generated
                remediation code.
              </p>
              <div className="grid grid-cols-1 gap-3">
                <FeatureBlock icon={Search} title="OWASP API & LLM Coverage" description="Automated testing across broken object-level auth, mass assignment, BOLA, excessive data exposure, and 17 more vectors." />
                <FeatureBlock icon={Code} title="AI Remediation Code" description="Groq-powered patches specific to your detected framework — Express middleware, Django decorators, Spring annotations." />
                <FeatureBlock icon={Target} title="Attack Chain Visualization" description="Interactive graph showing how low-severity findings chain together into critical-impact attack paths." />
              </div>
            </div>
            <div className="grid grid-cols-2 gap-2">
              {[
                { label: "BOLA / IDOR", severity: "critical" },
                { label: "Mass Assignment", severity: "high" },
                { label: "Auth Bypass", severity: "critical" },
                { label: "SSRF", severity: "high" },
                { label: "SQLi", severity: "critical" },
                { label: "XSS Stored", severity: "high" },
                { label: "JWT Forgery", severity: "critical" },
                { label: "Path Traversal", severity: "medium" },
                { label: "Rate Limit Abuse", severity: "medium" },
                { label: "Logic Bypass", severity: "high" },
                { label: "Prompt Injection", severity: "high" },
                { label: "Data Exposure", severity: "medium" },
              ].map((v) => (
                <div
                  key={v.label}
                  className={`px-3 py-2 rounded-lg border text-xs font-medium ${
                    v.severity === "critical"
                      ? "border-red-500/30 bg-red-500/5 text-red-400"
                      : v.severity === "high"
                      ? "border-orange-500/30 bg-orange-500/5 text-orange-400"
                      : "border-yellow-500/30 bg-yellow-500/5 text-yellow-400"
                  }`}
                >
                  {v.label}
                </div>
              ))}
            </div>
          </div>
        </div>

        <div className="mt-20 text-center space-y-4">
          <h3 className="text-2xl font-bold">Ready to see it in action?</h3>
          <div className="flex flex-wrap justify-center gap-4">
            <Link href="/signup">
              <Button className="bg-blue-600 hover:bg-blue-700 text-white font-semibold px-8" data-testid="button-features-start">
                Start Free Trial <ArrowRight className="h-4 w-4 ml-1" />
              </Button>
            </Link>
            <Link href="/documentation">
              <Button variant="outline" className="px-8" data-testid="button-features-docs">
                Read the Docs
              </Button>
            </Link>
          </div>
        </div>
      </Section>
    </PublicPageShell>
  );
}

// ─── PRICING PAGE ────────────────────────────────────────────────────────────

export function PricingPage() {
  return (
    <PublicPageShell>
      <PageHero
        badge="Pricing"
        title="Simple, Transparent Pricing"
        description="Start free, scale as you grow. No hidden fees, no overage surprises. Pay with card or cryptocurrency."
      />

      <Section>
        <div className="grid md:grid-cols-3 gap-6 mt-4">
          <PricingCard
            tier="Free"
            price="$0"
            description="Perfect for individual researchers and personal projects."
            features={[
              "5 scans / month",
              "1 active project",
              "Subdomain enumeration",
              "Nuclei template scanning",
              "Community support",
              "14-day finding retention",
            ]}
            cta="Start Free"
            href="/signup"
          />
          <PricingCard
            tier="Pro"
            price="$79"
            period="/month"
            description="For growing security teams that need speed and depth."
            featured
            badge="Most Popular"
            features={[
              "100 scans / month",
              "10 active projects",
              "AI Red-Team simulation",
              "ShadowLogic business logic AI",
              "Slack & webhook alerts",
              "Executive PDF reports",
              "2 team seats",
              "90-day finding retention",
              "Card or crypto payment",
            ]}
            cta="Start Pro Trial"
            href="/signup"
          />
          <PricingCard
            tier="Ultimate"
            price="$249"
            period="/month"
            description="For enterprise security programs with full autonomy requirements."
            features={[
              "Unlimited scans",
              "Unlimited projects",
              "Full 31-agent suite",
              "AI Chaos Engine (adversarial)",
              "Org management (10 seats)",
              "RBAC & invite workflows",
              "API key access",
              "Priority support (4h SLA)",
              "1-year finding retention",
              "Card or crypto payment",
            ]}
            cta="Start Ultimate"
            href="/signup"
          />
        </div>

        <div className="mt-10 p-6 rounded-2xl border border-border bg-muted/10 flex flex-col md:flex-row items-center gap-6">
          <div className="flex items-center gap-4">
            <div className="w-10 h-10 rounded-xl bg-blue-500/10 flex items-center justify-center">
              <CreditCard className="h-5 w-5 text-blue-400" />
            </div>
            <div>
              <p className="font-semibold text-sm">Card Payment via Stripe</p>
              <p className="text-xs text-muted-foreground">Visa, Mastercard, Amex — instant activation, monthly or annual billing</p>
            </div>
          </div>
          <div className="hidden md:block w-px h-12 bg-border" />
          <div className="flex items-center gap-4">
            <div className="w-10 h-10 rounded-xl bg-orange-500/10 flex items-center justify-center">
              <Bitcoin className="h-5 w-5 text-orange-400" />
            </div>
            <div>
              <p className="font-semibold text-sm">Crypto Payment</p>
              <p className="text-xs text-muted-foreground">ETH, USDC, USDT — privacy-preserving, on-chain confirmation</p>
            </div>
          </div>
          <div className="hidden md:block w-px h-12 bg-border" />
          <div className="flex items-center gap-4">
            <div className="w-10 h-10 rounded-xl bg-green-500/10 flex items-center justify-center">
              <Building2 className="h-5 w-5 text-green-400" />
            </div>
            <div>
              <p className="font-semibold text-sm">Need Custom Volume?</p>
              <p className="text-xs text-muted-foreground">Enterprise contracts with negotiated SLAs — <Link href="/contact" className="text-blue-400 hover:underline">contact us</Link></p>
            </div>
          </div>
        </div>

        <div className="mt-16 space-y-4">
          <h3 className="text-xl font-bold text-center mb-8">Frequently Asked Questions</h3>
          {[
            {
              q: "What counts as a 'scan'?",
              a: "One scan = one target domain run through the full agent pipeline (recon + vuln + optional exploit chain). Rescanning the same target counts as a new scan.",
            },
            {
              q: "Can I upgrade or downgrade at any time?",
              a: "Yes. Upgrades take effect immediately with prorated credit applied. Downgrades take effect at the start of your next billing cycle.",
            },
            {
              q: "Is the Free tier time-limited?",
              a: "No. The Free tier is permanently free — no credit card required, no expiry. Quota resets monthly.",
            },
            {
              q: "How does crypto payment work?",
              a: "We generate a one-time payment address for your chosen asset. Once the transaction is confirmed on-chain, your subscription activates automatically — typically within 5 minutes.",
            },
            {
              q: "Are there discounts for annual billing?",
              a: "Yes — annual billing saves 20% on Pro and 25% on Ultimate. Available during checkout.",
            },
          ].map((faq) => (
            <div key={faq.q} className="border border-border rounded-xl p-5">
              <p className="font-semibold mb-2 text-sm">{faq.q}</p>
              <p className="text-sm text-muted-foreground leading-relaxed">{faq.a}</p>
            </div>
          ))}
        </div>
      </Section>
    </PublicPageShell>
  );
}

// ─── SECURITY PAGE ───────────────────────────────────────────────────────────

function SecuritySection({ icon: Icon, title, items }: { icon: React.ElementType; title: string; items: string[] }) {
  return (
    <div className="rounded-2xl border border-border bg-muted/10 p-7">
      <div className="flex items-center gap-3 mb-5">
        <div className="w-9 h-9 rounded-xl bg-blue-500/10 flex items-center justify-center">
          <Icon className="h-4 w-4 text-blue-400" />
        </div>
        <h3 className="font-bold text-base">{title}</h3>
      </div>
      <ul className="space-y-2.5">
        {items.map((item) => (
          <li key={item} className="flex items-start gap-2.5 text-sm text-muted-foreground">
            <CheckCircle2 className="h-4 w-4 text-blue-500 shrink-0 mt-0.5" />
            <span>{item}</span>
          </li>
        ))}
      </ul>
    </div>
  );
}

export function SecurityPage() {
  return (
    <PublicPageShell>
      <PageHero
        badge="Security"
        title="Security is Baked In, Not Bolted On"
        description="We apply the same adversarial thinking we use to test our customers to our own infrastructure. Here's exactly what we've hardened."
      />

      <Section>
        <div className="mb-8 p-5 rounded-xl border border-yellow-500/20 bg-yellow-500/5 text-sm text-yellow-200/80">
          <strong className="text-yellow-400">Transparency note:</strong> We are a pre-Series A company.
          We have not yet completed SOC2 or ISO 27001 audits, but they are on our compliance roadmap (see{" "}
          <Link href="/enterprise" className="text-blue-400 hover:underline">Enterprise</Link>). The controls
          below represent our current implemented posture.
        </div>

        <div className="grid md:grid-cols-2 gap-5">
          <SecuritySection
            icon={Lock}
            title="Data Encryption"
            items={[
              "AES-256-GCM encryption for all stored vulnerability findings",
              "bcrypt (cost factor 12) for all user password hashes",
              "TLS 1.2+ enforced on all inbound connections",
              "Session secrets stored as environment secrets — never in code",
              "Database connections use SSL mode in production",
            ]}
          />
          <SecuritySection
            icon={Shield}
            title="Application Hardening"
            items={[
              "Helmet.js with strict Content-Security-Policy headers",
              "SSRF IP guard blocking all RFC-1918 and link-local ranges (10.x, 172.16-31.x, 192.168.x, 169.254.x)",
              "express-rate-limit with per-IP sliding window on all auth endpoints",
              "Input validation via Zod schemas on every API route",
              "HttpOnly + SameSite=Strict session cookies",
              "CORS restricted to same-origin in production",
            ]}
          />
          <SecuritySection
            icon={Server}
            title="Infrastructure"
            items={[
              "Application process runs as a non-root user (UID > 0)",
              "Security binaries (Nuclei, Dalfox, Subfinder) execute in isolated subprocess contexts",
              "No eval() or dynamic code execution in application layer",
              "Dependency audit run on every deployment via npm audit",
              "Environment secrets never logged or surfaced in API responses",
            ]}
          />
          <SecuritySection
            icon={Database}
            title="Data Handling"
            items={[
              "Customers own their scan data — we do not use it to train models",
              "Scan targets are only accessible by the owning organization",
              "Finding data is scoped to the originating project — no cross-tenant leakage",
              "Automated database backups with point-in-time restore capability",
              "Data deletion requests honored within 30 days",
            ]}
          />
        </div>

        <div className="mt-12 p-6 rounded-2xl border border-blue-500/20 bg-blue-500/5 text-center">
          <h3 className="font-bold mb-2">Found a vulnerability in ShadowTwin?</h3>
          <p className="text-sm text-muted-foreground mb-4">
            We operate a responsible disclosure program. If you discover a security issue, please contact us
            before public disclosure.
          </p>
          <Link href="/contact">
            <Button className="bg-blue-600 hover:bg-blue-700 text-white font-semibold" data-testid="button-security-disclose">
              Report a Vulnerability
            </Button>
          </Link>
        </div>
      </Section>
    </PublicPageShell>
  );
}

// ─── ENTERPRISE PAGE ─────────────────────────────────────────────────────────

export function EnterprisePage() {
  return (
    <PublicPageShell>
      <PageHero
        badge="Enterprise"
        title="Security at Organizational Scale"
        description="ShadowTwin is being architected for the compliance, control, and accountability demands of security-first enterprises. Here's our roadmap."
      />

      <Section>
        <div className="grid md:grid-cols-2 gap-5 mb-14">
          {[
            {
              icon: Globe,
              title: "Swiss Data Residency",
              status: "Roadmap — Q2 2025",
              description:
                "Dedicated deployment option with all data stored and processed in Swiss data centers, outside Five Eyes jurisdiction. Ideal for financial institutions and healthcare organizations under strict data sovereignty requirements.",
            },
            {
              icon: Key,
              title: "SSO / SAML 2.0",
              status: "Roadmap — Q2 2025",
              description:
                "Native integration with Okta, Azure AD, Google Workspace, and any SAML 2.0 IdP. Enforce MFA at the identity provider level and provision seats automatically via SCIM.",
            },
            {
              icon: FileText,
              title: "Compliance Audit Preparation",
              status: "Roadmap — Q3 2025",
              description:
                "We are preparing for SOC2 Type II and ISO 27001 audits. Enterprise customers will receive access to our Trust Report, audit logs, and evidence packages for their own compliance reviews.",
            },
            {
              icon: Server,
              title: "Dedicated Instance Deployment",
              status: "Available — Contact Sales",
              description:
                "Air-gapped or VPC-isolated deployments for customers who cannot share infrastructure. Your data, your network, your keys. We handle the platform upgrades and agent model updates.",
            },
            {
              icon: Users,
              title: "Unlimited Seats & RBAC",
              status: "Available Now",
              description:
                "Org-level user management with Owner, Admin, Member, and Viewer roles. Granular permission control on projects, scan triggers, and report access. Audit trail for all actions.",
            },
            {
              icon: Activity,
              title: "Custom SLAs & Dedicated Support",
              status: "Available — Contact Sales",
              description:
                "4-hour response SLA with a named security architect assigned to your account. Quarterly security reviews, custom agent tuning for your tech stack, and access to our private roadmap.",
            },
          ].map((item) => (
            <div key={item.title} className="rounded-2xl border border-border bg-muted/10 p-6">
              <div className="flex items-start gap-4">
                <div className="w-9 h-9 rounded-xl bg-blue-500/10 flex items-center justify-center shrink-0 mt-0.5">
                  <item.icon className="h-4 w-4 text-blue-400" />
                </div>
                <div>
                  <div className="flex items-center gap-2 mb-1 flex-wrap">
                    <h3 className="font-bold text-sm">{item.title}</h3>
                    <span
                      className={`text-[10px] font-bold px-2 py-0.5 rounded-full uppercase tracking-wider ${
                        item.status.startsWith("Available Now")
                          ? "bg-green-500/10 text-green-400"
                          : item.status.startsWith("Available")
                          ? "bg-blue-500/10 text-blue-400"
                          : "bg-slate-500/10 text-slate-400"
                      }`}
                    >
                      {item.status}
                    </span>
                  </div>
                  <p className="text-sm text-muted-foreground leading-relaxed">{item.description}</p>
                </div>
              </div>
            </div>
          ))}
        </div>

        <div className="rounded-2xl border border-blue-500/20 bg-blue-500/5 p-10 text-center">
          <h3 className="text-2xl font-bold mb-3">Talk to Our Security Team</h3>
          <p className="text-muted-foreground mb-6 max-w-xl mx-auto">
            Tell us about your organization's requirements. We'll walk you through our deployment
            options, compliance posture, and roadmap milestones.
          </p>
          <Link href="/contact">
            <Button className="bg-blue-600 hover:bg-blue-700 text-white font-semibold px-8" data-testid="button-enterprise-contact">
              Schedule a Call <ArrowRight className="h-4 w-4 ml-1" />
            </Button>
          </Link>
        </div>
      </Section>
    </PublicPageShell>
  );
}
