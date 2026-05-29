import { PublicPageShell, PageHero, Section } from "@/components/PublicPageShell";
import { Link } from "wouter";

function LegalBlock({ title, children }: { title: string; children: React.ReactNode }) {
  return (
    <div className="mb-8">
      <h2 className="text-lg font-bold mb-3 text-foreground">{title}</h2>
      <div className="text-sm text-muted-foreground space-y-2 leading-relaxed">{children}</div>
    </div>
  );
}

function LegalShell({
  badge,
  title,
  subtitle,
  updated,
  children,
}: {
  badge: string;
  title: string;
  subtitle: string;
  updated: string;
  children: React.ReactNode;
}) {
  return (
    <PublicPageShell>
      <PageHero badge={badge} title={title} description={subtitle} />
      <Section>
        <p className="text-xs text-muted-foreground/60 mb-10 text-center">Last updated: {updated}</p>
        <div className="max-w-3xl mx-auto">{children}</div>
      </Section>
    </PublicPageShell>
  );
}

// ─── PRIVACY POLICY ──────────────────────────────────────────────────────────

export function PrivacyPage() {
  return (
    <LegalShell
      badge="Legal"
      title="Privacy Policy"
      subtitle="We are transparent about what we collect, why we collect it, and who can access it."
      updated="May 27, 2026"
    >
      <LegalBlock title="1. Who We Are">
        <p>
          ShadowTwin Systems ("ShadowTwin", "we", "us") operates the ShadowTwin cybersecurity platform
          at <code className="text-blue-400">app.shadowtwin.io</code>. Questions about this policy can be
          directed to us via the <Link href="/contact" className="text-blue-400 hover:underline">contact page</Link>.
        </p>
      </LegalBlock>

      <LegalBlock title="2. Data We Collect">
        <p><strong>Account data:</strong> Name, email address, username, and hashed password when you register.</p>
        <p><strong>Scan data:</strong> Domain names, scan results, and vulnerability findings you generate using the platform. This data belongs to you.</p>
        <p><strong>Usage data:</strong> HTTP request logs (IP address, user agent, response time) retained for 30 days for abuse detection and performance monitoring.</p>
        <p><strong>Billing data:</strong> For card payments, Stripe processes and stores payment details — we only retain a Stripe customer ID. For crypto payments, we retain only the on-chain transaction hash.</p>
        <p><strong>Session cookies:</strong> A signed session cookie is set on login and destroyed on logout. See our <Link href="/cookie-policy" className="text-blue-400 hover:underline">Cookie Policy</Link>.</p>
      </LegalBlock>

      <LegalBlock title="3. Data You Own">
        <p>
          You retain full ownership of all scan results, vulnerability findings, and reports you generate.
          We do not use your scan data to train AI models, share it with third parties, or use it for
          any purpose other than delivering the platform functionality you requested.
        </p>
      </LegalBlock>

      <LegalBlock title="4. Scanning Authorization">
        <p>
          By adding a domain to ShadowTwin, you represent and warrant that you have explicit legal authority
          to authorize security testing of that domain — either through ownership or documented written
          permission from the domain owner. We verify domain ownership cryptographically before allowing
          active scans. Unauthorized scanning is prohibited and will result in immediate account termination.
        </p>
      </LegalBlock>

      <LegalBlock title="5. Data Sharing">
        <p>We do not sell your data. We share data with third parties only in these limited cases:</p>
        <p><strong>Stripe:</strong> For card payment processing under Stripe's Privacy Policy.</p>
        <p><strong>Infrastructure providers:</strong> Cloud hosting providers process data as sub-processors under standard contractual clauses.</p>
        <p><strong>Legal requirements:</strong> If required by law or to protect our users from harm.</p>
      </LegalBlock>

      <LegalBlock title="6. Data Retention & Deletion">
        <p>
          Free tier findings are retained for 14 days. Pro for 90 days. Ultimate for 1 year. Subscription
          data is retained for 7 years for tax compliance. All other account data is deleted within 30 days
          of account closure. To request deletion, <Link href="/contact" className="text-blue-400 hover:underline">contact us</Link>.
        </p>
      </LegalBlock>

      <LegalBlock title="7. Your Rights">
        <p>You have the right to: access your data, correct inaccuracies, request deletion, and export your findings at any time from the dashboard. For GDPR or CCPA requests, contact us via the contact page.</p>
      </LegalBlock>

      <LegalBlock title="8. Security">
        <p>
          We apply industry-standard controls to protect your data. See our{" "}
          <Link href="/security" className="text-blue-400 hover:underline">Security page</Link> for the full
          technical posture. We are not yet SOC2 certified; our audit preparation is in progress.
        </p>
      </LegalBlock>
    </LegalShell>
  );
}

// ─── TERMS OF SERVICE ────────────────────────────────────────────────────────

export function TermsPage() {
  return (
    <LegalShell
      badge="Legal"
      title="Terms of Service"
      subtitle="By using ShadowTwin you agree to these terms. Please read them carefully."
      updated="May 27, 2026"
    >
      <LegalBlock title="1. Acceptance">
        <p>
          By accessing or using the ShadowTwin platform, you agree to be bound by these Terms of Service.
          If you do not agree, do not use the platform.
        </p>
      </LegalBlock>

      <LegalBlock title="2. Authorized Use Only">
        <p>
          ShadowTwin is a security testing platform. You may only use it to test systems you own or have
          explicit written authorization to test. This is a hard requirement — not a suggestion.
        </p>
        <p>
          Prohibited uses include: testing systems without authorization, using the platform to conduct
          attacks on third parties, selling access to scan results generated against third-party systems,
          or using agent outputs to facilitate cybercrime.
        </p>
        <p>
          Violation of this clause results in immediate account termination, potential notification to
          affected parties, and referral to law enforcement where required by applicable law.
        </p>
      </LegalBlock>

      <LegalBlock title="3. Responsible Scanning Boundaries">
        <p>
          All scan jobs are scoped to verified domains. Our SSRF guards enforce a technical boundary
          preventing agent jobs from targeting internal network ranges (RFC-1918), cloud metadata services,
          or loopback addresses. Do not attempt to circumvent these controls.
        </p>
      </LegalBlock>

      <LegalBlock title="4. Account Responsibility">
        <p>
          You are responsible for all activity under your account. Use a strong password and enable
          MFA. If you believe your account has been compromised, contact us immediately.
        </p>
      </LegalBlock>

      <LegalBlock title="5. Service Availability">
        <p>
          We target 99.5% monthly uptime but do not guarantee it. Scheduled maintenance windows are
          announced via the <Link href="/status" className="text-blue-400 hover:underline">Status page</Link>.
          We are not liable for damages arising from downtime.
        </p>
      </LegalBlock>

      <LegalBlock title="6. Intellectual Property">
        <p>
          ShadowTwin platform code, AI models, and brand assets are our intellectual property.
          Scan results, findings, and reports generated by your scans belong to you. You grant us
          a limited license to store and process your scan data to deliver the service.
        </p>
      </LegalBlock>

      <LegalBlock title="7. Limitation of Liability">
        <p>
          To the maximum extent permitted by law, ShadowTwin's liability is limited to fees paid
          in the prior 3 months. We are not liable for indirect, incidental, or consequential
          damages, including data loss or business interruption.
        </p>
      </LegalBlock>

      <LegalBlock title="8. Governing Law">
        <p>
          These terms are governed by and construed in accordance with the laws of the jurisdiction
          in which ShadowTwin Systems is incorporated, without regard to conflict of law principles.
        </p>
      </LegalBlock>

      <LegalBlock title="9. Changes to These Terms">
        <p>
          We may update these terms. Material changes will be communicated via email to registered
          users at least 14 days before taking effect. Continued use after that date constitutes acceptance.
        </p>
      </LegalBlock>
    </LegalShell>
  );
}

// ─── COOKIE POLICY ───────────────────────────────────────────────────────────

export function CookiePolicyPage() {
  return (
    <LegalShell
      badge="Legal"
      title="Cookie Policy"
      subtitle="We use minimal cookies — only what's necessary to keep you logged in."
      updated="May 27, 2026"
    >
      <LegalBlock title="What Cookies We Use">
        <p>ShadowTwin uses exactly one cookie in production:</p>
        <div className="mt-3 rounded-xl border border-border bg-muted/10 p-5 space-y-2 font-mono text-xs">
          <div className="grid grid-cols-3 gap-4">
            <span className="text-muted-foreground/60 col-span-1">Name</span>
            <span className="col-span-2 text-foreground">shadowtwin.sid</span>
          </div>
          <div className="grid grid-cols-3 gap-4">
            <span className="text-muted-foreground/60 col-span-1">Purpose</span>
            <span className="col-span-2">Session authentication (strictly necessary)</span>
          </div>
          <div className="grid grid-cols-3 gap-4">
            <span className="text-muted-foreground/60 col-span-1">Duration</span>
            <span className="col-span-2">Session (cleared on browser close / logout)</span>
          </div>
          <div className="grid grid-cols-3 gap-4">
            <span className="text-muted-foreground/60 col-span-1">Flags</span>
            <span className="col-span-2 text-green-400">HttpOnly · SameSite=Strict · Secure (prod)</span>
          </div>
          <div className="grid grid-cols-3 gap-4">
            <span className="text-muted-foreground/60 col-span-1">Third-party</span>
            <span className="col-span-2">No</span>
          </div>
        </div>
      </LegalBlock>

      <LegalBlock title="What We Do Not Use">
        <p>We do not use: advertising cookies, tracking pixels, analytics cookies (no GA/Mixpanel/Heap), or social media cookies. The ShadowTwin dashboard is a tool, not a marketing funnel.</p>
      </LegalBlock>

      <LegalBlock title="Consent & Control">
        <p>
          The session cookie is strictly necessary for platform operation — it is set only when
          you log in and cannot be disabled without breaking authentication. Because it is
          strictly necessary, it does not require a consent banner under ePrivacy Directive
          exemptions. To remove it, log out or clear your browser cookies.
        </p>
      </LegalBlock>

      <LegalBlock title="Stripe (Billing Pages Only)">
        <p>
          When you proceed to Stripe checkout, Stripe may set their own cookies under their privacy
          policy. These are scoped to Stripe's domain and are not accessible to ShadowTwin.
        </p>
      </LegalBlock>
    </LegalShell>
  );
}

// ─── LICENSES ────────────────────────────────────────────────────────────────

const LICENSES = [
  {
    name: "Nuclei",
    author: "ProjectDiscovery",
    license: "MIT",
    url: "https://github.com/projectdiscovery/nuclei",
    desc: "Fast and customizable vulnerability scanner based on YAML templates.",
  },
  {
    name: "Subfinder",
    author: "ProjectDiscovery",
    license: "MIT",
    url: "https://github.com/projectdiscovery/subfinder",
    desc: "Subdomain enumeration tool using passive online sources.",
  },
  {
    name: "Dalfox",
    author: "hahwul",
    license: "MIT",
    url: "https://github.com/hahwul/dalfox",
    desc: "Parameter analysis and XSS scanning tool built for automation.",
  },
  {
    name: "Express",
    author: "OpenJS Foundation",
    license: "MIT",
    url: "https://github.com/expressjs/express",
    desc: "Minimal and flexible Node.js web application framework.",
  },
  {
    name: "Drizzle ORM",
    author: "Drizzle Team",
    license: "Apache 2.0",
    url: "https://github.com/drizzle-team/drizzle-orm",
    desc: "TypeScript ORM for PostgreSQL, MySQL, and SQLite.",
  },
  {
    name: "React",
    author: "Meta",
    license: "MIT",
    url: "https://github.com/facebook/react",
    desc: "JavaScript library for building user interfaces.",
  },
  {
    name: "Vite",
    author: "Evan You",
    license: "MIT",
    url: "https://github.com/vitejs/vite",
    desc: "Next-generation frontend tooling and dev server.",
  },
  {
    name: "Tailwind CSS",
    author: "Tailwind Labs",
    license: "MIT",
    url: "https://github.com/tailwindlabs/tailwindcss",
    desc: "Utility-first CSS framework.",
  },
  {
    name: "shadcn/ui",
    author: "shadcn",
    license: "MIT",
    url: "https://github.com/shadcn-ui/ui",
    desc: "Beautifully designed components built with Radix UI and Tailwind CSS.",
  },
  {
    name: "Socket.IO",
    author: "Socket.IO",
    license: "MIT",
    url: "https://github.com/socketio/socket.io",
    desc: "Bidirectional event-based communication for Node.js.",
  },
  {
    name: "BullMQ",
    author: "Taskforce.sh",
    license: "MIT",
    url: "https://github.com/taskforcesh/bullmq",
    desc: "Message queue and batch processing library for Node.js.",
  },
  {
    name: "Groq SDK",
    author: "Groq",
    license: "Apache 2.0",
    url: "https://github.com/groq/groq-typescript",
    desc: "TypeScript SDK for the Groq LLM inference API.",
  },
  {
    name: "otplib",
    author: "Yeojin Kim",
    license: "MIT",
    url: "https://github.com/yeojz/otplib",
    desc: "HOTP and TOTP toolkit for Node.js — powers MFA in ShadowTwin.",
  },
  {
    name: "Helmet.js",
    author: "Adam Baldwin",
    license: "MIT",
    url: "https://github.com/helmetjs/helmet",
    desc: "Express middleware for securing HTTP headers.",
  },
  {
    name: "Lucide React",
    author: "Lucide Contributors",
    license: "ISC",
    url: "https://github.com/lucide-icons/lucide",
    desc: "Beautiful and consistent icon library for React.",
  },
];

export function LicensesPage() {
  return (
    <LegalShell
      badge="Legal"
      title="Open Source Licenses"
      subtitle="ShadowTwin is built on the shoulders of a remarkable open-source community. Here's what powers the platform."
      updated="May 27, 2026"
    >
      <p className="text-sm text-muted-foreground mb-8">
        All open-source components below are used in compliance with their respective licenses.
        ShadowTwin's own application code is proprietary. We are grateful to every contributor
        in the ecosystem — especially the security research community whose tools make this platform possible.
      </p>

      <div className="space-y-3">
        {LICENSES.map((pkg) => (
          <div
            key={pkg.name}
            className="flex items-start gap-5 p-4 rounded-xl border border-border bg-muted/10 hover:bg-muted/20 transition-colors"
            data-testid={`row-license-${pkg.name.toLowerCase().replace(/[\s/.]/g, "-")}`}
          >
            <div className="flex-1 min-w-0">
              <div className="flex items-center gap-2 mb-1 flex-wrap">
                <a
                  href={pkg.url}
                  target="_blank"
                  rel="noopener noreferrer"
                  className="font-semibold text-sm hover:text-blue-400 transition-colors"
                >
                  {pkg.name}
                </a>
                <span className="text-xs text-muted-foreground/60">by {pkg.author}</span>
              </div>
              <p className="text-xs text-muted-foreground">{pkg.desc}</p>
            </div>
            <span className="shrink-0 text-[10px] font-bold px-2 py-1 rounded-full bg-green-500/10 border border-green-500/20 text-green-400 uppercase tracking-wider">
              {pkg.license}
            </span>
          </div>
        ))}
      </div>

      <p className="text-xs text-muted-foreground/60 text-center mt-8">
        For the complete dependency list including transitive dependencies, see{" "}
        <code className="text-blue-400">package.json</code> in our project repository.
      </p>
    </LegalShell>
  );
}
