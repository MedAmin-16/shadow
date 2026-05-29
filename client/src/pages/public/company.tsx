import { useState } from "react";
import { Link } from "wouter";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Textarea } from "@/components/ui/textarea";
import { Label } from "@/components/ui/label";
import { PublicPageShell, PageHero, Section } from "@/components/PublicPageShell";
import { Brain, Users, Shield, Code, ArrowRight, CheckCircle2, Calendar, Tag, Send, Loader2 } from "lucide-react";

// ─── ABOUT PAGE ──────────────────────────────────────────────────────────────

export function AboutPage() {
  return (
    <PublicPageShell>
      <PageHero
        badge="About"
        title="Building the Next Generation of Autonomous Offensive Security AI"
        description="We believe the future of security testing is autonomous, continuous, and adversarially intelligent — not quarterly pen tests and static scanners."
      />

      <Section>
        <div className="prose prose-invert max-w-none">
          <div className="grid md:grid-cols-2 gap-10 mb-16">
            <div className="space-y-5 text-muted-foreground leading-relaxed">
              <p>
                Traditional penetration testing is broken. A team of consultants shows up for a week,
                generates a PDF, and disappears. The report is stale the moment it's printed. Meanwhile,
                your engineers are shipping code every hour, your cloud footprint is shifting daily, and
                adversaries are running automated attacks 24/7.
              </p>
              <p>
                ShadowTwin was born from a simple question: <em className="text-foreground">what if your
                security testing moved at the speed of your engineering team?</em>
              </p>
              <p>
                We built a platform that creates an autonomous digital twin of your infrastructure — a
                shadow version of your systems that agents attack relentlessly, discovering vulnerabilities
                before real adversaries do, and generating remediation-ready reports that speak to both
                your engineers and your board.
              </p>
            </div>
            <div className="space-y-4">
              {[
                { icon: Brain, title: "AI-First Philosophy", description: "We don't use AI to summarize reports. We use it to conduct the attack — reasoning over your topology, chaining findings, and adapting evasion techniques." },
                { icon: Shield, title: "Ethical by Design", description: "Every scan requires explicit domain ownership verification. Our SSRF guards and scope enforcement prevent misuse at the architecture level." },
                { icon: Code, title: "Open-Source Roots", description: "ShadowTwin is powered by and grateful to the open-source security community — Nuclei, Dalfox, Subfinder, and dozens of others." },
                { icon: Users, title: "Built in the Open", description: "We share our architecture decisions, our failure modes, and our roadmap. We have nothing to hide about how we operate." },
              ].map((item) => (
                <div key={item.title} className="flex gap-4 p-4 rounded-xl border border-border bg-muted/10">
                  <div className="w-8 h-8 rounded-lg bg-blue-500/10 flex items-center justify-center shrink-0 mt-0.5">
                    <item.icon className="h-4 w-4 text-blue-400" />
                  </div>
                  <div>
                    <h4 className="font-semibold text-sm mb-1">{item.title}</h4>
                    <p className="text-xs text-muted-foreground leading-relaxed">{item.description}</p>
                  </div>
                </div>
              ))}
            </div>
          </div>

          <div className="border-t border-border pt-12 text-center">
            <h3 className="text-2xl font-bold mb-3">Join the mission</h3>
            <p className="text-muted-foreground mb-6">
              We're pre-seed and building in stealth. If autonomous security AI excites you,{" "}
              <Link href="/careers" className="text-blue-400 hover:underline">we'd love to hear from you.</Link>
            </p>
            <Link href="/signup">
              <Button className="bg-blue-600 hover:bg-blue-700 text-white font-semibold px-8" data-testid="button-about-start">
                Start Building <ArrowRight className="h-4 w-4 ml-1" />
              </Button>
            </Link>
          </div>
        </div>
      </Section>
    </PublicPageShell>
  );
}

// ─── BLOG PAGE ───────────────────────────────────────────────────────────────

const BLOG_POSTS = [
  {
    slug: "ai-swarm-security",
    title: "The Rise of AI Swarm Security: Why One Agent Isn't Enough",
    date: "May 14, 2026",
    readTime: "7 min read",
    tags: ["AI", "Architecture", "Red Team"],
    excerpt:
      "Single-agent security tools hit fundamental cognitive limits. When your scanner can't correlate a misconfigured S3 bucket with an IDOR in your API, you're missing the real attack path. Here's how swarm orchestration changes the model.",
    author: "ShadowTwin Research",
  },
  {
    slug: "traditional-pentest",
    title: "Why Traditional Pen Tests Can't Keep Up With Modern Engineering",
    date: "April 28, 2026",
    readTime: "5 min read",
    tags: ["Industry", "DevSecOps", "Automation"],
    excerpt:
      "Your engineering team ships 15 times a day. Your pen test happens twice a year. We ran the numbers on how many exploitable windows open between test cycles — the results were sobering.",
    author: "ShadowTwin Research",
  },
];

export function BlogPage() {
  return (
    <PublicPageShell>
      <PageHero
        badge="Blog"
        title="Research & Perspectives"
        description="Thoughts on autonomous security, AI adversarial techniques, and the future of offensive tooling from the ShadowTwin team."
      />

      <Section>
        <div className="space-y-6">
          {BLOG_POSTS.map((post) => (
            <article
              key={post.slug}
              className="rounded-2xl border border-border bg-muted/10 p-7 hover:bg-muted/20 transition-colors cursor-pointer group"
              data-testid={`card-blog-${post.slug}`}
            >
              <div className="flex flex-wrap gap-2 mb-4">
                {post.tags.map((tag) => (
                  <span
                    key={tag}
                    className="flex items-center gap-1 text-[10px] font-bold uppercase tracking-wider px-2 py-0.5 rounded-full bg-blue-500/10 border border-blue-500/20 text-blue-400"
                  >
                    <Tag className="h-2.5 w-2.5" />
                    {tag}
                  </span>
                ))}
              </div>
              <h2 className="text-xl font-bold mb-3 group-hover:text-blue-400 transition-colors">
                {post.title}
              </h2>
              <p className="text-sm text-muted-foreground leading-relaxed mb-5">{post.excerpt}</p>
              <div className="flex items-center justify-between">
                <div className="flex items-center gap-4 text-xs text-muted-foreground/60">
                  <span className="flex items-center gap-1.5">
                    <Calendar className="h-3 w-3" />
                    {post.date}
                  </span>
                  <span>{post.readTime}</span>
                  <span>{post.author}</span>
                </div>
                <span className="text-xs text-blue-400 font-medium group-hover:underline">
                  Read more →
                </span>
              </div>
            </article>
          ))}
        </div>

        <div className="mt-16 p-8 rounded-2xl border border-border bg-muted/10 text-center">
          <h3 className="font-bold mb-2">More posts coming soon</h3>
          <p className="text-sm text-muted-foreground">
            We publish deep-dives on AI security, novel attack techniques, and platform architecture. Follow us to stay updated.
          </p>
        </div>
      </Section>
    </PublicPageShell>
  );
}

// ─── CAREERS PAGE ────────────────────────────────────────────────────────────

export function CareersPage() {
  return (
    <PublicPageShell>
      <PageHero
        badge="Careers"
        title="We're Building in Stealth. Come Find Us."
        description="ShadowTwin is pre-seed and pre-announcement. We're not hiring yet — but we're building a list of people we want to call the moment we raise."
      />

      <Section>
        <div className="p-7 rounded-2xl border border-border bg-muted/10 mb-10 text-sm text-muted-foreground leading-relaxed">
          <p className="mb-3">
            We're a small founding team obsessed with the intersection of large language models and offensive security automation.
            We believe the next breakthrough in cybersecurity won't come from a bigger scanner signature database —
            it'll come from agents that reason about attack surfaces the way elite human red-teamers do.
          </p>
          <p>
            When we raise our seed round, we'll be hiring aggressively and publicly. Until then, if the problem
            space resonates with you, <Link href="/contact" className="text-blue-400 hover:underline">send us a note</Link> —
            we read every message.
          </p>
        </div>

        <h3 className="font-bold text-lg mb-5">Roles We'll Eventually Be Hiring For</h3>
        <div className="grid md:grid-cols-2 gap-4">
          {[
            {
              title: "Senior Security Engineer",
              type: "Full-time · Remote",
              desc: "Deep expertise in offensive tooling, network protocols, and web application attacks. Ideally you've built or extended nuclei templates, written custom fuzzers, or contributed to OSS security tools.",
            },
            {
              title: "AI / ML Engineer (LLM Focus)",
              type: "Full-time · Remote",
              desc: "Experience fine-tuning or prompting LLMs for structured reasoning tasks. You'll work on the core agent logic — attack chain inference, vulnerability classification, and autonomous PoC generation.",
            },
            {
              title: "Full-Stack Engineer (TypeScript)",
              type: "Full-time · Remote",
              desc: "Node.js, React, PostgreSQL, and Socket.IO. You care about DX as much as UX. Our dashboard is a product unto itself — streaming terminals, real-time graphs, and complex state management.",
            },
            {
              title: "Security Researcher",
              type: "Contract · Remote",
              desc: "Ongoing collaboration basis. You find novel attack techniques, translate them into agent-compatible templates, and help us maintain our 22-vector logic matrix.",
            },
          ].map((role) => (
            <div key={role.title} className="rounded-xl border border-border bg-muted/10 p-5">
              <h4 className="font-bold mb-1">{role.title}</h4>
              <p className="text-xs text-blue-400 font-medium mb-3">{role.type}</p>
              <p className="text-sm text-muted-foreground leading-relaxed">{role.desc}</p>
            </div>
          ))}
        </div>

        <div className="mt-12 text-center p-8 rounded-2xl border border-blue-500/20 bg-blue-500/5">
          <h3 className="font-bold mb-2">Interested in the mission?</h3>
          <p className="text-sm text-muted-foreground mb-5">
            Send us a short note about yourself and what draws you to this problem space. No formal application required.
          </p>
          <Link href="/contact">
            <Button className="bg-blue-600 hover:bg-blue-700 text-white font-semibold" data-testid="button-careers-contact">
              Get in Touch <ArrowRight className="h-4 w-4 ml-1" />
            </Button>
          </Link>
        </div>
      </Section>
    </PublicPageShell>
  );
}

// ─── CONTACT PAGE ────────────────────────────────────────────────────────────

export function ContactPage() {
  const [form, setForm] = useState({ name: "", email: "", company: "", message: "" });
  const [status, setStatus] = useState<"idle" | "sending" | "success" | "error">("idle");
  const [errorMsg, setErrorMsg] = useState("");

  async function handleSubmit(e: React.FormEvent) {
    e.preventDefault();
    setStatus("sending");
    try {
      const res = await fetch("/api/contact", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(form),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error ?? "Submission failed");
      setStatus("success");
    } catch (err: any) {
      setErrorMsg(err.message ?? "Something went wrong. Please try again.");
      setStatus("error");
    }
  }

  return (
    <PublicPageShell>
      <PageHero
        badge="Contact"
        title="Let's Talk Security"
        description="Whether you're evaluating enterprise options, found a security issue, or just want to geek out about autonomous red-teaming — we're all ears."
      />

      <Section>
        <div className="grid md:grid-cols-2 gap-12">
          <div>
            <div className="space-y-6 mb-8">
              {[
                { label: "Enterprise & Sales", desc: "Discuss deployment options, SLAs, and custom contracts." },
                { label: "Security Disclosure", desc: "Report a vulnerability in ShadowTwin — we honor responsible disclosure." },
                { label: "Partnerships", desc: "Integrations, reseller arrangements, and research collaborations." },
                { label: "General Inquiries", desc: "Press, speaking requests, or just to introduce yourself." },
              ].map((item) => (
                <div key={item.label} className="flex gap-3">
                  <CheckCircle2 className="h-4 w-4 text-blue-500 shrink-0 mt-0.5" />
                  <div>
                    <p className="font-semibold text-sm">{item.label}</p>
                    <p className="text-xs text-muted-foreground">{item.desc}</p>
                  </div>
                </div>
              ))}
            </div>
            <p className="text-xs text-muted-foreground">
              We typically respond within 24 hours on business days.
            </p>
          </div>

          <div>
            {status === "success" ? (
              <div className="rounded-2xl border border-green-500/20 bg-green-500/5 p-10 text-center">
                <CheckCircle2 className="h-10 w-10 text-green-400 mx-auto mb-3" />
                <h3 className="font-bold mb-2">Message received!</h3>
                <p className="text-sm text-muted-foreground">We'll be in touch within one business day.</p>
              </div>
            ) : (
              <form onSubmit={handleSubmit} className="space-y-4" data-testid="form-contact">
                <div className="grid grid-cols-2 gap-4">
                  <div className="space-y-1.5">
                    <Label htmlFor="contact-name" className="text-sm">Name *</Label>
                    <Input
                      id="contact-name"
                      data-testid="input-contact-name"
                      placeholder="Alex Chen"
                      value={form.name}
                      onChange={(e) => setForm((f) => ({ ...f, name: e.target.value }))}
                      required
                    />
                  </div>
                  <div className="space-y-1.5">
                    <Label htmlFor="contact-email" className="text-sm">Email *</Label>
                    <Input
                      id="contact-email"
                      type="email"
                      data-testid="input-contact-email"
                      placeholder="alex@acme.com"
                      value={form.email}
                      onChange={(e) => setForm((f) => ({ ...f, email: e.target.value }))}
                      required
                    />
                  </div>
                </div>
                <div className="space-y-1.5">
                  <Label htmlFor="contact-company" className="text-sm">Company</Label>
                  <Input
                    id="contact-company"
                    data-testid="input-contact-company"
                    placeholder="Acme Corp"
                    value={form.company}
                    onChange={(e) => setForm((f) => ({ ...f, company: e.target.value }))}
                  />
                </div>
                <div className="space-y-1.5">
                  <Label htmlFor="contact-message" className="text-sm">Message *</Label>
                  <Textarea
                    id="contact-message"
                    data-testid="input-contact-message"
                    placeholder="Tell us about your use case, security program, or question..."
                    rows={5}
                    value={form.message}
                    onChange={(e) => setForm((f) => ({ ...f, message: e.target.value }))}
                    required
                  />
                </div>
                {status === "error" && (
                  <p className="text-sm text-red-400">{errorMsg}</p>
                )}
                <Button
                  type="submit"
                  className="w-full bg-blue-600 hover:bg-blue-700 text-white font-semibold"
                  disabled={status === "sending"}
                  data-testid="button-contact-submit"
                >
                  {status === "sending" ? (
                    <><Loader2 className="h-4 w-4 mr-2 animate-spin" /> Sending...</>
                  ) : (
                    <><Send className="h-4 w-4 mr-2" /> Send Message</>
                  )}
                </Button>
              </form>
            )}
          </div>
        </div>
      </Section>
    </PublicPageShell>
  );
}
