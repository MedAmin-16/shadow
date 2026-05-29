import { Link } from "wouter";
import { Button } from "@/components/ui/button";
import { Shield, Zap, Target, Lock, ArrowRight, CheckCircle2, Search, Activity, FileText, Bell, Globe } from "lucide-react";
import { ThemeToggle } from "@/components/ThemeToggle";

export default function LandingPage() {
  return (
    <div className="min-h-screen bg-background text-foreground selection:bg-blue-500/30 font-sans overflow-x-hidden">
      {/* Header */}
      <header className="flex items-center justify-between px-12 py-6 bg-background/90 sticky top-0 z-[100] backdrop-blur-md border-b border-border">
        <div className="flex items-center gap-2">
          <Shield className="h-6 w-6 text-blue-500" />
          <span className="font-bold text-xl tracking-tight">Shadow<span className="text-muted-foreground">Twin</span></span>
        </div>
        <div className="flex items-center gap-8">
          <ThemeToggle />
          <Link href="/login">
            <span className="text-sm font-medium hover:text-blue-400 transition-colors cursor-pointer">Login</span>
          </Link>
          <Link href="/login">
            <Button className="bg-blue-600 hover:bg-blue-700 text-white rounded-md px-6 h-10 font-semibold transition-all shadow-lg shadow-blue-600/20">
              Get Started
            </Button>
          </Link>
        </div>
      </header>

      {/* Hero Section */}
      <section className="relative pt-24 pb-32 px-12 max-w-7xl mx-auto">
        <div className="grid lg:grid-cols-2 gap-16 items-center">
          <div className="space-y-10">
            <div className="inline-flex items-center gap-2.5 px-4 py-1.5 rounded-full bg-slate-400/10 border border-slate-400/20 text-slate-700 dark:text-blue-400/90 text-xs font-bold tracking-wide uppercase">
              <Globe className="h-3.5 w-3.5" />
              Trusted by Fortune 500 Security Teams
            </div>
            
            <div className="space-y-6">
              <h1 className="text-7xl font-bold leading-[1.05] tracking-tight">
                Build your Cyber <br />
                Security <span className="text-blue-600">Twin</span>
              </h1>
              <p className="text-xl text-muted-foreground max-w-xl leading-relaxed font-medium">
                Predict attacks before they happen. ShadowTwin creates AI-powered digital replicas of your infrastructure for autonomous security testing and vulnerability discovery.
              </p>
            </div>

            <div className="flex items-center gap-5 pt-4">
              <Link href="/login">
                <Button size="lg" className="bg-blue-600 hover:bg-blue-700 h-14 px-10 text-lg rounded-md font-bold flex items-center gap-2 group shadow-xl shadow-blue-600/20">
                  Get Started
                  <ArrowRight className="h-5 w-5 group-hover:translate-x-1 transition-transform" />
                </Button>
              </Link>
              <Link href="/login">
                <Button size="lg" variant="outline" className="h-14 px-10 text-lg rounded-md font-bold transition-all no-default-hover-elevate">
                  Early Access
                </Button>
              </Link>
            </div>
          </div>

          {/* Dashboard Mockup Card */}
          <div className="relative">
            <div className="absolute -inset-4 bg-blue-500/10 rounded-3xl blur-[100px] opacity-50"></div>
            <div className="relative shadowtwin-card rounded-2xl overflow-hidden">
              <div className="flex items-center gap-3 px-5 py-4 border-b border-border bg-muted/50">
                <div className="flex gap-2">
                  <div className="w-3 h-3 rounded-full bg-red-500/30"></div>
                  <div className="w-3 h-3 rounded-full bg-yellow-500/30"></div>
                  <div className="w-3 h-3 rounded-full bg-green-500/30"></div>
                </div>
                <div className="ml-4 flex-1 text-[11px] text-muted-foreground font-mono flex items-center gap-2">
                  <Lock className="w-3 h-3" />
                  dashboard.shadowtwin.io
                </div>
              </div>
              <div className="p-10 space-y-10">
                <div className="flex items-end justify-between">
                  <div>
                    <div className="text-[11px] text-muted-foreground uppercase tracking-widest font-bold mb-2">Security Score</div>
                    <div className="text-6xl font-black text-green-500">92</div>
                  </div>
                  <div className="p-4 bg-green-500/10 rounded-2xl border border-green-500/20">
                    <Activity className="w-10 h-10 text-green-500" />
                  </div>
                </div>
                
                <div className="grid grid-cols-3 gap-5">
                  {[1, 2, 3].map((i) => (
                    <div key={i} className="h-24 bg-muted/20 rounded-2xl border border-border flex items-center justify-center">
                       <div className="w-12 h-2 bg-muted rounded-full"></div>
                    </div>
                  ))}
                </div>

                <div className="space-y-4 pt-6 border-t border-border">
                   <div className="h-2 w-full bg-muted rounded-full overflow-hidden">
                      <div className="h-full w-4/5 bg-blue-600 rounded-full"></div>
                   </div>
                   <div className="h-2 w-2/3 bg-muted rounded-full"></div>
                </div>
              </div>
            </div>
          </div>
        </div>
      </section>

      {/* Complete Security Platform */}
      <section className="py-32 px-12 bg-background border-t border-border">
        <div className="max-w-7xl mx-auto">
          <div className="text-center mb-24 space-y-4">
            <h2 className="text-5xl font-bold tracking-tight">Complete Security Platform</h2>
            <p className="text-xl text-muted-foreground font-medium">Everything you need to protect your digital assets in one unified platform.</p>
          </div>
          <div className="grid md:grid-cols-3 gap-10">
            <PlatformCard 
              number="01"
              title="Digital Twin Creation"
              description="Create complete digital replicas of your infrastructure for safe security testing."
            />
            <PlatformCard 
              number="02"
              title="AI-Powered Simulations"
              description="Run autonomous attack simulations using advanced AI to discover vulnerabilities."
            />
            <PlatformCard 
              number="03"
              title="Continuous Monitoring"
              description="24/7 monitoring of your assets with real-time threat detection and alerting."
            />
            <PlatformCard 
              number="04"
              title="Vulnerability Discovery"
              description="Automated scanning for OWASP Top-10 and emerging security threats."
            />
            <PlatformCard 
              number="05"
              title="Compliance Reporting"
              description="Generate comprehensive reports for SOC2, ISO 27001, and GDPR compliance."
            />
            <PlatformCard 
              number="06"
              title="Real-time Alerts"
              description="Instant notifications when critical vulnerabilities are detected."
            />
          </div>
        </div>
      </section>

      {/* Security Standards */}
      <section className="py-32 px-12 bg-background">
        <div className="max-w-7xl mx-auto">
          <div className="text-center mb-16 space-y-4">
            <h2 className="text-3xl font-bold tracking-tight uppercase tracking-[0.2em] text-muted-foreground text-sm mb-4">Security Standards</h2>
            <p className="text-4xl font-bold">Compliant with industry-leading security frameworks</p>
          </div>
          <div className="grid grid-cols-2 md:grid-cols-4 gap-8 mb-40">
            {['SOC2', 'ISO 27001', 'OWASP', 'GDPR'].map((standard) => (
              <div key={standard} className="bg-muted/20 border border-border rounded-2xl p-10 flex flex-col items-center justify-center gap-6 group hover:border-blue-500/30 transition-all hover:bg-muted/30">
                <Shield className="h-10 w-10 text-blue-500" />
                <span className="font-bold text-xl">{standard}</span>
              </div>
            ))}
          </div>

          {/* Assessment CTA */}
          <div className="relative shadowtwin-gradient border border-border rounded-[2.5rem] p-24 text-center overflow-hidden">
            <div className="absolute top-0 left-1/2 -translate-x-1/2 w-[800px] h-[400px] bg-blue-600/10 rounded-full blur-[120px]"></div>
            <div className="relative z-10 space-y-12">
              <h2 className="text-6xl font-bold tracking-tight">Start Your Free Security Assessment</h2>
              <p className="text-2xl text-muted-foreground max-w-2xl mx-auto font-medium">Get a comprehensive security report of your infrastructure in minutes.</p>
              
              <div className="flex flex-col sm:flex-row justify-center items-center gap-4 max-w-xl mx-auto bg-background/50 p-2 rounded-2xl border border-border">
                <div className="relative w-full">
                  <input 
                    type="email" 
                    placeholder="Enter your email" 
                    className="w-full bg-transparent border-0 rounded-xl px-6 py-4 text-lg focus:outline-none focus:ring-0 transition-all"
                  />
                </div>
                <Link href="/login">
                  <Button className="bg-blue-600 hover:bg-blue-700 text-white rounded-xl px-10 py-8 text-xl font-bold flex items-center gap-2 w-full sm:w-auto shadow-xl shadow-blue-600/20">
                    Start Free
                    <ArrowRight className="h-6 w-6" />
                  </Button>
                </Link>
              </div>
              <p className="text-xs text-muted-foreground font-bold uppercase tracking-[0.4em]">No credit card required • 14-day trial</p>
            </div>
          </div>
        </div>
      </section>

      {/* Footer */}
      <footer className="pt-32 pb-16 px-12 border-t border-border bg-background">
        <div className="max-w-7xl mx-auto">
          <div className="grid grid-cols-2 md:grid-cols-4 gap-20 mb-32">
            <FooterColumn title="Product" links={['Features', 'Pricing', 'Security', 'Enterprise']} />
            <FooterColumn title="Company" links={['About', 'Blog', 'Careers', 'Contact']} />
            <FooterColumn title="Resources" links={['Documentation', 'API Reference', 'Status', 'Changelog']} />
            <FooterColumn title="Legal" links={['Privacy', 'Terms', 'Cookie Policy', 'Licenses']} />
          </div>
          
          <div className="pt-16 border-t border-border flex flex-col md:flex-row justify-between items-center gap-10">
            <div className="flex items-center gap-3">
              <Shield className="h-7 w-7 text-blue-500" />
              <span className="font-bold text-2xl tracking-tight">Shadow<span className="text-muted-foreground">Twin</span></span>
            </div>
            <div className="text-lg text-muted-foreground font-medium">
              © 2024 ShadowTwin. All rights reserved.
            </div>
          </div>
        </div>
      </footer>
    </div>
  );
}

function PlatformCard({ number, title, description }: { number: string; title: string; description: string }) {
  return (
    <div className="bg-muted/20 border border-border rounded-[2rem] p-12 space-y-8 hover:bg-muted/30 hover:border-blue-500/20 transition-all group">
      <div className="text-4xl font-black text-blue-600/30 group-hover:text-blue-500 transition-colors">
        {number}
      </div>
      <div className="space-y-4">
        <h3 className="text-2xl font-bold">{title}</h3>
        <p className="text-lg text-muted-foreground leading-relaxed font-medium">
          {description}
        </p>
      </div>
    </div>
  );
}

const FOOTER_MAP: Record<string, Record<string, string>> = {
  Product: { Features: "/features", Pricing: "/pricing", Security: "/security", Enterprise: "/enterprise" },
  Company: { About: "/about", Blog: "/blog", Careers: "/careers", Contact: "/contact" },
  Resources: { Documentation: "/documentation", "API Reference": "/api-reference", Status: "/status", Changelog: "/changelog" },
  Legal: { Privacy: "/privacy", Terms: "/terms", "Cookie Policy": "/cookie-policy", Licenses: "/licenses" },
};

function FooterColumn({ title, links }: { title: string; links: string[] }) {
  const map = FOOTER_MAP[title] ?? {};
  return (
    <div className="space-y-8">
      <h4 className="font-bold text-lg">{title}</h4>
      <ul className="space-y-5">
        {links.map((link) => (
          <li key={link}>
            <Link
              href={map[link] ?? "/"}
              className="text-muted-foreground hover:text-blue-400 font-medium transition-colors text-lg"
            >
              {link}
            </Link>
          </li>
        ))}
      </ul>
    </div>
  );
}

