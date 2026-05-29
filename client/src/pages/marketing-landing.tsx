import { Button } from "@/components/ui/button";
import { Card, CardContent } from "@/components/ui/card";
import { Badge } from "@/components/ui/badge";
import { 
  Shield, 
  Target, 
  Cpu, 
  Zap, 
  Search, 
  Brain, 
  Terminal, 
  Network, 
  Lock, 
  ArrowRight,
  ChevronRight,
  Activity,
  Globe,
  Database
} from "lucide-react";
import { Link } from "wouter";
import { Logo } from "@/components/Logo";

export default function MarketingLandingPage() {
  return (
    <div className="min-h-screen bg-[#020617] text-white selection:bg-[#00ffaa] selection:text-black">
      {/* Hero Section */}
      <header className="relative border-b border-white/5 overflow-hidden">
        <div className="absolute inset-0 bg-[radial-gradient(circle_at_50%_50%,rgba(0,255,170,0.1),transparent)] pointer-events-none" />
        <div className="max-w-7xl mx-auto px-6 py-6 flex justify-between items-center relative z-10">
          <Logo size="md" />
          <div className="hidden md:flex gap-8 items-center text-sm font-medium text-gray-400">
            <a href="#features" className="hover:text-[#00ffaa] transition-colors">Agents</a>
            <a href="#solutions" className="hover:text-[#00ffaa] transition-colors">Solutions</a>
            <a href="#infrastructure" className="hover:text-[#00ffaa] transition-colors">Infrastructure</a>
            <Link href="/login">
              <Button variant="ghost" className="text-gray-400 hover:text-[#00ffaa]">Login</Button>
            </Link>
            <Link href="/signup">
              <Button className="bg-[#00ffaa] text-black font-bold hover:bg-[#00cc88] shadow-[0_0_20px_rgba(0,255,170,0.3)]">Deploy Now</Button>
            </Link>
          </div>
        </div>

        <div className="max-w-7xl mx-auto px-6 pt-24 pb-32 relative z-10">
          <div className="max-w-3xl space-y-8">
            <Badge variant="outline" className="text-[#00ffaa] border-[#00ffaa]/30 px-4 py-1 uppercase tracking-[0.2em] text-[10px] font-bold bg-[#00ffaa]/5">
              Enterprise Cyber Defense
            </Badge>
            <h1 className="text-6xl md:text-8xl font-bold tracking-tighter leading-none">
              Automate Your <br />
              <span className="text-[#00ffaa]">Offensive</span> Strategy.
            </h1>
            <p className="text-xl text-gray-400 max-w-xl leading-relaxed">
              ShadowTwin deploys autonomous agents that scout, map, and validate your attack surface in real-time. No more static reports. Just pure tactical intelligence.
            </p>
            <div className="flex flex-col sm:flex-row gap-4 pt-4">
              <Link href="/signup">
                <Button size="lg" className="h-14 px-8 bg-[#00ffaa] text-black font-bold text-lg hover:bg-[#00cc88]">
                  Request Command Access <ArrowRight className="ml-2 w-5 h-5" />
                </Button>
              </Link>
              <Button size="lg" variant="outline" className="h-14 px-8 border-white/10 bg-white/5 text-lg hover:bg-white/10">
                View War Room Demo
              </Button>
            </div>
          </div>
        </div>
        
        {/* Animated Terminal Mockup */}
        <div className="absolute right-[-10%] bottom-[-10%] w-[60%] hidden lg:block transform rotate-[-2deg]">
          <div className="bg-[#020617] border border-white/10 rounded-xl shadow-2xl overflow-hidden aspect-video">
            <div className="h-8 bg-white/5 border-b border-white/10 flex items-center px-4 gap-2">
              <div className="w-2 h-2 rounded-full bg-red-500/50" />
              <div className="w-2 h-2 rounded-full bg-yellow-500/50" />
              <div className="w-2 h-2 rounded-full bg-green-500/50" />
              <div className="ml-4 text-[10px] font-mono text-gray-500">shadow-twin-scout --v</div>
            </div>
            <div className="p-6 font-mono text-xs space-y-2 text-[#00ffaa]/80">
              <div className="flex gap-2"><span>[INFO]</span> <span className="text-white">Prophet AI initializing predictive vector analysis...</span></div>
              <div className="flex gap-2"><span>[SCAN]</span> <span className="text-white">Subdomain enumeration: 142 discovered, 3 exposed.</span></div>
              <div className="flex gap-2"><span className="text-yellow-500">[WARN]</span> <span className="text-white">Possible IDOR detected on /api/v2/user_profile. Swapping tokens...</span></div>
              <div className="flex gap-2"><span className="text-red-500">[EXPL]</span> <span className="text-red-400 font-bold">PoC VERIFIED: Privilege escalation success. 🔐</span></div>
              <div className="animate-pulse">_</div>
            </div>
          </div>
        </div>
      </header>

      {/* Core Technology Grid */}
      <section id="features" className="py-32 px-6">
        <div className="max-center-7xl mx-auto max-w-7xl">
          <div className="text-center mb-24 space-y-4">
            <h2 className="text-xs font-bold uppercase tracking-[0.3em] text-[#00ffaa]">Tactical Agents</h2>
            <p className="text-4xl md:text-5xl font-bold tracking-tight">Meet Your Elite Crew.</p>
          </div>

          <div className="grid md:grid-cols-2 lg:grid-cols-3 gap-8">
            <AgentCard 
              icon={Search} 
              title="Scout Agent" 
              tagline="Autonomous Recon"
              description="Maps your entire perimeter in seconds. Identifies subdomains, shadow IT, and exposed cloud buckets."
            />
            <AgentCard 
              icon={Network} 
              title="Network Graph" 
              tagline="Surface Mapping"
              description="Visualizes your infrastructure as a living entity. See exploitation paths as they evolve."
            />
            <AgentCard 
              icon={Brain} 
              title="Shadow-Brain" 
              tagline="Business Logic Auditor"
              description="The world's first AI dedicated to auditing complex business workflows for logic flaws."
            />
            <AgentCard 
              icon={Activity} 
              title="Prophet AI" 
              tagline="Predictive Defense"
              description="Analyzes historical patterns to predict where your next vulnerability will likely occur."
            />
            <AgentCard 
              icon={Terminal} 
              title="Exploit Studio" 
              tagline="Automated Validation"
              description="Safe, automated PoC generation. Prove exploitability with zero collateral damage."
            />
            <AgentCard 
              icon={Shield} 
              title="Stealth Copilot" 
              tagline="Strategic Assistance"
              description="A persistent AI partner that provides remediation code and strategic advice in real-time."
            />
          </div>
        </div>
      </section>

      {/* Enterprise Infrastructure Section */}
      <section id="solutions" className="py-32 bg-white/[0.02] border-y border-white/5 relative overflow-hidden">
        <div className="max-w-7xl mx-auto px-6 flex flex-col lg:flex-row items-center gap-16">
          <div className="flex-1 space-y-8">
            <h2 className="text-4xl md:text-6xl font-bold tracking-tighter">Enterprise-Scale <br /> Security Orchestration</h2>
            <p className="text-lg text-gray-400 leading-relaxed">
              ShadowTwin isn't just a tool; it's a complete infrastructure for security teams. Integrate with CI/CD, automate regression tests, and maintain a constant defensive posture.
            </p>
            <ul className="space-y-4">
              <li className="flex items-center gap-3 text-sm font-mono uppercase tracking-widest text-[#00ffaa]">
                <ChevronRight className="w-4 h-4" /> Zero-Trust Integration
              </li>
              <li className="flex items-center gap-3 text-sm font-mono uppercase tracking-widest text-[#00ffaa]">
                <ChevronRight className="w-4 h-4" /> Multi-Tenant Architecture
              </li>
              <li className="flex items-center gap-3 text-sm font-mono uppercase tracking-widest text-[#00ffaa]">
                <ChevronRight className="w-4 h-4" /> FedRAMP / SOC2 Ready
              </li>
            </ul>
            <Button size="lg" className="bg-transparent border border-[#00ffaa]/50 text-[#00ffaa] hover:bg-[#00ffaa]/10">
              Explore Architecture
            </Button>
          </div>
          <div className="flex-1 grid grid-cols-2 gap-4">
            <StatCard label="UPTIME" value="99.99%" />
            <StatCard label="LATENCY" value="<12ms" />
            <StatCard label="AGENTS" value="500+" />
            <StatCard label="NODES" value="1.2M" />
          </div>
        </div>
      </section>

      {/* CTA Section */}
      <section className="py-40 px-6 text-center bg-black">
        <div className="max-w-3xl mx-auto space-y-12">
          <h2 className="text-5xl md:text-7xl font-bold tracking-tighter">Stop Guessing. <br /> Start <span className="text-[#00ffaa]">Securing</span>.</h2>
          <p className="text-xl text-gray-400">Join the world's most sophisticated security teams using autonomous agents.</p>
          <div className="flex justify-center gap-6">
            <Link href="/signup">
              <Button size="lg" className="h-14 px-12 bg-[#00ffaa] text-black font-bold text-xl hover:bg-[#00cc88] shadow-[0_0_40px_rgba(0,255,170,0.2)]">
                Launch Platform
              </Button>
            </Link>
          </div>
        </div>
      </section>

      {/* Minimal Footer */}
      <footer className="py-12 px-6 border-t border-white/5 text-center bg-[#020617]">
        <Logo size="sm" className="opacity-50 grayscale hover:grayscale-0 transition-all mx-auto mb-8" />
        <p className="text-[10px] font-mono uppercase tracking-[0.4em] text-gray-600">
          © 2026 SHADOWTWIN SYSTEMS — BUILT FOR THE OFFENSIVE ERA
        </p>
      </footer>
    </div>
  );
}

function AgentCard({ icon: Icon, title, description, tagline }: any) {
  return (
    <Card className="bg-black/40 border-white/5 hover:border-[#00ffaa]/30 transition-all duration-500 group">
      <CardContent className="p-8 space-y-6">
        <div className="w-12 h-12 rounded-xl bg-[#00ffaa]/5 flex items-center justify-center border border-[#00ffaa]/10 group-hover:bg-[#00ffaa]/10 transition-colors">
          <Icon className="w-6 h-6 text-[#00ffaa]" />
        </div>
        <div className="space-y-2">
          <p className="text-[10px] font-mono text-[#00ffaa]/50 uppercase tracking-widest">{tagline}</p>
          <h3 className="text-xl font-bold">{title}</h3>
          <p className="text-sm text-gray-400 leading-relaxed">{description}</p>
        </div>
      </CardContent>
    </Card>
  );
}

function StatCard({ label, value }: { label: string, value: string }) {
  return (
    <div className="p-8 bg-black/40 border border-white/5 rounded-2xl space-y-2 group hover:border-[#00ffaa]/20 transition-all">
      <p className="text-[10px] font-mono text-gray-600 uppercase tracking-[0.2em]">{label}</p>
      <p className="text-3xl font-bold text-white group-hover:text-[#00ffaa] transition-colors">{value}</p>
    </div>
  );
}
