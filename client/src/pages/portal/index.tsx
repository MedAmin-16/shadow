import { useState } from "react";
import { Button } from "@/components/ui/button";
import { Badge } from "@/components/ui/badge";
import { useLocation } from "wouter";
import { Shield, Skull, Globe, ChevronRight, Target, Activity, ArrowRight } from "lucide-react";
import { useWorkspaceSync } from "@/contexts/WorkspaceSyncContext";
import { Logo } from "@/components/Logo";

export default function Portal() {
  const [, setLocation] = useLocation();
  const { setCurrentWorkspace } = useWorkspaceSync();
  const [hovered, setHovered] = useState<string | null>(null);

  const handleSelectWorkspace = (type: "red-ops" | "blue-guard") => {
    setCurrentWorkspace(type);
    setLocation(`/${type}`);
  };

  const modules = [
    {
      id: "red-ops",
      label: "Red Ops",
      tag: "OFFENSE",
      tagColor: "text-red-400 border-red-500/30 bg-red-500/10",
      icon: Skull,
      iconColor: "text-red-400",
      iconBg: "from-red-500/20 to-orange-500/10 border-red-500/30",
      hoverBorder: "hover:border-red-500/40",
      hoverGlow: "hover:shadow-[0_0_80px_rgba(239,68,68,0.1),0_0_30px_rgba(239,68,68,0.08)]",
      hoverAccent: "group-hover:from-red-500/[0.06]",
      topLine: "from-transparent via-red-500/60 to-transparent",
      activeDot: true,
      subtitle: "Simulate attacks, uncover vulnerabilities, and map your entire attack surface using autonomous offensive AI agents.",
      features: ["Stealth Reconnaissance", "Attack Graph Builder", "Exploit Engine", "AI Red-Team"],
      ctaLabel: "Enter Red Ops",
      ctaStyle: "bg-red-600 hover:bg-red-500 text-white shadow-[0_0_20px_rgba(239,68,68,0.3)] hover:shadow-[0_0_30px_rgba(239,68,68,0.5)]",
      terminalLabel: "red-ops --engage",
      terminalAccent: "text-red-400",
      onClick: () => handleSelectWorkspace("red-ops"),
    },
    {
      id: "blue-guard",
      label: "Blue Guard",
      tag: "DEFENSE",
      tagColor: "text-blue-400 border-blue-500/30 bg-blue-500/10",
      icon: Shield,
      iconColor: "text-blue-400",
      iconBg: "from-blue-500/20 to-cyan-500/10 border-blue-500/30",
      hoverBorder: "hover:border-blue-500/40",
      hoverGlow: "hover:shadow-[0_0_80px_rgba(59,130,246,0.1),0_0_30px_rgba(59,130,246,0.08)]",
      hoverAccent: "group-hover:from-blue-500/[0.06]",
      topLine: "from-transparent via-blue-500/60 to-transparent",
      activeDot: false,
      subtitle: "Detect, respond, and neutralize threats using AI-powered defense systems and real-time incident response.",
      features: ["SOC Center", "Threat Shield", "Compliance Radar", "Executive Reports"],
      ctaLabel: "Enter Blue Guard",
      ctaStyle: "bg-blue-600 hover:bg-blue-500 text-white shadow-[0_0_20px_rgba(59,130,246,0.3)] hover:shadow-[0_0_30px_rgba(59,130,246,0.5)]",
      terminalLabel: "blue-guard --engage",
      terminalAccent: "text-blue-400",
      onClick: () => handleSelectWorkspace("blue-guard"),
    },
    {
      id: "command-center",
      label: "Command Center",
      tag: "INTELLIGENCE",
      tagColor: "text-violet-400 border-violet-500/30 bg-violet-500/10",
      icon: Globe,
      iconColor: "text-violet-400",
      iconBg: "from-violet-500/20 to-indigo-500/10 border-violet-500/30",
      hoverBorder: "hover:border-violet-500/40",
      hoverGlow: "hover:shadow-[0_0_80px_rgba(139,92,246,0.1),0_0_30px_rgba(139,92,246,0.08)]",
      hoverAccent: "group-hover:from-violet-500/[0.06]",
      topLine: "from-transparent via-violet-500/60 to-transparent",
      activeDot: false,
      subtitle: "Unified view of your global security posture, cross-workspace risk intelligence, and executive-ready reporting.",
      features: ["Global Threat Map", "Risk Overview", "System Telemetry", "Executive Summary"],
      ctaLabel: "Open Command Center",
      ctaStyle: "bg-violet-600 hover:bg-violet-500 text-white shadow-[0_0_20px_rgba(139,92,246,0.3)] hover:shadow-[0_0_30px_rgba(139,92,246,0.5)]",
      terminalLabel: "command-center --engage",
      terminalAccent: "text-violet-400",
      onClick: () => setLocation("/command-center"),
    },
  ];

  return (
    <div
      className="min-h-screen bg-[#020617] text-white flex flex-col overflow-hidden"
      data-testid="page-portal"
    >
      {/* Radial ambient glow — same as landing page hero */}
      <div className="absolute inset-0 bg-[radial-gradient(ellipse_80%_50%_at_50%_-20%,rgba(120,119,198,0.15),transparent)] pointer-events-none" />

      {/* Very subtle noise texture */}
      <div className="absolute inset-0 opacity-[0.015] pointer-events-none"
        style={{ backgroundImage: "url(\"data:image/svg+xml,%3Csvg viewBox='0 0 256 256' xmlns='http://www.w3.org/2000/svg'%3E%3Cfilter id='noise'%3E%3CfeTurbulence type='fractalNoise' baseFrequency='0.9' numOctaves='4' stitchTiles='stitch'/%3E%3C/filter%3E%3Crect width='100%25' height='100%25' filter='url(%23noise)'/%3E%3C/svg%3E\")" }} />

      {/* ── HEADER ── */}
      <header className="relative z-10 flex items-center justify-between px-8 py-5 border-b border-white/[0.06]">
        <Logo size="md" />
        <div className="flex items-center gap-2.5">
          <div className="w-1.5 h-1.5 bg-emerald-400 rounded-full animate-pulse" />
          <span className="text-[10px] font-mono text-emerald-400 uppercase tracking-[0.25em]">Systems Online</span>
        </div>
      </header>

      {/* ── HERO ── */}
      <div className="relative z-10 flex flex-col items-center pt-16 pb-12 px-6 text-center">
        <Badge
          variant="outline"
          className="mb-6 text-zinc-400 border-white/10 bg-white/[0.04] px-4 py-1 font-mono text-[10px] tracking-[0.25em] uppercase"
        >
          Unified Intelligence Platform · v4.1
        </Badge>

        <h1 className="text-5xl md:text-6xl font-bold tracking-tight leading-none mb-5">
          Choose Your{" "}
          <span className="bg-gradient-to-r from-white via-zinc-200 to-zinc-400 bg-clip-text text-transparent">
            Command Domain
          </span>
        </h1>

        <p className="text-gray-400 text-lg max-w-lg leading-relaxed">
          Each environment is purpose-built for its mission. Operate offensively, defend strategically, or command globally.
        </p>
      </div>

      {/* ── CARDS ── */}
      <div className="relative z-10 flex-1 flex items-start justify-center px-6 pb-16">
        <div className="grid grid-cols-1 md:grid-cols-3 gap-6 max-w-5xl w-full">
          {modules.map((mod) => {
            const isHovered = hovered === mod.id;
            const Icon = mod.icon;
            return (
              <div
                key={mod.id}
                onClick={mod.onClick}
                onMouseEnter={() => setHovered(mod.id)}
                onMouseLeave={() => setHovered(null)}
                data-testid={`card-workspace-${mod.id}`}
                className={`
                  group relative overflow-hidden rounded-xl border border-white/[0.08] bg-[#020617]
                  cursor-pointer transition-all duration-300
                  ${mod.hoverBorder} ${mod.hoverGlow}
                  ${isHovered ? "-translate-y-1 scale-[1.01]" : ""}
                `}
              >
                {/* Top accent line */}
                <div className={`absolute top-0 left-0 right-0 h-px bg-gradient-to-r ${mod.topLine} opacity-70`} />

                {/* Ambient inner glow on hover */}
                <div className={`absolute inset-0 bg-gradient-to-b ${mod.hoverAccent} to-transparent opacity-0 group-hover:opacity-100 transition-opacity duration-500`} />

                {/* Browser chrome strip */}
                <div className="relative bg-white/[0.03] border-b border-white/[0.06] flex items-center px-4 py-2.5 gap-2">
                  <div className="w-2 h-2 rounded-full bg-red-500/40" />
                  <div className="w-2 h-2 rounded-full bg-yellow-500/40" />
                  <div className="w-2 h-2 rounded-full bg-green-500/40" />
                  <span className={`ml-3 font-mono text-[10px] ${mod.terminalAccent} opacity-60`}>
                    {mod.terminalLabel}
                  </span>
                  <div className="ml-auto">
                    <Badge
                      variant="outline"
                      className={`font-mono text-[9px] px-2 py-0 tracking-[0.2em] border ${mod.tagColor}`}
                    >
                      {mod.tag}
                    </Badge>
                  </div>
                </div>

                {/* Card body */}
                <div className="relative p-6 flex flex-col gap-5">
                  {/* Icon + active indicator */}
                  <div className="flex items-start justify-between">
                    <div className={`p-3 rounded-xl bg-gradient-to-br border ${mod.iconBg} transition-transform duration-300 ${isHovered ? "scale-110" : ""}`}>
                      <Icon className={`w-6 h-6 ${mod.iconColor}`} />
                    </div>
                    {mod.activeDot && (
                      <div className="flex items-center gap-1.5">
                        <div className="w-1.5 h-1.5 bg-red-500 rounded-full animate-pulse" />
                        <span className="font-mono text-[9px] text-red-400 tracking-widest">ARMED</span>
                      </div>
                    )}
                  </div>

                  {/* Title + subtitle */}
                  <div>
                    <h2 className="text-xl font-bold tracking-tight text-white mb-2">
                      {mod.label}
                    </h2>
                    <p className="text-gray-400 text-sm leading-relaxed">
                      {mod.subtitle}
                    </p>
                  </div>

                  {/* Feature list */}
                  <ul className="space-y-2">
                    {mod.features.map((f, i) => (
                      <li key={i} className="flex items-center gap-2.5">
                        <ChevronRight className={`w-3 h-3 ${mod.iconColor} opacity-50 flex-none`} />
                        <span className="text-sm text-gray-500">{f}</span>
                      </li>
                    ))}
                  </ul>

                  {/* CTA */}
                  <Button
                    onClick={(e) => { e.stopPropagation(); mod.onClick(); }}
                    className={`w-full h-11 font-semibold text-sm tracking-wide border-0 transition-all ${mod.ctaStyle}`}
                    data-testid={`button-enter-${mod.id}`}
                  >
                    {mod.ctaLabel}
                    <ArrowRight className="w-4 h-4 ml-2" />
                  </Button>
                </div>
              </div>
            );
          })}
        </div>
      </div>

      {/* ── FOOTER ── */}
      <footer className="relative z-10 border-t border-white/[0.06] px-8 py-4 flex items-center justify-between">
        <p className="text-[11px] text-zinc-600 font-mono tracking-[0.2em] uppercase">
          ShadowTwin · Autonomous Security Intelligence
        </p>
        <div className="flex items-center gap-5">
          {[
            { label: "Offense", color: "bg-red-500" },
            { label: "Defense", color: "bg-blue-500" },
            { label: "Global",  color: "bg-violet-500" },
          ].map(({ label, color }) => (
            <div key={label} className="flex items-center gap-1.5">
              <div className={`w-1.5 h-1.5 rounded-full ${color} opacity-60`} />
              <span className="text-[10px] text-zinc-600 uppercase tracking-widest font-mono">{label}</span>
            </div>
          ))}
        </div>
      </footer>
    </div>
  );
}
