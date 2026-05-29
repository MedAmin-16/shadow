import { useState } from "react";
import { useLocation } from "wouter";
import { Button } from "@/components/ui/button";
import { Card, CardContent } from "@/components/ui/card";
import { Logo } from "@/components/Logo";
import {
  Skull,
  Shield,
  Target,
  Brain,
  Zap,
  Lock,
  TrendingUp,
  FileText,
  Scale,
  AlertTriangle,
  ChevronRight,
  Sparkles,
  Radio,
  Activity,
} from "lucide-react";

export default function WorkspacePortal() {
  const [, setLocation] = useLocation();
  const [hoveredWorkspace, setHoveredWorkspace] = useState<"red" | "blue" | null>(null);

  return (
    <div className="min-h-screen bg-zinc-950 relative overflow-hidden">
      <div className="absolute inset-0 bg-[radial-gradient(ellipse_at_center,_var(--tw-gradient-stops))] from-zinc-900 via-zinc-950 to-black" />
      
      <div className="absolute inset-0 opacity-30">
        <div className="absolute inset-0 bg-[url('data:image/svg+xml;base64,PHN2ZyB3aWR0aD0iNjAiIGhlaWdodD0iNjAiIHhtbG5zPSJodHRwOi8vd3d3LnczLm9yZy8yMDAwL3N2ZyI+PGRlZnM+PHBhdHRlcm4gaWQ9ImdyaWQiIHdpZHRoPSI2MCIgaGVpZ2h0PSI2MCIgcGF0dGVyblVuaXRzPSJ1c2VyU3BhY2VPblVzZSI+PHBhdGggZD0iTSA2MCAwIEwgMCAwIDAgNjAiIGZpbGw9Im5vbmUiIHN0cm9rZT0icmdiYSgyNTUsMjU1LDI1NSwwLjAzKSIgc3Ryb2tlLXdpZHRoPSIxIi8+PC9wYXR0ZXJuPjwvZGVmcz48cmVjdCB3aWR0aD0iMTAwJSIgaGVpZ2h0PSIxMDAlIiBmaWxsPSJ1cmwoI2dyaWQpIi8+PC9zdmc+')]" />
      </div>

      <div className="relative z-10 flex flex-col min-h-screen">
        <header className="flex items-center justify-between p-6 border-b border-zinc-800/50">
          <Logo size="lg" />
          <div className="flex items-center gap-4">
            <div className="flex items-center gap-2 px-4 py-2 bg-zinc-900/80 border border-zinc-700/50 rounded-lg">
              <Activity className="w-4 h-4 text-emerald-400" />
              <span className="text-zinc-400 text-sm">System Online</span>
            </div>
          </div>
        </header>

        <main className="flex-1 flex items-center justify-center p-8">
          <div className="w-full max-w-6xl">
            <div className="text-center mb-12">
              <h1 className="text-4xl font-bold text-white mb-4">
                Select Your <span className="text-transparent bg-clip-text bg-gradient-to-r from-red-500 via-purple-500 to-blue-500">Command Center</span>
              </h1>
              <p className="text-zinc-400 text-lg max-w-2xl mx-auto">
                Two perspectives. One unified security intelligence platform.
                Choose your operational viewpoint.
              </p>
            </div>

            <div className="grid grid-cols-2 gap-8">
              <WorkspaceCard
                workspace="red"
                title="RED-OPS"
                subtitle="Offensive Security War Room"
                description="Hacker's perspective. Real-time attack simulation, exploit development, and vulnerability discovery through offensive AI agents."
                icon={Skull}
                features={[
                  { icon: Target, label: "Main Operations" },
                  { icon: Radio, label: "Stealth Discovery" },
                  { icon: Brain, label: "ShadowLogic AI" },
                  { icon: Zap, label: "Loot Vault" },
                  { icon: AlertTriangle, label: "Live War-Room" },
                ]}
                isHovered={hoveredWorkspace === "red"}
                onHover={() => setHoveredWorkspace("red")}
                onLeave={() => setHoveredWorkspace(null)}
                onClick={() => setLocation("/red-ops")}
              />

              <WorkspaceCard
                workspace="blue"
                title="BLUE-GUARD"
                subtitle="Strategic Defense Center"
                description="Manager's perspective. Risk analysis, compliance tracking, and executive reporting with AI-powered remediation guidance."
                icon={Shield}
                features={[
                  { icon: TrendingUp, label: "Strategy Center" },
                  { icon: AlertTriangle, label: "Risk Analysis" },
                  { icon: Lock, label: "Patch Tracker" },
                  { icon: Scale, label: "Compliance" },
                  { icon: FileText, label: "Executive Reports" },
                ]}
                isHovered={hoveredWorkspace === "blue"}
                onHover={() => setHoveredWorkspace("blue")}
                onLeave={() => setHoveredWorkspace(null)}
                onClick={() => setLocation("/blue-guard")}
              />
            </div>

            <div className="mt-12 text-center">
              <div className="inline-flex items-center gap-3 px-6 py-3 bg-zinc-900/50 border border-zinc-700/50 rounded-full">
                <Sparkles className="w-4 h-4 text-purple-400" />
                <span className="text-zinc-400 text-sm">
                  Both workspaces share real-time data synchronization
                </span>
                <div className="w-2 h-2 bg-emerald-500 rounded-full animate-pulse" />
              </div>
            </div>
          </div>
        </main>

        <footer className="p-6 border-t border-zinc-800/50 text-center">
          <p className="text-zinc-600 text-sm">
            ShadowTwin Enterprise Security Platform | Riyeda Demo
          </p>
        </footer>
      </div>
    </div>
  );
}

interface WorkspaceCardProps {
  workspace: "red" | "blue";
  title: string;
  subtitle: string;
  description: string;
  icon: React.ComponentType<{ className?: string }>;
  features: Array<{ icon: React.ComponentType<{ className?: string }>; label: string }>;
  isHovered: boolean;
  onHover: () => void;
  onLeave: () => void;
  onClick: () => void;
}

function WorkspaceCard({
  workspace,
  title,
  subtitle,
  description,
  icon: Icon,
  features,
  isHovered,
  onHover,
  onLeave,
  onClick,
}: WorkspaceCardProps) {
  const isRed = workspace === "red";
  
  const colors = isRed
    ? {
        gradient: "from-red-500/20 via-red-600/10 to-transparent",
        border: "border-red-500/30 hover:border-red-500/60",
        glow: "shadow-[0_0_60px_rgba(239,68,68,0.2)]",
        text: "text-red-400",
        bg: "bg-red-500/10",
        iconBg: "bg-gradient-to-br from-red-500/30 to-orange-500/20",
        buttonBg: "bg-gradient-to-r from-red-600 to-orange-600 hover:from-red-500 hover:to-orange-500",
      }
    : {
        gradient: "from-blue-500/20 via-blue-600/10 to-transparent",
        border: "border-blue-500/30 hover:border-blue-500/60",
        glow: "shadow-[0_0_60px_rgba(59,130,246,0.2)]",
        text: "text-blue-400",
        bg: "bg-blue-500/10",
        iconBg: "bg-gradient-to-br from-blue-500/30 to-emerald-500/20",
        buttonBg: "bg-gradient-to-r from-blue-600 to-emerald-600 hover:from-blue-500 hover:to-emerald-500",
      };

  return (
    <Card
      className={`relative overflow-hidden bg-zinc-900/50 backdrop-blur-xl border-2 ${colors.border} 
        transition-all duration-500 cursor-pointer group ${isHovered ? colors.glow : ""}`}
      onMouseEnter={onHover}
      onMouseLeave={onLeave}
      onClick={onClick}
      data-testid={`card-workspace-${workspace}`}
    >
      <div className={`absolute inset-0 bg-gradient-to-br ${colors.gradient} opacity-50`} />
      
      <CardContent className="relative p-8">
        <div className="flex items-start gap-4 mb-6">
          <div className={`p-4 rounded-xl ${colors.iconBg} border ${colors.border}`}>
            <Icon className={`w-8 h-8 ${colors.text}`} />
          </div>
          <div className="flex-1">
            <h2 className={`text-2xl font-bold ${colors.text} tracking-wider`}>
              {title}
            </h2>
            <p className="text-zinc-500 text-sm font-medium uppercase tracking-widest">
              {subtitle}
            </p>
          </div>
        </div>

        <p className="text-zinc-400 text-sm mb-6 leading-relaxed">
          {description}
        </p>

        <div className="space-y-2 mb-8">
          {features.map((feature, i) => (
            <div
              key={i}
              className={`flex items-center gap-3 p-2 rounded-lg ${colors.bg} 
                transition-all duration-300 group-hover:translate-x-2`}
              style={{ transitionDelay: `${i * 50}ms` }}
            >
              <feature.icon className={`w-4 h-4 ${colors.text}`} />
              <span className="text-zinc-300 text-sm">{feature.label}</span>
            </div>
          ))}
        </div>

        <Button
          className={`w-full ${colors.buttonBg} text-white font-semibold py-6 
            transition-all duration-300 group-hover:scale-[1.02]`}
          data-testid={`button-enter-${workspace}`}
        >
          Enter {title}
          <ChevronRight className="w-5 h-5 ml-2 group-hover:translate-x-1 transition-transform" />
        </Button>
      </CardContent>
    </Card>
  );
}
