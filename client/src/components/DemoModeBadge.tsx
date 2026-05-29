import { useDemoMode } from "@/contexts/DemoModeContext";
import { Badge } from "@/components/ui/badge";
import { Zap, Shield, Target, BarChart3 } from "lucide-react";
import { cn } from "@/lib/utils";

interface DemoModeBadgeProps {
  variant?: "full" | "compact" | "minimal";
  className?: string;
}

export function DemoModeBadge({ variant = "compact", className }: DemoModeBadgeProps) {
  const { isDemo } = useDemoMode();

  if (!isDemo) return null;

  if (variant === "minimal") {
    return (
      <Badge
        className={cn(
          "bg-amber-500/20 text-amber-400 border border-amber-500/40 font-mono text-[9px] tracking-widest uppercase px-2 py-0.5 animate-pulse",
          className
        )}
      >
        DEMO
      </Badge>
    );
  }

  if (variant === "compact") {
    return (
      <div
        className={cn(
          "flex items-center gap-1.5 px-2.5 py-1 rounded border border-amber-500/40 bg-amber-500/10",
          className
        )}
      >
        <div className="w-1.5 h-1.5 rounded-full bg-amber-400 animate-pulse" />
        <span className="text-[9px] font-black font-mono tracking-[0.2em] text-amber-400 uppercase">
          Demo Mode
        </span>
      </div>
    );
  }

  // Full variant — shows mini stats
  return (
    <div
      className={cn(
        "flex items-center gap-3 px-3 py-1.5 rounded border border-amber-500/30 bg-amber-500/5",
        className
      )}
    >
      <div className="flex items-center gap-1.5">
        <div className="w-1.5 h-1.5 rounded-full bg-amber-400 animate-pulse" />
        <span className="text-[9px] font-black font-mono tracking-[0.2em] text-amber-400 uppercase">
          Demo Mode
        </span>
      </div>
      <div className="h-3 w-px bg-amber-500/30" />
      <div className="hidden md:flex items-center gap-3">
        <DemoStat icon={<Target className="w-2.5 h-2.5" />} label="37 assets" />
        <DemoStat icon={<Zap className="w-2.5 h-2.5" />} label="70 vulns" />
        <DemoStat icon={<Shield className="w-2.5 h-2.5" />} label="40 alerts" />
        <DemoStat icon={<BarChart3 className="w-2.5 h-2.5" />} label="Score: 62" />
      </div>
    </div>
  );
}

function DemoStat({ icon, label }: { icon: React.ReactNode; label: string }) {
  return (
    <div className="flex items-center gap-1 text-amber-400/70">
      {icon}
      <span className="text-[9px] font-mono">{label}</span>
    </div>
  );
}

/** Full-width banner — use at top of page for prominent display */
export function DemoModeBanner() {
  const { isDemo, metrics } = useDemoMode();

  if (!isDemo) return null;

  return (
    <div className="w-full bg-amber-500/10 border-b border-amber-500/30 px-4 py-1.5 flex items-center justify-between">
      <div className="flex items-center gap-2">
        <div className="w-2 h-2 rounded-full bg-amber-400 animate-pulse" />
        <span className="text-[10px] font-black font-mono tracking-[0.15em] text-amber-400 uppercase">
          ⚡ Demo Mode Active
        </span>
        <span className="text-[10px] font-mono text-amber-400/60">
          — Enterprise Cybersecurity Demonstration Dataset
        </span>
      </div>
      {metrics && (
        <div className="hidden lg:flex items-center gap-4 text-[9px] font-mono text-amber-400/60">
          <span>{metrics.completedScans} scans</span>
          <span>·</span>
          <span>{metrics.totalVulnerabilities} vulns</span>
          <span>·</span>
          <span>{metrics.securityAlerts} alerts</span>
          <span>·</span>
          <span>{metrics.remediationTickets} tickets</span>
          <span>·</span>
          <span>Score: {metrics.securityScore}/100</span>
        </div>
      )}
    </div>
  );
}
