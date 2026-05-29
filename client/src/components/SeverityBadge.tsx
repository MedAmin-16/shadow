import { Badge } from "@/components/ui/badge";

type Severity = "critical" | "high" | "medium" | "low" | "info";

interface SeverityBadgeProps {
  severity: Severity;
  className?: string;
}

export function SeverityBadge({ severity, className = "" }: SeverityBadgeProps) {
  const variants: Record<Severity, string> = {
    critical: "bg-red-500/20 text-red-500 border-red-500/40 shadow-[0_0_10px_rgba(239,68,68,0.4)]",
    high: "bg-orange-500/20 text-orange-500 border-orange-500/40 shadow-[0_0_10px_rgba(249,115,22,0.4)]",
    medium: "bg-yellow-500/20 text-yellow-500 border-yellow-500/40 shadow-[0_0_10px_rgba(234,179,8,0.4)]",
    low: "bg-cyan-500/20 text-cyan-400 border-cyan-500/40 shadow-[0_0_10px_rgba(34,211,238,0.3)]",
    info: "bg-gray-500/20 text-gray-400 border-gray-500/40 shadow-[0_0_5px_rgba(156,163,175,0.2)]",
  };

  return (
    <Badge 
      variant="outline" 
      className={`${variants[severity]} ${className} font-bold uppercase tracking-wider px-2 py-0.5`}
      data-testid={`badge-severity-${severity}`}
    >
      {severity}
    </Badge>
  );
}
