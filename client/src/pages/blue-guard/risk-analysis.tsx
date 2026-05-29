import { FinancialImpactCalculator } from "@/components/blue-guard/FinancialImpactCalculator";
import { useWorkspaceSync } from "@/contexts/WorkspaceSyncContext";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Badge } from "@/components/ui/badge";
import {
  AlertTriangle,
  DollarSign,
  TrendingDown,
  TrendingUp,
  PieChart,
  BarChart3,
  Target,
} from "lucide-react";

type ValidSeverity = "critical" | "high" | "medium" | "low" | "info";

export default function RiskAnalysis() {
  const context = useWorkspaceSync();
  const { vulnerabilities: rawVulnerabilities = [], metrics = { patchedCount: 0, criticalCount: 0, highCount: 0, riskExposure: 0, securityScore: 0 } } = context || {};
  
  if (!context) return null;

  const patchedVulnerabilities = (rawVulnerabilities || []).filter(v => (v as any).status === "patched");
  const totalRevenueSaved = (metrics.patchedCount || 0) * 25000 + (patchedVulnerabilities.length * 25000) + (metrics.criticalCount === 0 ? 100000 : 0);

  return (
    <div className="min-h-full bg-gradient-to-br from-slate-950 via-slate-900 to-slate-950 p-6">
      <div className="space-y-6">
        <header className="flex items-center justify-between border-b border-amber-500/20 pb-4">
          <div className="flex items-center gap-4">
            <div className="p-3 bg-gradient-to-br from-amber-500/20 to-orange-500/20 rounded-xl border border-amber-500/30">
              <AlertTriangle className="w-6 h-6 text-amber-400" />
            </div>
            <div>
              <h1 className="text-xl font-bold bg-gradient-to-r from-amber-400 to-orange-400 bg-clip-text text-transparent">
                Risk Analysis
              </h1>
              <p className="text-sm text-slate-400">
                Financial Impact & Risk Exposure Assessment
              </p>
            </div>
          </div>
          <div className="flex items-center gap-6">
            <div className="relative group">
              <div className="absolute -inset-1 bg-emerald-500/20 rounded-lg blur opacity-75 group-hover:opacity-100 transition duration-1000 group-hover:duration-200 animate-pulse"></div>
              <div className="relative px-4 py-2 bg-slate-900 ring-2 ring-emerald-500/50 rounded-lg leading-none flex flex-col items-center shadow-[0_0_15px_rgba(16,185,129,0.3)]">
                <span className="text-[10px] font-bold text-emerald-500/70 uppercase tracking-widest mb-1">Total Revenue Saved</span>
                <span className="text-2xl font-black text-emerald-400 font-mono tracking-tighter drop-shadow-[0_0_8px_rgba(52,211,153,0.5)]">
                  ${totalRevenueSaved.toLocaleString()}
                </span>
              </div>
            </div>
            <Badge className={`${
              metrics.criticalCount > 0 
                ? "bg-red-500/20 text-red-400 border-red-500/30"
                : metrics.highCount > 0
                ? "bg-amber-500/20 text-amber-400 border-amber-500/30"
                : "bg-emerald-500/20 text-emerald-400 border-emerald-500/30"
            } border`}>
              <Target className="w-3 h-3 mr-1" />
              {metrics.criticalCount > 0 ? "High Risk" : metrics.highCount > 0 ? "Moderate Risk" : "Low Risk"}
            </Badge>
          </div>
        </header>

        <div className="grid grid-cols-4 gap-4">
          <MetricCard
            icon={DollarSign}
            label="Total Risk Exposure"
            value={`$${(metrics.riskExposure / 1000).toFixed(0)}K`}
            trend="down"
            trendValue="-12%"
            color="amber"
          />
          <MetricCard
            icon={AlertTriangle}
            label="Critical Issues"
            value={metrics.criticalCount}
            trend={metrics.criticalCount > 0 ? "up" : "down"}
            trendValue={metrics.criticalCount > 0 ? "Action Required" : "None"}
            color="red"
          />
          <MetricCard
            icon={BarChart3}
            label="High Severity"
            value={metrics.highCount}
            trend="neutral"
            trendValue="Monitor"
            color="orange"
          />
          <MetricCard
            icon={PieChart}
            label="Risk Score"
            value={100 - metrics.securityScore}
            suffix="/100"
            trend="down"
            trendValue="-5pts"
            color="blue"
          />
        </div>

        <FinancialImpactCalculator vulnerabilities={rawVulnerabilities as any} />

        <div className="grid grid-cols-2 gap-6">
          <Card className="bg-slate-900/50 border-slate-700 backdrop-blur-xl">
            <CardHeader className="border-b border-slate-700">
              <CardTitle className="text-slate-200 flex items-center gap-2">
                <BarChart3 className="w-5 h-5 text-amber-400" />
                Risk by Category
              </CardTitle>
            </CardHeader>
            <CardContent className="p-4">
              <div className="space-y-4">
                {[
                  { category: "Injection Attacks", risk: 85000, percent: 45 },
                  { category: "Authentication", risk: 45000, percent: 24 },
                  { category: "Data Exposure", risk: 35000, percent: 18 },
                  { category: "Configuration", risk: 25000, percent: 13 },
                ].map((item, i) => (
                  <div key={i} className="space-y-2">
                    <div className="flex justify-between text-sm">
                      <span className="text-slate-400">{item.category}</span>
                      <span className="text-slate-200 font-medium">
                        ${(item.risk / 1000).toFixed(0)}K
                      </span>
                    </div>
                    <div className="h-2 bg-slate-800 rounded-full overflow-hidden">
                      <div
                        className="h-full bg-gradient-to-r from-amber-500 to-orange-500 rounded-full"
                        style={{ width: `${item.percent}%` }}
                      />
                    </div>
                  </div>
                ))}
              </div>
            </CardContent>
          </Card>

          <Card className="bg-slate-900/50 border-slate-700 backdrop-blur-xl">
            <CardHeader className="border-b border-slate-700">
              <CardTitle className="text-slate-200 flex items-center gap-2">
                <TrendingDown className="w-5 h-5 text-emerald-400" />
                Risk Reduction Plan
              </CardTitle>
            </CardHeader>
            <CardContent className="p-4">
              <div className="space-y-4">
                {[
                  { action: "Patch critical SQLi vulnerability", reduction: 50000, priority: "P0" },
                  { action: "Enable MFA on admin accounts", reduction: 25000, priority: "P1" },
                  { action: "Update TLS certificates", reduction: 15000, priority: "P1" },
                  { action: "Fix CORS misconfiguration", reduction: 10000, priority: "P2" },
                ].map((item, i) => (
                  <div key={i} className="flex items-center justify-between p-3 bg-slate-800/50 rounded-lg">
                    <div className="flex items-center gap-3">
                      <Badge className={`text-[10px] ${
                        item.priority === "P0" 
                          ? "bg-red-500/20 text-red-400"
                          : item.priority === "P1"
                          ? "bg-amber-500/20 text-amber-400"
                          : "bg-blue-500/20 text-blue-400"
                      }`}>
                        {item.priority}
                      </Badge>
                      <span className="text-sm text-slate-300">{item.action}</span>
                    </div>
                    <span className="text-emerald-400 font-medium text-sm">
                      -${(item.reduction / 1000).toFixed(0)}K
                    </span>
                  </div>
                ))}
              </div>
            </CardContent>
          </Card>
        </div>
      </div>
    </div>
  );
}

function MetricCard({
  icon: Icon,
  label,
  value,
  suffix,
  trend,
  trendValue,
  color,
}: {
  icon: any;
  label: string;
  value: string | number;
  suffix?: string;
  trend: "up" | "down" | "neutral";
  trendValue: string;
  color: string;
}) {
  const colorMap: Record<string, string> = {
    amber: "from-amber-500/10 to-amber-900/5 border-amber-500/20",
    red: "from-red-500/10 to-red-900/5 border-red-500/20",
    orange: "from-orange-500/10 to-orange-900/5 border-orange-500/20",
    blue: "from-blue-500/10 to-blue-900/5 border-blue-500/20",
  };

  const iconColorMap: Record<string, string> = {
    amber: "text-amber-400",
    red: "text-red-400",
    orange: "text-orange-400",
    blue: "text-blue-400",
  };

  return (
    <Card className={`bg-gradient-to-br ${colorMap[color]} border backdrop-blur-xl`}>
      <CardContent className="p-4">
        <div className="flex items-start justify-between">
          <div className="space-y-1">
            <p className="text-xs text-slate-500 uppercase tracking-wider">{label}</p>
            <div className="flex items-baseline gap-1">
              <span className="text-2xl font-bold text-slate-200">{value}</span>
              {suffix && <span className="text-sm text-slate-500">{suffix}</span>}
            </div>
            <div className={`flex items-center gap-1 text-xs ${
              trend === "up" ? "text-red-400" : trend === "down" ? "text-emerald-400" : "text-slate-400"
            }`}>
              {trend === "up" ? <TrendingUp className="w-3 h-3" /> : 
               trend === "down" ? <TrendingDown className="w-3 h-3" /> : null}
              {trendValue}
            </div>
          </div>
          <div className="p-2 rounded-lg bg-slate-800/50">
            <Icon className={`w-5 h-5 ${iconColorMap[color]}`} />
          </div>
        </div>
      </CardContent>
    </Card>
  );
}
