import { useState, useEffect } from "react";
import { useQuery } from "@tanstack/react-query";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { ScrollArea } from "@/components/ui/scroll-area";
import { FinancialImpactCalculator } from "@/components/blue-guard/FinancialImpactCalculator";
import { PatchManagementTracker } from "@/components/blue-guard/PatchManagementTracker";
import { ComplianceRadar } from "@/components/blue-guard/ComplianceRadar";
import { AIRemediationBot } from "@/components/blue-guard/AIRemediationBot";
import { SecurityScoreCard } from "@/components/SecurityScoreCard";
import { useWorkspaceSync } from "@/contexts/WorkspaceSyncContext";
import {
  Shield,
  TrendingUp,
  DollarSign,
  CheckCircle,
  AlertCircle,
  BarChart3,
  FileText,
  Users,
  Lock,
  Activity,
  Target,
  Sparkles,
  Brain,
  Scale,
  Zap,
  ArrowDownRight,
  Ticket,
} from "lucide-react";

export default function BlueGuardDashboard() {
  const [activeTab, setActiveTab] = useState("overview");
  const { defenseTickets, metrics: syncMetrics, setCurrentWorkspace } = useWorkspaceSync();
  
  useEffect(() => {
    setCurrentWorkspace("blue-guard");
  }, [setCurrentWorkspace]);
  
  const { data: metrics } = useQuery<any>({
    queryKey: ["/api/dashboard/metrics"],
    refetchInterval: 10000,
  });

  const { data: vulnerabilities = [] } = useQuery<any[]>({
    queryKey: ["/api/dashboard/vulnerabilities"],
    refetchInterval: 5000,
  });
  
  const allVulns = [...vulnerabilities];

  const criticalCount = vulnerabilities.filter(v => v.severity === "critical").length;
  const highCount = vulnerabilities.filter(v => v.severity === "high").length;
  const mediumCount = vulnerabilities.filter(v => v.severity === "medium").length;
  const totalRisk = criticalCount * 50000 + highCount * 15000 + mediumCount * 5000;

  return (
    <div className="min-h-screen bg-gradient-to-br from-slate-900 via-slate-800 to-slate-900 p-6 font-sans blue-guard-theme">
      <div className="absolute inset-0 bg-[radial-gradient(ellipse_at_top,_var(--tw-gradient-stops))] from-blue-900/20 via-transparent to-transparent pointer-events-none fixed" />
      
      <div className="relative z-10 space-y-6">
        <header className="flex items-center justify-between border-b border-blue-500/20 pb-6">
          <div className="flex items-center gap-4">
            <div className="relative p-3 bg-gradient-to-br from-blue-500/20 to-emerald-500/20 rounded-xl border border-blue-500/30">
              <Shield className="w-8 h-8 text-blue-400" />
            </div>
            <div>
              <h1 className="text-2xl font-bold bg-gradient-to-r from-blue-400 to-emerald-400 bg-clip-text text-transparent">
                BLUE-GUARD Strategy Center
              </h1>
              <p className="text-sm text-slate-400">
                Defensive Security Intelligence & Risk Management
              </p>
            </div>
          </div>

          <div className="flex items-center gap-4">
            <div className="flex items-center gap-2 px-4 py-2 bg-slate-800/80 border border-blue-500/30 rounded-xl backdrop-blur-sm">
              <Activity className="w-4 h-4 text-emerald-400" />
              <span className="text-slate-300 text-sm">
                System Status: <span className="text-emerald-400 font-semibold">Protected</span>
              </span>
            </div>
            <Badge className="bg-blue-600/20 text-blue-400 border border-blue-500/50">
              <Lock className="w-3 h-3 mr-1" />
              Enterprise Tier
            </Badge>
          </div>
        </header>

        <div className="grid grid-cols-4 gap-4">
          <MetricCard
            icon={Shield}
            label="Security Score"
            value={metrics?.securityScore || 78}
            suffix="/100"
            trend="+5%"
            trendUp
            color="blue"
          />
          <MetricCard
            icon={DollarSign}
            label="Risk Exposure"
            value={`$${(totalRisk / 1000).toFixed(0)}K`}
            trend="-12%"
            trendUp
            color="emerald"
          />
          <MetricCard
            icon={CheckCircle}
            label="Patched Issues"
            value={metrics?.patchedCount || 24}
            trend="+8"
            trendUp
            color="green"
          />
          <MetricCard
            icon={AlertCircle}
            label="Open Findings"
            value={vulnerabilities.length}
            trend={criticalCount > 0 ? "Action Required" : "Stable"}
            trendUp={criticalCount === 0}
            color={criticalCount > 0 ? "amber" : "slate"}
          />
        </div>

        <Tabs value={activeTab} onValueChange={setActiveTab} className="w-full">
          <TabsList className="bg-slate-800/50 border border-slate-700 p-1 rounded-xl w-full max-w-2xl">
            <TabsTrigger
              value="overview"
              className="flex-1 data-[state=active]:bg-blue-500/20 data-[state=active]:text-blue-400 rounded-lg"
            >
              <BarChart3 className="w-4 h-4 mr-2" />
              Overview
            </TabsTrigger>
            <TabsTrigger
              value="risk"
              className="flex-1 data-[state=active]:bg-blue-500/20 data-[state=active]:text-blue-400 rounded-lg"
            >
              <DollarSign className="w-4 h-4 mr-2" />
              Risk Analysis
            </TabsTrigger>
            <TabsTrigger
              value="patches"
              className="flex-1 data-[state=active]:bg-blue-500/20 data-[state=active]:text-blue-400 rounded-lg"
            >
              <Target className="w-4 h-4 mr-2" />
              Patch Tracker
            </TabsTrigger>
            <TabsTrigger
              value="compliance"
              className="flex-1 data-[state=active]:bg-blue-500/20 data-[state=active]:text-blue-400 rounded-lg"
            >
              <Scale className="w-4 h-4 mr-2" />
              Compliance
            </TabsTrigger>
            <TabsTrigger
              value="remediation"
              className="flex-1 data-[state=active]:bg-blue-500/20 data-[state=active]:text-blue-400 rounded-lg"
            >
              <Brain className="w-4 h-4 mr-2" />
              AI Advisor
            </TabsTrigger>
          </TabsList>

          <div className="mt-6">
            <TabsContent value="overview" className="space-y-6 mt-0">
              <div className="grid grid-cols-12 gap-6">
                <div className="col-span-8 space-y-6">
                  <Card className="bg-slate-800/50 border-slate-700 backdrop-blur-xl">
                    <CardHeader className="border-b border-slate-700">
                      <div className="flex items-center justify-between">
                        <div className="flex items-center gap-2">
                          <TrendingUp className="w-5 h-5 text-blue-400" />
                          <CardTitle className="text-slate-200">Executive Summary</CardTitle>
                        </div>
                        <Button variant="outline" size="sm" className="text-xs">
                          <FileText className="w-3 h-3 mr-1" />
                          Generate Report
                        </Button>
                      </div>
                    </CardHeader>
                    <CardContent className="p-6">
                      <div className="grid grid-cols-3 gap-6">
                        <div className="space-y-2">
                          <p className="text-xs text-slate-500 uppercase tracking-wider">
                            Total Vulnerabilities
                          </p>
                          <p className="text-4xl font-bold text-slate-200">
                            {vulnerabilities.length}
                          </p>
                          <div className="flex gap-2">
                            <Badge variant="destructive" className="text-[10px]">
                              {criticalCount} Critical
                            </Badge>
                            <Badge className="bg-orange-500/20 text-orange-400 text-[10px]">
                              {highCount} High
                            </Badge>
                          </div>
                        </div>
                        <div className="space-y-2">
                          <p className="text-xs text-slate-500 uppercase tracking-wider">
                            Mean Time to Remediate
                          </p>
                          <p className="text-4xl font-bold text-slate-200">
                            4.2<span className="text-lg text-slate-500">days</span>
                          </p>
                          <Badge className="bg-emerald-500/20 text-emerald-400 text-[10px]">
                            15% faster than avg
                          </Badge>
                        </div>
                        <div className="space-y-2">
                          <p className="text-xs text-slate-500 uppercase tracking-wider">
                            Compliance Score
                          </p>
                          <p className="text-4xl font-bold text-slate-200">
                            92<span className="text-lg text-slate-500">%</span>
                          </p>
                          <Badge className="bg-blue-500/20 text-blue-400 text-[10px]">
                            PCI-DSS Compliant
                          </Badge>
                        </div>
                      </div>
                    </CardContent>
                  </Card>

                  <div className="grid grid-cols-2 gap-6">
                    <Card className="bg-slate-800/50 border-slate-700 backdrop-blur-xl">
                      <CardHeader className="border-b border-slate-700 py-3">
                        <CardTitle className="text-sm text-slate-300">Risk Distribution</CardTitle>
                      </CardHeader>
                      <CardContent className="p-4">
                        <div className="space-y-3">
                          {[
                            { label: "Critical", count: criticalCount, color: "bg-red-500", percent: (criticalCount / Math.max(vulnerabilities.length, 1)) * 100 },
                            { label: "High", count: highCount, color: "bg-orange-500", percent: (highCount / Math.max(vulnerabilities.length, 1)) * 100 },
                            { label: "Medium", count: mediumCount, color: "bg-yellow-500", percent: (mediumCount / Math.max(vulnerabilities.length, 1)) * 100 },
                            { label: "Low", count: vulnerabilities.filter(v => v.severity === "low").length, color: "bg-green-500", percent: (vulnerabilities.filter(v => v.severity === "low").length / Math.max(vulnerabilities.length, 1)) * 100 },
                          ].map(item => (
                            <div key={item.label} className="space-y-1">
                              <div className="flex justify-between text-xs">
                                <span className="text-slate-400">{item.label}</span>
                                <span className="text-slate-300 font-medium">{item.count}</span>
                              </div>
                              <div className="h-2 bg-slate-700 rounded-full overflow-hidden">
                                <div
                                  className={`h-full ${item.color} rounded-full transition-all duration-500`}
                                  style={{ width: `${Math.max(item.percent, 2)}%` }}
                                />
                              </div>
                            </div>
                          ))}
                        </div>
                      </CardContent>
                    </Card>

                    <Card className="bg-slate-800/50 border-slate-700 backdrop-blur-xl">
                      <CardHeader className="border-b border-slate-700 py-3">
                        <CardTitle className="text-sm text-slate-300">Top Recommendations</CardTitle>
                      </CardHeader>
                      <CardContent className="p-4">
                        <div className="space-y-2">
                          {[
                            "Update TLS certificates before expiration",
                            "Enable Web Application Firewall",
                            "Implement rate limiting on API endpoints",
                            "Review access control policies",
                          ].map((rec, i) => (
                            <div
                              key={i}
                              className="flex items-start gap-2 p-2 bg-slate-700/30 rounded-lg"
                            >
                              <Sparkles className="w-4 h-4 text-blue-400 mt-0.5 shrink-0" />
                              <span className="text-xs text-slate-300">{rec}</span>
                            </div>
                          ))}
                        </div>
                      </CardContent>
                    </Card>
                  </div>
                </div>

                <div className="col-span-4 space-y-6">
                  <SecurityScoreCard
                    score={syncMetrics?.securityScore || metrics?.securityScore || 78}
                    trend="up"
                    trendValue={5}
                    lastScan="2 hours ago"
                  />
                  
                  <Card className="bg-slate-800/50 border-red-500/20 backdrop-blur-xl">
                    <CardHeader className="border-b border-red-500/20 py-3">
                      <div className="flex items-center justify-between">
                        <div className="flex items-center gap-2">
                          <Zap className="w-4 h-4 text-red-400" />
                          <CardTitle className="text-sm text-red-400">RED-OPS Intel Feed</CardTitle>
                        </div>
                        <Badge variant="outline" className="border-red-500/30 text-red-400 text-[9px]">
                          <ArrowDownRight className="w-3 h-3 mr-1" />
                          SYNCED
                        </Badge>
                      </div>
                    </CardHeader>
                    <CardContent className="p-4">
                      <ScrollArea className="h-[180px]">
                        {defenseTickets.length === 0 ? (
                          <p className="text-xs text-slate-500 text-center py-4">No RED-OPS findings synced yet</p>
                        ) : (
                          <div className="space-y-2">
                            {defenseTickets.slice(0, 6).map((ticket, i) => (
                              <div key={ticket.id || i} className="p-2 bg-slate-900/50 rounded-lg border border-slate-700">
                                <div className="flex items-center justify-between mb-1">
                                  <Badge variant="outline" className={`text-[9px] ${
                                    ticket.severity === "critical" ? "border-red-500/50 text-red-400" :
                                    ticket.severity === "high" ? "border-orange-500/50 text-orange-400" :
                                    "border-yellow-500/50 text-yellow-400"
                                  }`}>
                                    {ticket.priority}
                                  </Badge>
                                  <span className="text-[9px] text-slate-600">${ticket.estimatedCost.toLocaleString()}</span>
                                </div>
                                <p className="text-xs text-slate-300 truncate">{ticket.title.replace("Defense Ticket: ", "")}</p>
                                <p className="text-[10px] text-slate-500 mt-1">{ticket.source}</p>
                              </div>
                            ))}
                          </div>
                        )}
                      </ScrollArea>
                    </CardContent>
                  </Card>
                  
                  <Card className="bg-slate-800/50 border-slate-700 backdrop-blur-xl">
                    <CardHeader className="border-b border-slate-700 py-3">
                      <div className="flex items-center gap-2">
                        <Users className="w-4 h-4 text-blue-400" />
                        <CardTitle className="text-sm text-slate-300">Team Activity</CardTitle>
                      </div>
                    </CardHeader>
                    <CardContent className="p-4 space-y-3">
                      {[
                        { user: "Security Team", action: "Patched CVE-2024-1234", time: "2h ago" },
                        { user: "DevOps", action: "Updated firewall rules", time: "5h ago" },
                        { user: "Compliance", action: "Generated SOC2 report", time: "1d ago" },
                      ].map((activity, i) => (
                        <div key={i} className="flex items-center justify-between p-2 bg-slate-700/30 rounded-lg">
                          <div>
                            <p className="text-xs font-medium text-slate-300">{activity.user}</p>
                            <p className="text-[10px] text-slate-500">{activity.action}</p>
                          </div>
                          <span className="text-[10px] text-slate-500">{activity.time}</span>
                        </div>
                      ))}
                    </CardContent>
                  </Card>
                </div>
              </div>
            </TabsContent>

            <TabsContent value="risk" className="mt-0">
              <FinancialImpactCalculator vulnerabilities={vulnerabilities} />
            </TabsContent>

            <TabsContent value="patches" className="mt-0">
              <PatchManagementTracker vulnerabilities={vulnerabilities} />
            </TabsContent>

            <TabsContent value="compliance" className="mt-0">
              <ComplianceRadar vulnerabilities={vulnerabilities} />
            </TabsContent>

            <TabsContent value="remediation" className="mt-0">
              <AIRemediationBot vulnerabilities={vulnerabilities} />
            </TabsContent>
          </div>
        </Tabs>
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
  trendUp,
  color,
}: {
  icon: any;
  label: string;
  value: string | number;
  suffix?: string;
  trend: string;
  trendUp: boolean;
  color: string;
}) {
  const colorMap: Record<string, string> = {
    blue: "from-blue-500/10 to-blue-900/5 border-blue-500/20",
    emerald: "from-emerald-500/10 to-emerald-900/5 border-emerald-500/20",
    green: "from-green-500/10 to-green-900/5 border-green-500/20",
    amber: "from-amber-500/10 to-amber-900/5 border-amber-500/20",
    slate: "from-slate-500/10 to-slate-900/5 border-slate-500/20",
  };

  const iconColorMap: Record<string, string> = {
    blue: "text-blue-400",
    emerald: "text-emerald-400",
    green: "text-green-400",
    amber: "text-amber-400",
    slate: "text-slate-400",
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
            <Badge
              variant="outline"
              className={`text-[10px] ${
                trendUp
                  ? "border-emerald-500/50 text-emerald-400"
                  : "border-amber-500/50 text-amber-400"
              }`}
            >
              {trend}
            </Badge>
          </div>
          <div className={`p-2 rounded-lg bg-slate-800/50`}>
            <Icon className={`w-5 h-5 ${iconColorMap[color]}`} />
          </div>
        </div>
      </CardContent>
    </Card>
  );
}
