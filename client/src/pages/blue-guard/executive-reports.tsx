import { useState } from "react";
import { apiRequest } from "@/lib/queryClient";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { ScrollArea } from "@/components/ui/scroll-area";
import { useWorkspaceSync } from "@/contexts/WorkspaceSyncContext";
import { useToast } from "@/hooks/use-toast";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";
import { Label } from "@/components/ui/label";
import {
  FileText,
  Download,
  Brain,
  TrendingUp,
  TrendingDown,
  DollarSign,
  Shield,
  AlertTriangle,
  CheckCircle,
  Clock,
  BarChart3,
  PieChart,
  Send,
  Sparkles,
  MessageSquare,
  Loader2,
} from "lucide-react";

export default function ExecutiveReports() {
  const context = useWorkspaceSync();
  const { vulnerabilities = [], metrics, defenseTickets = [], translateToBusinessTerms } = context || {};
  const { toast } = useToast();
  const [selectedReport, setSelectedReport] = useState<string | null>(null);
  const [aiExplanation, setAiExplanation] = useState<string>("");
  const [isGenerating, setIsGenerating] = useState(false);
  const [isScheduleDialogOpen, setIsScheduleDialogOpen] = useState(false);
  const [selectedFrequency, setSelectedFrequency] = useState<string>("");
  const [isSchedulingReport, setIsSchedulingReport] = useState(false);

  const handleScheduleReport = () => {
    if (!selectedFrequency) return;
    setIsSchedulingReport(true);
    setTimeout(() => {
      setIsSchedulingReport(false);
      setIsScheduleDialogOpen(false);
      toast({
        title: "[SYSTEM] Executive Briefing Scheduled",
        description: `Reports will be delivered ${selectedFrequency}.`,
      });
      setSelectedFrequency("");
    }, 1500);
  };

  if (!context) return null;

  const generateAIExplanation = async (vuln: any) => {
    setIsGenerating(true);
    setAiExplanation("");
    try {
      const res = await apiRequest("POST", "/api/executive-reports/explain", {
        title: vuln.title,
        severity: vuln.severity,
        description: vuln.description,
        vector: vuln.vector,
        impact: vuln.impact,
        financialLoss: vuln.financialLoss,
      });
      const data = await res.json();
      setAiExplanation(data.explanation ?? "Unable to generate explanation.");
    } catch (err) {
      setAiExplanation("Failed to generate AI explanation. Please try again.");
    } finally {
      setIsGenerating(false);
    }
  };

  const reportTypes = [
    { id: "executive", title: "Executive Summary", icon: BarChart3, description: "High-level overview for C-suite" },
    { id: "technical", title: "Technical Report", icon: FileText, description: "Detailed findings for security teams" },
    { id: "compliance", title: "Compliance Report", icon: Shield, description: "Regulatory compliance status" },
    { id: "financial", title: "Financial Impact", icon: DollarSign, description: "Risk exposure analysis" },
  ];

  return (
    <div className="min-h-full bg-gradient-to-br from-slate-950 via-slate-900 to-slate-950 p-6">
      <Dialog open={isScheduleDialogOpen} onOpenChange={setIsScheduleDialogOpen}>
        <DialogContent className="bg-slate-900 border-slate-700">
          <DialogHeader>
            <DialogTitle className="text-slate-200">Schedule Executive Report</DialogTitle>
            <DialogDescription className="text-slate-400">
              Choose how often you want to receive executive security briefings.
            </DialogDescription>
          </DialogHeader>
          <div className="py-4">
            <Label htmlFor="frequency" className="text-slate-300 mb-2 block">Reporting Frequency</Label>
            <Select value={selectedFrequency} onValueChange={setSelectedFrequency}>
              <SelectTrigger className="bg-slate-800 border-slate-600 text-slate-200" data-testid="select-frequency">
                <SelectValue placeholder="Select frequency" />
              </SelectTrigger>
              <SelectContent className="bg-slate-800 border-slate-600">
                <SelectItem value="Daily" className="text-slate-200">Daily</SelectItem>
                <SelectItem value="Weekly" className="text-slate-200">Weekly</SelectItem>
                <SelectItem value="Monthly" className="text-slate-200">Monthly</SelectItem>
              </SelectContent>
            </Select>
          </div>
          <DialogFooter>
            <Button 
              variant="outline" 
              onClick={() => setIsScheduleDialogOpen(false)}
              className="border-slate-600 text-slate-300"
            >
              Cancel
            </Button>
            <Button 
              onClick={handleScheduleReport}
              disabled={!selectedFrequency || isSchedulingReport}
              className="bg-gradient-to-r from-blue-600 to-purple-600"
              data-testid="button-confirm-schedule"
            >
              {isSchedulingReport ? (
                <>
                  <Loader2 className="w-4 h-4 mr-2 animate-spin" />
                  Scheduling...
                </>
              ) : (
                "Confirm"
              )}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>

      <div className="space-y-6">
        <header className="flex items-center justify-between border-b border-blue-500/20 pb-4">
          <div className="flex items-center gap-4">
            <div className="p-3 bg-gradient-to-br from-blue-500/20 to-purple-500/20 rounded-xl border border-blue-500/30">
              <FileText className="w-6 h-6 text-blue-400" />
            </div>
            <div>
              <h1 className="text-xl font-bold bg-gradient-to-r from-blue-400 to-purple-400 bg-clip-text text-transparent">
                Executive Reports
              </h1>
              <p className="text-sm text-slate-400">
                AI-Powered Security Intelligence for Decision Makers
              </p>
            </div>
          </div>
          <div className="flex items-center gap-3">
            <Button variant="outline" className="border-blue-500/30 text-blue-400 hover:bg-blue-500/10">
              <Download className="w-4 h-4 mr-2" />
              Export All
            </Button>
            <Button 
              className="bg-gradient-to-r from-blue-600 to-purple-600 hover:from-blue-500 hover:to-purple-500"
              onClick={() => setIsScheduleDialogOpen(true)}
              data-testid="button-schedule-report"
            >
              <Send className="w-4 h-4 mr-2" />
              Schedule Report
            </Button>
          </div>
        </header>

        <div className="grid grid-cols-4 gap-4">
          <MetricCard
            icon={Shield}
            label="Security Score"
            value={metrics.securityScore}
            suffix="/100"
            trend={metrics.securityScore >= 70 ? "up" : "down"}
            trendValue={metrics.securityScore >= 70 ? "+5%" : "-3%"}
          />
          <MetricCard
            icon={DollarSign}
            label="Risk Exposure"
            value={`$${(metrics.riskExposure / 1000).toFixed(0)}K`}
            trend="down"
            trendValue="-12%"
          />
          <MetricCard
            icon={CheckCircle}
            label="Resolved Issues"
            value={metrics.patchedCount}
            trend="up"
            trendValue="+8"
          />
          <MetricCard
            icon={Clock}
            label="Avg. Resolution"
            value={`${metrics.meanTimeToRemediate}d`}
            trend="up"
            trendValue="-1.2d"
          />
        </div>

        <div className="grid grid-cols-12 gap-6">
          <div className="col-span-4">
            <Card className="bg-slate-900/50 border-slate-700 backdrop-blur-xl h-full">
              <CardHeader className="border-b border-slate-700">
                <CardTitle className="text-slate-200 flex items-center gap-2">
                  <PieChart className="w-5 h-5 text-blue-400" />
                  Report Types
                </CardTitle>
              </CardHeader>
              <CardContent className="p-4 space-y-3">
                {reportTypes.map((report) => (
                  <div
                    key={report.id}
                    onClick={() => setSelectedReport(report.id)}
                    className={`p-4 rounded-xl border cursor-pointer transition-all ${
                      selectedReport === report.id
                        ? "bg-blue-500/15 border-blue-500/50"
                        : "bg-slate-800/50 border-slate-700 hover:border-slate-600"
                    }`}
                    data-testid={`report-type-${report.id}`}
                  >
                    <div className="flex items-center gap-3">
                      <div className={`p-2 rounded-lg ${
                        selectedReport === report.id ? "bg-blue-500/20" : "bg-slate-700"
                      }`}>
                        <report.icon className={`w-5 h-5 ${
                          selectedReport === report.id ? "text-blue-400" : "text-slate-400"
                        }`} />
                      </div>
                      <div>
                        <h3 className={`font-medium ${
                          selectedReport === report.id ? "text-blue-400" : "text-slate-200"
                        }`}>{report.title}</h3>
                        <p className="text-xs text-slate-500">{report.description}</p>
                      </div>
                    </div>
                  </div>
                ))}
              </CardContent>
            </Card>
          </div>

          <div className="col-span-8 space-y-6">
            <Card className="bg-slate-900/50 border-slate-700 backdrop-blur-xl">
              <CardHeader className="border-b border-slate-700">
                <div className="flex items-center justify-between">
                  <CardTitle className="text-slate-200 flex items-center gap-2">
                    <Brain className="w-5 h-5 text-purple-400" />
                    AI Security Advisor
                  </CardTitle>
                  <Badge className="bg-purple-500/20 text-purple-400 border-purple-500/30">
                    <Sparkles className="w-3 h-3 mr-1" />
                    Agent 10 Active
                  </Badge>
                </div>
              </CardHeader>
              <CardContent className="p-4">
                <p className="text-sm text-slate-400 mb-4">
                  Select a vulnerability below to receive an AI-generated business explanation and remediation guidance.
                </p>
                
                <ScrollArea className="h-[200px] mb-4">
                  <div className="space-y-2">
                    {vulnerabilities.slice(0, 10).map((vuln: any, i: number) => (
                      <div
                        key={vuln.id || i}
                        onClick={() => generateAIExplanation(vuln)}
                        className="flex items-center justify-between p-3 bg-slate-800/50 rounded-lg border border-slate-700 cursor-pointer hover:border-purple-500/30 transition-colors"
                        data-testid={`ai-vuln-${i}`}
                      >
                        <div className="flex items-center gap-3">
                          <Badge
                            className={`text-[10px] ${
                              vuln.severity === "critical"
                                ? "bg-red-500/20 text-red-400 border-red-500/30"
                                : vuln.severity === "high"
                                ? "bg-orange-500/20 text-orange-400 border-orange-500/30"
                                : "bg-yellow-500/20 text-yellow-400 border-yellow-500/30"
                            }`}
                          >
                            {vuln.severity?.toUpperCase()}
                          </Badge>
                          <span className="text-sm text-slate-300 truncate max-w-[300px]">
                            {vuln.title}
                          </span>
                        </div>
                        <Button
                          variant="ghost"
                          size="sm"
                          className="text-purple-400 hover:text-purple-300 hover:bg-purple-500/10"
                        >
                          <MessageSquare className="w-4 h-4 mr-1" />
                          Explain
                        </Button>
                      </div>
                    ))}
                  </div>
                </ScrollArea>

                {isGenerating ? (
                  <div className="p-6 bg-slate-800/50 rounded-xl border border-slate-700 text-center">
                    <Brain className="w-8 h-8 text-purple-400 mx-auto mb-3 animate-pulse" />
                    <p className="text-slate-400">AI Agent is analyzing the vulnerability...</p>
                  </div>
                ) : aiExplanation ? (
                  <div className="p-4 bg-gradient-to-br from-purple-500/10 to-blue-500/10 rounded-xl border border-purple-500/20">
                    <div className="flex items-center gap-2 mb-3">
                      <Sparkles className="w-4 h-4 text-purple-400" />
                      <span className="text-sm font-medium text-purple-400">AI Business Analysis</span>
                    </div>
                    <div className="prose prose-sm prose-invert max-w-none">
                      {aiExplanation.split('\n').map((line, i) => (
                        <p key={i} className={`text-sm mb-2 ${
                          line.startsWith('**') ? 'text-slate-200 font-medium' : 'text-slate-400'
                        }`}>
                          {line.replace(/\*\*/g, '')}
                        </p>
                      ))}
                    </div>
                  </div>
                ) : (
                  <div className="p-6 bg-slate-800/30 rounded-xl border border-dashed border-slate-700 text-center">
                    <MessageSquare className="w-8 h-8 text-slate-600 mx-auto mb-3" />
                    <p className="text-slate-500">Click on a vulnerability to get AI-powered business insights</p>
                  </div>
                )}
              </CardContent>
            </Card>

            <Card className="bg-slate-900/50 border-slate-700 backdrop-blur-xl">
              <CardHeader className="border-b border-slate-700">
                <CardTitle className="text-slate-200 flex items-center gap-2">
                  <AlertTriangle className="w-5 h-5 text-amber-400" />
                  Defense Tickets (Auto-Generated)
                </CardTitle>
              </CardHeader>
              <CardContent className="p-4">
                <ScrollArea className="h-[200px]">
                  <div className="space-y-3">
                    {defenseTickets.slice(0, 5).map((ticket, i) => (
                      <div
                        key={ticket.id}
                        className="p-4 bg-slate-800/50 rounded-lg border border-slate-700"
                      >
                        <div className="flex items-center justify-between mb-2">
                          <div className="flex items-center gap-2">
                            <Badge className={`text-[10px] ${
                              ticket.severity === "critical"
                                ? "bg-red-500/20 text-red-400"
                                : ticket.severity === "high"
                                ? "bg-orange-500/20 text-orange-400"
                                : "bg-yellow-500/20 text-yellow-400"
                            }`}>
                              {ticket.severity.toUpperCase()}
                            </Badge>
                            <span className="text-sm font-medium text-slate-200">
                              {ticket.title}
                            </span>
                          </div>
                          <Badge variant="outline" className="border-blue-500/30 text-blue-400 text-[10px]">
                            ${ticket.estimatedCost.toLocaleString()}
                          </Badge>
                        </div>
                        <p className="text-xs text-slate-400 line-clamp-2">
                          {ticket.businessImpact}
                        </p>
                        <div className="mt-2 flex items-center gap-2">
                          <Badge variant="outline" className={`text-[10px] ${
                            ticket.status === "open" 
                              ? "border-amber-500/30 text-amber-400"
                              : ticket.status === "in_progress"
                              ? "border-blue-500/30 text-blue-400"
                              : "border-emerald-500/30 text-emerald-400"
                          }`}>
                            {ticket.status.replace("_", " ").toUpperCase()}
                          </Badge>
                          <span className="text-[10px] text-slate-600">
                            {ticket.remediationSteps.length} steps
                          </span>
                        </div>
                      </div>
                    ))}
                  </div>
                </ScrollArea>
              </CardContent>
            </Card>
          </div>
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
}: {
  icon: any;
  label: string;
  value: string | number;
  suffix?: string;
  trend: "up" | "down";
  trendValue: string;
}) {
  return (
    <Card className="bg-slate-900/50 border-slate-700 backdrop-blur-xl">
      <CardContent className="p-4">
        <div className="flex items-start justify-between">
          <div className="space-y-1">
            <p className="text-xs text-slate-500 uppercase tracking-wider">{label}</p>
            <div className="flex items-baseline gap-1">
              <span className="text-2xl font-bold text-slate-200">{value}</span>
              {suffix && <span className="text-sm text-slate-500">{suffix}</span>}
            </div>
            <div className={`flex items-center gap-1 text-xs ${
              trend === "up" ? "text-emerald-400" : "text-amber-400"
            }`}>
              {trend === "up" ? (
                <TrendingUp className="w-3 h-3" />
              ) : (
                <TrendingDown className="w-3 h-3" />
              )}
              {trendValue}
            </div>
          </div>
          <div className="p-2 rounded-lg bg-slate-800/50">
            <Icon className="w-5 h-5 text-blue-400" />
          </div>
        </div>
      </CardContent>
    </Card>
  );
}
