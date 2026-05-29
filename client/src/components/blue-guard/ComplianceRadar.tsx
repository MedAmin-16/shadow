import { useMemo } from "react";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Progress } from "@/components/ui/progress";
import {
  Scale,
  Shield,
  FileText,
  AlertTriangle,
  CheckCircle,
  XCircle,
  Download,
  Calendar,
  TrendingUp,
  Building,
} from "lucide-react";
import {
  RadarChart,
  PolarGrid,
  PolarAngleAxis,
  PolarRadiusAxis,
  Radar,
  ResponsiveContainer,
  Legend,
} from "recharts";

interface Vulnerability {
  id: string;
  title: string;
  severity: "critical" | "high" | "medium" | "low" | "info";
  cve?: string;
}

interface ComplianceRadarProps {
  vulnerabilities: Vulnerability[];
}

const frameworks = [
  { id: "pci-dss", name: "PCI-DSS", fullName: "Payment Card Industry Data Security Standard", icon: Shield },
  { id: "iso-27001", name: "ISO 27001", fullName: "Information Security Management", icon: FileText },
  { id: "gdpr", name: "GDPR", fullName: "General Data Protection Regulation", icon: Scale },
  { id: "soc2", name: "SOC 2", fullName: "Service Organization Control 2", icon: Building },
  { id: "hipaa", name: "HIPAA", fullName: "Health Insurance Portability & Accountability", icon: Shield },
  { id: "nist", name: "NIST CSF", fullName: "NIST Cybersecurity Framework", icon: FileText },
];

const controlCategories = [
  "Access Control",
  "Encryption",
  "Logging & Monitoring",
  "Incident Response",
  "Data Protection",
  "Network Security",
];

export function ComplianceRadar({ vulnerabilities }: ComplianceRadarProps) {
  const complianceScores = useMemo(() => {
    const criticalCount = vulnerabilities.filter(v => v.severity === "critical").length;
    const highCount = vulnerabilities.filter(v => v.severity === "high").length;
    const mediumCount = vulnerabilities.filter(v => v.severity === "medium").length;
    const lowCount = vulnerabilities.filter(v => v.severity === "low").length;

    const baseScore = 100 - (criticalCount * 15 + highCount * 8 + mediumCount * 3 + lowCount * 0.5);
    const clampedBase = Math.max(20, Math.min(100, baseScore));

    const frameworkPenalties = [0, 2, -3, 1, -2, 3];
    const frameworkDates = [30, 45, 60, 15, 90, 25];

    return frameworks.map((framework, i) => {
      const score = Math.max(30, Math.min(100, clampedBase + frameworkPenalties[i]));
      const passing = Math.round((score / 100) * 35);
      return {
        ...framework,
        score,
        passingControls: passing,
        totalControls: 35,
        lastAudit: new Date(Date.now() - frameworkDates[i] * 86400000).toLocaleDateString(),
        status: score > 80 ? "compliant" : score > 60 ? "partial" : "non-compliant",
      };
    });
  }, [vulnerabilities]);

  const radarData = useMemo(() => {
    const criticalCount = vulnerabilities.filter(v => v.severity === "critical").length;
    const highCount = vulnerabilities.filter(v => v.severity === "high").length;
    const mediumCount = vulnerabilities.filter(v => v.severity === "medium").length;
    const baseScore = Math.max(30, Math.min(95, 100 - (criticalCount * 15 + highCount * 8 + mediumCount * 3)));
    const categoryOffsets = [0, 5, -5, 3, -3, 8];
    const industryOffsets = [72, 75, 68, 74, 70, 73];

    return controlCategories.map((category, i) => ({
      category,
      current: Math.max(20, Math.min(100, baseScore + categoryOffsets[i])),
      target: 95,
      industry: industryOffsets[i],
    }));
  }, [vulnerabilities]);

  const overallScore = useMemo(() => {
    return Math.round(complianceScores.reduce((acc, f) => acc + f.score, 0) / complianceScores.length);
  }, [complianceScores]);

  const getStatusBadge = (status: string) => {
    switch (status) {
      case "compliant":
        return (
          <Badge className="bg-emerald-500/20 text-emerald-400 border-emerald-500/30">
            <CheckCircle className="w-3 h-3 mr-1" />
            Compliant
          </Badge>
        );
      case "partial":
        return (
          <Badge className="bg-yellow-500/20 text-yellow-400 border-yellow-500/30">
            <AlertTriangle className="w-3 h-3 mr-1" />
            Partial
          </Badge>
        );
      default:
        return (
          <Badge className="bg-red-500/20 text-red-400 border-red-500/30">
            <XCircle className="w-3 h-3 mr-1" />
            Non-Compliant
          </Badge>
        );
    }
  };

  return (
    <div className="space-y-6">
      <div className="grid grid-cols-12 gap-6">
        <div className="col-span-5">
          <Card className="bg-slate-800/50 border-slate-700 backdrop-blur-xl h-full">
            <CardHeader className="border-b border-slate-700">
              <div className="flex items-center justify-between">
                <div className="flex items-center gap-3">
                  <div className="p-2 bg-purple-500/20 rounded-lg">
                    <Scale className="w-5 h-5 text-purple-400" />
                  </div>
                  <div>
                    <CardTitle className="text-slate-200">Compliance Radar</CardTitle>
                    <p className="text-xs text-slate-500 mt-1">
                      Security control coverage by category
                    </p>
                  </div>
                </div>
              </div>
            </CardHeader>
            <CardContent className="p-4">
              <div className="h-[350px]">
                <ResponsiveContainer width="100%" height="100%">
                  <RadarChart cx="50%" cy="50%" outerRadius="75%" data={radarData}>
                    <PolarGrid stroke="#334155" />
                    <PolarAngleAxis
                      dataKey="category"
                      tick={{ fill: "#94a3b8", fontSize: 10 }}
                    />
                    <PolarRadiusAxis
                      angle={30}
                      domain={[0, 100]}
                      tick={{ fill: "#64748b", fontSize: 9 }}
                    />
                    <Radar
                      name="Current"
                      dataKey="current"
                      stroke="#3b82f6"
                      fill="#3b82f6"
                      fillOpacity={0.3}
                    />
                    <Radar
                      name="Target"
                      dataKey="target"
                      stroke="#10b981"
                      fill="#10b981"
                      fillOpacity={0.1}
                      strokeDasharray="5 5"
                    />
                    <Radar
                      name="Industry Avg"
                      dataKey="industry"
                      stroke="#8b5cf6"
                      fill="#8b5cf6"
                      fillOpacity={0.1}
                    />
                    <Legend
                      wrapperStyle={{ fontSize: "10px" }}
                      formatter={(value) => (
                        <span style={{ color: "#94a3b8" }}>{value}</span>
                      )}
                    />
                  </RadarChart>
                </ResponsiveContainer>
              </div>

              <div className="mt-4 p-3 bg-slate-900/50 rounded-lg border border-slate-700">
                <div className="flex items-center justify-between mb-2">
                  <span className="text-xs text-slate-400">Overall Compliance Score</span>
                  <span className={`text-lg font-bold ${
                    overallScore >= 80 ? "text-emerald-400" :
                    overallScore >= 60 ? "text-yellow-400" : "text-red-400"
                  }`}>
                    {overallScore}%
                  </span>
                </div>
                <Progress
                  value={overallScore}
                  className="h-2 bg-slate-700"
                />
              </div>
            </CardContent>
          </Card>
        </div>

        <div className="col-span-7">
          <Card className="bg-slate-800/50 border-slate-700 backdrop-blur-xl">
            <CardHeader className="border-b border-slate-700">
              <div className="flex items-center justify-between">
                <div className="flex items-center gap-3">
                  <div className="p-2 bg-blue-500/20 rounded-lg">
                    <FileText className="w-5 h-5 text-blue-400" />
                  </div>
                  <div>
                    <CardTitle className="text-slate-200">Framework Compliance Status</CardTitle>
                    <p className="text-xs text-slate-500 mt-1">
                      Alignment with major security standards
                    </p>
                  </div>
                </div>
                <Button variant="outline" size="sm" className="text-xs">
                  <Download className="w-3 h-3 mr-1" />
                  Export All Reports
                </Button>
              </div>
            </CardHeader>
            <CardContent className="p-4">
              <div className="space-y-4">
                {complianceScores.map((framework) => (
                  <div
                    key={framework.id}
                    className="p-4 bg-slate-900/50 rounded-xl border border-slate-700 hover:border-slate-600 transition-colors"
                  >
                    <div className="flex items-start justify-between mb-3">
                      <div className="flex items-center gap-3">
                        <div className={`p-2 rounded-lg ${
                          framework.status === "compliant" ? "bg-emerald-500/20" :
                          framework.status === "partial" ? "bg-yellow-500/20" : "bg-red-500/20"
                        }`}>
                          <framework.icon className={`w-4 h-4 ${
                            framework.status === "compliant" ? "text-emerald-400" :
                            framework.status === "partial" ? "text-yellow-400" : "text-red-400"
                          }`} />
                        </div>
                        <div>
                          <p className="text-sm font-medium text-slate-200">{framework.name}</p>
                          <p className="text-[10px] text-slate-500">{framework.fullName}</p>
                        </div>
                      </div>
                      {getStatusBadge(framework.status)}
                    </div>

                    <div className="grid grid-cols-3 gap-4">
                      <div>
                        <p className="text-[10px] text-slate-500 uppercase tracking-wider mb-1">
                          Compliance Score
                        </p>
                        <div className="flex items-center gap-2">
                          <span className={`text-lg font-bold ${
                            framework.score >= 80 ? "text-emerald-400" :
                            framework.score >= 60 ? "text-yellow-400" : "text-red-400"
                          }`}>
                            {Math.round(framework.score)}%
                          </span>
                          <TrendingUp className="w-3 h-3 text-emerald-400" />
                        </div>
                      </div>
                      <div>
                        <p className="text-[10px] text-slate-500 uppercase tracking-wider mb-1">
                          Passing Controls
                        </p>
                        <span className="text-sm text-slate-300">
                          {framework.passingControls}/{framework.totalControls}
                        </span>
                      </div>
                      <div>
                        <p className="text-[10px] text-slate-500 uppercase tracking-wider mb-1">
                          Last Audit
                        </p>
                        <div className="flex items-center gap-1 text-sm text-slate-300">
                          <Calendar className="w-3 h-3" />
                          {framework.lastAudit}
                        </div>
                      </div>
                    </div>

                    <div className="mt-3">
                      <Progress
                        value={framework.score}
                        className="h-1.5 bg-slate-700"
                      />
                    </div>
                  </div>
                ))}
              </div>
            </CardContent>
          </Card>
        </div>
      </div>

      <Card className="bg-slate-800/50 border-slate-700 backdrop-blur-xl">
        <CardHeader className="border-b border-slate-700 py-3">
          <div className="flex items-center justify-between">
            <CardTitle className="text-sm text-slate-300">Compliance Gaps Analysis</CardTitle>
            <Badge variant="outline" className="text-[10px]">
              {vulnerabilities.filter(v => v.severity === "critical" || v.severity === "high").length} Critical Gaps
            </Badge>
          </div>
        </CardHeader>
        <CardContent className="p-4">
          <div className="grid grid-cols-3 gap-4">
            {[
              {
                title: "Missing Encryption",
                description: "Data at rest encryption not enabled for all sensitive databases",
                frameworks: ["PCI-DSS", "HIPAA", "GDPR"],
                priority: "critical",
              },
              {
                title: "Incomplete Logging",
                description: "Security events not captured for all authentication endpoints",
                frameworks: ["SOC 2", "ISO 27001"],
                priority: "high",
              },
              {
                title: "Access Review Pending",
                description: "Quarterly access review not completed for privileged accounts",
                frameworks: ["SOC 2", "PCI-DSS"],
                priority: "medium",
              },
            ].map((gap, i) => (
              <div
                key={i}
                className={`p-4 rounded-lg border ${
                  gap.priority === "critical" ? "bg-red-500/5 border-red-500/20" :
                  gap.priority === "high" ? "bg-orange-500/5 border-orange-500/20" :
                  "bg-yellow-500/5 border-yellow-500/20"
                }`}
              >
                <div className="flex items-center gap-2 mb-2">
                  <AlertTriangle className={`w-4 h-4 ${
                    gap.priority === "critical" ? "text-red-400" :
                    gap.priority === "high" ? "text-orange-400" : "text-yellow-400"
                  }`} />
                  <span className="text-sm font-medium text-slate-200">{gap.title}</span>
                </div>
                <p className="text-xs text-slate-400 mb-3">{gap.description}</p>
                <div className="flex flex-wrap gap-1">
                  {gap.frameworks.map((fw) => (
                    <Badge key={fw} variant="outline" className="text-[9px] border-slate-600">
                      {fw}
                    </Badge>
                  ))}
                </div>
              </div>
            ))}
          </div>
        </CardContent>
      </Card>
    </div>
  );
}
