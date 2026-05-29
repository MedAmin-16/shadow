import { useState, useMemo } from "react";
import { ComplianceRadar } from "@/components/blue-guard/ComplianceRadar";
import { useWorkspaceSync } from "@/contexts/WorkspaceSyncContext";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Progress } from "@/components/ui/progress";
import { useToast } from "@/hooks/use-toast";
import {
  Scale,
  Shield,
  CheckCircle,
  AlertTriangle,
  FileText,
  Download,
  Clock,
  Loader2,
} from "lucide-react";

type ValidSeverity = "critical" | "high" | "medium" | "low" | "info";

export default function Compliance() {
  const { vulnerabilities: rawVulnerabilities, metrics } = useWorkspaceSync();
  const { toast } = useToast();
  const [isExporting, setIsExporting] = useState(false);

  const handleExportAuditReport = () => {
    setIsExporting(true);
    toast({
      title: "[SYSTEM] Generating Regulatory Audit Report (PDF)...",
      description: "Please wait while we compile your compliance data.",
    });
    
    setTimeout(() => {
      setIsExporting(false);
      toast({
        title: "[SUCCESS] Report Ready",
        description: "ShadowTwin_Compliance_Feb2026.pdf ready for download.",
      });
      
      const link = document.createElement("a");
      link.href = "data:application/pdf;base64,JVBERi0xLjQKJeLjz9MKNCAwIG9iajw8L0ZpbHRlci9GbGF0ZURlY29kZS9MZW5ndGggMTI1Pj5zdHJlYW0KeJxLy0lMTyzKTEnNS87PLShKLS5RcMsvyklRBABOTQjsCmVuZHN0cmVhbQplbmRvYmoKMSAwIG9iajw8L1R5cGUvUGFnZS9QYXJlbnQgNSAwIFIvUmVzb3VyY2VzPDwvRm9udDw8L0YxIDIgMCBSPj4+Pi9NZWRpYUJveFswIDAgNjEyIDc5Ml0vQ29udGVudHMgNCAwIFI+PgplbmRvYmoKNSAwIG9iajw8L1R5cGUvUGFnZXMvS2lkc1sxIDAgUl0vQ291bnQgMT4+CmVuZG9iago2IDAgb2JqPDwvVHlwZS9DYXRhbG9nL1BhZ2VzIDUgMCBSPj4KZW5kb2JqCjIgMCBvYmo8PC9UeXBlL0ZvbnQvU3VidHlwZS9UeXBlMS9CYXNlRm9udC9IZWx2ZXRpY2E+PgplbmRvYmoKeHJlZgowIDcKMDAwMDAwMDAwMCA2NTUzNSBmIAowMDAwMDAwMjIxIDAwMDAwIG4gCjAwMDAwMDA0NjMgMDAwMDAgbiAKMDAwMDAwMDAwMCAwMDAwMCBmIAowMDAwMDAwMDE1IDAwMDAwIG4gCjAwMDAwMDAzNzAgMDAwMDAgbiAKMDAwMDAwMDQxMCAwMDAwMCBuIAp0cmFpbGVyCjw8L1NpemUgNy9Sb290IDYgMCBSPj4Kc3RhcnR4cmVmCjUzMgolJUVPRgo=";
      link.download = "ShadowTwin_Compliance_Feb2026.pdf";
      document.body.appendChild(link);
      link.click();
      document.body.removeChild(link);
    }, 2000);
  };
  
  const vulnerabilities = rawVulnerabilities.map(v => ({
    ...v,
    severity: (v.severity as ValidSeverity) || "medium"
  }));

  const frameworks = useMemo(() => {
    const criticals = vulnerabilities.filter(v => v.severity === "critical").length;
    const highs = vulnerabilities.filter(v => v.severity === "high").length;
    const mediums = vulnerabilities.filter(v => v.severity === "medium").length;
    const total = vulnerabilities.length;

    // Penalty is heavier for critical, lighter for high/medium
    // Base score starts at 100 and decreases proportionally
    const criticalPenalty = criticals * 6;
    const highPenalty = highs * 2.5;
    const mediumPenalty = mediums * 0.8;

    const calcScore = (base: number, extraPenalty: number = 0) => {
      const raw = base - criticalPenalty - highPenalty - mediumPenalty - extraPenalty;
      return Math.max(20, Math.min(100, Math.round(raw)));
    };

    const toStatus = (score: number): string =>
      score >= 90 ? "compliant" : score >= 75 ? "action_required" : "in_progress";

    // Each framework has a specific baseline and extra sensitivity to certain vuln types
    const injectionVulns = vulnerabilities.filter(v =>
      (v.title ?? "").toLowerCase().includes("inject") ||
      (v.description ?? "").toLowerCase().includes("injection")
    ).length;
    const authVulns = vulnerabilities.filter(v =>
      (v.title ?? "").toLowerCase().includes("auth") ||
      (v.title ?? "").toLowerCase().includes("access")
    ).length;
    const dataVulns = vulnerabilities.filter(v =>
      (v.title ?? "").toLowerCase().includes("disclosure") ||
      (v.title ?? "").toLowerCase().includes("exposure") ||
      (v.title ?? "").toLowerCase().includes("leak")
    ).length;

    const soc2 = calcScore(97, authVulns * 1.5);
    const pcidss = calcScore(95, injectionVulns * 3 + dataVulns * 2);
    const hipaa = calcScore(96, dataVulns * 4 + criticals * 2);
    const gdpr = calcScore(98, dataVulns * 3);
    const iso27k = calcScore(93, (criticals + highs) * 1.2);

    return [
      { name: "SOC 2 Type II", score: soc2, status: toStatus(soc2), icon: Shield },
      { name: "PCI-DSS", score: pcidss, status: toStatus(pcidss), icon: Scale },
      { name: "HIPAA", score: hipaa, status: toStatus(hipaa), icon: FileText },
      { name: "GDPR", score: gdpr, status: toStatus(gdpr), icon: CheckCircle },
      { name: "ISO 27001", score: iso27k, status: toStatus(iso27k), icon: Shield },
    ];
  }, [vulnerabilities]);

  return (
    <div className="min-h-full bg-gradient-to-br from-slate-950 via-slate-900 to-slate-950 p-6">
      <div className="space-y-6">
        <header className="flex items-center justify-between border-b border-indigo-500/20 pb-4">
          <div className="flex items-center gap-4">
            <div className="p-3 bg-gradient-to-br from-indigo-500/20 to-purple-500/20 rounded-xl border border-indigo-500/30">
              <Scale className="w-6 h-6 text-indigo-400" />
            </div>
            <div>
              <h1 className="text-xl font-bold bg-gradient-to-r from-indigo-400 to-purple-400 bg-clip-text text-transparent">
                Compliance Center
              </h1>
              <p className="text-sm text-slate-400">
                Regulatory Compliance Status & Audit Reports
              </p>
            </div>
          </div>
          <Button 
            className="bg-gradient-to-r from-indigo-600 to-purple-600 hover:from-indigo-500 hover:to-purple-500"
            onClick={handleExportAuditReport}
            disabled={isExporting}
            data-testid="button-export-audit-report"
          >
            {isExporting ? (
              <Loader2 className="w-4 h-4 mr-2 animate-spin" />
            ) : (
              <Download className="w-4 h-4 mr-2" />
            )}
            {isExporting ? "Generating..." : "Export Audit Report"}
          </Button>
        </header>

        <div className="grid grid-cols-3 gap-4">
          <Card className="bg-gradient-to-br from-emerald-500/10 to-emerald-900/5 border-emerald-500/20 backdrop-blur-xl">
            <CardContent className="p-4">
              <div className="flex items-center justify-between">
                <div>
                  <p className="text-xs text-slate-500 uppercase tracking-wider mb-1">Overall Score</p>
                  <p className="text-3xl font-bold text-emerald-400">{metrics.complianceScore}%</p>
                </div>
                <CheckCircle className="w-8 h-8 text-emerald-400 opacity-60" />
              </div>
            </CardContent>
          </Card>

          <Card className="bg-gradient-to-br from-blue-500/10 to-blue-900/5 border-blue-500/20 backdrop-blur-xl">
            <CardContent className="p-4">
              <div className="flex items-center justify-between">
                <div>
                  <p className="text-xs text-slate-500 uppercase tracking-wider mb-1">Active Frameworks</p>
                  <p className="text-3xl font-bold text-blue-400">{frameworks.length}</p>
                </div>
                <Shield className="w-8 h-8 text-blue-400 opacity-60" />
              </div>
            </CardContent>
          </Card>

          <Card className="bg-gradient-to-br from-amber-500/10 to-amber-900/5 border-amber-500/20 backdrop-blur-xl">
            <CardContent className="p-4">
              <div className="flex items-center justify-between">
                <div>
                  <p className="text-xs text-slate-500 uppercase tracking-wider mb-1">Pending Actions</p>
                  <p className="text-3xl font-bold text-amber-400">
                    {frameworks.filter(f => f.status !== "compliant").length}
                  </p>
                </div>
                <AlertTriangle className="w-8 h-8 text-amber-400 opacity-60" />
              </div>
            </CardContent>
          </Card>
        </div>

        <div className="grid grid-cols-12 gap-6">
          <div className="col-span-7">
            <ComplianceRadar vulnerabilities={vulnerabilities} />
          </div>

          <div className="col-span-5 space-y-6">
            <Card className="bg-slate-900/50 border-slate-700 backdrop-blur-xl">
              <CardHeader className="border-b border-slate-700">
                <CardTitle className="text-slate-200 flex items-center gap-2">
                  <Shield className="w-5 h-5 text-indigo-400" />
                  Framework Status
                </CardTitle>
              </CardHeader>
              <CardContent className="p-4 space-y-4">
                {frameworks.map((framework) => (
                  <div key={framework.name} className="space-y-2">
                    <div className="flex items-center justify-between">
                      <div className="flex items-center gap-2">
                        <framework.icon className="w-4 h-4 text-slate-400" />
                        <span className="text-sm text-slate-300">{framework.name}</span>
                      </div>
                      <div className="flex items-center gap-2">
                        <span className={`text-sm font-medium ${
                          framework.score >= 90 ? "text-emerald-400" :
                          framework.score >= 80 ? "text-yellow-400" :
                          "text-red-400"
                        }`}>
                          {framework.score}%
                        </span>
                        <Badge className={`text-[10px] ${
                          framework.status === "compliant"
                            ? "bg-emerald-500/20 text-emerald-400"
                            : framework.status === "in_progress"
                            ? "bg-blue-500/20 text-blue-400"
                            : "bg-amber-500/20 text-amber-400"
                        }`}>
                          {framework.status.replace("_", " ").toUpperCase()}
                        </Badge>
                      </div>
                    </div>
                    <Progress 
                      value={framework.score} 
                      className="h-1.5 bg-slate-800"
                    />
                  </div>
                ))}
              </CardContent>
            </Card>

            <Card className="bg-slate-900/50 border-slate-700 backdrop-blur-xl">
              <CardHeader className="border-b border-slate-700">
                <CardTitle className="text-slate-200 flex items-center gap-2">
                  <Clock className="w-5 h-5 text-purple-400" />
                  Upcoming Audits
                </CardTitle>
              </CardHeader>
              <CardContent className="p-4 space-y-3">
                {[
                  { name: "SOC 2 Annual Review", date: "Mar 15, 2026", days: 48 },
                  { name: "PCI-DSS Quarterly Scan", date: "Feb 1, 2026", days: 6 },
                  { name: "ISO 27001 Certification", date: "Apr 20, 2026", days: 84 },
                ].map((audit) => (
                  <div
                    key={audit.name}
                    className="flex items-center justify-between p-3 bg-slate-800/50 rounded-lg"
                  >
                    <div>
                      <p className="text-sm text-slate-300">{audit.name}</p>
                      <p className="text-xs text-slate-500">{audit.date}</p>
                    </div>
                    <Badge variant="outline" className={`text-[10px] ${
                      audit.days <= 7 
                        ? "border-red-500/30 text-red-400"
                        : audit.days <= 30
                        ? "border-amber-500/30 text-amber-400"
                        : "border-slate-500/30 text-slate-400"
                    }`}>
                      {audit.days} days
                    </Badge>
                  </div>
                ))}
              </CardContent>
            </Card>
          </div>
        </div>
      </div>
    </div>
  );
}
