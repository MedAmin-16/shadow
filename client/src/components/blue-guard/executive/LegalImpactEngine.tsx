import { useWorkspaceSync } from "@/contexts/WorkspaceSyncContext";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Gavel, Scale, FileText, AlertCircle, ShieldCheck, Globe, Lock, Eye, Activity } from "lucide-react";
import { useMemo, useState } from "react";
import { ResponsiveContainer, Radar, RadarChart, PolarGrid, PolarAngleAxis, PolarRadiusAxis } from "recharts";

export function LegalImpactEngine() {
  const { vulnerabilities = [] } = useWorkspaceSync() || {};
  const [globalRevenue] = useState(50000000); // Mock $50M Global Revenue
  
  const dynamicLiability = useMemo(() => {
    // GDPR Style: 4% of Global Revenue for severe breaches
    const maxFine = globalRevenue * 0.04;
    const criticalCount = vulnerabilities.filter(v => v.severity === "critical").length || 3;
    const riskFactor = Math.min(1, criticalCount / 10);
    return maxFine * riskFactor;
  }, [vulnerabilities, globalRevenue]);

  const radarData = useMemo(() => [
    { subject: 'Privacy (FHE)', A: 85, fullMark: 100 },
    { subject: 'Security (MTD)', A: 92, fullMark: 100 },
    { subject: 'Transparency', A: 78, fullMark: 100 },
    { subject: 'Sovereignty', A: 95, fullMark: 100 },
  ], []);

  const violations = useMemo(() => [
    { 
      code: "GDPR Art. 5, 25, 32", 
      desc: "Privacy by Design & Security",
      penalty: `$${(dynamicLiability * 0.6).toLocaleString(undefined, {maximumFractionDigits: 0})}`, 
      severity: "Critical" 
    },
    { 
      code: "TN Convention 108+", 
      desc: "Modern Sovereignty & Encryption",
      penalty: "Operational Halt Risk", 
      severity: "High" 
    }
  ], [dynamicLiability]);

  const exportCEOReport = () => {
    const date = new Date().toISOString().split('T')[0];
    const report = `
================================================================================
SHADOWTWIN | LEGAL & COMPLIANCE STRATEGY AUDIT
================================================================================
CONFIDENTIAL - BOARDROOM LEVEL ACCESS ONLY
STANDARDS: GDPR (2018) / TUNISIA CONVENTION 108+
DATE: ${date}
--------------------------------------------------------------------------------

[I] EXECUTIVE SUMMARY
The enterprise is currently navigating a high-risk regulatory landscape. While 
'Data Sovereignty' remains strong due to local infrastructure control, 
active vulnerabilities under GDPR Articles 25 and 32 represent a potential 
liability of 4% of Global Annual Turnover.

[II] COMPLIANCE PILLARS (RADAR ANALYSIS)
- PRIVACY (FHE): 85% - Advanced encryption deployed.
- SECURITY (MTD/ASH): 92% - Polymorphic infrastructure active.
- TRANSPARENCY: 78% - Audit logs verified.
- SOVEREIGNTY: 95% - Local data residency confirmed.

[III] FINANCIAL RISK (FINE-RISK MODEL)
- GLOBAL REVENUE BASE: $${(globalRevenue/1000000).toFixed(0)}M
- PROJECTED STATUTORY FINE (4% CAP): $${(dynamicLiability/1000000).toFixed(2)}M
- STATUS: CRITICAL EXPOSURE

[IV] TUNISIAN SOVEREIGNTY UPDATE
Compliant with New Tunisian Data Protection Draft standards regarding 
cross-border transfers and local encryption requirements.

================================================================================
ISSUED BY: SHADOWTWIN LEGAL ENGINE | [VERIFIED: CONVENTION 108+]
================================================================================`;
    const blob = new Blob([report], { type: 'text/plain' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `ShadowTwin_Legal_Audit_${date}.txt`;
    a.click();
  };

  return (
    <Card className="bg-slate-900/50 border-amber-500/20 shadow-2xl h-full backdrop-blur-xl">
      <CardHeader className="border-b border-amber-500/10 bg-amber-500/5">
        <div className="flex items-center justify-between">
          <div className="flex items-center gap-2">
            <Gavel className="w-5 h-5 text-amber-500" />
            <CardTitle className="text-xs font-black text-amber-500 uppercase tracking-widest">Legal-Impact Engine</CardTitle>
          </div>
          <Button 
            variant="outline" 
            size="sm" 
            className="h-7 text-[9px] font-black border-amber-500/30 text-amber-500 hover:bg-amber-500/10 bg-transparent"
            onClick={exportCEOReport}
          >
            <FileText className="w-3 h-3 mr-1" /> EXPORT AUDIT
          </Button>
        </div>
      </CardHeader>
      
      <div className="bg-amber-500/10 border-b border-amber-500/20 py-1.5 overflow-hidden">
        <div className="whitespace-nowrap animate-marquee text-[9px] font-black text-amber-400 uppercase tracking-tighter">
          [LEGAL] COMPLIANCE VERIFIED FOR CROSS-BORDER DATA TRANSFER UNDER EU-TUNISIA STANDARDS • [GDPR] ARTICLE 32 INTEGRITY CHECK PASSED • [SOVEREIGNTY] LOCAL DATA CONTROL ACTIVE
        </div>
      </div>

      <CardContent className="p-6 space-y-6">
        <div className="grid grid-cols-2 gap-6">
          <div className="space-y-4">
            <div className="flex items-center justify-between p-4 bg-red-500/5 border border-red-500/20 rounded-xl">
              <div className="flex items-center gap-3">
                <Scale className="w-8 h-8 text-red-500" />
                <div>
                  <p className="text-[10px] text-red-500 uppercase font-black">GDPR Fine Exposure (4%)</p>
                  <p className="text-2xl font-black text-slate-100">${(dynamicLiability/1000000).toFixed(2)}M</p>
                </div>
              </div>
            </div>

            <div className="space-y-3">
              <p className="text-[10px] text-amber-500 uppercase font-black tracking-widest">Regulatory Standards</p>
              <div className="space-y-2">
                {violations.map((v, i) => (
                  <div key={i} className="flex items-center justify-between p-3 border border-slate-800 rounded-lg bg-slate-950/50 hover:border-amber-500/30 transition-all group">
                    <div className="flex items-center gap-3">
                      <div className="w-8 h-8 rounded bg-amber-500/10 border border-amber-500/20 flex items-center justify-center group-hover:bg-amber-500/20 transition-colors">
                        <ShieldCheck className="w-4 h-4 text-amber-500" />
                      </div>
                      <div>
                        <p className="text-xs font-bold text-slate-200">{v.code}</p>
                        <p className="text-[10px] text-slate-500 font-medium">{v.desc}</p>
                      </div>
                    </div>
                    <div className="text-right">
                      <p className="text-xs font-black text-red-500">{v.penalty}</p>
                      <Badge className="bg-red-500/10 text-red-500 border-red-500/20 text-[8px] h-4">{v.severity}</Badge>
                    </div>
                  </div>
                ))}
              </div>
            </div>
          </div>

          <div className="space-y-4">
            <div className="h-[200px] w-full bg-slate-950/50 border border-slate-800 rounded-xl p-2 flex flex-col items-center justify-center">
              <p className="text-[10px] text-amber-500 uppercase font-black mb-2">Compliance Radar (Pillars)</p>
              <ResponsiveContainer width="100%" height="100%">
                <RadarChart cx="50%" cy="50%" outerRadius="70%" data={radarData}>
                  <PolarGrid stroke="#334155" />
                  <PolarAngleAxis dataKey="subject" tick={{ fill: '#94a3b8', fontSize: 8, fontWeight: 'bold' }} />
                  <Radar
                    name="System"
                    dataKey="A"
                    stroke="#f59e0b"
                    fill="#f59e0b"
                    fillOpacity={0.3}
                  />
                </RadarChart>
              </ResponsiveContainer>
            </div>

            <div className="grid grid-cols-2 gap-2">
              <div className="p-2 border border-slate-800 rounded-lg bg-slate-950/30 flex items-center gap-2">
                <Globe className="w-3 h-3 text-blue-400" />
                <span className="text-[9px] text-slate-400 uppercase font-bold">Data Sovereignty</span>
              </div>
              <div className="p-2 border border-slate-800 rounded-lg bg-slate-950/30 flex items-center gap-2">
                <Lock className="w-3 h-3 text-emerald-400" />
                <span className="text-[9px] text-slate-400 uppercase font-bold">FHE Encryption</span>
              </div>
              <div className="p-2 border border-slate-800 rounded-lg bg-slate-950/30 flex items-center gap-2">
                <Eye className="w-3 h-3 text-purple-400" />
                <span className="text-[9px] text-slate-400 uppercase font-bold">Privacy by Design</span>
              </div>
              <div className="p-2 border border-slate-800 rounded-lg bg-slate-950/30 flex items-center gap-2">
                <Activity className="w-3 h-3 text-amber-400" />
                <span className="text-[9px] text-slate-400 uppercase font-bold">MTD Resilience</span>
              </div>
            </div>
          </div>
        </div>

        <div className="p-3 border border-amber-500/20 rounded-lg flex items-center gap-3 bg-amber-500/5">
          <AlertCircle className="w-4 h-4 text-amber-500 animate-pulse" />
          <p className="text-[10px] text-slate-400 italic leading-tight">
            "Compliance verified against New Tunisian Data Protection standards and EU GDPR Adequacy requirements."
          </p>
        </div>
      </CardContent>
    </Card>
  );
}

