import { useState, useMemo } from "react";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Slider } from "@/components/ui/slider";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import {
  DollarSign,
  TrendingDown,
  AlertTriangle,
  Building,
  Calculator,
  PieChart,
  ArrowRight,
  Info,
  Download,
} from "lucide-react";

interface Vulnerability {
  id: string;
  title: string;
  severity: "critical" | "high" | "medium" | "low" | "info";
  cve?: string;
}

interface FinancialImpactCalculatorProps {
  vulnerabilities?: Vulnerability[];
}

const industryMultipliers: Record<string, number> = {
  healthcare: 2.5,
  finance: 2.2,
  retail: 1.8,
  technology: 1.5,
  government: 2.0,
  manufacturing: 1.3,
  education: 1.2,
};

const baseCostPerSeverity: Record<string, { min: number; max: number; avg: number }> = {
  critical: { min: 50000, max: 500000, avg: 150000 },
  high: { min: 15000, max: 100000, avg: 45000 },
  medium: { min: 5000, max: 30000, avg: 12000 },
  low: { min: 1000, max: 8000, avg: 3000 },
  info: { min: 0, max: 1000, avg: 500 },
};

export function FinancialImpactCalculator({ vulnerabilities = [] }: FinancialImpactCalculatorProps) {
  const [industry, setIndustry] = useState("technology");
  const [companySize, setCompanySize] = useState([500]);
  const [dataRecords, setDataRecords] = useState([100000]);
  const [showDetails, setShowDetails] = useState(false);

  const sizeMultiplier = useMemo(() => {
    const size = companySize[0];
    if (size < 100) return 0.5;
    if (size < 500) return 0.8;
    if (size < 1000) return 1.0;
    if (size < 5000) return 1.5;
    return 2.0;
  }, [companySize]);

  const dataMultiplier = useMemo(() => {
    const records = dataRecords[0];
    return Math.max(1, Math.log10(records) / 4);
  }, [dataRecords]);

  const calculations = useMemo(() => {
    const industryMult = industryMultipliers[industry] || 1.5;
    
    const byCategory = {
      critical: vulnerabilities.filter(v => v.severity === "critical").length,
      high: vulnerabilities.filter(v => v.severity === "high").length,
      medium: vulnerabilities.filter(v => v.severity === "medium").length,
      low: vulnerabilities.filter(v => v.severity === "low").length,
    };

    const directCosts = Object.entries(byCategory).reduce((acc, [severity, count]) => {
      const base = baseCostPerSeverity[severity as keyof typeof baseCostPerSeverity];
      return acc + (base.avg * count * industryMult * sizeMultiplier);
    }, 0);

    const regulatoryFines = directCosts * 0.3 * dataMultiplier;
    const reputationDamage = directCosts * 0.5;
    const businessDowntime = directCosts * 0.25;
    const legalFees = directCosts * 0.15;
    const incidentResponse = directCosts * 0.2;

    const totalMin = Object.entries(byCategory).reduce((acc, [severity, count]) => {
      const base = baseCostPerSeverity[severity as keyof typeof baseCostPerSeverity];
      return acc + (base.min * count * industryMult * sizeMultiplier * 0.8);
    }, 0);

    const totalMax = Object.entries(byCategory).reduce((acc, [severity, count]) => {
      const base = baseCostPerSeverity[severity as keyof typeof baseCostPerSeverity];
      return acc + (base.max * count * industryMult * sizeMultiplier * dataMultiplier * 1.5);
    }, 0);

    const totalEstimated = directCosts + regulatoryFines + reputationDamage + businessDowntime + legalFees + incidentResponse;

    const vulnerabilitiesWithImpact = vulnerabilities.map(v => ({
      ...v,
      financialLoss: baseCostPerSeverity[v.severity].avg * industryMult * sizeMultiplier,
      legalClause: v.severity === "critical" || v.severity === "high" ? "GDPR Article 32 / Tunisia Organic Law 2004-63" : "Internal Policy Compliance"
    }));

    return {
      byCategory,
      directCosts,
      regulatoryFines,
      reputationDamage,
      businessDowntime,
      legalFees,
      incidentResponse,
      totalMin,
      totalMax,
      totalEstimated,
      industryMult,
      vulnerabilitiesWithImpact,
    };
  }, [vulnerabilities, industry, sizeMultiplier, dataMultiplier]);

  const formatCurrency = (value: number) => {
    if (value >= 1000000) return `$${(value / 1000000).toFixed(1)}M`;
    if (value >= 1000) return `$${(value / 1000).toFixed(0)}K`;
    return `$${value.toFixed(0)}`;
  };

  return (
    <div className="space-y-6">
      <Card className="bg-slate-800/50 border-slate-700 backdrop-blur-xl">
        <CardHeader className="border-b border-slate-700">
          <div className="flex items-center justify-between">
            <div className="flex items-center gap-3">
              <div className="p-2 bg-emerald-500/20 rounded-lg">
                <Calculator className="w-5 h-5 text-emerald-400" />
              </div>
              <div>
                <CardTitle className="text-slate-200">Financial Impact Calculator</CardTitle>
                <p className="text-xs text-slate-500 mt-1">
                  Estimate potential breach costs based on industry benchmarks
                </p>
              </div>
            </div>
            <Button variant="outline" size="sm" className="text-xs">
              <Download className="w-3 h-3 mr-1" />
              Export Report
            </Button>
          </div>
        </CardHeader>
        <CardContent className="p-6">
          <div className="grid grid-cols-12 gap-6">
            <div className="col-span-4 space-y-6">
              <div className="space-y-4">
                <label className="text-sm text-slate-400">Industry Sector</label>
                <Select value={industry} onValueChange={setIndustry}>
                  <SelectTrigger className="bg-slate-900/50 border-slate-600" data-testid="select-industry">
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value="healthcare">Healthcare</SelectItem>
                    <SelectItem value="finance">Finance & Banking</SelectItem>
                    <SelectItem value="retail">Retail & E-commerce</SelectItem>
                    <SelectItem value="technology">Technology</SelectItem>
                    <SelectItem value="government">Government</SelectItem>
                    <SelectItem value="manufacturing">Manufacturing</SelectItem>
                    <SelectItem value="education">Education</SelectItem>
                  </SelectContent>
                </Select>
                <p className="text-[10px] text-slate-500">
                  Industry multiplier: {calculations.industryMult}x
                </p>
              </div>

              <div className="space-y-4">
                <label className="text-sm text-slate-400">Company Size (Employees)</label>
                <Slider
                  value={companySize}
                  onValueChange={setCompanySize}
                  min={10}
                  max={10000}
                  step={10}
                  className="py-2"
                />
                <p className="text-xs text-slate-300">{companySize[0].toLocaleString()} employees</p>
              </div>

              <div className="space-y-4">
                <label className="text-sm text-slate-400">Data Records at Risk</label>
                <Slider
                  value={dataRecords}
                  onValueChange={setDataRecords}
                  min={1000}
                  max={10000000}
                  step={1000}
                  className="py-2"
                />
                <p className="text-xs text-slate-300">{dataRecords[0].toLocaleString()} records</p>
              </div>

              <div className="p-4 bg-slate-900/50 rounded-xl border border-slate-700 space-y-2">
                <div className="flex items-center gap-2 text-slate-400 text-xs">
                  <Info className="w-3 h-3" />
                  <span>Vulnerability Summary</span>
                </div>
                <div className="grid grid-cols-2 gap-2">
                  <div className="flex items-center justify-between">
                    <span className="text-red-400 text-xs">Critical</span>
                    <Badge variant="destructive" className="text-[10px]">
                      {calculations.byCategory.critical}
                    </Badge>
                  </div>
                  <div className="flex items-center justify-between">
                    <span className="text-orange-400 text-xs">High</span>
                    <Badge className="bg-orange-500/20 text-orange-400 text-[10px]">
                      {calculations.byCategory.high}
                    </Badge>
                  </div>
                  <div className="flex items-center justify-between">
                    <span className="text-yellow-400 text-xs">Medium</span>
                    <Badge className="bg-yellow-500/20 text-yellow-400 text-[10px]">
                      {calculations.byCategory.medium}
                    </Badge>
                  </div>
                  <div className="flex items-center justify-between">
                    <span className="text-green-400 text-xs">Low</span>
                    <Badge className="bg-green-500/20 text-green-400 text-[10px]">
                      {calculations.byCategory.low}
                    </Badge>
                  </div>
                </div>
              </div>
            </div>

            <div className="col-span-8">
              <div className="grid grid-cols-2 gap-4 mb-6">
                <Card className="bg-gradient-to-br from-red-500/10 to-red-900/5 border-red-500/20">
                  <CardContent className="p-4">
                    <div className="flex items-center gap-2 mb-2">
                      <AlertTriangle className="w-4 h-4 text-red-400" />
                      <span className="text-xs text-slate-400">Maximum Risk Exposure</span>
                    </div>
                    <p className="text-3xl font-bold text-red-400">
                      {formatCurrency(calculations.totalMax)}
                    </p>
                    <p className="text-[10px] text-slate-500 mt-1">
                      Worst-case scenario with full exploitation
                    </p>
                  </CardContent>
                </Card>

                <Card className="bg-gradient-to-br from-emerald-500/10 to-emerald-900/5 border-emerald-500/20">
                  <CardContent className="p-4">
                    <div className="flex items-center gap-2 mb-2">
                      <TrendingDown className="w-4 h-4 text-emerald-400" />
                      <span className="text-xs text-slate-400">Estimated Impact</span>
                    </div>
                    <p className="text-3xl font-bold text-emerald-400">
                      {formatCurrency(calculations.totalEstimated)}
                    </p>
                    <p className="text-[10px] text-slate-500 mt-1">
                      Based on industry benchmarks and your profile
                    </p>
                  </CardContent>
                </Card>
              </div>

              <Card className="bg-slate-900/50 border-slate-700">
                <CardHeader className="py-3 border-b border-slate-700">
                  <div className="flex items-center justify-between">
                    <CardTitle className="text-sm text-slate-300 flex items-center gap-2">
                      <PieChart className="w-4 h-4 text-blue-400" />
                      Cost Breakdown
                    </CardTitle>
                    <Button
                      variant="ghost"
                      size="sm"
                      onClick={() => setShowDetails(!showDetails)}
                      className="text-xs"
                    >
                      {showDetails ? "Hide Details" : "Show Details"}
                    </Button>
                  </div>
                </CardHeader>
                <CardContent className="p-4">
                  <div className="space-y-3">
                    {[
                      { label: "Direct Remediation Costs", value: calculations.directCosts, color: "bg-blue-500" },
                      { label: "Regulatory Fines & Penalties", value: calculations.regulatoryFines, color: "bg-red-500" },
                      { label: "Reputation & Brand Damage", value: calculations.reputationDamage, color: "bg-purple-500" },
                      { label: "Business Downtime", value: calculations.businessDowntime, color: "bg-orange-500" },
                      { label: "Legal & Compliance Fees", value: calculations.legalFees, color: "bg-yellow-500" },
                      { label: "Incident Response", value: calculations.incidentResponse, color: "bg-emerald-500" },
                    ].map((item, i) => (
                      <div key={i} className="space-y-1">
                        <div className="flex justify-between text-xs">
                          <span className="text-slate-400">{item.label}</span>
                          <span className="text-slate-200 font-medium">
                            {formatCurrency(item.value)}
                          </span>
                        </div>
                        <div className="h-2 bg-slate-700 rounded-full overflow-hidden">
                          <div
                            className={`h-full ${item.color} rounded-full transition-all duration-500`}
                            style={{
                              width: `${Math.min(100, (item.value / calculations.totalEstimated) * 100)}%`,
                            }}
                          />
                        </div>
                        {showDetails && (
                          <p className="text-[10px] text-slate-500 pl-2">
                            {i === 0 && "Engineering time, tools, and resources for fixing vulnerabilities"}
                            {i === 1 && "GDPR, PCI-DSS, HIPAA, and other regulatory penalties"}
                            {i === 2 && "Customer churn, PR damage, and lost business opportunities"}
                            {i === 3 && "Revenue loss during security incident and recovery"}
                            {i === 4 && "Attorney fees, compliance audits, and court costs"}
                            {i === 5 && "Forensics, notification, and crisis management"}
                          </p>
                        )}
                      </div>
                    ))}
                  </div>
                </CardContent>
              </Card>

              <div className="mt-4 p-4 bg-blue-500/10 rounded-xl border border-blue-500/20">
                <div className="flex items-start gap-3">
                  <Building className="w-5 h-5 text-blue-400 mt-0.5" />
                  <div>
                    <p className="text-sm text-slate-200 font-medium">ROI of Immediate Remediation</p>
                    <p className="text-xs text-slate-400 mt-1">
                      Fixing all {vulnerabilities.length} vulnerabilities now could save your organization up to{" "}
                      <span className="text-emerald-400 font-bold">
                        {formatCurrency(calculations.totalMax * 0.85)}
                      </span>{" "}
                      compared to breach costs. Average time to breach after vulnerability discovery: 14 days.
                    </p>
                  </div>
                </div>
              </div>
            </div>
          </div>
        </CardContent>
      </Card>
    </div>
  );
}
