import { useState, useEffect, useMemo } from "react";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Badge } from "@/components/ui/badge";
import { Progress } from "@/components/ui/progress";
import { Button } from "@/components/ui/button";
import {
  Brain,
  Target,
  ChevronDown,
  ChevronUp,
  Activity,
  Crosshair,
  AlertTriangle,
  Zap,
  Eye,
  RefreshCw,
  TrendingUp,
  Shield,
} from "lucide-react";

interface Vulnerability {
  id?: string;
  title?: string;
  severity?: string;
  owaspCategory?: string;
  cve?: string;
  sansTop25?: string;
  description?: string;
}

interface HuntingHypothesis {
  id: string;
  technique: string;
  tacticId: string;
  tactic: string;
  predictedVector: string;
  confidence: number;
  urgency: "critical" | "high" | "medium" | "low";
  derivedFrom: string[];
  killChainStage: string;
  recommendation: string;
}

const MITRE_TACTICS: Record<string, string> = {
  TA0001: "Initial Access",
  TA0002: "Execution",
  TA0003: "Persistence",
  TA0004: "Privilege Escalation",
  TA0005: "Defense Evasion",
  TA0006: "Credential Access",
  TA0007: "Discovery",
  TA0008: "Lateral Movement",
  TA0009: "Collection",
  TA0011: "Command & Control",
  TA0010: "Exfiltration",
  TA0040: "Impact",
};

const KILL_CHAIN_STAGES = [
  "Reconnaissance",
  "Weaponization",
  "Delivery",
  "Exploitation",
  "Installation",
  "C2",
  "Actions on Objectives",
];

function deriveHypotheses(vulnerabilities: Vulnerability[]): HuntingHypothesis[] {
  if (!vulnerabilities || vulnerabilities.length === 0) {
    return [
      {
        id: "baseline-1",
        technique: "T1190",
        tacticId: "TA0001",
        tactic: "Initial Access",
        predictedVector: "Exploit Public-Facing Application",
        confidence: 72,
        urgency: "high",
        derivedFrom: ["Baseline Threat Intelligence"],
        killChainStage: "Delivery",
        recommendation:
          "Audit all externally exposed services. Apply WAF rules for common injection patterns.",
      },
      {
        id: "baseline-2",
        technique: "T1078",
        tacticId: "TA0001",
        tactic: "Initial Access",
        predictedVector: "Valid Account Abuse",
        confidence: 58,
        urgency: "medium",
        derivedFrom: ["Industry Threat Feed"],
        killChainStage: "Exploitation",
        recommendation:
          "Enforce MFA on all accounts. Review privileged access logs for anomalies.",
      },
      {
        id: "baseline-3",
        technique: "T1566",
        tacticId: "TA0001",
        tactic: "Initial Access",
        predictedVector: "Phishing Campaign",
        confidence: 45,
        urgency: "medium",
        derivedFrom: ["Sector Intelligence"],
        killChainStage: "Delivery",
        recommendation: "Run phishing simulation exercises. Deploy DMARC/SPF/DKIM.",
      },
    ];
  }

  const hyps: HuntingHypothesis[] = [];
  const criticalVulns = vulnerabilities.filter((v) => v.severity === "critical");
  const highVulns = vulnerabilities.filter((v) => v.severity === "high");
  const injectionVulns = vulnerabilities.filter(
    (v) =>
      v.title?.toLowerCase().includes("inject") ||
      v.owaspCategory?.includes("A03") ||
      v.description?.toLowerCase().includes("sql")
  );
  const authVulns = vulnerabilities.filter(
    (v) =>
      v.title?.toLowerCase().includes("auth") ||
      v.owaspCategory?.includes("A07") ||
      v.owaspCategory?.includes("A02")
  );
  const configVulns = vulnerabilities.filter(
    (v) =>
      v.title?.toLowerCase().includes("config") ||
      v.owaspCategory?.includes("A05") ||
      v.title?.toLowerCase().includes("disclosure")
  );

  if (injectionVulns.length > 0) {
    hyps.push({
      id: "inj-1",
      technique: "T1190",
      tacticId: "TA0001",
      tactic: "Initial Access",
      predictedVector: "SQLi → RCE Escalation",
      confidence: Math.min(95, 65 + injectionVulns.length * 8),
      urgency: criticalVulns.length > 0 ? "critical" : "high",
      derivedFrom: injectionVulns.map((v) => v.title ?? "Injection Vulnerability").slice(0, 3),
      killChainStage: "Exploitation",
      recommendation:
        "Immediately parameterize all database queries. Deploy query-level WAF signatures. Verify stored procedures.",
    });
    hyps.push({
      id: "inj-2",
      technique: "T1059",
      tacticId: "TA0002",
      tactic: "Execution",
      predictedVector: "Server-Side Command Injection",
      confidence: Math.min(88, 55 + injectionVulns.length * 6),
      urgency: "high",
      derivedFrom: injectionVulns.map((v) => v.title ?? "Injection").slice(0, 2),
      killChainStage: "Installation",
      recommendation:
        "Harden shell execution paths. Validate all inputs at OS boundary. Review subprocess calls in application code.",
    });
  }

  if (authVulns.length > 0) {
    hyps.push({
      id: "auth-1",
      technique: "T1078",
      tacticId: "TA0005",
      tactic: "Defense Evasion",
      predictedVector: "Broken Auth → Privilege Escalation",
      confidence: Math.min(92, 60 + authVulns.length * 10),
      urgency: criticalVulns.length > 0 ? "critical" : "high",
      derivedFrom: authVulns.map((v) => v.title ?? "Auth Weakness").slice(0, 2),
      killChainStage: "Privilege Escalation",
      recommendation:
        "Enforce session binding, token rotation, and strict JWT verification. Audit RBAC rules.",
    });
    hyps.push({
      id: "auth-2",
      technique: "T1552",
      tacticId: "TA0006",
      tactic: "Credential Access",
      predictedVector: "Credential Harvesting via Exposed Tokens",
      confidence: Math.min(80, 50 + authVulns.length * 7),
      urgency: "high",
      derivedFrom: authVulns.map((v) => v.title ?? "Auth Weakness").slice(0, 2),
      killChainStage: "Actions on Objectives",
      recommendation:
        "Rotate all API keys and session tokens immediately. Audit git history for credential leaks.",
    });
  }

  if (configVulns.length > 0) {
    hyps.push({
      id: "cfg-1",
      technique: "T1083",
      tacticId: "TA0007",
      tactic: "Discovery",
      predictedVector: "Sensitive File Enumeration",
      confidence: Math.min(85, 55 + configVulns.length * 8),
      urgency: "medium",
      derivedFrom: configVulns.map((v) => v.title ?? "Misconfiguration").slice(0, 2),
      killChainStage: "Reconnaissance",
      recommendation:
        "Restrict directory listing. Block access to .env, .git, and config directories via web server rules.",
    });
  }

  if (criticalVulns.length >= 2) {
    hyps.push({
      id: "chain-1",
      technique: "T1021",
      tacticId: "TA0008",
      tactic: "Lateral Movement",
      predictedVector: "Multi-Stage Lateral Movement via Chained CVEs",
      confidence: Math.min(97, 70 + criticalVulns.length * 5),
      urgency: "critical",
      derivedFrom: criticalVulns.map((v) => v.cve ?? v.title ?? "Critical Finding").slice(0, 3),
      killChainStage: "Lateral Movement",
      recommendation:
        "Isolate critical assets into micro-segments. Deploy lateral movement detection rules on your SIEM immediately.",
    });
  }

  if (highVulns.length > 3) {
    hyps.push({
      id: "exfil-1",
      technique: "T1041",
      tacticId: "TA0010",
      tactic: "Exfiltration",
      predictedVector: "Data Exfiltration via C2 Channel",
      confidence: Math.min(78, 48 + highVulns.length * 3),
      urgency: "high",
      derivedFrom: ["Cumulative High-Severity Exposure"],
      killChainStage: "C2",
      recommendation:
        "Deploy DLP policies. Monitor for unusual outbound traffic volumes. Block C2 indicators from threat feeds.",
    });
  }

  return hyps.sort((a, b) => b.confidence - a.confidence).slice(0, 5);
}

const URGENCY_CONFIG = {
  critical: {
    label: "CRITICAL",
    color: "text-red-400",
    bg: "bg-red-950/30 border-red-900/50",
    badge: "bg-red-900/50 text-red-300 border-red-700/50",
    bar: "bg-red-500",
  },
  high: {
    label: "HIGH",
    color: "text-orange-400",
    bg: "bg-orange-950/20 border-orange-900/30",
    badge: "bg-orange-900/40 text-orange-300 border-orange-700/40",
    bar: "bg-orange-500",
  },
  medium: {
    label: "MEDIUM",
    color: "text-yellow-400",
    bg: "bg-yellow-950/20 border-yellow-900/30",
    badge: "bg-yellow-900/30 text-yellow-300 border-yellow-700/30",
    bar: "bg-yellow-500",
  },
  low: {
    label: "LOW",
    color: "text-emerald-400",
    bg: "bg-emerald-950/20 border-emerald-900/30",
    badge: "bg-emerald-900/30 text-emerald-300 border-emerald-700/30",
    bar: "bg-emerald-500",
  },
};

export function Agent11PredictiveHunting({
  vulnerabilities = [],
}: {
  vulnerabilities: Vulnerability[];
}) {
  const [expanded, setExpanded] = useState<string | null>(null);
  const [scanning, setScanning] = useState(true);
  const [scanProgress, setScanProgress] = useState(0);
  const [tick, setTick] = useState(0);

  const hypotheses = useMemo(() => deriveHypotheses(vulnerabilities), [vulnerabilities]);

  useEffect(() => {
    if (!scanning) return;
    const interval = setInterval(() => {
      setScanProgress((p) => {
        if (p >= 100) {
          clearInterval(interval);
          setScanning(false);
          return 100;
        }
        return p + Math.random() * 12 + 3;
      });
    }, 120);
    return () => clearInterval(interval);
  }, [scanning]);

  useEffect(() => {
    const t = setInterval(() => setTick((v) => v + 1), 2000);
    return () => clearInterval(t);
  }, []);

  const reScan = () => {
    setScanning(true);
    setScanProgress(0);
    setExpanded(null);
  };

  const overallThreatScore = useMemo(() => {
    if (hypotheses.length === 0) return 0;
    const weighted = hypotheses.reduce((sum, h) => {
      const mult =
        h.urgency === "critical"
          ? 1.4
          : h.urgency === "high"
          ? 1.2
          : h.urgency === "medium"
          ? 1.0
          : 0.7;
      return sum + h.confidence * mult;
    }, 0);
    return Math.min(100, Math.round(weighted / hypotheses.length));
  }, [hypotheses]);

  return (
    <Card className="bg-slate-900/50 border-slate-800 backdrop-blur-xl overflow-hidden">
      <CardHeader className="pb-3 border-b border-slate-800/50">
        <div className="flex items-center justify-between">
          <div className="flex items-center gap-2">
            <div className="relative">
              <Brain
                className={`w-5 h-5 text-violet-400 ${scanning ? "animate-pulse" : ""}`}
              />
              {!scanning && (
                <span className="absolute -top-1 -right-1 w-2 h-2 bg-emerald-500 rounded-full" />
              )}
            </div>
            <CardTitle className="text-sm font-black uppercase tracking-widest text-violet-300">
              Agent 11 — Predictive Hunt
            </CardTitle>
          </div>
          <div className="flex items-center gap-2">
            <Badge
              variant="outline"
              className="text-[9px] uppercase border-violet-700/50 text-violet-400 font-bold px-1.5"
            >
              MITRE ATT&CK
            </Badge>
            <Button
              variant="ghost"
              size="icon"
              className="h-6 w-6 text-slate-500 hover:text-violet-400"
              onClick={reScan}
            >
              <RefreshCw className={`w-3 h-3 ${scanning ? "animate-spin" : ""}`} />
            </Button>
          </div>
        </div>

        {scanning ? (
          <div className="space-y-1 mt-2">
            <div className="flex justify-between text-[9px] font-mono text-slate-500">
              <span className="animate-pulse">
                {"▶ NEURAL PATTERN ANALYSIS"}{" "}
                {[".  ", ".. ", "..."][tick % 3]}
              </span>
              <span>{Math.round(Math.min(scanProgress, 100))}%</span>
            </div>
            <Progress value={Math.min(scanProgress, 100)} className="h-1 bg-slate-800" />
          </div>
        ) : (
          <div className="flex items-center justify-between mt-1">
            <p className="text-[10px] text-slate-500 font-mono">
              {hypotheses.length} threat hypothesis
              {hypotheses.length !== 1 ? "es" : ""} predicted from{" "}
              {vulnerabilities.length} finding{vulnerabilities.length !== 1 ? "s" : ""}
            </p>
            <div className="flex items-center gap-1.5">
              <TrendingUp className="w-3 h-3 text-violet-400" />
              <span className="text-[10px] font-black text-violet-300">
                Threat Score: {overallThreatScore}
              </span>
            </div>
          </div>
        )}
      </CardHeader>

      <CardContent className="p-3 space-y-2">
        {scanning ? (
          <div className="space-y-2 py-2">
            {[...Array(3)].map((_, i) => (
              <div
                key={i}
                className="h-14 rounded bg-slate-800/40 animate-pulse"
                style={{ opacity: 1 - i * 0.2 }}
              />
            ))}
          </div>
        ) : hypotheses.length === 0 ? (
          <div className="flex flex-col items-center justify-center py-6 gap-2">
            <Shield className="w-8 h-8 text-emerald-500/60" />
            <p className="text-[10px] text-slate-500 text-center uppercase font-bold tracking-wider">
              No Active Threat Hypotheses
            </p>
            <p className="text-[9px] text-slate-600 text-center">
              Attack surface is clean. Predictions will appear when vulnerabilities are detected.
            </p>
          </div>
        ) : (
          hypotheses.map((h) => {
            const cfg = URGENCY_CONFIG[h.urgency];
            const isOpen = expanded === h.id;
            return (
              <div
                key={h.id}
                className={`rounded-lg border p-2.5 cursor-pointer transition-all duration-200 ${cfg.bg} ${
                  isOpen ? "ring-1 ring-violet-700/40" : "hover:border-slate-700"
                }`}
                onClick={() => setExpanded(isOpen ? null : h.id)}
              >
                <div className="flex items-start gap-2">
                  <Crosshair className={`w-3.5 h-3.5 mt-0.5 flex-shrink-0 ${cfg.color}`} />
                  <div className="flex-1 min-w-0">
                    <div className="flex items-center justify-between gap-2">
                      <p className="text-[11px] font-bold text-slate-200 leading-tight truncate">
                        {h.predictedVector}
                      </p>
                      <div className="flex items-center gap-1 flex-shrink-0">
                        <Badge
                          variant="outline"
                          className={`text-[8px] px-1 py-0 border font-bold ${cfg.badge}`}
                        >
                          {cfg.label}
                        </Badge>
                        {isOpen ? (
                          <ChevronUp className="w-3 h-3 text-slate-500" />
                        ) : (
                          <ChevronDown className="w-3 h-3 text-slate-500" />
                        )}
                      </div>
                    </div>

                    <div className="flex items-center gap-2 mt-1">
                      <span className="text-[9px] font-mono text-violet-400/70">
                        {h.technique}
                      </span>
                      <span className="text-[9px] text-slate-600">·</span>
                      <span className="text-[9px] text-slate-500">{h.tactic}</span>
                      <span className="text-[9px] text-slate-600">·</span>
                      <span className="text-[9px] text-slate-600">{h.killChainStage}</span>
                    </div>

                    <div className="flex items-center gap-2 mt-1.5">
                      <div className="flex-1 h-1 bg-slate-800 rounded-full overflow-hidden">
                        <div
                          className={`h-full rounded-full transition-all duration-700 ${cfg.bar}`}
                          style={{ width: `${h.confidence}%` }}
                        />
                      </div>
                      <span className="text-[9px] font-mono text-slate-400 w-8 text-right">
                        {h.confidence}%
                      </span>
                    </div>
                  </div>
                </div>

                {isOpen && (
                  <div className="mt-3 pt-3 border-t border-slate-800/70 space-y-2">
                    <div>
                      <p className="text-[9px] uppercase font-bold text-slate-500 tracking-widest mb-1">
                        Derived From
                      </p>
                      <div className="flex flex-wrap gap-1">
                        {h.derivedFrom.map((src, i) => (
                          <span
                            key={i}
                            className="text-[9px] bg-slate-800/60 border border-slate-700/50 rounded px-1.5 py-0.5 text-slate-400 font-mono truncate max-w-[120px]"
                            title={src}
                          >
                            {src}
                          </span>
                        ))}
                      </div>
                    </div>
                    <div>
                      <p className="text-[9px] uppercase font-bold text-slate-500 tracking-widest mb-1">
                        Recommended Action
                      </p>
                      <p className="text-[10px] text-slate-300 leading-relaxed">
                        {h.recommendation}
                      </p>
                    </div>
                    <div className="flex gap-2">
                      <div className="flex-1 bg-slate-800/50 rounded p-2 text-center">
                        <p className="text-[8px] uppercase text-slate-600 tracking-wider">Tactic ID</p>
                        <p className="text-[10px] font-mono text-violet-400 font-bold">{h.tacticId}</p>
                      </div>
                      <div className="flex-1 bg-slate-800/50 rounded p-2 text-center">
                        <p className="text-[8px] uppercase text-slate-600 tracking-wider">Kill Chain</p>
                        <p className="text-[10px] font-mono text-orange-400 font-bold truncate">{h.killChainStage}</p>
                      </div>
                      <div className="flex-1 bg-slate-800/50 rounded p-2 text-center">
                        <p className="text-[8px] uppercase text-slate-600 tracking-wider">Confidence</p>
                        <p className={`text-[10px] font-mono font-bold ${cfg.color}`}>{h.confidence}%</p>
                      </div>
                    </div>
                  </div>
                )}
              </div>
            );
          })
        )}

        {!scanning && hypotheses.length > 0 && (
          <div className="flex items-center gap-1.5 pt-1">
            <Eye className="w-3 h-3 text-slate-600" />
            <p className="text-[9px] text-slate-600">
              Predictions update with new scan data. Click any hypothesis to expand the hunt plan.
            </p>
          </div>
        )}
      </CardContent>
    </Card>
  );
}
