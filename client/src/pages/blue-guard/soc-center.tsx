import { useState, useEffect, useRef } from "react";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Progress } from "@/components/ui/progress";
import { ScrollArea } from "@/components/ui/scroll-area";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { useWorkspaceSync } from "@/contexts/WorkspaceSyncContext";
import {
  Shield, AlertTriangle, CheckCircle, Clock, Activity,
  Eye, Lock, Zap, Radio, Bell, XCircle, TrendingUp,
  Network, Server, Globe, Cpu, Filter, ChevronRight,
} from "lucide-react";

// ─── Types ────────────────────────────────────────────────────────────────────

type Severity  = "critical" | "high" | "medium" | "low" | "info";
type IncStatus = "active" | "investigating" | "contained" | "resolved";
type AlertType = "DETECT" | "BLOCK" | "CONTAIN" | "ESCALATE" | "RESOLVE" | "MONITOR";

interface Incident {
  id: string; title: string; severity: Severity;
  status: IncStatus; source: string; ts: string;
  eventCount: number; assignee: string; mitre: string;
}

interface SOCEvent {
  id: string; ts: string; type: AlertType;
  severity: Severity; msg: string; src: string; action: string;
}

// ─── Static data ──────────────────────────────────────────────────────────────

const INCIDENTS: Incident[] = [
  { id:"i1",  title:"SQL Injection Attack Chain — api.corp.io",       severity:"critical", status:"active",        source:"WAF + SIEM",   ts:"15:38:12", eventCount:47, assignee:"SOC-L3",  mitre:"T1190" },
  { id:"i2",  title:"Brute Force Login — admin.corp.io",              severity:"high",     status:"investigating", source:"Auth Logs",    ts:"15:22:04", eventCount:312,assignee:"SOC-L2",  mitre:"T1110" },
  { id:"i3",  title:"Suspicious Outbound DNS — host-14.internal",     severity:"high",     status:"contained",     source:"DNS Monitor",  ts:"14:55:30", eventCount:89, assignee:"SOC-L2",  mitre:"T1071.004" },
  { id:"i4",  title:"JWT Token Forgery Attempt — portal.corp.io",     severity:"critical", status:"active",        source:"API Gateway",  ts:"15:40:01", eventCount:23, assignee:"SOC-L3",  mitre:"T1552.004" },
  { id:"i5",  title:"Lateral Movement — IAM Role Escalation",         severity:"critical", status:"investigating", source:"CloudTrail",   ts:"15:33:18", eventCount:11, assignee:"SOC-L3",  mitre:"T1078.004" },
  { id:"i6",  title:"Malware C2 Beacon — endpoint-07.corp.io",        severity:"high",     status:"contained",     source:"EDR",          ts:"14:10:45", eventCount:156,assignee:"SOC-L2",  mitre:"T1071" },
  { id:"i7",  title:"Port Scan Detected — external 203.0.113.45",     severity:"medium",   status:"resolved",      source:"IDS",          ts:"13:48:20", eventCount:6,  assignee:"SOC-L1",  mitre:"T1046" },
  { id:"i8",  title:"Exposed .env File — dev.corp.io",                severity:"medium",   status:"resolved",      source:"Web Scanner",  ts:"12:22:15", eventCount:2,  assignee:"SOC-L1",  mitre:"T1552" },
];

const FEED_TEMPLATE: SOCEvent[] = [
  { id:"e1",  ts:"15:40:01", type:"DETECT",   severity:"critical", msg:"JWT token forgery pattern — /api/admin/* 401→200 sequence",          src:"API Gateway",   action:"Alert raised" },
  { id:"e2",  ts:"15:39:44", type:"BLOCK",    severity:"critical", msg:"SQLi payload blocked — OR 1=1-- in /api/users?id= param",             src:"WAF Rule 941100",action:"Request terminated" },
  { id:"e3",  ts:"15:38:52", type:"ESCALATE", severity:"critical", msg:"Incident INC-001 escalated to SOC-L3 — attack chain confirmed",       src:"SIEM Correlator",action:"L3 paged" },
  { id:"e4",  ts:"15:37:30", type:"BLOCK",    severity:"high",     msg:"Rate limit triggered — 429 returned to 203.0.113.45",                  src:"API Gateway",   action:"IP throttled 5m" },
  { id:"e5",  ts:"15:36:15", type:"DETECT",   severity:"high",     msg:"Brute force threshold — 312 failed auths in 90s same IP",             src:"Auth Service",  action:"CAPTCHA enforced" },
  { id:"e6",  ts:"15:35:02", type:"CONTAIN",  severity:"critical", msg:"Lateral movement isolated — IAM role revoked for i-0abc123",          src:"CloudTrail+SOAR",action:"EC2 instance quarantined" },
  { id:"e7",  ts:"15:34:10", type:"MONITOR",  severity:"medium",   msg:"DNS exfil pattern — 47 TXT queries to *.evil-tunnel.com in 60s",      src:"DNS Monitor",   action:"Watching" },
  { id:"e8",  ts:"15:33:18", type:"DETECT",   severity:"critical", msg:"IAM role escalation — AssumeRole from unexpected principal",           src:"CloudTrail",    action:"Alert INC-005 created" },
  { id:"e9",  ts:"15:32:44", type:"BLOCK",    severity:"high",     msg:"XSS payload dropped — <script>alert() in /search?q= filtered",        src:"WAF Rule 941150",action:"Request sanitised" },
  { id:"e10", ts:"15:31:20", type:"RESOLVE",  severity:"medium",   msg:"Port scan INC-007 resolved — no further activity from 203.0.113.45",  src:"IDS",           action:"Incident closed" },
  { id:"e11", ts:"15:29:55", type:"DETECT",   severity:"high",     msg:"C2 beacon pattern — host-07.corp.io → 198.51.100.33:443 every 60s",   src:"EDR + NTA",     action:"Endpoint isolated" },
  { id:"e12", ts:"15:28:30", type:"CONTAIN",  severity:"high",     msg:"EDR containment — host-07.corp.io network-isolated, kill -9 agent",   src:"CrowdStrike",   action:"Contained" },
];

// ─── Style maps ───────────────────────────────────────────────────────────────

const SEV_BADGE: Record<Severity, string> = {
  critical: "bg-red-500/20 border-red-500/40 text-red-400",
  high:     "bg-orange-500/15 border-orange-500/40 text-orange-400",
  medium:   "bg-yellow-500/15 border-yellow-500/40 text-yellow-400",
  low:      "bg-blue-500/15 border-blue-500/40 text-blue-400",
  info:     "bg-zinc-700/40 border-zinc-600/40 text-zinc-400",
};

const STATUS_BADGE: Record<IncStatus, string> = {
  active:        "bg-red-500/20 border-red-500/40 text-red-300 animate-pulse",
  investigating: "bg-amber-500/15 border-amber-500/40 text-amber-300",
  contained:     "bg-violet-500/15 border-violet-500/40 text-violet-300",
  resolved:      "bg-emerald-500/15 border-emerald-500/40 text-emerald-400",
};

const EVENT_TYPE_STYLE: Record<AlertType, { bg: string; color: string }> = {
  DETECT:   { bg: "bg-red-500/15",    color: "text-red-400"     },
  BLOCK:    { bg: "bg-cyan-500/15",   color: "text-cyan-400"    },
  CONTAIN:  { bg: "bg-violet-500/15", color: "text-violet-400"  },
  ESCALATE: { bg: "bg-orange-500/15", color: "text-orange-400"  },
  RESOLVE:  { bg: "bg-emerald-500/15",color: "text-emerald-400" },
  MONITOR:  { bg: "bg-zinc-700/30",   color: "text-zinc-400"    },
};

// ─── Metric card ──────────────────────────────────────────────────────────────
function KpiCard({ label, value, sub, icon: Icon, color, pulse = false }: {
  label: string; value: string | number; sub?: string;
  icon: any; color: string; pulse?: boolean;
}) {
  return (
    <div className="rounded-xl border border-blue-500/10 bg-black/50 p-4 flex items-center justify-between">
      <div>
        <p className="text-[8px] text-zinc-600 uppercase tracking-[0.2em] mb-0.5">{label}</p>
        <p className={`text-2xl font-bold font-mono tabular-nums ${color} ${pulse ? "animate-pulse" : ""}`}>{value}</p>
        {sub && <p className="text-[8px] text-zinc-600 mt-0.5">{sub}</p>}
      </div>
      <Icon className={`w-6 h-6 ${color} opacity-30`} />
    </div>
  );
}

// ─── Main ─────────────────────────────────────────────────────────────────────

export default function SOCCenter() {
  const { metrics, setCurrentWorkspace } = useWorkspaceSync();
  useEffect(() => { setCurrentWorkspace?.("blue-guard"); }, [setCurrentWorkspace]);

  const [tab, setTab]           = useState("incidents");
  const [sevFilter, setSevFilter] = useState<Severity | "all">("all");
  const [liveEvents, setLiveEvents] = useState<SOCEvent[]>(FEED_TEMPLATE);
  const feedRef = useRef<HTMLDivElement>(null);

  const activeInc   = INCIDENTS.filter(i => i.status === "active").length;
  const criticalInc = INCIDENTS.filter(i => i.severity === "critical").length;
  const resolvedInc = INCIDENTS.filter(i => i.status === "resolved").length;
  const detectionRate = 87;
  const mttd = "4.2m";
  const mttr = "18.7m";
  const blockedThreats = 142;

  const filteredInc = INCIDENTS.filter(i =>
    sevFilter === "all" || i.severity === sevFilter
  );

  // Simulate incoming events
  useEffect(() => {
    const newEvents = [
      "BLOCK: Path traversal attempt dropped — /api/v1/../etc/passwd",
      "DETECT: Anomalous S3 bucket access — 14 GetObject in 10s",
      "MONITOR: Unusual login time — admin@corp.io at 03:14 UTC",
      "CONTAIN: Suspicious process killed — powershell.exe on host-03",
    ];
    let idx = 0;
    const id = setInterval(() => {
      const types: AlertType[] = ["DETECT", "BLOCK", "CONTAIN", "MONITOR"];
      const sevs: Severity[]   = ["high", "medium", "high", "medium"];
      const ev: SOCEvent = {
        id: `live-${Date.now()}`, ts: new Date().toLocaleTimeString("en", { hour12:false }),
        type: types[idx % 4], severity: sevs[idx % 4],
        msg: newEvents[idx % 4], src: "Live Monitor", action: "Processing",
      };
      setLiveEvents(prev => [ev, ...prev.slice(0, 19)]);
      idx++;
    }, 8000);
    return () => clearInterval(id);
  }, []);

  return (
    <div className="flex flex-col h-screen bg-[#030610] text-zinc-100 font-mono overflow-hidden">

      {/* Header */}
      <div className="flex-none border-b border-blue-500/20 bg-black/70 px-6 py-3 flex items-center justify-between">
        <div className="flex items-center gap-3">
          <div className="p-1.5 rounded bg-blue-600/20 border border-blue-500/30">
            <Shield className="w-4 h-4 text-blue-400" />
          </div>
          <div>
            <h1 className="text-[12px] font-bold text-blue-300 tracking-[0.25em] uppercase">Security Operations Center</h1>
            <p className="text-[9px] text-zinc-600 tracking-widest">Real-Time Threat Detection · Incident Response · Blue Guard</p>
          </div>
        </div>
        <div className="flex items-center gap-2">
          {activeInc > 0 && (
            <Badge className="bg-red-500/20 border-red-500/40 text-red-400 border text-[9px] tracking-widest animate-pulse">
              {activeInc} ACTIVE INCIDENTS
            </Badge>
          )}
          <div className="flex items-center gap-1.5">
            <div className="w-1.5 h-1.5 bg-blue-400 rounded-full animate-pulse" />
            <span className="text-[9px] text-blue-400 uppercase tracking-widest">SOC Live</span>
          </div>
        </div>
      </div>

      {/* KPI grid */}
      <div className="flex-none grid grid-cols-6 gap-3 px-6 py-3 border-b border-zinc-800/40 bg-black/30">
        <KpiCard label="Active Incidents" value={activeInc}         sub="REQUIRES ACTION"    icon={AlertTriangle} color="text-red-400"     pulse />
        <KpiCard label="Critical Alerts"  value={criticalInc}       sub="PRIORITY"           icon={Zap}           color="text-orange-400" />
        <KpiCard label="Detection Rate"   value={`${detectionRate}%`} sub="LAST 30D"         icon={Eye}           color="text-blue-400"  />
        <KpiCard label="Blocked Threats"  value={blockedThreats}    sub="TODAY"              icon={Lock}          color="text-cyan-400"  />
        <KpiCard label="MTTD"             value={mttd}              sub="Mean Time Detect"   icon={Clock}         color="text-violet-400"/>
        <KpiCard label="MTTR"             value={mttr}              sub="Mean Time Respond"  icon={Activity}      color="text-emerald-400"/>
      </div>

      {/* Main */}
      <div className="flex-1 overflow-hidden px-6 pb-4 pt-3">
        <Tabs value={tab} onValueChange={setTab} className="flex flex-col h-full">
          <TabsList className="flex-none bg-zinc-900/80 border border-zinc-800/60 rounded-lg p-1 w-fit mb-4 gap-1">
            {([
              ["incidents", AlertTriangle, "Incidents"],
              ["feed",      Activity,      "Live Event Feed"],
              ["timeline",  ChevronRight,  "Detection Timeline"],
              ["blue-ai",   Shield,        "Blue AI Engine"],
            ] as const).map(([v, Icon, label]) => (
              <TabsTrigger key={v} value={v}
                className="text-[10px] uppercase tracking-widest px-4 py-1.5 rounded-md data-[state=active]:bg-blue-500/20 data-[state=active]:text-blue-300 data-[state=active]:border data-[state=active]:border-blue-500/30 text-zinc-500"
                data-testid={`tab-soc-${v}`}>
                <Icon className="w-3 h-3 mr-1.5" />{label}
              </TabsTrigger>
            ))}
          </TabsList>

          {/* INCIDENTS TAB */}
          <TabsContent value="incidents" className="flex-1 overflow-hidden mt-0">
            <div className="h-full flex flex-col gap-3">
              {/* Severity filter */}
              <div className="flex items-center gap-2 flex-none">
                <Filter className="w-3 h-3 text-zinc-600" />
                {(["all","critical","high","medium","low"] as const).map(s => (
                  <button key={s} onClick={() => setSevFilter(s)}
                    data-testid={`filter-sev-${s}`}
                    className={`px-2.5 py-1 rounded text-[9px] uppercase tracking-wider border transition-all ${
                      sevFilter === s
                        ? s === "all" ? "bg-blue-500/20 border-blue-500/40 text-blue-300" : `${SEV_BADGE[s as Severity]} border-current`
                        : "bg-transparent border-zinc-800/50 text-zinc-600 hover:text-zinc-400"
                    }`}>
                    {s === "all" ? `All (${INCIDENTS.length})` : `${s} (${INCIDENTS.filter(i=>i.severity===s).length})`}
                  </button>
                ))}
              </div>

              {/* Table header */}
              <div className="grid grid-cols-[1fr_90px_110px_90px_80px_100px_70px] gap-3 px-3 py-2 border-b border-zinc-800/60 text-[8px] text-zinc-600 uppercase tracking-[0.15em] flex-none">
                <span>Incident</span><span>Severity</span><span>Status</span>
                <span>Source</span><span>Events</span><span>MITRE ATT&CK</span><span>Time</span>
              </div>

              <ScrollArea className="flex-1">
                <div className="space-y-1">
                  {filteredInc.map(inc => (
                    <div key={inc.id}
                      className={`grid grid-cols-[1fr_90px_110px_90px_80px_100px_70px] gap-3 px-3 py-3 rounded-lg border items-center cursor-pointer hover:bg-blue-500/5 transition-colors ${
                        inc.status === "active" ? "border-red-500/20 bg-red-500/5" : "border-zinc-800/40 bg-black/20"
                      }`}
                      data-testid={`incident-row-${inc.id}`}>
                      <div>
                        <p className="text-[10px] text-zinc-200 font-semibold leading-snug">{inc.title}</p>
                        <p className="text-[8px] text-zinc-600 mt-0.5">Assignee: {inc.assignee}</p>
                      </div>
                      <Badge className={`text-[8px] border px-1.5 py-0 w-fit ${SEV_BADGE[inc.severity]}`}>{inc.severity}</Badge>
                      <Badge className={`text-[8px] border px-1.5 py-0 w-fit ${STATUS_BADGE[inc.status]}`}>{inc.status}</Badge>
                      <span className="text-[9px] text-zinc-500">{inc.source}</span>
                      <span className="text-[9px] text-zinc-400 tabular-nums font-bold">{inc.eventCount}</span>
                      <code className="text-[8px] text-cyan-400 bg-cyan-500/10 rounded px-1.5 py-0.5">{inc.mitre}</code>
                      <span className="text-[8px] text-zinc-600 tabular-nums">{inc.ts}</span>
                    </div>
                  ))}
                </div>
              </ScrollArea>
            </div>
          </TabsContent>

          {/* LIVE EVENT FEED TAB */}
          <TabsContent value="feed" className="flex-1 overflow-hidden mt-0">
            <div className="h-full flex flex-col gap-3">
              <div className="flex items-center gap-2 flex-none">
                <div className="w-1.5 h-1.5 bg-blue-400 rounded-full animate-pulse" />
                <span className="text-[9px] text-blue-400 uppercase tracking-widest">Live · updating every 8s</span>
              </div>
              <ScrollArea className="flex-1">
                <div className="space-y-1.5" ref={feedRef}>
                  {liveEvents.map(ev => {
                    const style = EVENT_TYPE_STYLE[ev.type];
                    return (
                      <div key={ev.id}
                        className={`flex items-start gap-3 rounded-lg border border-zinc-800/40 p-3 ${
                          ev.type === "DETECT" || ev.type === "ESCALATE" ? "bg-red-500/5" : "bg-black/30"
                        }`}
                        data-testid={`soc-event-${ev.id}`}>
                        <span className="text-[8px] text-zinc-600 tabular-nums flex-none w-12 mt-0.5">{ev.ts}</span>
                        <Badge className={`text-[8px] px-1.5 py-0 border-0 flex-none ${style.bg} ${style.color}`}>{ev.type}</Badge>
                        <Badge className={`text-[8px] px-1 py-0 border flex-none ${SEV_BADGE[ev.severity]}`}>{ev.severity}</Badge>
                        <div className="flex-1 min-w-0">
                          <p className="text-[9px] text-zinc-300 leading-snug">{ev.msg}</p>
                          <div className="flex items-center gap-2 mt-0.5">
                            <span className="text-[8px] text-zinc-600">{ev.src}</span>
                            <span className="text-[8px] text-zinc-700">·</span>
                            <span className="text-[8px] text-blue-500/70">{ev.action}</span>
                          </div>
                        </div>
                      </div>
                    );
                  })}
                </div>
              </ScrollArea>
            </div>
          </TabsContent>

          {/* DETECTION TIMELINE TAB */}
          <TabsContent value="timeline" className="flex-1 overflow-hidden mt-0">
            <ScrollArea className="h-full">
              <div className="space-y-6 pr-4">
                {[
                  { time:"15:40", phase:"DETECT",   color:"text-red-400",     border:"border-red-500/40",    bg:"bg-red-500/8",    icon:Eye,         title:"JWT Forgery Detected", desc:"API Gateway flagged 401→200 state transition on /api/admin/* — pattern matches token forgery signature." },
                  { time:"15:39", phase:"ANALYZE",  color:"text-amber-400",   border:"border-amber-500/40",  bg:"bg-amber-500/8",  icon:Activity,    title:"SIEM Correlation", desc:"47 events correlated across API Gateway, Auth Service, and WAF logs into Incident INC-001 (SQL Injection Chain)." },
                  { time:"15:38", phase:"BLOCK",    color:"text-cyan-400",    border:"border-cyan-500/40",   bg:"bg-cyan-500/8",   icon:Lock,        title:"WAF Rule Fired", desc:"ModSecurity rule 941100 triggered — SQLi payload in /api/users?id= dropped. Source IP logged for correlation." },
                  { time:"15:36", phase:"ESCALATE", color:"text-orange-400",  border:"border-orange-500/40", bg:"bg-orange-500/8", icon:Bell,        title:"L3 Escalation", desc:"Attack chain complexity exceeded L2 threshold. INC-001 escalated to SOC-L3 analyst. On-call paged via PagerDuty." },
                  { time:"15:35", phase:"CONTAIN",  color:"text-violet-400",  border:"border-violet-500/40", bg:"bg-violet-500/8", icon:Shield,      title:"Lateral Movement Contained", desc:"IAM role revoked for i-0abc123ef. EC2 instance quarantined in isolated VPC segment. CloudTrail event logged." },
                  { time:"15:32", phase:"RECOVER",  color:"text-emerald-400", border:"border-emerald-500/40",bg:"bg-emerald-500/8",icon:CheckCircle, title:"Partial Recovery", desc:"Clean snapshot deployed to api.corp.io. JWT secret rotated. All active sessions invalidated. Monitoring continues." },
                ].map((step, i) => (
                  <div key={i} className="flex gap-4">
                    <div className="flex-none flex flex-col items-center">
                      <div className={`w-8 h-8 rounded-full border ${step.border} ${step.bg} flex items-center justify-center`}>
                        <step.icon className={`w-3.5 h-3.5 ${step.color}`} />
                      </div>
                      {i < 5 && <div className="w-px flex-1 bg-zinc-800/60 mt-2 min-h-6" />}
                    </div>
                    <div className={`flex-1 rounded-xl border ${step.border} ${step.bg} p-4 mb-2`}>
                      <div className="flex items-center gap-2 mb-1.5">
                        <Badge className={`border-0 text-[8px] px-1.5 py-0 ${step.bg.replace("/8","/30")} ${step.color}`}>{step.phase}</Badge>
                        <span className="text-[9px] text-zinc-600 tabular-nums">{step.time}</span>
                      </div>
                      <p className={`text-[11px] font-bold ${step.color} mb-1`}>{step.title}</p>
                      <p className="text-[9px] text-zinc-400 leading-relaxed">{step.desc}</p>
                    </div>
                  </div>
                ))}
              </div>
            </ScrollArea>
          </TabsContent>

          {/* BLUE AI ENGINE TAB */}
          <TabsContent value="blue-ai" className="flex-1 overflow-hidden mt-0">
            <div className="grid grid-cols-2 gap-4 h-full">
              {/* Decision log */}
              <div className="rounded-xl border border-blue-500/20 bg-black/40 flex flex-col">
                <div className="px-4 py-3 border-b border-blue-500/20 flex items-center gap-2">
                  <Shield className="w-3.5 h-3.5 text-blue-400 animate-pulse" />
                  <span className="text-[10px] text-blue-300 uppercase tracking-widest font-bold">Blue AI Decision Log</span>
                </div>
                <ScrollArea className="flex-1">
                  <div className="p-4 space-y-2">
                    {[
                      { decision:"WAF rule triggered → drop request, log source IP, increment counter",                        confidence:98, ts:"15:40:01", trigger:"SQLi signature" },
                      { decision:"Brute force threshold exceeded → enforce CAPTCHA, alert SOC, start 15m cooldown",            confidence:95, ts:"15:36:15", trigger:"Auth failure rate" },
                      { decision:"JWT anomaly → revoke all tokens for user context, force re-authentication",                  confidence:92, ts:"15:40:01", trigger:"Token forgery" },
                      { decision:"IAM anomaly → quarantine instance, revoke role, snapshot for forensics",                    confidence:97, ts:"15:35:02", trigger:"Lateral movement" },
                      { decision:"DNS exfil pattern → block outbound TXT to external resolvers, alert L2",                    confidence:88, ts:"15:34:10", trigger:"DNS TXT volume" },
                      { decision:"Port scan detected → temporary IP block (15m), add to watchlist",                           confidence:91, ts:"15:31:20", trigger:"SYN flood pattern" },
                    ].map((d, i) => (
                      <div key={i} className="rounded-lg border border-blue-500/10 bg-blue-500/5 p-3"
                        data-testid={`blue-ai-decision-${i}`}>
                        <div className="flex items-center justify-between mb-1.5">
                          <Badge className="bg-blue-500/15 border-blue-500/30 text-blue-400 border text-[7px] px-1.5 py-0">{d.trigger}</Badge>
                          <div className="flex items-center gap-1.5">
                            <Progress value={d.confidence} className="w-12 h-1 bg-zinc-800 [&>div]:bg-blue-500" />
                            <span className="text-[8px] text-blue-400 tabular-nums">{d.confidence}%</span>
                            <span className="text-[7px] text-zinc-600">{d.ts}</span>
                          </div>
                        </div>
                        <p className="text-[9px] text-zinc-300 leading-relaxed">{d.decision}</p>
                      </div>
                    ))}
                  </div>
                </ScrollArea>
              </div>

              {/* Defensive metrics */}
              <div className="space-y-4">
                <div className="rounded-xl border border-blue-500/20 bg-black/40 p-4">
                  <p className="text-[9px] text-zinc-500 uppercase tracking-[0.2em] mb-3">Blue AI Performance</p>
                  {([
                    ["Threat Detection Accuracy", 94, "text-blue-400",    "[&>div]:bg-blue-500"],
                    ["False Positive Rate",         6, "text-yellow-400",  "[&>div]:bg-yellow-500"],
                    ["Response Automation",        78, "text-cyan-400",    "[&>div]:bg-cyan-500"],
                    ["Containment Success Rate",   91, "text-emerald-400", "[&>div]:bg-emerald-500"],
                    ["WAF Block Accuracy",         97, "text-violet-400",  "[&>div]:bg-violet-500"],
                  ] as const).map(([label, val, col, bar]) => (
                    <div key={label} className="mb-2.5">
                      <div className="flex justify-between mb-1">
                        <span className="text-[9px] text-zinc-500">{label}</span>
                        <span className={`text-[9px] font-bold tabular-nums ${col}`}>{val}%</span>
                      </div>
                      <Progress value={val} className={`h-1.5 bg-zinc-800 ${bar}`} />
                    </div>
                  ))}
                </div>

                <div className="rounded-xl border border-blue-500/20 bg-black/40 p-4">
                  <p className="text-[9px] text-zinc-500 uppercase tracking-[0.2em] mb-3">Defensive Actions Today</p>
                  <div className="grid grid-cols-2 gap-3">
                    {([
                      ["Requests Blocked",  "3,847",  "text-cyan-400"   ],
                      ["IPs Rate-Limited",  "127",    "text-amber-400"  ],
                      ["Sessions Revoked",  "43",     "text-orange-400" ],
                      ["Instances Isolated","5",      "text-violet-400" ],
                      ["Alerts Generated",  "284",    "text-red-400"    ],
                      ["Auto-Contained",    "11",     "text-emerald-400"],
                    ] as const).map(([label, val, col]) => (
                      <div key={label} className="rounded-lg bg-zinc-900/40 border border-zinc-800/40 p-2.5">
                        <p className={`text-lg font-bold tabular-nums font-mono ${col}`}>{val}</p>
                        <p className="text-[8px] text-zinc-600 mt-0.5">{label}</p>
                      </div>
                    ))}
                  </div>
                </div>
              </div>
            </div>
          </TabsContent>
        </Tabs>
      </div>
    </div>
  );
}
