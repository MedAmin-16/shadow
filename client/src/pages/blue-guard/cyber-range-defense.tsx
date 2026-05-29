import { useState, useEffect, useRef, useCallback } from "react";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Progress } from "@/components/ui/progress";
import { ScrollArea } from "@/components/ui/scroll-area";
import { useWorkspaceSync } from "@/contexts/WorkspaceSyncContext";
import { Link } from "wouter";
import {
  Shield, Play, Square, Lock, CheckCircle, AlertTriangle,
  Activity, Eye, Server, Network, ExternalLink, Zap, Bell,
  TrendingUp, Radio,
} from "lucide-react";

// ─── Types ────────────────────────────────────────────────────────────────────

type DefenseResult = "blocked" | "detected" | "contained" | "partial";

interface DefenseEvent {
  id: string; ts: number; action: string; detail: string;
  result: DefenseResult; score: number; atkAction?: string;
}

// ─── Defense move library ─────────────────────────────────────────────────────

const DEFENSE_MOVES = [
  { action:"WAF Block",             detail:"ModSecurity OWASP CRS — SQLi/XSS pattern matched, request dropped",   weight:"blocked",   score:9 },
  { action:"Rate Limit Enforced",   detail:"429 Too Many Requests — 60 req/min ceiling, source IP throttled",     weight:"blocked",   score:7 },
  { action:"IP Reputation Block",   detail:"Source 203.0.113.45 on threat intel feed — blocked at perimeter",     weight:"blocked",   score:8 },
  { action:"JWT Revocation",        detail:"All tokens for impacted user context invalidated — re-auth forced",    weight:"contained", score:8 },
  { action:"Honeypot Triggered",    detail:"Canary endpoint /api/admin/debug hit — attacker fingerprinted",       weight:"detected",  score:8 },
  { action:"IDS Alert",             detail:"Snort rule 1000234 — port scan pattern, alert INC created",            weight:"detected",  score:7 },
  { action:"Network Isolation",     detail:"Affected segment isolated — traffic rerouted, forensic capture started",weight:"contained",score:9 },
  { action:"Credential Reset",      detail:"Service account password rotated — all sessions invalidated",          weight:"contained", score:7 },
  { action:"EDR Quarantine",        detail:"Malicious process kill -9, endpoint network-isolated via agent",       weight:"blocked",   score:9 },
  { action:"SOAR Playbook",         detail:"Automated IR playbook: collect logs → isolate → notify L3 → snapshot",weight:"contained", score:8 },
  { action:"Deception Layer",       detail:"Fake credentials served to attacker — attribution data collected",     weight:"detected",  score:7 },
  { action:"Session Termination",   detail:"All active sessions for 203.0.113.0/24 terminated immediately",       weight:"blocked",   score:6 },
];

const ATTACK_MOVE_NAMES = [
  "SQLi on /api/users",  "XSS in /search?q=",  "Auth bypass attempt",
  "JWT token forgery",   "Subdomain enum",      "Port scan 1-65535",
  "Path traversal",      "Cred stuffing",       "SSRF probe",
  "GraphQL introspection","CVE exploit probe",  "Lateral pivot",
];

const RESULT_STYLE: Record<DefenseResult, string> = {
  blocked:   "bg-cyan-500/20 border-cyan-500/40 text-cyan-400",
  detected:  "bg-yellow-500/15 border-yellow-500/40 text-yellow-400",
  contained: "bg-violet-500/15 border-violet-500/40 text-violet-400",
  partial:   "bg-orange-500/15 border-orange-500/40 text-orange-400",
};

const RESULT_ICON: Record<DefenseResult, any> = {
  blocked:   Lock, detected: Eye, contained: Shield, partial: AlertTriangle,
};

const delay = (ms: number) => new Promise(r => setTimeout(r, ms));
const rand  = (arr: any[]) => arr[Math.floor(Math.random() * arr.length)];

function genDefenseEvent(atkAction: string): DefenseEvent {
  const move = rand(DEFENSE_MOVES);
  const result = move.weight as DefenseResult;
  const score  = Math.round(move.score * (0.75 + Math.random() * 0.5));
  return {
    id: crypto.randomUUID(), ts: Date.now(),
    action: move.action, detail: move.detail,
    result, score, atkAction,
  };
}

// ─── Main ─────────────────────────────────────────────────────────────────────

export default function CyberRangeDefense() {
  const { setCurrentWorkspace } = useWorkspaceSync();
  useEffect(() => { setCurrentWorkspace?.("blue-guard"); }, [setCurrentWorkspace]);

  const [isRunning, setIsRunning]   = useState(false);
  const [isDone, setIsDone]         = useState(false);
  const [round, setRound]           = useState(0);
  const [events, setEvents]         = useState<DefenseEvent[]>([]);
  const [blueScore, setBlueScore]   = useState(0);
  const [redScore, setRedScore]     = useState(0);
  const [blockedCount, setBlockedCount] = useState(0);
  const [detectedCount, setDetectedCount] = useState(0);
  const [phase, setPhase]           = useState("AWAITING SIMULATION");

  const abortRef  = useRef(false);
  const endRef    = useRef<HTMLDivElement>(null);

  useEffect(() => { endRef.current?.scrollIntoView({ behavior: "smooth" }); }, [events]);

  const addEvent = useCallback((ev: DefenseEvent) => {
    setEvents(prev => [...prev, ev]);
    setBlueScore(s => s + ev.score);
    if (ev.result === "blocked")   { setBlockedCount(c => c + 1); }
    if (ev.result === "detected")  { setDetectedCount(c => c + 1); }
    // Attacker gets partial credit on partial / detected
    if (ev.result === "partial" || ev.result === "detected") {
      setRedScore(s => s + Math.floor(ev.score * 0.5));
    }
  }, []);

  const run = useCallback(async () => {
    abortRef.current = false;
    setIsRunning(true); setIsDone(false);
    setEvents([]); setBlueScore(0); setRedScore(0);
    setBlockedCount(0); setDetectedCount(0); setRound(0);

    for (let r = 1; r <= 5; r++) {
      if (abortRef.current) break;
      setRound(r);
      setPhase(`ROUND ${r}/5 — Defending`);
      const movesThisRound = 2 + Math.floor(Math.random() * 2);
      for (let i = 0; i < movesThisRound; i++) {
        if (abortRef.current) break;
        await delay(600 + Math.random() * 700);
        const atkAction = rand(ATTACK_MOVE_NAMES);
        const ev = genDefenseEvent(atkAction);
        addEvent(ev);
        await delay(300 + Math.random() * 400);
      }
      await delay(800 + Math.random() * 400);
    }

    if (!abortRef.current) { setPhase("DEFENSE COMPLETE"); setIsDone(true); }
    setIsRunning(false);
  }, [addEvent]);

  const blocked   = events.filter(e => e.result === "blocked").length;
  const contained = events.filter(e => e.result === "contained").length;
  const detected  = events.filter(e => e.result === "detected").length;
  const total     = events.length;
  const blockRate = total ? Math.round(((blocked + contained) / total) * 100) : 0;
  const blueWins  = blueScore > redScore;

  return (
    <div className="flex flex-col h-screen bg-[#030610] text-zinc-100 font-mono overflow-hidden">

      {/* Header */}
      <div className="flex-none border-b border-blue-500/20 bg-black/70 px-6 py-3 flex items-center justify-between">
        <div className="flex items-center gap-3">
          <div className="p-1.5 rounded bg-blue-600/15 border border-blue-500/30">
            <Shield className="w-4 h-4 text-blue-400" />
          </div>
          <div>
            <h1 className="text-[12px] font-bold text-blue-300 tracking-[0.25em] uppercase">Cyber Range — Defense View</h1>
            <p className="text-[9px] text-zinc-600 tracking-widest">Blue AI Defensive Engine · Autonomous Response Simulation · Blue Guard</p>
          </div>
        </div>
        <div className="flex items-center gap-3">
          <Link href="/red-ops/cyber-range">
            <Button size="sm" variant="outline"
              className="h-7 px-3 text-[9px] border-red-500/30 text-red-400/70 hover:bg-red-500/10 uppercase tracking-widest"
              data-testid="button-red-ops-link">
              <ExternalLink className="w-3 h-3 mr-1.5" />Offense View ↗
            </Button>
          </Link>
          {isRunning ? (
            <Button onClick={() => { abortRef.current = true; setIsRunning(false); setPhase("ABORTED"); }} size="sm" variant="outline"
              className="h-8 px-3 text-[10px] border-red-500/40 text-red-400 hover:bg-red-500/10 uppercase tracking-widest"
              data-testid="button-stop-defense">
              <Square className="w-3 h-3 mr-1.5" />ABORT
            </Button>
          ) : (
            <Button onClick={run} size="sm"
              className="h-8 px-4 text-[10px] bg-blue-700 hover:bg-blue-600 text-white font-bold uppercase tracking-widest shadow-[0_0_20px_rgba(59,130,246,0.2)]"
              data-testid="button-start-defense">
              <Play className="w-3 h-3 mr-1.5" />RUN DEFENSE SIM
            </Button>
          )}
        </div>
      </div>

      {/* Score + stats strip */}
      <div className="flex-none grid grid-cols-6 border-b border-zinc-800/40 bg-black/50">
        {([
          ["Blue AI Score",    blueScore,      "text-blue-400",    !isRunning && isDone && blueWins],
          ["Red AI Score",     redScore,       "text-red-400",     !isRunning && isDone && !blueWins],
          ["Blocked",          blockedCount,   "text-cyan-400",    false],
          ["Contained",        contained,      "text-violet-400",  false],
          ["Detected",         detectedCount,  "text-yellow-400",  false],
          ["Block Rate",       `${blockRate}%`,"text-emerald-400", false],
        ] as const).map(([label, val, col, winner]) => (
          <div key={label} className="px-5 py-3 border-r last:border-r-0 border-zinc-800/40">
            <p className="text-[8px] text-zinc-600 uppercase tracking-[0.2em] mb-0.5">{label}</p>
            <p className={`text-2xl font-bold tabular-nums font-mono ${col} ${winner ? "drop-shadow-[0_0_8px_currentColor]" : ""}`}>{val}</p>
          </div>
        ))}
      </div>

      {/* Main */}
      <div className="flex-1 overflow-hidden grid grid-cols-[1fr_240px]">

        {/* Defense event stream */}
        <div className="flex flex-col border-r border-zinc-800/40">
          <div className="flex-none px-4 py-2 border-b border-zinc-800/40 flex items-center gap-2">
            <Shield className="w-3 h-3 text-blue-400 animate-pulse" />
            <span className="text-[9px] text-zinc-500 uppercase tracking-[0.25em]">Blue AI Response Stream</span>
            {isRunning && (
              <div className="ml-auto flex items-center gap-1.5">
                <Radio className="w-3 h-3 text-blue-400 animate-pulse" />
                <span className="text-[9px] text-blue-400">{phase}</span>
              </div>
            )}
            {isDone && !isRunning && (
              <Badge className={`ml-auto border text-[9px] ${blueWins ? "bg-blue-500/20 border-blue-500/40 text-blue-300" : "bg-red-500/20 border-red-500/40 text-red-300"}`}>
                {blueWins ? "🛡 Blue AI Defended" : "⚠ Red AI Breached"}
              </Badge>
            )}
          </div>

          <ScrollArea className="flex-1">
            {events.length === 0 ? (
              <div className="flex flex-col items-center justify-center h-48 text-center">
                <Shield className="w-8 h-8 text-zinc-800 mb-2" />
                <p className="text-zinc-600 text-[10px] uppercase tracking-widest">Launch simulation to begin</p>
              </div>
            ) : (
              <div className="p-4 space-y-2">
                {events.map(ev => {
                  const ResultIcon = RESULT_ICON[ev.result];
                  return (
                    <div key={ev.id}
                      className="rounded-xl border border-blue-500/15 bg-blue-500/5 p-3.5"
                      data-testid={`defense-event-${ev.id}`}>
                      <div className="flex items-start gap-3">
                        <div className="flex-none p-1.5 rounded bg-blue-500/15 border border-blue-500/20">
                          <Shield className="w-3 h-3 text-blue-400" />
                        </div>
                        <div className="flex-1 min-w-0">
                          {ev.atkAction && (
                            <div className="flex items-center gap-1.5 mb-1.5">
                              <span className="text-[7px] text-zinc-700 uppercase tracking-wider">↳ Response to:</span>
                              <span className="text-[8px] text-red-400/70 font-mono">{ev.atkAction}</span>
                            </div>
                          )}
                          <div className="flex items-center gap-2 mb-1">
                            <span className="text-[10px] font-bold text-blue-300">{ev.action}</span>
                            <Badge className={`text-[7px] px-1.5 py-0 border ${RESULT_STYLE[ev.result]}`}>
                              {ev.result}
                            </Badge>
                            <span className="text-[9px] font-bold text-blue-400 ml-auto">+{ev.score}</span>
                          </div>
                          <p className="text-[9px] text-zinc-500">{ev.detail}</p>
                        </div>
                      </div>
                    </div>
                  );
                })}
                <div ref={endRef} />
              </div>
            )}
          </ScrollArea>
        </div>

        {/* Right: metrics */}
        <div className="bg-black/30 flex flex-col">
          <div className="flex-none px-3 py-2 border-b border-zinc-800/40">
            <span className="text-[9px] text-zinc-500 uppercase tracking-[0.25em]">Defense Metrics</span>
          </div>

          <div className="p-3 space-y-3 flex-1 overflow-y-auto">
            {/* Round progress */}
            <div className="rounded-lg border border-zinc-800/50 bg-zinc-900/30 p-3">
              <p className="text-[8px] text-zinc-600 uppercase tracking-wider mb-2">Round Progress</p>
              <div className="flex gap-1">
                {[1,2,3,4,5].map(i => (
                  <div key={i} className={`flex-1 h-1.5 rounded-full ${i < round ? "bg-blue-500" : i === round && isRunning ? "bg-blue-400 animate-pulse" : "bg-zinc-800"}`} />
                ))}
              </div>
              <p className="text-[8px] text-zinc-600 mt-1.5">{round}/5 rounds</p>
            </div>

            {/* Result breakdown */}
            {total > 0 && (
              <div className="rounded-lg border border-zinc-800/50 bg-zinc-900/30 p-3 space-y-2">
                <p className="text-[8px] text-zinc-600 uppercase tracking-wider mb-1">Result Breakdown</p>
                {([
                  ["Blocked",   blocked,                            "[&>div]:bg-cyan-500",   "text-cyan-400"  ],
                  ["Contained", contained,                          "[&>div]:bg-violet-500", "text-violet-400"],
                  ["Detected",  detected,                           "[&>div]:bg-yellow-500", "text-yellow-400"],
                  ["Partial",   events.filter(e=>e.result==="partial").length,"[&>div]:bg-orange-500","text-orange-400"],
                ] as const).map(([label, count, bar, col]) => (
                  <div key={label}>
                    <div className="flex justify-between mb-0.5">
                      <span className="text-[8px] text-zinc-600">{label}</span>
                      <span className={`text-[8px] font-bold tabular-nums ${col}`}>{count}</span>
                    </div>
                    <Progress value={total ? (count/total)*100 : 0} className={`h-1 bg-zinc-800 ${bar}`} />
                  </div>
                ))}
              </div>
            )}

            {/* Block rate gauge */}
            {total > 0 && (
              <div className="rounded-lg border border-zinc-800/50 bg-zinc-900/30 p-3">
                <p className="text-[8px] text-zinc-600 uppercase tracking-wider mb-2">Neutralization Rate</p>
                <div className={`text-3xl font-bold font-mono tabular-nums ${blockRate >= 70 ? "text-blue-400" : blockRate >= 50 ? "text-yellow-400" : "text-red-400"}`}>
                  {blockRate}%
                </div>
                <Progress value={blockRate}
                  className={`h-1.5 mt-2 bg-zinc-800 ${blockRate >= 70 ? "[&>div]:bg-blue-500" : blockRate >= 50 ? "[&>div]:bg-yellow-500" : "[&>div]:bg-red-500"}`}
                />
                <p className="text-[8px] text-zinc-600 mt-1">attacks blocked or contained</p>
              </div>
            )}

            {/* Final verdict */}
            {isDone && (
              <div className={`rounded-xl border p-3 text-center ${blueWins ? "border-blue-500/40 bg-blue-500/10" : "border-red-500/30 bg-red-500/5"}`}>
                <p className={`text-[11px] font-bold uppercase tracking-wider ${blueWins ? "text-blue-300" : "text-red-300"}`}>
                  {blueWins ? "🛡 Defense Held" : "⚠ Perimeter Breached"}
                </p>
                <p className="text-[8px] text-zinc-500 mt-1">
                  {blueWins ? `Blue AI outscored by +${blueScore - redScore} pts` : `Red AI broke through by +${redScore - blueScore} pts`}
                </p>
              </div>
            )}
          </div>
        </div>
      </div>
    </div>
  );
}
