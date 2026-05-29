import { useState, useEffect, useRef, useCallback } from "react";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Progress } from "@/components/ui/progress";
import { ScrollArea } from "@/components/ui/scroll-area";
import { useWorkspaceSync } from "@/contexts/WorkspaceSyncContext";
import { Link } from "wouter";
import {
  Sword, Shield, Play, Square, Zap, AlertTriangle,
  CheckCircle, Activity, Brain, Eye, Lock, Globe, Cpu,
  TrendingUp, TrendingDown, BarChart3, Radio, ExternalLink,
} from "lucide-react";

// ─── Types ────────────────────────────────────────────────────────────────────

type Side   = "red"|"blue";
type Result = "evaded"|"detected"|"blocked"|"partial";

interface BattleEvent {
  id: string; ts: number; side: Side;
  action: string; detail: string;
  result: Result; score: number;
}

interface RoundResult {
  round: number; redScore: number; blueScore: number;
  events: BattleEvent[];
}

// ─── Scenario data ────────────────────────────────────────────────────────────

const ATTACK_MOVES = [
  { action: "Recon",            detail: "subfinder + httpx subdomain enumeration",          baseScore: 6  },
  { action: "Port Scan",        detail: "nmap SYN scan — 1-65535 stealth mode",             baseScore: 5  },
  { action: "CVE Probe",        detail: "nuclei CVE-2024-3400 PAN-OS template fired",       baseScore: 8  },
  { action: "SQL Injection",    detail: "sqlmap — /api/users?id=1 boolean-based",           baseScore: 9  },
  { action: "XSS Probe",        detail: "dalfox — /search?q= reflected payload",            baseScore: 7  },
  { action: "Auth Bypass",      detail: "JWT alg:none — forge admin token",                 baseScore: 10 },
  { action: "Cred Dump",        detail: "DB query — SELECT * FROM users LIMIT 1000",        baseScore: 9  },
  { action: "Lateral Move",     detail: "Pivot to cloud IAM via leaked AWS key",            baseScore: 10 },
  { action: "Payload Obfusc.",  detail: "Base64 + URL-encode — WAF bypass attempt",         baseScore: 7  },
  { action: "Persistence",      detail: "Cron job drop — /etc/cron.d/shadow",               baseScore: 8  },
];

const DEFENSE_MOVES = [
  { action: "IDS Alert",        detail: "Snort rule triggered — port scan detected",        baseScore: 7  },
  { action: "WAF Block",        detail: "ModSecurity OWASP CRS — SQLi pattern matched",     baseScore: 9  },
  { action: "Rate Limit",       detail: "429 Too Many Requests — IP 203.0.113.45 throttled",baseScore: 6  },
  { action: "IP Block",         detail: "Firewall rule added — /32 blocked at perimeter",   baseScore: 7  },
  { action: "JWT Revoke",       detail: "All tokens invalidated — forced re-auth",          baseScore: 8  },
  { action: "Honeypot Trap",    detail: "Canary token triggered — attacker fingerprinted",  baseScore: 8  },
  { action: "Log Correlation",  detail: "SIEM alert — 47 events in 3 min same source",     baseScore: 6  },
  { action: "Incident Response","detail": "IR team notified — containment playbook started",baseScore: 5  },
  { action: "Network Isolation","detail": "Affected segment isolated — traffic rerouted",   baseScore: 9  },
  { action: "Deception Layer",  detail: "Fake credentials served — attribution data logged",baseScore: 7  },
];

const RESULT_OUTCOMES: Result[] = ["evaded","detected","blocked","partial"];

const RESULT_STYLE: Record<Result, string> = {
  evaded:   "bg-red-500/20 border-red-500/40 text-red-400",
  detected: "bg-yellow-500/15 border-yellow-500/40 text-yellow-400",
  blocked:  "bg-emerald-500/15 border-emerald-500/40 text-emerald-400",
  partial:  "bg-orange-500/15 border-orange-500/40 text-orange-400",
};

// ─── Helpers ──────────────────────────────────────────────────────────────────
const delay = (ms: number) => new Promise(r => setTimeout(r, ms));
const rand  = (arr: any[]) => arr[Math.floor(Math.random() * arr.length)];
const jitter = (base: number, spread = 300) => base + Math.floor(Math.random() * spread);

function genEvent(side: Side): BattleEvent {
  const move = rand(side === "red" ? ATTACK_MOVES : DEFENSE_MOVES);
  const result: Result = side === "red"
    ? rand(["evaded","detected","partial"])
    : rand(["blocked","detected","partial"]);
  const score = Math.round(move.baseScore * (0.7 + Math.random() * 0.6));
  return {
    id: crypto.randomUUID(), ts: Date.now(), side,
    action: move.action, detail: move.detail,
    result, score,
  };
}

// ─── Main ─────────────────────────────────────────────────────────────────────

export default function CyberRange() {
  const { setCurrentWorkspace } = useWorkspaceSync();
  useEffect(() => { setCurrentWorkspace?.("red-ops"); }, [setCurrentWorkspace]);

  const [isRunning, setIsRunning]     = useState(false);
  const [isDone, setIsDone]           = useState(false);
  const [round, setRound]             = useState(0);
  const [events, setEvents]           = useState<BattleEvent[]>([]);
  const [redScore, setRedScore]       = useState(0);
  const [blueScore, setBlueScore]     = useState(0);
  const [rounds, setRounds]           = useState<RoundResult[]>([]);
  const [phase, setPhase]             = useState("");
  const [evasionRate, setEvasionRate] = useState(0);
  const [detectionRate, setDetectionRate] = useState(0);

  const logEndRef = useRef<HTMLDivElement>(null);
  const abortRef  = useRef(false);

  useEffect(() => {
    logEndRef.current?.scrollIntoView({ behavior: "smooth" });
  }, [events]);

  const addEvent = useCallback((ev: BattleEvent) => {
    setEvents(prev => [...prev, ev]);
    if (ev.side === "red") {
      setRedScore(s => s + ev.score);
      if (ev.result === "evaded") setEvasionRate(r => Math.min(100, r + 8));
    } else {
      setBlueScore(s => s + ev.score);
      if (ev.result === "blocked") setDetectionRate(r => Math.min(100, r + 10));
    }
  }, []);

  const runSimulation = useCallback(async () => {
    abortRef.current = false;
    setIsRunning(true);
    setIsDone(false);
    setEvents([]); setRedScore(0); setBlueScore(0);
    setRounds([]); setRound(0); setEvasionRate(0); setDetectionRate(0);

    const totalRounds = 5;
    for (let r = 1; r <= totalRounds; r++) {
      if (abortRef.current) break;
      setRound(r);
      setPhase(`ROUND ${r}/${totalRounds}`);

      const roundEvents: BattleEvent[] = [];

      // Each round: 2–3 attack moves, 2–3 defense responses
      const attackCount  = 2 + Math.floor(Math.random() * 2);
      const defenseCount = 2 + Math.floor(Math.random() * 2);

      for (let i = 0; i < attackCount; i++) {
        if (abortRef.current) break;
        await delay(jitter(700, 600));
        const ev = genEvent("red");
        addEvent(ev);
        roundEvents.push(ev);
        await delay(jitter(400, 300));
        const def = genEvent("blue");
        addEvent(def);
        roundEvents.push(def);
      }

      await delay(jitter(1000, 500));

      // Round summary
      const rR = roundEvents.filter(e => e.side === "red").reduce((a,e) => a + e.score, 0);
      const bR = roundEvents.filter(e => e.side === "blue").reduce((a,e) => a + e.score, 0);
      setRounds(prev => [...prev, { round: r, redScore: rR, blueScore: bR, events: roundEvents }]);
    }

    if (!abortRef.current) {
      setPhase("SIMULATION COMPLETE");
      setIsDone(true);
    }
    setIsRunning(false);
  }, [addEvent]);

  const handleStop = () => {
    abortRef.current = true;
    setIsRunning(false);
    setPhase("ABORTED");
  };

  const totalEvents = events.length;
  const redWinning  = redScore > blueScore;

  return (
    <div className="flex flex-col h-screen bg-[#030507] text-zinc-100 font-mono overflow-hidden">

      {/* Header */}
      <div className="flex-none border-b border-violet-500/20 bg-black/70 px-6 py-3 flex items-center justify-between">
        <div className="flex items-center gap-3">
          <div className="p-1.5 rounded bg-violet-500/10 border border-violet-500/30">
            <Sword className="w-4 h-4 text-violet-400" />
          </div>
          <div>
            <h1 className="text-[12px] font-bold text-violet-300 tracking-[0.25em] uppercase">AI vs AI Cyber Range</h1>
            <p className="text-[9px] text-zinc-600 tracking-widest">Autonomous Offensive vs Defensive AI Simulation · Phase 7</p>
          </div>
        </div>
        <div className="flex items-center gap-2">
          {isRunning && (
            <div className="flex items-center gap-2">
              <div className="w-1.5 h-1.5 bg-violet-400 rounded-full animate-pulse" />
              <span className="text-[9px] text-violet-400 uppercase tracking-widest">{phase}</span>
            </div>
          )}
          <Link href="/blue-guard/cyber-range">
            <button className="flex items-center gap-1.5 h-8 px-3 text-[9px] rounded border border-blue-500/30 text-blue-400/70 hover:bg-blue-500/10 uppercase tracking-widest transition-colors"
              data-testid="button-blue-guard-range">
              <Shield className="w-3 h-3" />Defense View ↗
            </button>
          </Link>
          {isDone && (
            <Badge className={`border text-[9px] tracking-widest ${redWinning ? "bg-red-500/20 border-red-500/40 text-red-400" : "bg-emerald-500/20 border-emerald-500/40 text-emerald-400"}`}>
              {redWinning ? "RED AI WINS" : "BLUE AI WINS"}
            </Badge>
          )}
          {isRunning ? (
            <Button onClick={handleStop} size="sm" variant="outline"
              className="h-8 px-3 text-[10px] border-red-500/40 text-red-400 hover:bg-red-500/10 uppercase tracking-widest"
              data-testid="button-stop-range">
              <Square className="w-3 h-3 mr-1.5" />ABORT
            </Button>
          ) : (
            <Button onClick={runSimulation} size="sm"
              className="h-8 px-4 text-[10px] bg-violet-600 hover:bg-violet-500 text-white font-bold uppercase tracking-widest shadow-[0_0_20px_rgba(139,92,246,0.25)]"
              data-testid="button-start-range">
              <Play className="w-3 h-3 mr-1.5" />LAUNCH SIMULATION
            </Button>
          )}
        </div>
      </div>

      {/* Score board */}
      <div className="flex-none grid grid-cols-3 border-b border-zinc-800/40 bg-black/60">
        {/* Red AI */}
        <div className="px-6 py-4 border-r border-zinc-800/40">
          <div className="flex items-center gap-3 mb-2">
            <div className="p-2 rounded-lg bg-red-500/10 border border-red-500/30">
              <Sword className="w-5 h-5 text-red-400" />
            </div>
            <div>
              <p className="text-[9px] text-zinc-600 uppercase tracking-widest">Red AI · Attacker</p>
              <p className="text-[11px] font-bold text-red-300">Adaptive Exploit Engine</p>
            </div>
          </div>
          <div className="flex items-end gap-3">
            <div className={`text-4xl font-bold tabular-nums font-mono ${redWinning && isDone ? "text-red-400" : "text-zinc-300"}`}>{redScore}</div>
            <span className="text-zinc-700 mb-1 text-sm">pts</span>
          </div>
          <div className="mt-2 flex gap-3 text-[8px]">
            <span className="text-zinc-600">Evasion rate: <span className="text-red-400">{evasionRate}%</span></span>
            <span className="text-zinc-600">Events: <span className="text-zinc-400">{events.filter(e=>e.side==="red").length}</span></span>
          </div>
        </div>

        {/* Battle status */}
        <div className="px-6 py-4 flex flex-col items-center justify-center">
          <div className="text-[9px] text-zinc-600 uppercase tracking-[0.3em] mb-2">Battle Status</div>
          {isRunning ? (
            <>
              <div className="text-lg font-bold text-violet-400 uppercase tracking-widest animate-pulse">{phase}</div>
              <div className="mt-2 flex gap-1">
                {[1,2,3,4,5].map(i => (
                  <div key={i} className={`w-4 h-1 rounded-full ${i <= round ? "bg-violet-500" : "bg-zinc-800"}`} />
                ))}
              </div>
            </>
          ) : isDone ? (
            <div className={`text-xl font-bold uppercase tracking-widest ${redWinning ? "text-red-400" : "text-emerald-400"}`}>
              {redWinning ? "🔴 Red Wins" : "🔵 Blue Wins"}
            </div>
          ) : (
            <div className="text-zinc-600 text-[10px] uppercase tracking-widest">Awaiting simulation</div>
          )}
          <div className="mt-2 text-[9px] text-zinc-700">{totalEvents} total events · {round}/5 rounds</div>
        </div>

        {/* Blue AI */}
        <div className="px-6 py-4 border-l border-zinc-800/40">
          <div className="flex items-center gap-3 mb-2 justify-end">
            <div>
              <p className="text-[9px] text-zinc-600 uppercase tracking-widest text-right">Blue AI · Defender</p>
              <p className="text-[11px] font-bold text-cyan-300 text-right">Autonomous Defense System</p>
            </div>
            <div className="p-2 rounded-lg bg-cyan-500/10 border border-cyan-500/30">
              <Shield className="w-5 h-5 text-cyan-400" />
            </div>
          </div>
          <div className="flex items-end gap-3 justify-end">
            <span className="text-zinc-700 mb-1 text-sm">pts</span>
            <div className={`text-4xl font-bold tabular-nums font-mono ${!redWinning && isDone ? "text-cyan-400" : "text-zinc-300"}`}>{blueScore}</div>
          </div>
          <div className="mt-2 flex gap-3 justify-end text-[8px]">
            <span className="text-zinc-600">Events: <span className="text-zinc-400">{events.filter(e=>e.side==="blue").length}</span></span>
            <span className="text-zinc-600">Detection rate: <span className="text-cyan-400">{detectionRate}%</span></span>
          </div>
        </div>
      </div>

      {/* Main battle area */}
      <div className="flex-1 overflow-hidden grid grid-cols-[1fr_220px]">

        {/* Battle timeline */}
        <div className="flex flex-col border-r border-zinc-800/40">
          <div className="flex-none px-4 py-2 border-b border-zinc-800/40 flex items-center gap-2">
            <Activity className="w-3 h-3 text-violet-400 animate-pulse" />
            <span className="text-[9px] uppercase tracking-[0.25em] text-zinc-500">Live Battle Timeline</span>
          </div>
          <ScrollArea className="flex-1">
            {events.length === 0 ? (
              <div className="flex flex-col items-center justify-center h-48 text-center">
                <Sword className="w-8 h-8 text-zinc-800 mb-2" />
                <p className="text-zinc-600 text-[10px] uppercase tracking-widest">Launch simulation to begin</p>
              </div>
            ) : (
              <div className="p-4 space-y-2">
                {events.map(ev => (
                  <div key={ev.id}
                    className={`flex items-start gap-3 rounded-lg border p-3 ${
                      ev.side === "red"
                        ? "border-red-500/20 bg-red-500/5"
                        : "border-cyan-500/20 bg-cyan-500/5"
                    }`}
                    data-testid={`battle-event-${ev.id}`}>
                    <div className={`flex-none p-1.5 rounded ${ev.side === "red" ? "bg-red-500/15" : "bg-cyan-500/15"}`}>
                      {ev.side === "red" ? <Sword className="w-3 h-3 text-red-400" /> : <Shield className="w-3 h-3 text-cyan-400" />}
                    </div>
                    <div className="flex-1 min-w-0">
                      <div className="flex items-center gap-2 mb-0.5">
                        <span className={`text-[10px] font-bold ${ev.side === "red" ? "text-red-300" : "text-cyan-300"}`}>
                          {ev.side === "red" ? "RED AI" : "BLUE AI"} · {ev.action}
                        </span>
                        <Badge className={`text-[7px] px-1.5 py-0 border ${RESULT_STYLE[ev.result]}`}>{ev.result}</Badge>
                        <span className={`text-[9px] font-bold ml-auto tabular-nums ${ev.side === "red" ? "text-red-400" : "text-cyan-400"}`}>+{ev.score}</span>
                      </div>
                      <p className="text-[9px] text-zinc-500">{ev.detail}</p>
                    </div>
                  </div>
                ))}
                <div ref={logEndRef} />
              </div>
            )}
          </ScrollArea>
        </div>

        {/* Right panel: Round scores + metrics */}
        <div className="bg-black/30 flex flex-col">
          <div className="flex-none px-3 py-2 border-b border-zinc-800/40">
            <span className="text-[9px] uppercase tracking-[0.25em] text-zinc-500">Round Scores</span>
          </div>
          <div className="p-3 space-y-2 flex-1">
            {rounds.length === 0 ? (
              <p className="text-zinc-700 text-[9px] uppercase tracking-widest text-center py-8">No rounds yet</p>
            ) : rounds.map(r => (
              <div key={r.round} className="rounded-lg border border-zinc-800/50 bg-zinc-900/30 p-2.5">
                <div className="flex justify-between mb-1.5">
                  <span className="text-[8px] text-zinc-500 uppercase">Round {r.round}</span>
                  <span className={`text-[8px] font-bold ${r.redScore > r.blueScore ? "text-red-400" : "text-cyan-400"}`}>
                    {r.redScore > r.blueScore ? "Red +" : "Blue +"}
                    {Math.abs(r.redScore - r.blueScore)}
                  </span>
                </div>
                <div className="flex items-center gap-2">
                  <span className="text-[8px] text-red-400 w-8 text-right tabular-nums">{r.redScore}</span>
                  <div className="flex-1 h-1.5 bg-zinc-800 rounded-full overflow-hidden">
                    <div className="h-full bg-gradient-to-r from-red-500 to-cyan-500" style={{ width: `${(r.redScore/(r.redScore+r.blueScore))*100}%` }} />
                  </div>
                  <span className="text-[8px] text-cyan-400 w-8 tabular-nums">{r.blueScore}</span>
                </div>
              </div>
            ))}
          </div>

          {/* Metrics */}
          {(isRunning || isDone) && (
            <div className="flex-none border-t border-zinc-800/40 p-3 space-y-2">
              <div>
                <div className="flex justify-between text-[8px] mb-1">
                  <span className="text-zinc-600">Evasion Rate</span>
                  <span className="text-red-400">{evasionRate}%</span>
                </div>
                <Progress value={evasionRate} className="h-1 bg-zinc-800 [&>div]:bg-red-500" />
              </div>
              <div>
                <div className="flex justify-between text-[8px] mb-1">
                  <span className="text-zinc-600">Detection Rate</span>
                  <span className="text-cyan-400">{detectionRate}%</span>
                </div>
                <Progress value={detectionRate} className="h-1 bg-zinc-800 [&>div]:bg-cyan-500" />
              </div>
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
