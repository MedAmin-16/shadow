import { useState, useEffect } from "react";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Button } from "@/components/ui/button";
import { Badge } from "@/components/ui/badge";
import { 
  Zap, 
  ShieldAlert, 
  Skull, 
  Terminal, 
  Flame,
  Lock,
  Cpu,
  Activity,
  UserCheck,
  X
} from "lucide-react";
import { attackSimulator, type AttackType } from "@/lib/attackSimulator";
import { useToast } from "@/hooks/use-toast";
import { motion, AnimatePresence } from "framer-motion";

export function RedOpsConsole() {
  const { toast } = useToast();
  const [isOpen, setIsOpen] = useState(false);
  const [isChaosMode, setIsChaosMode] = useState(false);
  const [activeAttack, setActiveAttack] = useState<AttackType | null>(null);

  const attacks: { id: AttackType; label: string; icon: any; color: string; description: string }[] = [
    { 
      id: 'ddos', 
      label: 'DDoS Attack', 
      icon: Activity, 
      color: 'text-blue-400',
      description: 'Zero-Delay interdiction spam test.'
    },
    { 
      id: 'quantum_breach', 
      label: 'Quantum Breach', 
      icon: Cpu, 
      color: 'text-purple-400',
      description: 'PQC Layer blocking classical decryption.'
    },
    { 
      id: 'identity_theft', 
      label: 'Identity Theft', 
      icon: Lock, 
      color: 'text-amber-400',
      description: 'Mechanical bot simulation for Bio-Digital Identity.'
    },
    { 
      id: 'psych_profiling', 
      label: 'Psych Profiling', 
      icon: UserCheck, 
      color: 'text-emerald-400',
      description: 'Reconnaissance behavior simulation.'
    },
    { 
      id: 'system_corruption', 
      label: 'System Corruption', 
      icon: Skull, 
      color: 'text-red-400',
      description: 'ASH automated file restoration test.'
    }
  ];

  const handleTrigger = async (type: AttackType) => {
    setActiveAttack(type);
    const attack = await attackSimulator.triggerAttack(type);
    
    toast({
      title: `ATTACK INITIALIZED: ${type.toUpperCase()}`,
      description: `CorrelationID: ${attack.correlationId}`,
      variant: "destructive"
    });

    setTimeout(() => {
      setActiveAttack(null);
      const saved = attackSimulator.getLossAvoided(type);
      toast({
        title: "ATTACK NEUTRALIZED",
        description: `Total Potential Loss Avoided: $${saved.toLocaleString()}`,
      });
    }, 8000);
  };

  useEffect(() => {
    let interval: NodeJS.Timeout;
    if (isChaosMode) {
      interval = setInterval(() => {
        const randomAttack = attacks[Math.floor(Math.random() * attacks.length)].id;
        handleTrigger(randomAttack);
      }, 12000);
    }
    return () => clearInterval(interval);
  }, [isChaosMode]);

  return (
    <div className="flex flex-col items-end gap-4">
      <AnimatePresence>
        {isOpen && (
          <motion.div
            initial={{ opacity: 0, scale: 0.9, y: 20 }}
            animate={{ opacity: 1, scale: 1, y: 0 }}
            exit={{ opacity: 0, scale: 0.9, y: 20 }}
            className="w-80"
          >
            <Card className="bg-slate-950 border-red-900/50 shadow-[0_0_50px_rgba(220,38,38,0.2)] overflow-hidden">
              <CardHeader className="bg-red-950/20 border-b border-red-900/30 py-3">
                <div className="flex items-center justify-between">
                  <CardTitle className="text-red-500 font-mono text-xs uppercase tracking-[0.3em] flex items-center gap-2">
                    <Terminal className="w-4 h-4" />
                    Red-Ops Command
                  </CardTitle>
                  <Badge variant="outline" className="text-[9px] border-red-900/50 text-red-500 animate-pulse" data-testid="badge-live-targeting">
                    LIVE_TARGETING
                  </Badge>
                </div>
              </CardHeader>
              <CardContent className="p-4 space-y-4">
                <div className="grid grid-cols-2 gap-2">
                  {attacks.map((attack) => (
                    <Button
                      key={attack.id}
                      data-testid={`button-trigger-${attack.id}`}
                      disabled={!!activeAttack}
                      onClick={() => handleTrigger(attack.id)}
                      className={`h-20 flex flex-col gap-1 bg-slate-900/50 border-slate-800 hover:border-red-500/50 transition-all group relative overflow-hidden ${activeAttack === attack.id ? 'ring-2 ring-red-500 border-red-500' : ''}`}
                    >
                      {activeAttack === attack.id && (
                        <div className="absolute inset-0 bg-red-500/10 animate-pulse" />
                      )}
                      <attack.icon className={`w-5 h-5 ${attack.color} group-hover:scale-110 transition-transform`} />
                      <span className="text-[10px] font-bold uppercase tracking-tighter text-slate-400 group-hover:text-white">
                        {attack.label}
                      </span>
                    </Button>
                  ))}
                </div>

                <Button
                  data-testid="button-chaos-mode"
                  onClick={() => setIsChaosMode(!isChaosMode)}
                  className={`w-full h-12 font-black uppercase tracking-[0.2em] transition-all ${
                    isChaosMode 
                      ? "bg-red-600 hover:bg-red-500 text-white shadow-[0_0_20px_rgba(220,38,38,0.4)]" 
                      : "bg-slate-900 text-red-500 border border-red-900/50 hover:bg-red-950/30"
                  }`}
                >
                  {isChaosMode ? <Flame className="w-4 h-4 mr-2 animate-bounce" /> : <Skull className="w-4 h-4 mr-2" />}
                  {isChaosMode ? "CHAOS ACTIVE" : "INITIATE CHAOS"}
                </Button>

                <div className="p-2 bg-black rounded border border-red-950/50">
                  <div className="flex items-center justify-between text-[8px] font-mono text-red-500/70 mb-1 uppercase tracking-widest">
                    <span>Operation Status</span>
                    <span className="animate-pulse">● System_Armed</span>
                  </div>
                  <div className="h-1 bg-red-950 rounded-full overflow-hidden">
                    <motion.div 
                      className="h-full bg-red-600"
                      animate={{ width: activeAttack ? "100%" : "0%" }}
                      transition={{ duration: 8, ease: "linear" }}
                    />
                  </div>
                </div>
              </CardContent>
            </Card>
          </motion.div>
        )}
      </AnimatePresence>

      <Button
        data-testid="button-toggle-console"
        onClick={() => setIsOpen(!isOpen)}
        className={`w-14 h-14 rounded-full shadow-2xl transition-all duration-500 ${
          isOpen ? "bg-red-600 rotate-90" : "bg-slate-950 border-2 border-red-900/50"
        } hover:scale-110`}
      >
        <Skull className={`w-6 h-6 ${isOpen ? "text-white" : "text-red-600"} ${isChaosMode ? "animate-pulse" : ""}`} />
      </Button>
    </div>
  );
}
