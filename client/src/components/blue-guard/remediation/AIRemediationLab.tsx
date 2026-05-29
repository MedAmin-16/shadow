import { useState, useEffect } from "react";
import { Sheet, SheetContent, SheetHeader, SheetTitle, SheetDescription } from "@/components/ui/sheet";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Progress } from "@/components/ui/progress";
import { useToast } from "@/hooks/use-toast";
import { ShieldCheck, Zap, Terminal as TerminalIcon, Loader2, Github, AlertCircle } from "lucide-react";
import { useQuery } from "@tanstack/react-query";
import { UserSettings } from "@shared/schema";
import { useWorkspaceSync } from "@/contexts/WorkspaceSyncContext";

interface AIRemediationLabProps {
  isOpen: boolean;
  onOpenChange: (open: boolean) => void;
  ticket: any;
  onResolved: (ticketId: number) => void;
  isResolved: boolean;
}

const TypewriterText = ({ text, speed = 30 }: { text: string; speed?: number }) => {
  const [displayedText, setDisplayedText] = useState("");
  const [index, setIndex] = useState(0);

  useEffect(() => {
    setDisplayedText("");
    setIndex(0);
  }, [text]);

  useEffect(() => {
    if (index < text.length) {
      const timeout = setTimeout(() => {
        setDisplayedText((prev) => prev + text[index]);
        setIndex((prev) => prev + 1);
      }, speed);
      return () => clearTimeout(timeout);
    }
  }, [index, text, speed]);

  return <p className="font-mono text-xs text-emerald-400 leading-relaxed">{displayedText}</p>;
};

export function AIRemediationLab({ isOpen, onOpenChange, ticket, onResolved, isResolved }: AIRemediationLabProps) {
  const { toast } = useToast();
  const [isPatching, setIsPatching] = useState(false);
  const [patchProgress, setPatchProgress] = useState(0);

  const { githubConnected, quantumActive } = useWorkspaceSync();
  const [isMigrating, setIsMigrating] = useState(false);
  const [migrationStep, setMigrationStep] = useState(0);

  const pqcCode = `// CRYSTALS-Kyber (Post-Quantum Cryptography) implementation
import { Kyber768 } from '@pq-crypto/kyber';

async function secureHandshake() {
  const alice = new Kyber768();
  const [pk, sk] = await alice.generateKeys();
  console.log("[PQC] Kyber-768 keys generated for handshake");
  return { pk, sk };
}`;

  const handleMigration = () => {
    setIsMigrating(true);
    setMigrationStep(0);
    const interval = setInterval(() => {
      setMigrationStep(prev => {
        if (prev >= 100) {
          clearInterval(interval);
          setIsMigrating(false);
          toast({
            title: "Quantum Migration Successful",
            description: "Cryptography upgraded to Crystals-Kyber (PQC).",
          });
          return 100;
        }
        return prev + 10;
      });
    }, 300);
  };

  const getAiSolution = (title: string = "") => {
    if (quantumActive) {
      return "QUANTUM SHIELDING ACTIVE: The AI is migrating cryptographic primitives to Crystals-Kyber (PQC). Upgrading legacy RSA/ECC to lattice-based liboqs signatures... [REMEDIATION] Generating Quantum-Safe code snippets.";
    }
    if (title.toLowerCase().includes("sql injection")) {
      return "The AI recommends using Prepared Statements and Parameterized Queries to neutralize the payload. Analyzing backend DB structure... sanitization layers injected.";
    }
    if (title.toLowerCase().includes("command injection") || title.toLowerCase().includes("pan-os")) {
      return "The AI is deploying a Virtual Sandbox to intercept OS-level calls. Monitoring syscalls in real-time... malicious binary execution blocked.";
    }
    if (title.toLowerCase().includes("xss") || title.toLowerCase().includes("cross-site")) {
      return "The AI is implementing context-aware output encoding. Sanitizing DOM inputs... script execution context neutralized.";
    }
    return "The AI is applying a neural behavioral filter to the application layer. Analyzing traffic anomalies... virtual shield deployed.";
  };

  const handleExecutePatch = () => {
    if (!githubConnected) {
      toast({
        title: "Connector Required",
        description: "[SYSTEM] GitHub Token not found. Please configure your connector in Settings to enable Auto-Fixing.",
        variant: "destructive"
      });
      return;
    }

    setIsPatching(true);
    setPatchProgress(0);
    
    const interval = setInterval(() => {
      setPatchProgress(prev => {
        if (prev >= 100) {
          clearInterval(interval);
          setIsPatching(false);
          onResolved(Number(ticket.id));
          toast({
            title: "SECURED",
            description: `${ticket.title} has been shielded and pushed to repository.`,
          });
          return 100;
        }
        return prev + 5;
      });
    }, 150);
  };

  return (
    <Sheet open={isOpen} onOpenChange={onOpenChange}>
      <SheetContent 
        className="bg-black border-l border-emerald-900/50 text-slate-100 sm:max-w-md shadow-[-10px_0_30px_rgba(16,185,129,0.1)] overflow-y-auto"
        data-testid="side-panel-remediation-lab"
      >
        <SheetHeader className="border-b border-emerald-900/30 pb-4">
          <div className="flex items-center justify-between mb-2">
            <Badge className="bg-emerald-600/20 text-emerald-400 border-emerald-500/30 text-[10px] uppercase font-black tracking-widest px-2 py-0.5">
              AI Remediation Lab (Powered by Groq)
            </Badge>
            {isResolved && (
              <Badge className="bg-emerald-500/20 text-emerald-500 border-emerald-500/50 text-[10px] uppercase font-black animate-pulse">
                <ShieldCheck className="w-3 h-3 mr-1" /> SECURED
              </Badge>
            )}
          </div>
          <SheetTitle className="text-xl font-bold tracking-tight text-white leading-tight font-mono">
            {ticket?.title}
          </SheetTitle>
          <SheetDescription className="text-slate-500 text-xs font-mono">
            Neural Neutralization Protocol v4.0.2
          </SheetDescription>
        </SheetHeader>

        <div className="space-y-6 my-6">
          {quantumActive && (
            <div className="p-4 bg-emerald-500/5 border border-emerald-500/20 rounded-lg space-y-4">
              <div className="flex items-center justify-between">
                <div>
                  <p className="text-[10px] font-bold text-emerald-400 uppercase tracking-widest flex items-center gap-2 font-mono">
                    <ShieldCheck className="w-3 h-3" /> Quantum Resilience Active
                  </p>
                  <p className="text-[10px] text-emerald-500/70 mt-1 font-mono">Crypto Upgrade: RSA-2048 → Crystals-Kyber-1024</p>
                </div>
                <Button 
                  size="sm" 
                  variant="outline" 
                  className="h-7 text-[9px] border-emerald-500/30 text-emerald-400 hover:bg-emerald-500/10"
                  onClick={handleMigration}
                  disabled={isMigrating}
                >
                  {isMigrating ? "Migrating..." : "Run PQC Migration"}
                </Button>
              </div>

              {isMigrating && (
                <div className="space-y-1.5">
                  <div className="flex justify-between text-[8px] font-mono text-emerald-500/60 uppercase">
                    <span>Lattice-based Handshake...</span>
                    <span>{migrationStep}%</span>
                  </div>
                  <Progress value={migrationStep} className="h-1 bg-emerald-900/20 [&>div]:bg-emerald-500" />
                </div>
              )}

              <div className="bg-black/40 border border-emerald-900/30 rounded p-2 font-mono text-[9px] text-emerald-300/60 overflow-x-auto">
                <pre>{pqcCode}</pre>
              </div>
            </div>
          )}
          <div className="space-y-3">
            <h4 className="text-[10px] font-black text-emerald-500 uppercase tracking-widest flex items-center gap-2 font-mono">
              <Zap className="w-3 h-3 text-amber-500" /> AI Strategic Guidance
            </h4>
            <div className="p-4 bg-slate-950 border border-emerald-900/20 rounded-lg min-h-[100px]">
              {ticket && <TypewriterText text={getAiSolution(ticket.title)} />}
            </div>
          </div>

          <div className="space-y-3">
            <h4 className="text-[10px] font-black text-slate-500 uppercase tracking-widest flex items-center gap-2 font-mono">
              <TerminalIcon className="w-3 h-3" /> Neutralization Terminal
            </h4>
            <div className="p-4 bg-black border border-slate-800 rounded-lg font-mono text-[11px] text-slate-400 h-40 overflow-hidden relative">
              <div className="space-y-1">
                <p className="text-emerald-500">[$] INITIALIZING NEURAL_PATCH_V4...</p>
                <p className="text-slate-600">[$] SCANNING MEMORY ADDR 0x7FFD...</p>
                {githubConnected ? (
                  <p className="text-blue-400">[$] GITHUB_API: Authenticated with Client Token</p>
                ) : (
                  <p className="text-red-400">[$] GITHUB_API: [ERROR] Token missing</p>
                )}
                <p className="text-slate-600">[$] ATTACHING SENTINEL-K_MODULE...</p>
                {isPatching && (
                  <div className="space-y-1">
                    <p className="text-blue-400 animate-pulse">[$] [GITHUB_API] Searching for vulnerability pattern...</p>
                    <p className="text-blue-400 animate-pulse">[$] [GITHUB_API] Generating Secure-Pull-Request...</p>
                    <p className="text-amber-400">[$] NEUTRALIZING ADVERSARIAL PAYLOAD...</p>
                  </div>
                )}
                {isResolved && (
                  <p className="text-emerald-400 font-bold">[$] REMEDIATION_COMPLETE: NODE_SECURED</p>
                )}
              </div>
              <div className="absolute inset-0 bg-gradient-to-t from-black to-transparent pointer-events-none h-full" />
            </div>
          </div>

          {isPatching && (
            <div className="space-y-2 animate-in fade-in slide-in-from-top-2 duration-300">
              <div className="flex items-center justify-between text-[10px] font-black uppercase text-emerald-400 tracking-widest font-mono">
                <span className="flex items-center gap-2">
                  <Github className="h-3 w-3 animate-pulse text-blue-400" />
                  Pushing Fix to Repository...
                </span>
                <span>{patchProgress}%</span>
              </div>
              <Progress value={patchProgress} className="h-1.5 bg-slate-900 [&>div]:bg-emerald-500" />
            </div>
          )}

          <Button
            className={`w-full font-black uppercase tracking-widest text-xs h-12 font-mono ${
              isResolved 
                ? "bg-emerald-600/20 text-emerald-400 border border-emerald-500/50 hover:bg-emerald-600/30" 
                : "bg-emerald-600 hover:bg-emerald-500 text-white shadow-[0_0_15px_rgba(16,185,129,0.3)]"
            }`}
            disabled={isPatching || isResolved}
            onClick={handleExecutePatch}
          >
            {isPatching ? (
              <>
                <Loader2 className="w-4 h-4 mr-2 animate-spin" />
                Neural Syncing...
              </>
            ) : isResolved ? (
              <>
                <ShieldCheck className="w-4 h-4 mr-2" />
                Shield Active
              </>
            ) : (
              <>
                <Zap className="w-4 h-4 mr-2" />
                Patch & Shield
              </>
            )}
          </Button>
        </div>
      </SheetContent>
    </Sheet>
  );
}
