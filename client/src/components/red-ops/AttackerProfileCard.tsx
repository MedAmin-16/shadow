import { useState, useEffect, useRef } from "react";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { 
  User, Shield, MapPin, Clock, Fingerprint, AlertTriangle, 
  Lock, FileKey, Terminal, CheckCircle2, Loader2, Download
} from "lucide-react";

interface AttackerProfile {
  skillLevel: "Novice" | "Intermediate" | "Expert" | "Elite";
  association: string;
  geoOrigin: string;
  behavioralDna: number;
  ttps: string[];
  threatScore: number;
}

interface TerminalLine {
  text: string;
  delay: number;
}

export function AttackerProfileCard() {
  const [isGenerating, setIsGenerating] = useState(false);
  const [vaultGenerated, setVaultGenerated] = useState(false);
  const [vaultId, setVaultId] = useState("");
  const [terminalLines, setTerminalLines] = useState<string[]>([]);
  const [currentLineIndex, setCurrentLineIndex] = useState(0);
  const terminalRef = useRef<HTMLDivElement>(null);

  const profile: AttackerProfile = {
    skillLevel: "Expert",
    association: "Unknown/VPN-Masked",
    geoOrigin: "Eastern Europe (Proxy Chain)",
    behavioralDna: 89,
    ttps: ["T1059", "T1071", "T1082", "T1566"],
    threatScore: 87,
  };

  const terminalSequence: TerminalLine[] = [
    { text: "[SYSTEM] Initializing Evidence Vault Protocol...", delay: 400 },
    { text: "[CRYPTO] Generating secure hash keys...", delay: 600 },
    { text: "[PCAP] Hashing PCAP files... SHA-256: 7f3a9c...", delay: 800 },
    { text: "[LOGS] Compiling attribution logs... 847 entries", delay: 700 },
    { text: "[NET] Packaging network traffic captures...", delay: 500 },
    { text: "[FORENSIC] Encrypting forensic artifacts...", delay: 900 },
    { text: "[META] Embedding chain-of-custody metadata...", delay: 600 },
    { text: "[SIGN] Applying digital signature...", delay: 400 },
    { text: "[VERIFY] Integrity verification: PASSED", delay: 300 },
    { text: "[COMPLETE] Evidence Vault generated successfully.", delay: 200 },
  ];

  const generateVaultId = () => {
    return `EV-${Math.floor(Math.random() * 900 + 100)}`;
  };

  const handleGenerateVault = () => {
    setIsGenerating(true);
    setTerminalLines([]);
    setCurrentLineIndex(0);
    setVaultGenerated(false);
    setVaultId(generateVaultId());
  };

  useEffect(() => {
    if (!isGenerating) return;
    if (currentLineIndex >= terminalSequence.length) {
      setTimeout(() => {
        setIsGenerating(false);
        setVaultGenerated(true);
      }, 500);
      return;
    }

    const timer = setTimeout(() => {
      setTerminalLines(prev => [...prev, terminalSequence[currentLineIndex].text]);
      setCurrentLineIndex(prev => prev + 1);
    }, terminalSequence[currentLineIndex].delay);

    return () => clearTimeout(timer);
  }, [isGenerating, currentLineIndex]);

  useEffect(() => {
    if (terminalRef.current) {
      terminalRef.current.scrollTop = terminalRef.current.scrollHeight;
    }
  }, [terminalLines]);

  const getSkillLevelColor = (level: AttackerProfile["skillLevel"]) => {
    switch (level) {
      case "Elite": return "text-red-400 border-red-500/50 bg-red-950/40";
      case "Expert": return "text-orange-400 border-orange-500/50 bg-orange-950/40";
      case "Intermediate": return "text-yellow-400 border-yellow-500/50 bg-yellow-950/40";
      case "Novice": return "text-emerald-400 border-emerald-500/50 bg-emerald-950/40";
    }
  };

  return (
    <Card className="bg-zinc-950 border-red-900/30 overflow-hidden relative" data-testid="card-attacker-profile">
      <div className="absolute inset-0 bg-[radial-gradient(circle_at_70%_20%,rgba(239,68,68,0.06),transparent_40%)] pointer-events-none" />
      
      <CardHeader className="pb-3 border-b border-red-900/20">
        <CardTitle className="text-xs font-black text-red-400 uppercase tracking-[0.2em] flex items-center gap-2">
          <User className="w-4 h-4" />
          Adversary Profile
        </CardTitle>
      </CardHeader>
      
      <CardContent className="p-4 space-y-4">
        <div className="flex items-start gap-4">
          <div className="relative">
            <div className="w-16 h-16 rounded-full bg-zinc-900 border-2 border-red-900/50 flex items-center justify-center target-locked">
              <User className="w-8 h-8 text-red-400" />
            </div>
            <div className="absolute -bottom-1 -right-1 w-5 h-5 rounded-full bg-red-950 border border-red-500/50 flex items-center justify-center">
              <AlertTriangle className="w-3 h-3 text-red-400" />
            </div>
          </div>
          
          <div className="flex-1 space-y-2">
            <div className="flex items-center gap-2">
              <span className="text-[10px] text-zinc-500 uppercase font-mono">Skill Level:</span>
              <Badge className={`text-[9px] font-black ${getSkillLevelColor(profile.skillLevel)}`}>
                {profile.skillLevel}
              </Badge>
            </div>
            
            <div className="flex items-center gap-2">
              <span className="text-[10px] text-zinc-500 uppercase font-mono">Association:</span>
              <span className="text-[10px] text-zinc-300 font-mono">{profile.association}</span>
            </div>

            <div className="flex items-center gap-2">
              <MapPin className="w-3 h-3 text-zinc-500" />
              <span className="text-[10px] text-zinc-400 font-mono">{profile.geoOrigin}</span>
            </div>
          </div>
        </div>

        <div className="grid grid-cols-2 gap-3">
          <div className="bg-zinc-900/50 rounded p-2 border border-zinc-800">
            <div className="flex items-center gap-1.5 mb-1">
              <Fingerprint className="w-3 h-3 text-orange-400" />
              <span className="text-[9px] text-zinc-500 uppercase tracking-wider">Behavioral DNA</span>
            </div>
            <div className="flex items-center gap-2">
              <span className="text-lg font-black text-orange-400">{profile.behavioralDna}%</span>
              <span className="text-[8px] text-zinc-500">Match to APT-Group</span>
            </div>
          </div>
          
          <div className="bg-zinc-900/50 rounded p-2 border border-zinc-800">
            <div className="flex items-center gap-1.5 mb-1">
              <Shield className="w-3 h-3 text-red-400" />
              <span className="text-[9px] text-zinc-500 uppercase tracking-wider">Threat Score</span>
            </div>
            <div className="flex items-center gap-2">
              <span className="text-lg font-black text-red-400">{profile.threatScore}/100</span>
              <span className="text-[8px] text-red-400 uppercase">HIGH</span>
            </div>
          </div>
        </div>

        <div className="bg-zinc-900/30 rounded p-2 border border-zinc-800/50">
          <div className="flex items-center gap-1.5 mb-2">
            <Lock className="w-3 h-3 text-cyan-400" />
            <span className="text-[9px] text-zinc-500 uppercase tracking-wider">Known TTPs (MITRE)</span>
          </div>
          <div className="flex flex-wrap gap-1.5">
            {profile.ttps.map(ttp => (
              <Badge 
                key={ttp} 
                variant="outline" 
                className="text-[8px] border-cyan-900/50 text-cyan-400 bg-cyan-950/20"
              >
                {ttp}
              </Badge>
            ))}
          </div>
        </div>

        <div className="pt-2 border-t border-red-900/20">
          <Button
            onClick={handleGenerateVault}
            disabled={isGenerating}
            className="w-full bg-red-600/20 hover:bg-red-600/30 text-red-400 border border-red-500/50 font-mono text-xs uppercase tracking-wider"
            data-testid="button-generate-vault"
          >
            {isGenerating ? (
              <>
                <Loader2 className="w-3 h-3 mr-2 animate-spin" />
                Generating Vault...
              </>
            ) : vaultGenerated ? (
              <>
                <CheckCircle2 className="w-3 h-3 mr-2" />
                Evidence Vault ({vaultId}) Ready
              </>
            ) : (
              <>
                <FileKey className="w-3 h-3 mr-2" />
                Generate Evidence Vault
              </>
            )}
          </Button>
        </div>

        {(isGenerating || vaultGenerated) && (
          <div className="bg-black rounded border border-red-900/30 overflow-hidden">
            <div className="flex items-center gap-2 px-2 py-1 bg-zinc-900/50 border-b border-red-900/20">
              <Terminal className="w-3 h-3 text-red-400" />
              <span className="text-[9px] text-zinc-500 font-mono uppercase">Evidence Collection Terminal</span>
            </div>
            <div 
              ref={terminalRef}
              className="p-2 h-32 overflow-y-auto font-mono text-[10px] space-y-0.5"
              data-testid="terminal-evidence-vault"
            >
              {terminalLines.map((line, i) => (
                <div 
                  key={i} 
                  className={`log-entry ${
                    line.includes("[COMPLETE]") ? "text-emerald-400" :
                    line.includes("[VERIFY]") ? "text-cyan-400" :
                    line.includes("[SYSTEM]") ? "text-yellow-400" :
                    "text-zinc-400"
                  }`}
                  style={{ animationDelay: `${i * 0.05}s` }}
                >
                  {line}
                </div>
              ))}
              {isGenerating && currentLineIndex < terminalSequence.length && (
                <div className="text-red-400 animate-pulse">_</div>
              )}
            </div>
            
            {vaultGenerated && (
              <div className="px-2 py-2 bg-emerald-950/20 border-t border-emerald-500/30 flex items-center justify-between">
                <div className="flex items-center gap-2">
                  <CheckCircle2 className="w-3 h-3 text-emerald-400" />
                  <span className="text-[10px] text-emerald-400 font-mono">
                    Evidence Vault ({vaultId}) generated for Law Enforcement
                  </span>
                </div>
                <Button 
                  size="sm" 
                  variant="ghost" 
                  className="h-6 px-2 text-[9px] text-emerald-400 hover:text-emerald-300 hover:bg-emerald-950/30"
                  data-testid="button-download-vault"
                >
                  <Download className="w-3 h-3 mr-1" />
                  Export
                </Button>
              </div>
            )}
          </div>
        )}
      </CardContent>
    </Card>
  );
}
