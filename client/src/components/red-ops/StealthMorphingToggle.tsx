import { useState, useEffect } from "react";
import { Switch } from "@/components/ui/switch";
import { Badge } from "@/components/ui/badge";
import { Card, CardContent } from "@/components/ui/card";
import { Dna, Shield, Zap, Brain } from "lucide-react";

interface StealthMorphingToggleProps {
  onToggle?: (enabled: boolean) => void;
  onMorphThought?: (thought: string) => void;
}

export function StealthMorphingToggle({ onToggle, onMorphThought }: StealthMorphingToggleProps) {
  const [enabled, setEnabled] = useState(false);
  const [morphCount, setMorphCount] = useState(0);
  const [lastMorph, setLastMorph] = useState<string | null>(null);

  const morphThoughts = [
    "[MORPH] AI is re-writing payloads to bypass WAF/EDR signatures...",
    "[MORPH] Polymorphic engine encoding SQL injection vectors...",
    "[MORPH] Neural mutation: XSS payload obfuscated with Unicode...",
    "[MORPH] Signature evasion: Command injection wrapped in base64...",
    "[MORPH] Adaptive payload: Bypassing Content-Security-Policy...",
    "[MORPH] Stealth mode: Fragmenting requests to evade detection...",
    "[MORPH] AI generating context-aware payloads for target WAF...",
    "[MORPH] Polymorphic XSS: Event handler rotation active...",
  ];

  useEffect(() => {
    if (!enabled) return;

    const interval = setInterval(() => {
      const thought = morphThoughts[Math.floor(Math.random() * morphThoughts.length)];
      setLastMorph(thought);
      setMorphCount(prev => prev + 1);
      onMorphThought?.(thought);
    }, 8000);

    const initialThought = morphThoughts[0];
    setLastMorph(initialThought);
    onMorphThought?.(initialThought);

    return () => clearInterval(interval);
  }, [enabled, onMorphThought]);

  const handleToggle = (checked: boolean) => {
    setEnabled(checked);
    onToggle?.(checked);
    if (!checked) {
      setLastMorph(null);
    }
  };

  return (
    <Card className={`bg-zinc-900/80 backdrop-blur-xl overflow-hidden transition-all duration-500 ${
      enabled ? "border-green-500/50 shadow-lg shadow-green-500/10" : "border-zinc-800"
    }`}>
      <div className={`absolute inset-0 transition-opacity duration-500 ${enabled ? "opacity-100" : "opacity-0"}`}>
        <div className="absolute inset-0 bg-gradient-to-r from-green-500/5 via-cyan-500/5 to-green-500/5 animate-pulse" />
        <div className="absolute top-0 left-0 right-0 h-px bg-gradient-to-r from-transparent via-green-500 to-transparent" />
      </div>
      
      <CardContent className="p-4 relative">
        <div className="flex items-center justify-between">
          <div className="flex items-center gap-3">
            <div className={`relative p-2 rounded-lg transition-all duration-300 ${
              enabled ? "bg-green-500/20" : "bg-zinc-800"
            }`}>
              <Dna className={`w-5 h-5 transition-colors duration-300 ${
                enabled ? "text-green-400" : "text-zinc-500"
              }`} />
              {enabled && (
                <>
                  <div className="absolute inset-0 rounded-lg border border-green-500/50 animate-ping" />
                  <div className="absolute -top-1 -right-1 w-2 h-2 bg-green-500 rounded-full animate-pulse" />
                </>
              )}
            </div>
            <div>
              <p className={`font-mono text-sm font-bold tracking-wider transition-colors ${
                enabled ? "text-green-400" : "text-zinc-400"
              }`}>
                STEALTH MORPHING MODE
              </p>
              <p className="text-[10px] text-zinc-600">
                Polymorphic Payload Generation
              </p>
            </div>
          </div>
          
          <div className="flex items-center gap-3">
            {enabled && (
              <Badge 
                variant="outline" 
                className="border-green-500/50 text-green-400 text-[9px] animate-pulse"
              >
                <Brain className="w-3 h-3 mr-1" />
                ACTIVE
              </Badge>
            )}
            <div className={`relative transition-all duration-300 ${enabled ? "scale-110" : ""}`}>
              <Switch
                checked={enabled}
                onCheckedChange={handleToggle}
                className={`${enabled ? "data-[state=checked]:bg-green-500" : ""}`}
                data-testid="toggle-stealth-morphing"
              />
              {enabled && (
                <div className="absolute inset-0 rounded-full shadow-lg shadow-green-500/50 pointer-events-none" />
              )}
            </div>
          </div>
        </div>

        {enabled && (
          <div className="mt-4 space-y-3 animate-in fade-in slide-in-from-top-2 duration-300">
            <div className="flex items-center justify-between text-[10px]">
              <div className="flex items-center gap-4">
                <div className="flex items-center gap-1.5">
                  <Shield className="w-3 h-3 text-cyan-500" />
                  <span className="text-zinc-500">WAF Bypass</span>
                  <span className="text-green-400 font-bold">ACTIVE</span>
                </div>
                <div className="flex items-center gap-1.5">
                  <Zap className="w-3 h-3 text-yellow-500" />
                  <span className="text-zinc-500">EDR Evasion</span>
                  <span className="text-green-400 font-bold">ACTIVE</span>
                </div>
              </div>
              <span className="text-purple-400 font-mono">
                {morphCount} mutations
              </span>
            </div>
            
            {lastMorph && (
              <div className="p-2 bg-black/50 rounded border border-green-500/20 font-mono">
                <p className="text-[11px] text-green-400 animate-pulse">
                  {lastMorph}
                </p>
              </div>
            )}
          </div>
        )}
      </CardContent>
    </Card>
  );
}
