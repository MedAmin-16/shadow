import { useState, useEffect } from "react";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Button } from "@/components/ui/button";
import { Badge } from "@/components/ui/badge";
import { ScrollArea } from "@/components/ui/scroll-area";
import { Switch } from "@/components/ui/switch";
import { Label } from "@/components/ui/label";
import { Wrench, ShieldCheck, Zap, AlertTriangle, Play, CheckCircle2 } from "lucide-react";
import { useToast } from "@/hooks/use-toast";
import { apiRequest, queryClient } from "@/lib/queryClient";

interface Patch {
  id: string;
  detectedFlaw: string;
  suggestedFix: string;
  beforeCode: string;
  afterCode: string;
  correlationId?: string;
}

export function SmartRepairCard() {
  const { toast } = useToast();
  const [isApplying, setIsApplying] = useState(false);
  const [isApplied, setIsApplied] = useState(false);
  const [autoPilot, setAutoPilot] = useState(false);
  const [patch, setPatch] = useState<Patch | null>(null);

  useEffect(() => {
    fetch("/api/patches")
      .then(res => res.json())
      .then(data => {
        if (data && data.length > 0) {
          setPatch(data[0]);
        }
      });
  }, []);

  const handleApply = async () => {
    if (!patch) return;
    setIsApplying(true);
    try {
      await apiRequest("POST", `/api/patches/${patch.id}/apply`);
      setIsApplied(true);
      toast({
        title: "Patch Applied",
        description: "The security flaw has been neutralized and verified.",
      });
      
      await apiRequest("POST", "/api/audit/log", {
        action: "AUTO_PATCH_DEPLOYED",
        severity: "low",
        resource: patch.detectedFlaw,
        metadata: { patchId: patch.id, correlationId: patch.correlationId }
      });
    } catch (error) {
      toast({
        variant: "destructive",
        title: "Patch Failed",
        description: "System integrity check failed during deployment.",
      });
    } finally {
      setIsApplying(false);
    }
  };

  if (!patch) return null;

  return (
    <Card className="bg-slate-900/50 border-cyan-500/20 shadow-2xl backdrop-blur-xl border-l-4 border-l-cyan-500">
      <CardHeader className="pb-2 border-b border-cyan-500/10">
        <div className="flex items-center justify-between">
          <div className="flex items-center gap-2">
            <Wrench className="w-4 h-4 text-cyan-400" />
            <CardTitle className="text-xs font-black text-cyan-400 uppercase tracking-widest">
              AI-Fixer Bridge
            </CardTitle>
          </div>
          <Badge variant="outline" className="text-[8px] border-cyan-500/30 text-cyan-400 uppercase">
            {patch.correlationId || "No Correlation"}
          </Badge>
        </div>
      </CardHeader>
      <CardContent className="pt-4 space-y-4">
        <div className="space-y-1">
          <Label className="text-[10px] text-slate-400 uppercase font-bold flex items-center gap-1">
            <AlertTriangle className="w-3 h-3 text-amber-500" /> Detected Flaw
          </Label>
          <p className="text-sm font-bold text-slate-100">{patch.detectedFlaw}</p>
        </div>

        <div className="space-y-1">
          <Label className="text-[10px] text-slate-400 uppercase font-bold">Suggested Patch</Label>
          <p className="text-[11px] text-slate-300 leading-relaxed italic">"{patch.suggestedFix}"</p>
        </div>

        <div className="grid grid-cols-1 gap-2">
          <div className="space-y-1">
            <p className="text-[8px] text-red-500 uppercase font-black">Before</p>
            <pre className="p-2 bg-red-500/5 border border-red-500/20 rounded text-[9px] font-mono text-red-200 overflow-x-auto">
              {patch.beforeCode}
            </pre>
          </div>
          <div className="space-y-1">
            <p className="text-[8px] text-emerald-500 uppercase font-black">After (AI Optimized)</p>
            <pre className="p-2 bg-emerald-500/5 border border-emerald-500/20 rounded text-[9px] font-mono text-emerald-200 overflow-x-auto">
              {patch.afterCode}
            </pre>
          </div>
        </div>

        <div className="flex items-center justify-between p-2 bg-slate-950/50 border border-slate-800 rounded-lg">
          <div className="flex items-center gap-2">
            <Zap className="w-3 h-3 text-cyan-400" />
            <span className="text-[9px] text-slate-400 uppercase font-bold">Auto-Pilot Patching</span>
          </div>
          <Switch 
            checked={autoPilot} 
            onCheckedChange={setAutoPilot}
            className="data-[state=checked]:bg-cyan-500"
          />
        </div>

        <Button 
          className="w-full bg-cyan-600 hover:bg-cyan-500 text-white font-black text-[10px] uppercase h-9 shadow-lg shadow-cyan-900/20"
          onClick={handleApply}
          disabled={isApplying || isApplied}
        >
          {isApplying ? (
            <div className="flex items-center gap-2">
              <div className="w-3 h-3 border-2 border-white/30 border-t-white rounded-full animate-spin" />
              Verifying...
            </div>
          ) : isApplied ? (
            <div className="flex items-center gap-2">
              <CheckCircle2 className="w-4 h-4" />
              System Secured
            </div>
          ) : (
            <div className="flex items-center gap-2">
              <Play className="w-3 h-3" />
              Apply & Verify Fix
            </div>
          )}
        </Button>
      </CardContent>
    </Card>
  );
}
