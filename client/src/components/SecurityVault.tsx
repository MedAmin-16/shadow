import { Card, CardContent, CardHeader, CardTitle, CardDescription } from "@/components/ui/card";
import { Switch } from "@/components/ui/switch";
import { Label } from "@/components/ui/label";
import { Shield, Lock, Fingerprint, Info } from "lucide-react";
import { Tooltip, TooltipContent, TooltipProvider, TooltipTrigger } from "@/components/ui/tooltip";

export function SecurityVault() {
  return (
    <Card className="bg-zinc-950 border-zinc-900">
      <CardHeader>
        <div className="flex items-center gap-2">
          <Shield className="w-5 h-5 text-red-500" />
          <div>
            <CardTitle className="text-sm font-bold uppercase tracking-wider">Security Vault</CardTitle>
            <CardDescription className="text-xs text-zinc-500">
              Hardware-backed authentication and elite protection settings.
            </CardDescription>
          </div>
        </div>
      </CardHeader>
      <CardContent className="space-y-6">
        <div className="flex items-center justify-between p-4 bg-zinc-900/50 rounded-lg border border-zinc-800">
          <div className="space-y-0.5">
            <div className="flex items-center gap-2">
              <Label className="text-sm font-bold text-zinc-200">Elite Protection</Label>
              <Badge variant="outline" className="text-[10px] uppercase bg-red-500/10 text-red-500 border-red-500/20">
                FIDO2 / WebAuthn
              </Badge>
            </div>
            <p className="text-xs text-zinc-500">Enable biometric or hardware security key authentication.</p>
          </div>
          <TooltipProvider>
            <Tooltip>
              <TooltipTrigger asChild>
                <div className="flex items-center">
                  <Switch disabled checked={false} className="data-[state=checked]:bg-red-500" />
                </div>
              </TooltipTrigger>
              <TooltipContent className="bg-zinc-900 border-zinc-800 text-red-400 text-xs font-mono">
                <p>Feature locked in Demo Mode</p>
              </TooltipContent>
            </Tooltip>
          </TooltipProvider>
        </div>

        <div className="space-y-3">
          <h4 className="text-[10px] font-black text-zinc-600 uppercase tracking-widest flex items-center gap-2">
            <Fingerprint className="w-3 h-3" /> Registered Authenticators
          </h4>
          <div className="text-center p-8 border border-dashed border-zinc-800 rounded-lg">
            <Lock className="w-8 h-8 text-zinc-800 mx-auto mb-2" />
            <p className="text-[10px] text-zinc-600 uppercase">No hardware keys linked</p>
          </div>
        </div>

        <div className="p-3 bg-red-500/5 border border-red-500/10 rounded flex gap-3">
          <Info className="w-4 h-4 text-red-500 shrink-0" />
          <p className="text-[10px] text-zinc-400 leading-relaxed">
            <span className="text-red-500 font-bold uppercase">Pro Tip:</span> Elite Protection uses the industry-standard FIDO2 protocol to prevent phishing and unauthorized access even if your password is compromised.
          </p>
        </div>
      </CardContent>
    </Card>
  );
}

function Badge({ children, className, variant }: any) {
  return (
    <span className={`px-2 py-0.5 rounded-full font-bold ${className}`}>
      {children}
    </span>
  );
}
