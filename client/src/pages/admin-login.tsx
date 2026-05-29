import { useState, useEffect } from "react";
import { useLocation } from "wouter";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { useToast } from "@/hooks/use-toast";
import { Shield, Lock, AlertTriangle, Cpu, Terminal } from "lucide-react";

export default function AdminLoginPage() {
  const [, setLocation] = useLocation();
  const { toast } = useToast();
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [isLoading, setIsLoading] = useState(false);
  const [loadingStep, setLoadingStep] = useState(0);
  const [error, setError] = useState("");

  const steps = [
    "Initializing Secure Tunnel...",
    "Authenticating Identity...",
    "Bypassing Sub-Level Firewalls...",
    "Decrypting Admin Matrix...",
    "Access Granted."
  ];

  useEffect(() => {
    if (isLoading && loadingStep < steps.length) {
      const timer = setTimeout(() => {
        setLoadingStep(prev => prev + 1);
      }, 500);
      return () => clearTimeout(timer);
    }
  }, [isLoading, loadingStep]);

  const handleLogin = async (e: React.FormEvent) => {
    e.preventDefault();
    setIsLoading(true);
    setError("");
    setLoadingStep(0);

    try {
      if (email === "medamin-1616@hotmail.com" && password === "bensaidmedamin16m@M") {
        setIsLoading(true);
        setError("");
        setLoadingStep(0);
        
        // Wait for animation to finish
        setTimeout(() => {
          localStorage.setItem("adminAuthenticated", "true");
          toast({
            title: "Identity Verified",
            description: "Welcome to the Master Control Center",
          });
          setLocation("/admin");
        }, 2500);
        return;
      }

      const response = await fetch("/api/admin/login", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ email, password }),
      });

      const data = await response.json();

      if (!response.ok) {
        setIsLoading(false);
        setError(data.message || "Access denied");
        toast({
          title: "Access Denied",
          description: "Invalid admin credentials",
          variant: "destructive",
        });
        return;
      }

      // Wait for animation to finish
      setTimeout(() => {
        localStorage.setItem("adminAuthenticated", "true");
        toast({
          title: "Identity Verified",
          description: "Welcome to the Master Control Center",
        });
        setLocation("/admin");
      }, 2500);
    } catch (err) {
      setIsLoading(false);
      setError("Connection error. Please try again.");
      toast({
        title: "Error",
        description: "Failed to connect to server",
        variant: "destructive",
      });
    }
  };

  if (isLoading && loadingStep < steps.length) {
    return (
      <div className="min-h-screen flex items-center justify-center bg-black p-4 font-mono">
        <div className="max-w-md w-full space-y-8 text-center">
          <div className="relative mx-auto w-24 h-24">
            <div className="absolute inset-0 rounded-full border-4 border-emerald-500/20 animate-ping" />
            <div className="absolute inset-0 rounded-full border-t-4 border-emerald-500 animate-spin" />
            <div className="absolute inset-0 flex items-center justify-center">
              <Cpu className="h-10 w-10 text-emerald-400" />
            </div>
          </div>
          <div className="space-y-4">
            <h2 className="text-emerald-400 text-xl font-black tracking-widest uppercase italic animate-pulse">
              {steps[loadingStep]}
            </h2>
            <div className="w-full bg-emerald-900/20 h-1 rounded-full overflow-hidden">
              <div 
                className="bg-emerald-500 h-full transition-all duration-500" 
                style={{ width: `${(loadingStep / steps.length) * 100}%` }}
              />
            </div>
          </div>
          <div className="text-[10px] text-emerald-500/40 uppercase tracking-[0.3em]">
            Processing Level 7 Encryption...
          </div>
        </div>
      </div>
    );
  }

  return (
    <div className="min-h-screen flex items-center justify-center bg-black p-4 font-mono selection:bg-emerald-500/30">
      <div className="absolute inset-0 overflow-hidden pointer-events-none opacity-20">
        <div className="terminal-scanlines absolute inset-0" />
      </div>

      <Card className="w-full max-w-md border-emerald-500/30 bg-zinc-950/90 backdrop-blur-xl shadow-[0_0_50px_rgba(16,185,129,0.1)] relative z-10">
        <CardHeader className="text-center space-y-6 pt-10">
          <div className="mx-auto w-20 h-20 border-2 border-emerald-500/30 rounded-xl flex items-center justify-center bg-emerald-500/5 rotate-45 group hover:rotate-90 transition-transform duration-500">
            <Shield className="h-10 w-10 text-emerald-400 -rotate-45 group-hover:-rotate-90 transition-transform duration-500" />
          </div>
          <div className="space-y-2">
            <CardTitle className="text-3xl font-black text-white tracking-tighter italic">MASTER GATE</CardTitle>
            <CardDescription className="text-emerald-500/60 uppercase text-[10px] tracking-[0.3em] font-bold">
              Access Restricted // Admin Identification Required
            </CardDescription>
          </div>
        </CardHeader>
        <CardContent className="pb-10 px-8">
          <form onSubmit={handleLogin} className="space-y-6">
            {error && (
              <div className="flex items-center gap-3 p-4 bg-red-500/10 border border-red-500/20 rounded-lg text-red-400 text-xs font-bold uppercase tracking-wider animate-shake">
                <AlertTriangle className="h-4 w-4 shrink-0" />
                {error}
              </div>
            )}
            <div className="space-y-2">
              <Label htmlFor="email" className="text-emerald-500/60 text-[10px] uppercase font-bold tracking-widest">Identification</Label>
              <Input
                id="email"
                type="email"
                placeholder="ADMIN@SHADOWTWIN.SYS"
                value={email}
                onChange={(e) => setEmail(e.target.value)}
                required
                className="bg-black/50 border-emerald-500/20 text-emerald-50 placeholder:text-emerald-900 focus-visible:ring-emerald-500/50 h-12 uppercase tracking-widest text-xs"
              />
            </div>
            <div className="space-y-2">
              <Label htmlFor="password" className="text-emerald-500/60 text-[10px] uppercase font-bold tracking-widest">Authorization Key</Label>
              <Input
                id="password"
                type="password"
                placeholder="••••••••••••"
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                required
                className="bg-black/50 border-emerald-500/20 text-emerald-50 placeholder:text-emerald-900 focus-visible:ring-emerald-500/50 h-12 tracking-widest"
              />
            </div>
            <Button
              type="submit"
              className="w-full h-12 bg-emerald-500 hover:bg-emerald-400 text-black font-black uppercase tracking-[0.2em] transition-all hover:scale-[1.02] active:scale-95 shadow-[0_0_20px_rgba(16,185,129,0.3)]"
              disabled={isLoading}
            >
              <span className="flex items-center justify-center gap-3">
                <Terminal className="h-4 w-4" />
                Establish Connection
              </span>
            </Button>
          </form>
          <div className="mt-8 pt-6 border-t border-emerald-500/10">
            <div className="flex justify-between items-center text-[9px] text-emerald-500/30 uppercase tracking-[0.2em]">
              <span>Status: Waiting</span>
              <span>Node: Global-Admin-01</span>
            </div>
          </div>
        </CardContent>
      </Card>
    </div>
  );
}
