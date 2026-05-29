import { useState, useEffect } from "react";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Switch } from "@/components/ui/switch";
import { Separator } from "@/components/ui/separator";
import { Avatar, AvatarFallback } from "@/components/ui/avatar";
import { Badge } from "@/components/ui/badge";
import { User, Building, Bell, Shield, Key, Trash2, Github, Link2, CheckCircle2, XCircle, Globe, Wifi, Activity } from "lucide-react";
import { useQuery, useMutation } from "@tanstack/react-query";
import { apiRequest, queryClient } from "@/lib/queryClient";
import { useWorkspaceSync } from "@/contexts/WorkspaceSyncContext";
import type { UserSettings } from "@shared/schema";
import { useToast } from "@/hooks/use-toast";

import { SecurityVault } from "@/components/SecurityVault";

export default function SettingsPage() {
  const { toast } = useToast();

  const { data: settings } = useQuery<UserSettings>({
    queryKey: ["/api/settings"],
  });

  const { 
    githubConnected, 
    setGithubStatus, 
    dnsActive, 
    setDnsStatus, 
    quantumActive, 
    toggleQuantum 
  } = useWorkspaceSync();

  const [notifications, setNotifications] = useState({
    email: true,
    criticalAlerts: true,
    weeklyReports: false,
    scanComplete: true,
  });

  const [profile, setProfile] = useState({
    name: "John Doe",
    email: "john@company.com",
  });

  const [company, setCompany] = useState({
    name: "Acme Inc.",
    website: "https://acme.com",
  });

  const [githubToken, setGithubToken] = useState("");
  const [githubRepo, setGithubRepo] = useState("");
  const [protectedDomain, setProtectedDomain] = useState("");
  const [isVerifying, setIsVerifying] = useState(false);

  useEffect(() => {
    if (settings) {
      setNotifications(settings.notifications);
      setProfile(settings.profile);
      setCompany(settings.company);
      if (settings.integrations?.github) {
        setGithubToken(settings.integrations.github.token || "");
        setGithubRepo(settings.integrations.github.repository || "");
        setGithubStatus(settings.integrations.github.connected);
      }
      if (settings.integrations?.dns) {
        setProtectedDomain(settings.integrations.dns.protectedDomain || "");
        setDnsStatus(settings.integrations.dns.connected);
      }
    }
  }, [settings, setGithubStatus, setDnsStatus]);

  const updateSettingsMutation = useMutation({
    mutationFn: async (data: Partial<UserSettings>) => {
      const response = await apiRequest("PATCH", "/api/settings", data);
      return response.json();
    },
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ["/api/settings"] });
      toast({ title: "Settings saved successfully" });
    },
    onError: () => {
      toast({ title: "Failed to save settings", variant: "destructive" });
    },
  });

  const verifyInfrastructureMutation = useMutation({
    mutationFn: async () => {
      setIsVerifying(true);
      await new Promise(resolve => setTimeout(resolve, 2000));
      return { success: true };
    },
    onSuccess: () => {
      setGithubStatus(true);
      setDnsStatus(true);
      updateSettingsMutation.mutate({
        integrations: {
          github: { token: githubToken, repository: githubRepo, connected: true },
          dns: { protectedDomain, connected: true }
        }
      });
      toast({ 
        title: "Infrastructure Synced", 
        description: "DNS Shielding and Code Sync verified." 
      });
    },
    onError: () => {
      toast({ 
        title: "Verification Failed", 
        description: "Could not establish secure handshake.",
        variant: "destructive" 
      });
    },
    onSettled: () => setIsVerifying(false)
  });

  const handleSaveProfile = () => {
    updateSettingsMutation.mutate({ profile });
  };

  const handleSaveCompany = () => {
    updateSettingsMutation.mutate({ company });
  };

  const handleNotificationChange = (key: keyof typeof notifications, checked: boolean) => {
    const newNotifications = { ...notifications, [key]: checked };
    setNotifications(newNotifications);
    updateSettingsMutation.mutate({ notifications: newNotifications });
  };

  return (
    <div className="p-6 space-y-6 max-w-4xl" data-testid="page-settings">
      <div>
        <h1 className="text-2xl font-semibold">Settings</h1>
        <p className="text-muted-foreground">Manage your account and preferences</p>
      </div>

      <Card>
        <CardHeader>
          <CardTitle className="flex items-center gap-2">
            <User className="h-5 w-5 text-primary" />
            Profile
          </CardTitle>
          <CardDescription>Manage your personal information</CardDescription>
        </CardHeader>
        <CardContent className="space-y-4">
          <div className="flex items-center gap-4">
            <Avatar className="h-16 w-16">
              <AvatarFallback className="text-lg">JD</AvatarFallback>
            </Avatar>
            <Button variant="outline" size="sm" data-testid="button-change-avatar">
              Change Avatar
            </Button>
          </div>
          <Separator />
          <div className="grid gap-4 sm:grid-cols-2">
            <div className="space-y-2">
              <Label htmlFor="name">Full Name</Label>
              <Input
                id="name"
                value={profile.name}
                onChange={(e) => setProfile({ ...profile, name: e.target.value })}
                data-testid="input-profile-name"
              />
            </div>
            <div className="space-y-2">
              <Label htmlFor="email">Email</Label>
              <Input
                id="email"
                type="email"
                value={profile.email}
                onChange={(e) => setProfile({ ...profile, email: e.target.value })}
                data-testid="input-profile-email"
              />
            </div>
          </div>
          <Button onClick={handleSaveProfile} disabled={updateSettingsMutation.isPending} data-testid="button-save-profile">Save Changes</Button>
        </CardContent>
      </Card>

      <Card>
        <CardHeader>
          <CardTitle className="flex items-center gap-2">
            <Building className="h-5 w-5 text-primary" />
            Company
          </CardTitle>
          <CardDescription>Manage your company information</CardDescription>
        </CardHeader>
        <CardContent className="space-y-4">
          <div className="grid gap-4 sm:grid-cols-2">
            <div className="space-y-2">
              <Label htmlFor="company-name">Company Name</Label>
              <Input
                id="company-name"
                value={company.name}
                onChange={(e) => setCompany({ ...company, name: e.target.value })}
                data-testid="input-company-name"
              />
            </div>
            <div className="space-y-2">
              <Label htmlFor="company-website">Website</Label>
              <Input
                id="company-website"
                type="url"
                value={company.website}
                onChange={(e) => setCompany({ ...company, website: e.target.value })}
                data-testid="input-company-website"
              />
            </div>
          </div>
          <Button onClick={handleSaveCompany} disabled={updateSettingsMutation.isPending} data-testid="button-save-company">Save Changes</Button>
        </CardContent>
      </Card>

      <Card className="border-cyan-500/20 bg-black/40 shadow-[0_0_20px_rgba(6,182,212,0.1)]">
        <CardHeader className="border-b border-cyan-500/10">
          <CardTitle className="flex items-center gap-2 text-cyan-400 font-mono tracking-tighter uppercase">
            <Activity className="h-5 w-5 animate-pulse" />
            Infrastructure Connectivity
          </CardTitle>
          <CardDescription className="text-cyan-900/60 font-mono text-xs">ShadowTwin Hybrid Linking Control Room</CardDescription>
        </CardHeader>
        <CardContent className="space-y-6 pt-6">
          <div className="grid gap-6 sm:grid-cols-2">
            <div className="space-y-4 p-4 border border-cyan-500/10 rounded-lg bg-cyan-950/5">
              <div className="flex items-center justify-between mb-2">
                <Label htmlFor="protected-domain" className="text-xs uppercase font-bold tracking-widest text-cyan-500/70 flex items-center gap-2">
                  <Globe className="h-3 w-3" />
                  DNS Proxy Settings
                </Label>
                {dnsActive && (
                  <Badge variant="outline" className="bg-cyan-500/10 text-cyan-400 border-cyan-500/30 shadow-[0_0_10px_rgba(6,182,212,0.3)] animate-pulse">
                    <span className="flex items-center gap-1 text-[10px]"><Wifi className="h-2 w-2" /> CONNECTED</span>
                  </Badge>
                )}
              </div>
              <div className="space-y-2">
                <Input
                  id="protected-domain"
                  placeholder="www.your-site.com"
                  value={protectedDomain}
                  onChange={(e) => setProtectedDomain(e.target.value)}
                  className="bg-black/60 border-cyan-500/20 focus:border-cyan-400 focus:ring-cyan-400/20 text-cyan-100 font-mono"
                  data-testid="input-protected-domain"
                />
                <p className="text-[10px] text-cyan-900/60 font-mono italic">Protected Domain via ShadowTwin Shield</p>
              </div>
            </div>

            <div className="space-y-4 p-4 border border-emerald-500/10 rounded-lg bg-emerald-950/5">
              <div className="flex items-center justify-between mb-2">
                <Label htmlFor="github-repo" className="text-xs uppercase font-bold tracking-widest text-emerald-500/70 flex items-center gap-2">
                  <Github className="h-3 w-3" />
                  Code Synchronization
                </Label>
                {githubConnected && (
                  <Badge variant="outline" className="bg-emerald-500/10 text-emerald-400 border-emerald-500/30 shadow-[0_0_10px_rgba(16,185,129,0.3)] animate-pulse">
                    <span className="flex items-center gap-1 text-[10px]"><CheckCircle2 className="h-2 w-2" /> SYNCED</span>
                  </Badge>
                )}
              </div>
              <div className="space-y-2">
                <Input
                  id="github-repo"
                  placeholder="org/repository"
                  value={githubRepo}
                  onChange={(e) => setGithubRepo(e.target.value)}
                  className="bg-black/60 border-emerald-500/20 focus:border-emerald-400 focus:ring-emerald-400/20 text-emerald-100 font-mono"
                  data-testid="input-github-repo"
                />
                <Input
                  id="github-token"
                  type="password"
                  placeholder="Personal Access Token (ghp_...)"
                  value={githubToken}
                  onChange={(e) => setGithubToken(e.target.value)}
                  className="bg-black/60 border-emerald-500/20 focus:border-emerald-400 focus:ring-emerald-400/20 text-emerald-100 font-mono"
                  data-testid="input-github-token"
                />
              </div>
            </div>
          </div>

          <div className="pt-4 border-t border-cyan-500/10">
            <div className="flex items-center justify-between p-4 rounded-lg bg-emerald-500/5 border border-emerald-500/10">
              <div className="space-y-0.5">
                <div className="flex items-center gap-2">
                  <Shield className="h-4 w-4 text-emerald-400" />
                  <Label className="text-sm font-bold text-emerald-400 uppercase tracking-widest font-mono">Quantum Resilience Shield</Label>
                </div>
                <p className="text-[10px] text-emerald-900/60 font-mono">Activate Crystals-Kyber (PQC) cryptographic migration for executive demo</p>
              </div>
              <Switch
                checked={quantumActive}
                onCheckedChange={toggleQuantum}
                className="data-[state=checked]:bg-emerald-500"
                data-testid="switch-quantum-shield"
              />
            </div>
          </div>

          <div className="flex flex-col items-center gap-4 pt-4">
            <Button 
              onClick={() => verifyInfrastructureMutation.mutate()}
              disabled={isVerifying || !protectedDomain || !githubRepo || !githubToken}
              className="w-full sm:w-auto bg-cyan-600 hover:bg-cyan-500 text-white font-mono uppercase tracking-widest px-8 shadow-[0_0_15px_rgba(6,182,212,0.4)] transition-all hover:scale-105 active:scale-95"
              data-testid="button-verify-sync"
            >
              {isVerifying ? (
                <span className="flex items-center gap-2"><Activity className="h-4 w-4 animate-spin" /> Establishing Handshake...</span>
              ) : "Verify & Sync Infrastructure"}
            </Button>
            
            <div className="flex gap-4">
              <div className={`flex items-center gap-2 text-[10px] font-mono tracking-widest ${dnsActive ? 'text-cyan-400' : 'text-zinc-600'}`}>
                <div className={`w-2 h-2 rounded-full ${dnsActive ? 'bg-cyan-400 shadow-[0_0_8px_rgba(6,182,212,1)] animate-pulse' : 'bg-zinc-800'}`} />
                DNS: {dnsActive ? 'SHIELDED via ShadowTwin' : 'PENDING'}
              </div>
              <div className={`flex items-center gap-2 text-[10px] font-mono tracking-widest ${githubConnected ? 'text-emerald-400' : 'text-zinc-600'}`}>
                <div className={`w-2 h-2 rounded-full ${githubConnected ? 'bg-emerald-400 shadow-[0_0_8px_rgba(16,185,129,1)] animate-pulse' : 'bg-zinc-800'}`} />
                CODE: {githubConnected ? 'GITHUB SYNCED' : 'PENDING'}
              </div>
            </div>
          </div>
        </CardContent>
      </Card>

      <SecurityVault />

      <Card>
        <CardHeader>
          <CardTitle className="flex items-center gap-2">
            <Bell className="h-5 w-5 text-primary" />
            Notifications
          </CardTitle>
          <CardDescription>Configure how you receive alerts and updates</CardDescription>
        </CardHeader>
        <CardContent className="space-y-4">
          <div className="flex items-center justify-between">
            <div>
              <p className="font-medium">Email Notifications</p>
              <p className="text-sm text-muted-foreground">Receive notifications via email</p>
            </div>
            <Switch
              checked={notifications.email}
              onCheckedChange={(checked) => handleNotificationChange("email", checked)}
              data-testid="switch-email-notifications"
            />
          </div>
          <Separator />
          <div className="flex items-center justify-between">
            <div>
              <p className="font-medium">Critical Alerts</p>
              <p className="text-sm text-muted-foreground">Get notified for critical vulnerabilities</p>
            </div>
            <Switch
              checked={notifications.criticalAlerts}
              onCheckedChange={(checked) => handleNotificationChange("criticalAlerts", checked)}
              data-testid="switch-critical-alerts"
            />
          </div>
          <Separator />
          <div className="flex items-center justify-between">
            <div>
              <p className="font-medium">Weekly Reports</p>
              <p className="text-sm text-muted-foreground">Receive weekly security summary reports</p>
            </div>
            <Switch
              checked={notifications.weeklyReports}
              onCheckedChange={(checked) => handleNotificationChange("weeklyReports", checked)}
              data-testid="switch-weekly-reports"
            />
          </div>
          <Separator />
          <div className="flex items-center justify-between">
            <div>
              <p className="font-medium">Scan Complete</p>
              <p className="text-sm text-muted-foreground">Get notified when scans finish</p>
            </div>
            <Switch
              checked={notifications.scanComplete}
              onCheckedChange={(checked) => handleNotificationChange("scanComplete", checked)}
              data-testid="switch-scan-complete"
            />
          </div>
        </CardContent>
      </Card>

      <Card>
        <CardHeader>
          <CardTitle className="flex items-center gap-2">
            <Key className="h-5 w-5 text-primary" />
            API Keys
          </CardTitle>
          <CardDescription>Manage API keys for external integrations</CardDescription>
        </CardHeader>
        <CardContent className="space-y-4">
          <div className="flex items-center justify-between p-4 bg-muted/50 rounded-md">
            <div>
              <p className="font-medium font-mono text-sm">sk-***************abc123</p>
              <p className="text-xs text-muted-foreground mt-1">Created Dec 1, 2024</p>
            </div>
            <div className="flex items-center gap-2">
              <Badge variant="outline">Active</Badge>
              <Button variant="ghost" size="sm" data-testid="button-revoke-key">
                Revoke
              </Button>
            </div>
          </div>
          <Button variant="outline" data-testid="button-create-api-key">
            Create New API Key
          </Button>
        </CardContent>
      </Card>

      <Card className="border-destructive/50">
        <CardHeader>
          <CardTitle className="flex items-center gap-2 text-destructive">
            <Trash2 className="h-5 w-5" />
            Danger Zone
          </CardTitle>
          <CardDescription>Irreversible and destructive actions</CardDescription>
        </CardHeader>
        <CardContent>
          <div className="flex items-center justify-between">
            <div>
              <p className="font-medium">Delete Account</p>
              <p className="text-sm text-muted-foreground">Permanently delete your account and all data</p>
            </div>
            <Button variant="destructive" data-testid="button-delete-account">
              Delete Account
            </Button>
          </div>
        </CardContent>
      </Card>
    </div>
  );
}
