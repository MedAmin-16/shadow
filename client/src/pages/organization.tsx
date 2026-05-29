import { useState } from "react";
import { useQuery, useMutation } from "@tanstack/react-query";
import { apiRequest, queryClient } from "@/lib/queryClient";
import { useToast } from "@/hooks/use-toast";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Badge } from "@/components/ui/badge";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Dialog, DialogContent, DialogDescription, DialogHeader, DialogTitle, DialogTrigger } from "@/components/ui/dialog";
import { Separator } from "@/components/ui/separator";
import { Avatar, AvatarFallback } from "@/components/ui/avatar";
import {
  Building2, Users, UserPlus, Crown, Shield, Eye, User,
  Mail, Trash2, RefreshCcw, AlertCircle, CheckCircle2, Activity, Link
} from "lucide-react";

type OrgRole = "owner" | "admin" | "member" | "viewer";

const ROLE_COLORS: Record<OrgRole, string> = {
  owner: "bg-amber-500/20 text-amber-400 border-amber-500/30",
  admin: "bg-red-500/20 text-red-400 border-red-500/30",
  member: "bg-blue-500/20 text-blue-400 border-blue-500/30",
  viewer: "bg-gray-500/20 text-gray-400 border-gray-500/30",
};

const ROLE_ICONS: Record<OrgRole, React.ElementType> = {
  owner: Crown,
  admin: Shield,
  member: User,
  viewer: Eye,
};

function RoleBadge({ role }: { role: OrgRole }) {
  const Icon = ROLE_ICONS[role] || User;
  return (
    <Badge variant="outline" className={`${ROLE_COLORS[role]} border flex items-center gap-1 text-xs`}>
      <Icon className="h-3 w-3" />
      {role}
    </Badge>
  );
}

function InviteMemberDialog({ orgId }: { orgId: string }) {
  const [email, setEmail] = useState("");
  const [role, setRole] = useState<OrgRole>("member");
  const [open, setOpen] = useState(false);
  const { toast } = useToast();

  const inviteMutation = useMutation({
    mutationFn: async () => {
      const r = await apiRequest("POST", `/api/org/${orgId}/invite`, { email, role });
      return r.json();
    },
    onSuccess: (data) => {
      toast({ title: `Invitation sent to ${email}`, description: data.message });
      queryClient.invalidateQueries({ queryKey: ["/api/org/me"] });
      setEmail("");
      setOpen(false);
    },
    onError: () => toast({ title: "Failed to send invitation", variant: "destructive" }),
  });

  return (
    <Dialog open={open} onOpenChange={setOpen}>
      <DialogTrigger asChild>
        <Button size="sm" className="flex items-center gap-2">
          <UserPlus className="h-4 w-4" />
          Invite Member
        </Button>
      </DialogTrigger>
      <DialogContent className="max-w-sm">
        <DialogHeader>
          <DialogTitle>Invite Team Member</DialogTitle>
          <DialogDescription>Send an invitation link to a new member</DialogDescription>
        </DialogHeader>
        <div className="space-y-4 pt-2">
          <div className="space-y-2">
            <Label>Email Address</Label>
            <Input
              type="email"
              placeholder="colleague@company.com"
              value={email}
              onChange={(e) => setEmail(e.target.value)}
            />
          </div>
          <div className="space-y-2">
            <Label>Role</Label>
            <Select value={role} onValueChange={(v) => setRole(v as OrgRole)}>
              <SelectTrigger>
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="admin">Admin — Full platform access, manage billing</SelectItem>
                <SelectItem value="member">Member — Run scans, view results</SelectItem>
                <SelectItem value="viewer">Viewer — Read-only access</SelectItem>
              </SelectContent>
            </Select>
          </div>
          <Button
            className="w-full"
            onClick={() => inviteMutation.mutate()}
            disabled={!email || inviteMutation.isPending}
          >
            {inviteMutation.isPending ? (
              <span className="flex items-center gap-2"><RefreshCcw className="h-4 w-4 animate-spin" /> Sending...</span>
            ) : (
              <span className="flex items-center gap-2"><Mail className="h-4 w-4" /> Send Invitation</span>
            )}
          </Button>
        </div>
      </DialogContent>
    </Dialog>
  );
}

function CreateOrgDialog() {
  const [name, setName] = useState("");
  const [billingEmail, setBillingEmail] = useState("");
  const [open, setOpen] = useState(false);
  const { toast } = useToast();

  const createMutation = useMutation({
    mutationFn: async () => {
      const r = await apiRequest("POST", "/api/org", { name, billingEmail });
      return r.json();
    },
    onSuccess: () => {
      toast({ title: "Organization created" });
      queryClient.invalidateQueries({ queryKey: ["/api/org/me"] });
      setOpen(false);
    },
    onError: () => toast({ title: "Failed to create organization", variant: "destructive" }),
  });

  return (
    <Dialog open={open} onOpenChange={setOpen}>
      <DialogTrigger asChild>
        <Button className="flex items-center gap-2">
          <Building2 className="h-4 w-4" />
          Create Organization
        </Button>
      </DialogTrigger>
      <DialogContent className="max-w-sm">
        <DialogHeader>
          <DialogTitle>Create Organization</DialogTitle>
          <DialogDescription>Set up your enterprise workspace</DialogDescription>
        </DialogHeader>
        <div className="space-y-4 pt-2">
          <div className="space-y-2">
            <Label>Organization Name</Label>
            <Input placeholder="Acme Security Ltd." value={name} onChange={(e) => setName(e.target.value)} />
          </div>
          <div className="space-y-2">
            <Label>Billing Email (optional)</Label>
            <Input type="email" placeholder="billing@acme.com" value={billingEmail} onChange={(e) => setBillingEmail(e.target.value)} />
          </div>
          <Button className="w-full" onClick={() => createMutation.mutate()} disabled={!name || createMutation.isPending}>
            {createMutation.isPending ? "Creating..." : "Create Organization"}
          </Button>
        </div>
      </DialogContent>
    </Dialog>
  );
}

export default function OrganizationPage() {
  const { toast } = useToast();

  const { data, isLoading, error, refetch } = useQuery({
    queryKey: ["/api/org/me"],
    queryFn: async () => {
      const r = await apiRequest("GET", "/api/org/me");
      if (!r.ok) return null;
      return r.json();
    },
    retry: false,
  });

  const updateRoleMutation = useMutation({
    mutationFn: async ({ memberId, role }: { memberId: string; role: OrgRole }) => {
      const r = await apiRequest("PATCH", `/api/org/${data.org.id}/members/${memberId}/role`, { role });
      return r.json();
    },
    onSuccess: () => {
      toast({ title: "Role updated" });
      queryClient.invalidateQueries({ queryKey: ["/api/org/me"] });
    },
    onError: () => toast({ title: "Failed to update role", variant: "destructive" }),
  });

  const removeMemberMutation = useMutation({
    mutationFn: async (memberId: string) => {
      const r = await apiRequest("DELETE", `/api/org/${data.org.id}/members/${memberId}`);
      return r.json();
    },
    onSuccess: () => {
      toast({ title: "Member removed" });
      queryClient.invalidateQueries({ queryKey: ["/api/org/me"] });
    },
    onError: () => toast({ title: "Failed to remove member", variant: "destructive" }),
  });

  const revokeInviteMutation = useMutation({
    mutationFn: async (inviteId: string) => {
      const r = await apiRequest("DELETE", `/api/org/invitations/${inviteId}`);
      return r.json();
    },
    onSuccess: () => {
      toast({ title: "Invitation revoked" });
      queryClient.invalidateQueries({ queryKey: ["/api/org/me"] });
    },
  });

  if (isLoading) {
    return (
      <div className="p-6 flex items-center gap-3 text-muted-foreground">
        <RefreshCcw className="h-5 w-5 animate-spin" />
        Loading organization...
      </div>
    );
  }

  if (!data) {
    return (
      <div className="p-6 max-w-lg space-y-6">
        <div>
          <h1 className="text-2xl font-semibold flex items-center gap-2">
            <Building2 className="h-6 w-6 text-primary" />
            Organization
          </h1>
          <p className="text-muted-foreground mt-1">Manage your team and enterprise workspace</p>
        </div>
        <Card className="border-dashed border-primary/30">
          <CardContent className="py-12 text-center space-y-4">
            <Building2 className="h-12 w-12 text-muted-foreground mx-auto" />
            <div>
              <p className="font-medium">No organization yet</p>
              <p className="text-sm text-muted-foreground">Create one to manage team seats, billing, and permissions</p>
            </div>
            <CreateOrgDialog />
          </CardContent>
        </Card>
      </div>
    );
  }

  const { org, members, subscription, pendingInvites, myRole } = data;
  const canManage = myRole === "owner" || myRole === "admin";
  const quotaPct = subscription ? Math.min(100, (subscription.scanQuotaUsed / subscription.scanQuotaMonthly) * 100) : 0;

  const statusColor: Record<string, string> = {
    active: "bg-green-500/20 text-green-400 border-green-500/30",
    trialing: "bg-blue-500/20 text-blue-400 border-blue-500/30",
    canceled: "bg-red-500/20 text-red-400 border-red-500/30",
    expired: "bg-gray-500/20 text-gray-400 border-gray-500/30",
  };

  return (
    <div className="p-6 max-w-5xl space-y-6" data-testid="page-organization">
      <div className="flex items-start justify-between">
        <div>
          <h1 className="text-2xl font-semibold flex items-center gap-2">
            <Building2 className="h-6 w-6 text-primary" />
            {org.name}
          </h1>
          <p className="text-muted-foreground mt-1 text-sm font-mono">/{org.slug}</p>
        </div>
        <div className="flex items-center gap-2">
          <RoleBadge role={myRole as OrgRole} />
          {canManage && <InviteMemberDialog orgId={org.id} />}
        </div>
      </div>

      {subscription && (
        <Card className="border-primary/20 bg-primary/5">
          <CardHeader className="pb-3">
            <CardTitle className="text-sm flex items-center justify-between">
              <span className="flex items-center gap-2"><Activity className="h-4 w-4" />Subscription</span>
              <Badge variant="outline" className={`${statusColor[subscription.status] || ""} border`}>
                {subscription.status?.toUpperCase()}
              </Badge>
            </CardTitle>
          </CardHeader>
          <CardContent className="space-y-3">
            <div className="grid grid-cols-2 sm:grid-cols-3 gap-4 text-sm">
              <div>
                <p className="text-xs text-muted-foreground">Plan</p>
                <p className="font-semibold capitalize">{subscription.tier}</p>
              </div>
              <div>
                <p className="text-xs text-muted-foreground">Payment</p>
                <p className="font-semibold capitalize">{subscription.paymentMethod}</p>
              </div>
              <div>
                <p className="text-xs text-muted-foreground">Seats</p>
                <p className="font-semibold">{members.length} / {org.maxSeats}</p>
              </div>
            </div>
            <div>
              <div className="flex justify-between text-xs text-muted-foreground mb-1">
                <span>Scan Token Usage</span>
                <span>{subscription.scanQuotaUsed} / {subscription.scanQuotaMonthly}</span>
              </div>
              <div className="h-2 bg-muted rounded-full overflow-hidden">
                <div
                  className={`h-2 rounded-full transition-all ${quotaPct > 85 ? "bg-red-500" : quotaPct > 60 ? "bg-yellow-500" : "bg-primary"}`}
                  style={{ width: `${quotaPct}%` }}
                />
              </div>
              {quotaPct > 85 && (
                <p className="text-xs text-red-400 mt-1 flex items-center gap-1">
                  <AlertCircle className="h-3 w-3" />
                  Scan quota running low — consider upgrading
                </p>
              )}
            </div>
          </CardContent>
        </Card>
      )}

      {!subscription && (
        <Card className="border-dashed border-yellow-500/30 bg-yellow-950/10">
          <CardContent className="py-4 flex items-center justify-between">
            <div className="flex items-center gap-3">
              <AlertCircle className="h-5 w-5 text-yellow-400" />
              <div>
                <p className="text-sm font-medium text-yellow-300">No active subscription</p>
                <p className="text-xs text-muted-foreground">Unlock advanced features with Pro or Ultimate</p>
              </div>
            </div>
            <Button size="sm" variant="outline" className="border-yellow-500/30 text-yellow-300 hover:bg-yellow-500/10"
              onClick={() => window.location.href = "/billing"}>
              Upgrade Now
            </Button>
          </CardContent>
        </Card>
      )}

      <Card>
        <CardHeader className="pb-3">
          <CardTitle className="text-base flex items-center gap-2">
            <Users className="h-5 w-5" />
            Team Members
            <Badge variant="outline" className="ml-2">{members.length}</Badge>
          </CardTitle>
        </CardHeader>
        <CardContent className="space-y-2">
          {members.map((m: any) => (
            <div key={m.id} className="flex items-center justify-between p-3 rounded-lg bg-muted/30 hover:bg-muted/50 transition-colors">
              <div className="flex items-center gap-3">
                <Avatar className="h-8 w-8">
                  <AvatarFallback className="text-xs">
                    {(m.full_name || m.username || "?").slice(0, 2).toUpperCase()}
                  </AvatarFallback>
                </Avatar>
                <div>
                  <p className="text-sm font-medium">{m.full_name || m.username}</p>
                  <p className="text-xs text-muted-foreground">{m.email}</p>
                </div>
              </div>
              <div className="flex items-center gap-2">
                {canManage && m.role !== "owner" ? (
                  <Select
                    value={m.role}
                    onValueChange={(role) => updateRoleMutation.mutate({ memberId: m.id, role: role as OrgRole })}
                  >
                    <SelectTrigger className="h-7 text-xs w-28">
                      <SelectValue />
                    </SelectTrigger>
                    <SelectContent>
                      <SelectItem value="admin">Admin</SelectItem>
                      <SelectItem value="member">Member</SelectItem>
                      <SelectItem value="viewer">Viewer</SelectItem>
                    </SelectContent>
                  </Select>
                ) : (
                  <RoleBadge role={m.role as OrgRole} />
                )}
                {canManage && m.role !== "owner" && (
                  <Button
                    variant="ghost"
                    size="icon"
                    className="h-7 w-7 text-destructive/60 hover:text-destructive"
                    onClick={() => removeMemberMutation.mutate(m.id)}
                  >
                    <Trash2 className="h-3.5 w-3.5" />
                  </Button>
                )}
              </div>
            </div>
          ))}
        </CardContent>
      </Card>

      {pendingInvites?.length > 0 && (
        <Card>
          <CardHeader className="pb-3">
            <CardTitle className="text-base flex items-center gap-2">
              <Mail className="h-5 w-5" />
              Pending Invitations
              <Badge variant="outline" className="ml-2">{pendingInvites.length}</Badge>
            </CardTitle>
          </CardHeader>
          <CardContent className="space-y-2">
            {pendingInvites.map((inv: any) => (
              <div key={inv.id} className="flex items-center justify-between p-3 rounded-lg bg-muted/20 border border-dashed border-muted-foreground/20">
                <div className="flex items-center gap-3">
                  <Mail className="h-4 w-4 text-muted-foreground" />
                  <div>
                    <p className="text-sm font-medium">{inv.email}</p>
                    <p className="text-xs text-muted-foreground">
                      Expires {new Date(inv.expiresAt).toLocaleDateString()}
                    </p>
                  </div>
                </div>
                <div className="flex items-center gap-2">
                  <RoleBadge role={inv.role as OrgRole} />
                  {canManage && (
                    <Button
                      variant="ghost"
                      size="icon"
                      className="h-7 w-7 text-destructive/60 hover:text-destructive"
                      onClick={() => revokeInviteMutation.mutate(inv.id)}
                    >
                      <Trash2 className="h-3.5 w-3.5" />
                    </Button>
                  )}
                </div>
              </div>
            ))}
          </CardContent>
        </Card>
      )}
    </div>
  );
}
