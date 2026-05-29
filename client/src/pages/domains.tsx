import { useState } from "react";
import { useQuery, useMutation } from "@tanstack/react-query";
import { Skeleton } from "@/components/ui/skeleton";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Card, CardContent, CardHeader, CardTitle, CardDescription } from "@/components/ui/card";
import { Badge } from "@/components/ui/badge";
import { 
  Globe, 
  ShieldCheck, 
  ShieldAlert, 
  Plus, 
  RefreshCcw, 
  CheckCircle2, 
  AlertCircle,
  Hash,
  FileCode,
  Copy,
  ExternalLink
} from "lucide-react";
import {
  Dialog,
  DialogContent,
  DialogHeader,
  DialogTitle,
  DialogTrigger,
  DialogFooter,
  DialogDescription,
} from "@/components/ui/dialog";
import { Label } from "@/components/ui/label";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";
import { apiRequest, queryClient } from "@/lib/queryClient";
import { useToast } from "@/hooks/use-toast";
import type { Domain } from "@shared/schema";

export default function DomainsPage() {
  const { toast } = useToast();
  const [isDialogOpen, setIsDialogOpen] = useState(false);
  const [hostnameInput, setHostnameInput] = useState("");
  const [method, setMethod] = useState<"dns" | "file">("dns");

  const { data: domains = [], isLoading } = useQuery<Domain[]>({
    queryKey: ["/api/domains"],
  });

  const createDomainMutation = useMutation({
    mutationFn: async (data: { hostname: string; verificationMethod: string }) => {
      const res = await apiRequest("POST", "/api/domains", data);
      return res.json();
    },
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ["/api/domains"] });
      setIsDialogOpen(false);
      setHostnameInput("");
      toast({ title: "Domain added", description: "Please follow the instructions to verify ownership." });
    },
  });

  const verifyDomainMutation = useMutation({
    mutationFn: async (id: string) => {
      const res = await apiRequest("POST", `/api/domains/${id}/verify`, {});
      return res.json();
    },
    onSuccess: (data) => {
      queryClient.invalidateQueries({ queryKey: ["/api/domains"] });
      if (data.success) {
        toast({ title: "Verified", description: "Domain ownership verified successfully." });
      } else {
        toast({ title: "Verification Failed", description: data.message, variant: "destructive" });
      }
    },
  });

  const copyToClipboard = (text: string) => {
    navigator.clipboard.writeText(text);
    toast({ title: "Copied", description: "Value copied to clipboard." });
  };

  return (
    <div className="p-6 space-y-6" data-testid="page-domains">
      <div className="flex items-center justify-between">
        <div>
          <h1 className="text-2xl font-semibold">Target Verification</h1>
          <p className="text-muted-foreground">Manage and verify ownership of your scanning targets</p>
        </div>
        {isLoading && (
          <div className="flex gap-3">
            <Skeleton className="h-10 w-32 rounded-md" />
          </div>
        )}
        <Dialog open={isDialogOpen} onOpenChange={setIsDialogOpen}>
          <DialogTrigger asChild>
            <Button data-testid="button-add-domain">
              <Plus className="h-4 w-4 mr-2" />
              Add Domain
            </Button>
          </DialogTrigger>
          <DialogContent>
            <DialogHeader>
              <DialogTitle>Add New Target Domain</DialogTitle>
              <DialogDescription>
                Register a domain you own to enable security scanning.
              </DialogDescription>
            </DialogHeader>
            <div className="space-y-4 py-4">
              <div className="space-y-2">
                <Label htmlFor="hostname">Hostname</Label>
                <Input
                  id="hostname"
                  placeholder="e.g., example.com"
                  value={hostnameInput}
                  onChange={(e) => setHostnameInput(e.target.value)}
                  data-testid="input-hostname"
                />
              </div>
              <div className="space-y-2">
                <Label>Verification Method</Label>
                <Select value={method} onValueChange={(v: any) => setMethod(v)}>
                  <SelectTrigger data-testid="select-verification-method">
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value="dns">DNS TXT Record (Recommended)</SelectItem>
                    <SelectItem value="file">File Upload (root directory)</SelectItem>
                  </SelectContent>
                </Select>
              </div>
            </div>
            <DialogFooter>
              <Button variant="outline" onClick={() => setIsDialogOpen(false)}>Cancel</Button>
              <Button 
                onClick={() => createDomainMutation.mutate({ hostname: hostnameInput, verificationMethod: method })}
                disabled={!hostnameInput || createDomainMutation.isPending}
                data-testid="button-confirm-add-domain"
              >
                Add Domain
              </Button>
            </DialogFooter>
          </DialogContent>
        </Dialog>
      </div>

      <div className="grid gap-6">
        {domains.map((domain) => (
          <Card key={domain.id} data-testid={`card-domain-${domain.id}`}>
            <CardHeader className="flex flex-row items-center justify-between space-y-0 pb-2">
              <div className="flex items-center gap-2">
                <Globe className="h-5 w-5 text-muted-foreground" />
                <CardTitle className="text-lg font-medium">{domain.hostname}</CardTitle>
                {domain.isVerified ? (
                  <Badge className="bg-green-500/10 text-green-500 border-green-500/20 gap-1">
                    <ShieldCheck className="h-3 w-3" /> Verified
                  </Badge>
                ) : (
                  <Badge variant="outline" className="text-yellow-500 border-yellow-500/20 gap-1">
                    <ShieldAlert className="h-3 w-3" /> Pending Verification
                  </Badge>
                )}
              </div>
              {!domain.isVerified && (
                <Button 
                  size="sm" 
                  onClick={() => verifyDomainMutation.mutate(domain.id)}
                  disabled={verifyDomainMutation.isPending}
                  data-testid={`button-verify-${domain.id}`}
                >
                  <RefreshCcw className={`h-3 w-3 mr-2 ${verifyDomainMutation.isPending ? "animate-spin" : ""}`} />
                  Verify Ownership
                </Button>
              )}
            </CardHeader>
            <CardContent>
              {!domain.isVerified && (
                <div className="mt-4 p-4 bg-muted/50 rounded-md border border-border">
                  <h4 className="text-sm font-medium mb-3 flex items-center gap-2">
                    {domain.verificationMethod === 'dns' ? <Hash className="h-4 w-4" /> : <FileCode className="h-4 w-4" />}
                    Verification Instructions
                  </h4>
                  {domain.verificationMethod === 'dns' ? (
                    <div className="space-y-3 text-sm">
                      <p>Add the following TXT record to your DNS configuration for <strong>{domain.hostname}</strong>:</p>
                      <div className="flex items-center gap-2 p-2 bg-background rounded border font-mono">
                        <span className="flex-1 overflow-hidden text-ellipsis whitespace-nowrap">shadow-verification={domain.verificationToken}</span>
                        <Button variant="ghost" size="icon" className="h-8 w-8" title="Copy DNS record value" onClick={() => copyToClipboard(`shadow-verification=${domain.verificationToken}`)}>
                          <Copy className="h-4 w-4" />
                        </Button>
                      </div>
                      <p className="text-xs text-muted-foreground italic">Note: DNS changes can take up to 24 hours to propagate, but usually happen within minutes.</p>
                    </div>
                  ) : (
                    <div className="space-y-3 text-sm">
                      <p>Create a file named <code>shadow-verify.txt</code> in the root directory of your website with the following content:</p>
                      <div className="flex items-center gap-2 p-2 bg-background rounded border font-mono text-xs">
                        <span className="flex-1 overflow-hidden text-ellipsis whitespace-nowrap">{domain.verificationToken}</span>
                        <Button variant="ghost" size="icon" className="h-8 w-8" title="Copy verification token" onClick={() => copyToClipboard(domain.verificationToken || "")}>
                          <Copy className="h-4 w-4" />
                        </Button>
                      </div>
                      <p>The file should be accessible at: <code>https://{domain.hostname}/shadow-verify.txt</code></p>
                    </div>
                  )}
                </div>
              )}
              {domain.isVerified && (
                <div className="flex items-center gap-4 mt-2 text-sm text-muted-foreground">
                  <div className="flex items-center gap-1">
                    <CheckCircle2 className="h-4 w-4 text-green-500" />
                    Verified on {new Date(domain.verifiedAt!).toLocaleDateString()}
                  </div>
                  <div className="flex items-center gap-1">
                    <AlertCircle className="h-4 w-4 text-blue-500" />
                    Active Scanning Enabled
                  </div>
                </div>
              )}
            </CardContent>
          </Card>
        ))}
        {isLoading && (
          <div className="space-y-4">
            {[1, 2, 3].map((i) => (
              <Card key={i} className="p-6">
                <div className="space-y-3">
                  <Skeleton className="h-5 w-48" />
                  <Skeleton className="h-4 w-72" />
                  <Skeleton className="h-4 w-32" />
                </div>
              </Card>
            ))}
          </div>
        )}
        {domains.length === 0 && !isLoading && (
          <div className="text-center py-12 border-2 border-dashed rounded-lg">
            <Globe className="h-12 w-12 text-muted-foreground mx-auto mb-4" />
            <h3 className="text-lg font-medium">No verified targets yet</h3>
            <p className="text-muted-foreground max-w-sm mx-auto mb-6">
              Add and verify ownership of your domains to start performing ethical security scans.
            </p>
            <Button onClick={() => setIsDialogOpen(true)}>
              <Plus className="h-4 w-4 mr-2" /> Add Your First Domain
            </Button>
          </div>
        )}
      </div>
    </div>
  );
}
