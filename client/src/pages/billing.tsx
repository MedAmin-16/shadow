import { useState } from "react";
import { useQuery, useMutation } from "@tanstack/react-query";
import { apiRequest } from "@/lib/queryClient";
import { useToast } from "@/hooks/use-toast";
import { Button } from "@/components/ui/button";
import { Badge } from "@/components/ui/badge";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { Dialog, DialogContent, DialogDescription, DialogHeader, DialogTitle } from "@/components/ui/dialog";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Separator } from "@/components/ui/separator";
import {
  CreditCard, Bitcoin, Zap, Shield, Users, Activity, CheckCircle2, Copy,
  Crown, Sparkles, Lock, RefreshCcw, ArrowRight, AlertCircle
} from "lucide-react";

type PlanTier = "pro" | "ultimate";

const PLAN_DATA = {
  pro: {
    name: "Pro",
    price: 99,
    color: "from-blue-600 to-cyan-500",
    accent: "cyan",
    icon: Zap,
    badge: "Popular",
    features: ["200 scans/month", "10 team seats", "ShadowLogic AI engine", "All recon tools", "Priority support"],
  },
  ultimate: {
    name: "Ultimate",
    price: 299,
    color: "from-violet-600 to-purple-500",
    accent: "violet",
    icon: Crown,
    badge: "Enterprise",
    features: ["2,000 scans/month", "50 team seats", "Full AI suite", "Custom agent configs", "Dedicated CSM", "SLA guarantee"],
  },
};

function PlanCard({ tier, onSelect }: { tier: PlanTier; onSelect: (t: PlanTier) => void }) {
  const plan = PLAN_DATA[tier];
  const Icon = plan.icon;
  return (
    <Card
      className={`relative border-2 cursor-pointer transition-all duration-300 hover:scale-[1.02] hover:shadow-[0_0_30px_rgba(99,102,241,0.3)]
        ${tier === "ultimate" ? "border-violet-500/50 bg-violet-950/20" : "border-cyan-500/30 bg-cyan-950/10"}`}
      onClick={() => onSelect(tier)}
    >
      {plan.badge && (
        <div className="absolute -top-3 left-1/2 -translate-x-1/2">
          <Badge className={`${tier === "ultimate" ? "bg-violet-600" : "bg-cyan-600"} text-white px-3`}>
            {plan.badge}
          </Badge>
        </div>
      )}
      <CardHeader className="text-center pb-2">
        <div className={`mx-auto w-12 h-12 rounded-full bg-gradient-to-br ${plan.color} flex items-center justify-center mb-3`}>
          <Icon className="h-6 w-6 text-white" />
        </div>
        <CardTitle className="text-xl">{plan.name}</CardTitle>
        <div className="mt-2">
          <span className="text-4xl font-bold">${plan.price}</span>
          <span className="text-muted-foreground">/month</span>
        </div>
      </CardHeader>
      <CardContent className="space-y-3">
        {plan.features.map((f) => (
          <div key={f} className="flex items-center gap-2 text-sm">
            <CheckCircle2 className={`h-4 w-4 flex-shrink-0 ${tier === "ultimate" ? "text-violet-400" : "text-cyan-400"}`} />
            {f}
          </div>
        ))}
        <Button
          className={`w-full mt-4 bg-gradient-to-r ${plan.color} hover:opacity-90 text-white font-semibold`}
        >
          Choose {plan.name} <ArrowRight className="ml-2 h-4 w-4" />
        </Button>
      </CardContent>
    </Card>
  );
}

function CryptoCheckoutDialog({
  open, onClose, tier
}: { open: boolean; onClose: () => void; tier: PlanTier }) {
  const [currency, setCurrency] = useState<"BTC" | "USDT">("BTC");
  const [copied, setCopied] = useState(false);
  const { toast } = useToast();

  const { data, isLoading, mutate } = useMutation({
    mutationFn: async () => {
      const r = await apiRequest("POST", "/api/billing/crypto/checkout", { tier, currency });
      return r.json();
    },
  });

  const copyAddress = () => {
    if (data?.wallet) {
      navigator.clipboard.writeText(data.wallet);
      setCopied(true);
      setTimeout(() => setCopied(false), 2000);
      toast({ title: "Wallet address copied" });
    }
  };

  return (
    <Dialog open={open} onOpenChange={onClose}>
      <DialogContent className="max-w-md bg-gray-950 border-orange-500/30">
        <DialogHeader>
          <DialogTitle className="flex items-center gap-2">
            <Bitcoin className="h-5 w-5 text-orange-400" />
            Anonymous Bitcoin Billing
          </DialogTitle>
          <DialogDescription>
            Pay privately with crypto — no card, no identity required.
          </DialogDescription>
        </DialogHeader>

        <div className="space-y-4">
          <div className="flex gap-2">
            <Button
              variant={currency === "BTC" ? "default" : "outline"}
              size="sm"
              className={currency === "BTC" ? "bg-orange-600 hover:bg-orange-500" : ""}
              onClick={() => setCurrency("BTC")}
            >
              Bitcoin (BTC)
            </Button>
            <Button
              variant={currency === "USDT" ? "default" : "outline"}
              size="sm"
              className={currency === "USDT" ? "bg-green-700 hover:bg-green-600" : ""}
              onClick={() => setCurrency("USDT")}
            >
              Tether (USDT)
            </Button>
          </div>

          {!data ? (
            <Button
              className="w-full bg-orange-600 hover:bg-orange-500"
              onClick={() => mutate()}
              disabled={isLoading}
            >
              {isLoading ? "Generating address..." : `Generate ${currency} Wallet`}
            </Button>
          ) : (
            <div className="space-y-3">
              <div className="p-4 bg-black/60 rounded-lg border border-orange-500/20 space-y-3">
                <div>
                  <p className="text-xs text-muted-foreground mb-1">Send {data.amount} {data.currency} to:</p>
                  <div className="flex items-center gap-2">
                    <code className="text-xs text-orange-300 break-all flex-1">{data.wallet}</code>
                    <Button size="icon" variant="ghost" className="h-7 w-7" onClick={copyAddress}>
                      {copied ? <CheckCircle2 className="h-4 w-4 text-green-400" /> : <Copy className="h-4 w-4" />}
                    </Button>
                  </div>
                </div>
                <Separator className="bg-orange-500/10" />
                <div>
                  <p className="text-xs text-muted-foreground mb-1">Transaction Reference:</p>
                  <code className="text-xs text-yellow-300 font-bold">{data.reference}</code>
                  <p className="text-[10px] text-muted-foreground mt-1">Include this in the transaction memo</p>
                </div>
                <Separator className="bg-orange-500/10" />
                <div className="space-y-1">
                  {data.instructions?.map((inst: string, i: number) => (
                    <p key={i} className="text-[11px] text-muted-foreground flex gap-2">
                      <span className="text-orange-400">{i + 1}.</span> {inst}
                    </p>
                  ))}
                </div>
              </div>

              <div className="flex items-center gap-2 p-2 bg-yellow-950/20 rounded border border-yellow-500/20">
                <AlertCircle className="h-4 w-4 text-yellow-400 flex-shrink-0" />
                <p className="text-[11px] text-yellow-300">Plan activates after blockchain confirmation (~30 min)</p>
              </div>
            </div>
          )}
        </div>
      </DialogContent>
    </Dialog>
  );
}

export default function BillingPage() {
  const { toast } = useToast();
  const [selectedTier, setSelectedTier] = useState<PlanTier | null>(null);
  const [showCrypto, setShowCrypto] = useState(false);

  const { data: subscription, refetch } = useQuery({
    queryKey: ["/api/billing/subscription"],
    queryFn: async () => {
      const r = await apiRequest("GET", "/api/billing/subscription");
      return r.json();
    },
    retry: false,
  });

  const stripeCheckoutMutation = useMutation({
    mutationFn: async (tier: PlanTier) => {
      const r = await apiRequest("POST", "/api/billing/stripe/checkout", { tier });
      return r.json();
    },
    onSuccess: (data) => {
      if (data.url) window.location.href = data.url;
      else toast({ title: "Stripe not configured", description: data.message, variant: "destructive" });
    },
    onError: () => toast({ title: "Checkout failed", variant: "destructive" }),
  });

  const cancelMutation = useMutation({
    mutationFn: async () => {
      const r = await apiRequest("POST", "/api/billing/cancel");
      return r.json();
    },
    onSuccess: () => {
      toast({ title: "Subscription canceled" });
      refetch();
    },
  });

  const handlePlanSelect = (tier: PlanTier) => setSelectedTier(tier);

  const statusColor: Record<string, string> = {
    active: "bg-green-500/20 text-green-400 border-green-500/30",
    trialing: "bg-blue-500/20 text-blue-400 border-blue-500/30",
    canceled: "bg-red-500/20 text-red-400 border-red-500/30",
    expired: "bg-gray-500/20 text-gray-400 border-gray-500/30",
  };

  return (
    <div className="p-6 max-w-5xl space-y-8" data-testid="page-billing">
      <div>
        <h1 className="text-2xl font-semibold flex items-center gap-2">
          <CreditCard className="h-6 w-6 text-primary" />
          Billing & Plans
        </h1>
        <p className="text-muted-foreground mt-1">Upgrade your organization's security capabilities</p>
      </div>

      {subscription && (
        <Card className="border-primary/20 bg-primary/5">
          <CardHeader className="pb-3">
            <CardTitle className="text-base flex items-center justify-between">
              <span className="flex items-center gap-2">
                <Activity className="h-4 w-4" />
                Current Subscription
              </span>
              <Badge className={`${statusColor[subscription.status] || ""} border`}>
                {subscription.status?.toUpperCase()}
              </Badge>
            </CardTitle>
          </CardHeader>
          <CardContent className="grid grid-cols-2 sm:grid-cols-4 gap-4 text-sm">
            <div>
              <p className="text-muted-foreground text-xs">Plan</p>
              <p className="font-semibold capitalize">{subscription.tier}</p>
            </div>
            <div>
              <p className="text-muted-foreground text-xs">Payment</p>
              <p className="font-semibold capitalize">{subscription.paymentMethod}</p>
            </div>
            <div>
              <p className="text-muted-foreground text-xs">Scans Used</p>
              <p className="font-semibold">{subscription.scanQuotaUsed} / {subscription.scanQuotaMonthly}</p>
              <div className="h-1 bg-muted rounded-full mt-1">
                <div
                  className="h-1 bg-primary rounded-full transition-all"
                  style={{ width: `${Math.min(100, (subscription.scanQuotaUsed / subscription.scanQuotaMonthly) * 100)}%` }}
                />
              </div>
            </div>
            <div>
              <p className="text-muted-foreground text-xs">Expires</p>
              <p className="font-semibold">{subscription.expiresAt ? new Date(subscription.expiresAt).toLocaleDateString() : "Never"}</p>
            </div>
          </CardContent>
          {subscription.status === "active" && (
            <div className="px-6 pb-4">
              <Button
                variant="outline"
                size="sm"
                className="text-destructive border-destructive/30 hover:bg-destructive/10"
                onClick={() => cancelMutation.mutate()}
                disabled={cancelMutation.isPending}
              >
                Cancel Subscription
              </Button>
            </div>
          )}
        </Card>
      )}

      <div>
        <h2 className="text-lg font-semibold mb-4">Choose Your Plan</h2>
        <div className="grid md:grid-cols-2 gap-6">
          <PlanCard tier="pro" onSelect={handlePlanSelect} />
          <PlanCard tier="ultimate" onSelect={handlePlanSelect} />
        </div>
      </div>

      {selectedTier && (
        <Card className="border-primary/30 bg-primary/5">
          <CardHeader>
            <CardTitle className="text-base">
              Complete your {PLAN_DATA[selectedTier].name} upgrade
            </CardTitle>
            <CardDescription>
              Choose your preferred payment method
            </CardDescription>
          </CardHeader>
          <CardContent>
            <Tabs defaultValue="card">
              <TabsList className="grid w-full grid-cols-2 mb-6">
                <TabsTrigger value="card" className="flex items-center gap-2">
                  <CreditCard className="h-4 w-4" />
                  Credit Card
                </TabsTrigger>
                <TabsTrigger value="crypto" className="flex items-center gap-2">
                  <Bitcoin className="h-4 w-4" />
                  Bitcoin / Crypto
                </TabsTrigger>
              </TabsList>

              <TabsContent value="card" className="space-y-4">
                <div className="p-4 bg-blue-950/20 rounded-lg border border-blue-500/20 space-y-2">
                  <div className="flex items-center gap-2">
                    <Shield className="h-4 w-4 text-blue-400" />
                    <span className="text-sm font-medium text-blue-300">Secure Checkout via Credit Card</span>
                  </div>
                  <p className="text-xs text-muted-foreground">
                    Powered by Stripe. Your card details are never stored on our servers.
                    PCI-DSS compliant and 3D Secure enabled.
                  </p>
                  <div className="flex gap-2 mt-2">
                    {["VISA", "MC", "AMEX", "APPLE PAY"].map((c) => (
                      <Badge key={c} variant="outline" className="text-[10px] px-2">{c}</Badge>
                    ))}
                  </div>
                </div>
                <Button
                  className="w-full bg-blue-600 hover:bg-blue-500 text-white font-semibold"
                  onClick={() => stripeCheckoutMutation.mutate(selectedTier)}
                  disabled={stripeCheckoutMutation.isPending}
                >
                  {stripeCheckoutMutation.isPending ? (
                    <span className="flex items-center gap-2"><RefreshCcw className="h-4 w-4 animate-spin" /> Redirecting...</span>
                  ) : (
                    <span className="flex items-center gap-2">
                      <Lock className="h-4 w-4" />
                      Pay ${PLAN_DATA[selectedTier].price}/mo with Card
                    </span>
                  )}
                </Button>
              </TabsContent>

              <TabsContent value="crypto" className="space-y-4">
                <div className="p-4 bg-orange-950/20 rounded-lg border border-orange-500/20 space-y-2">
                  <div className="flex items-center gap-2">
                    <Bitcoin className="h-4 w-4 text-orange-400" />
                    <span className="text-sm font-medium text-orange-300">Anonymous Billing via Bitcoin / Crypto</span>
                  </div>
                  <p className="text-xs text-muted-foreground">
                    Pay with BTC or USDT. No credit card, no identity required.
                    Payment confirmed on-chain — full privacy guaranteed.
                  </p>
                  <div className="flex gap-2 mt-2">
                    {["BTC", "USDT (TRC20)"].map((c) => (
                      <Badge key={c} variant="outline" className="text-[10px] px-2 border-orange-500/30">{c}</Badge>
                    ))}
                  </div>
                </div>
                <Button
                  className="w-full bg-orange-600 hover:bg-orange-500 text-white font-semibold"
                  onClick={() => setShowCrypto(true)}
                >
                  <Bitcoin className="h-4 w-4 mr-2" />
                  Pay ${PLAN_DATA[selectedTier].price} with Crypto
                </Button>
              </TabsContent>
            </Tabs>
          </CardContent>
        </Card>
      )}

      {selectedTier && (
        <CryptoCheckoutDialog
          open={showCrypto}
          onClose={() => setShowCrypto(false)}
          tier={selectedTier}
        />
      )}
    </div>
  );
}
