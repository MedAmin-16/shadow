import type { Request, Response } from "express";
import { db } from "../../db";
import {
  subscriptionsTable,
  organizationMembersTable,
  organizationsTable,
} from "../../../shared/schema";
import { eq, and } from "drizzle-orm";
import crypto from "crypto";

const PLANS = {
  pro: {
    stripe: { priceId: process.env.STRIPE_PRO_PRICE_ID || "price_pro_placeholder" },
    monthly: 99,
    scans: 200,
    seats: 10,
    features: ["200 scans/mo", "10 team seats", "ShadowLogic AI", "All recon tools", "Priority support"],
  },
  ultimate: {
    stripe: { priceId: process.env.STRIPE_ULTIMATE_PRICE_ID || "price_ultimate_placeholder" },
    monthly: 299,
    scans: 2000,
    seats: 50,
    features: ["2000 scans/mo", "50 team seats", "Full AI suite", "Custom agents", "Dedicated CSM", "SLA guarantee"],
  },
};

async function getUserOrgId(userId: string): Promise<string | null> {
  const [m] = await db
    .select({ orgId: organizationMembersTable.organizationId })
    .from(organizationMembersTable)
    .where(eq(organizationMembersTable.userId, userId));
  return m?.orgId ?? null;
}

export async function getPlans(_req: Request, res: Response) {
  res.json({ plans: PLANS });
}

export async function getSubscription(req: Request, res: Response) {
  const userId = (req as any).userId;
  const orgId = await getUserOrgId(userId);
  if (!orgId) return res.status(404).json({ error: "No organization found" });

  const [sub] = await db
    .select()
    .from(subscriptionsTable)
    .where(eq(subscriptionsTable.organizationId, orgId));

  res.json(sub || null);
}

export async function createStripeCheckout(req: Request, res: Response) {
  const userId = (req as any).userId;
  const { tier } = req.body;

  if (!["pro", "ultimate"].includes(tier)) {
    return res.status(400).json({ error: "Invalid tier" });
  }

  const stripeKey = process.env.STRIPE_SECRET_KEY;
  if (!stripeKey) {
    return res.status(503).json({
      error: "Stripe not configured",
      message: "STRIPE_SECRET_KEY is not set. Add it in your Secrets panel.",
    });
  }

  try {
    const Stripe = (await import("stripe")).default;
    const stripe = new Stripe(stripeKey, { apiVersion: "2024-06-20" as any });

    const plan = PLANS[tier as keyof typeof PLANS];
    const orgId = await getUserOrgId(userId);

    const session = await stripe.checkout.sessions.create({
      mode: "subscription",
      payment_method_types: ["card"],
      line_items: [{ price: plan.stripe.priceId, quantity: 1 }],
      success_url: `${process.env.APP_URL || "http://localhost:5000"}/billing?success=1&session_id={CHECKOUT_SESSION_ID}`,
      cancel_url: `${process.env.APP_URL || "http://localhost:5000"}/billing?canceled=1`,
      metadata: { userId, orgId: orgId || "", tier },
    });

    res.json({ url: session.url, sessionId: session.id });
  } catch (err: any) {
    console.error("[Billing] Stripe checkout error:", err.message);
    res.status(500).json({ error: "Failed to create checkout session", detail: err.message });
  }
}

export async function handleStripeWebhook(req: Request, res: Response) {
  const stripeKey = process.env.STRIPE_SECRET_KEY;
  const webhookSecret = process.env.STRIPE_WEBHOOK_SECRET;
  if (!stripeKey || !webhookSecret) {
    return res.status(503).json({ error: "Stripe not configured" });
  }

  try {
    const Stripe = (await import("stripe")).default;
    const stripe = new Stripe(stripeKey, { apiVersion: "2024-06-20" as any });

    const sig = req.headers["stripe-signature"] as string;
    let event: any;
    try {
      event = stripe.webhooks.constructEvent(req.rawBody as any, sig, webhookSecret);
    } catch (err: any) {
      return res.status(400).json({ error: `Webhook signature invalid: ${err.message}` });
    }

    if (event.type === "checkout.session.completed") {
      const session = event.data.object;
      const { orgId, tier } = session.metadata || {};
      if (orgId && tier) {
        const plan = PLANS[tier as keyof typeof PLANS];
        const existing = await db.select().from(subscriptionsTable).where(eq(subscriptionsTable.organizationId, orgId));
        if (existing.length) {
          await db.update(subscriptionsTable).set({
            status: "active",
            tier: tier as any,
            paymentMethod: "stripe",
            stripeCustomerId: session.customer,
            stripeSubscriptionId: session.subscription,
            scanQuotaMonthly: plan.scans,
            expiresAt: null,
            updatedAt: new Date(),
          }).where(eq(subscriptionsTable.organizationId, orgId));
        } else {
          await db.insert(subscriptionsTable).values({
            organizationId: orgId,
            status: "active",
            tier: tier as any,
            paymentMethod: "stripe",
            stripeCustomerId: session.customer,
            stripeSubscriptionId: session.subscription,
            scanQuotaMonthly: plan.scans,
          });
        }
      }
    }

    if (event.type === "customer.subscription.deleted") {
      const sub = event.data.object;
      await db
        .update(subscriptionsTable)
        .set({ status: "canceled", updatedAt: new Date() })
        .where(eq(subscriptionsTable.stripeSubscriptionId, sub.id));
    }

    if (event.type === "invoice.payment_failed") {
      const inv = event.data.object;
      await db
        .update(subscriptionsTable)
        .set({ status: "expired", updatedAt: new Date() })
        .where(eq(subscriptionsTable.stripeCustomerId, inv.customer));
    }

    res.json({ received: true });
  } catch (err: any) {
    console.error("[Billing] Webhook error:", err);
    res.status(500).json({ error: "Webhook processing failed" });
  }
}

const CRYPTO_WALLETS: Record<string, Record<string, string>> = {
  pro: {
    BTC: "bc1qxy2kgdygjrsqtzq2n0yrf2493p83kkfjhx0wlh",
    USDT: "TBprmnznZhkJVBBY43FQp7YRWGiNmq1gUt",
  },
  ultimate: {
    BTC: "bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq",
    USDT: "TNPbhaNHPQjXXFdtknmFnm8V9qGkFdyBfC",
  },
};

export async function createCryptoCheckout(req: Request, res: Response) {
  const userId = (req as any).userId;
  const { tier, currency = "BTC" } = req.body;

  if (!["pro", "ultimate"].includes(tier)) return res.status(400).json({ error: "Invalid tier" });
  if (!["BTC", "USDT"].includes(currency)) return res.status(400).json({ error: "Invalid currency" });

  const plan = PLANS[tier as keyof typeof PLANS];
  const wallet = CRYPTO_WALLETS[tier][currency];
  const reference = `ST-${tier.toUpperCase()}-${crypto.randomBytes(4).toString("hex").toUpperCase()}`;
  const orgId = await getUserOrgId(userId);

  res.json({
    wallet,
    currency,
    amount: plan.monthly,
    reference,
    tier,
    expiresAt: new Date(Date.now() + 24 * 60 * 60 * 1000).toISOString(),
    orgId,
    instructions: [
      `Send exactly ${plan.monthly} ${currency} to the wallet address above`,
      `Include the reference code "${reference}" in the transaction memo`,
      "Confirmation takes 1–3 blockchain confirmations (~30 min)",
      "Your plan will activate automatically upon confirmation",
    ],
  });
}

export async function handleCryptoWebhook(req: Request, res: Response) {
  const webhookSecret = process.env.CRYPTO_WEBHOOK_SECRET;

  if (webhookSecret) {
    const sig = req.headers["x-webhook-signature"] as string;
    const expected = crypto
      .createHmac("sha256", webhookSecret)
      .update(JSON.stringify(req.rawBody))
      .digest("hex");
    if (sig !== expected) {
      return res.status(401).json({ error: "Invalid webhook signature" });
    }
  }

  const { orgId, tier, txHash, status, confirmations } = req.body;

  if (!orgId || !tier || !txHash) {
    return res.status(400).json({ error: "Missing required fields: orgId, tier, txHash" });
  }

  if (status !== "confirmed" || (confirmations && confirmations < 1)) {
    return res.json({ received: true, processed: false, reason: "Awaiting confirmations" });
  }

  const plan = PLANS[tier as keyof typeof PLANS];
  if (!plan) return res.status(400).json({ error: "Invalid tier" });

  const existing = await db.select().from(subscriptionsTable).where(eq(subscriptionsTable.organizationId, orgId));
  const expiresAt = new Date(Date.now() + 30 * 24 * 60 * 60 * 1000);

  if (existing.length) {
    await db.update(subscriptionsTable).set({
      status: "active",
      tier: tier as any,
      paymentMethod: "crypto",
      cryptoTxHash: txHash,
      scanQuotaMonthly: plan.scans,
      expiresAt,
      updatedAt: new Date(),
    }).where(eq(subscriptionsTable.organizationId, orgId));
  } else {
    await db.insert(subscriptionsTable).values({
      organizationId: orgId,
      status: "active",
      tier: tier as any,
      paymentMethod: "crypto",
      cryptoTxHash: txHash,
      scanQuotaMonthly: plan.scans,
      expiresAt,
    });
  }

  console.log(`[Billing] Crypto payment confirmed: org=${orgId} tier=${tier} tx=${txHash}`);
  res.json({ received: true, processed: true, activatedTier: tier });
}

export async function cancelSubscription(req: Request, res: Response) {
  const userId = (req as any).userId;
  const orgId = await getUserOrgId(userId);
  if (!orgId) return res.status(404).json({ error: "No organization found" });

  await db
    .update(subscriptionsTable)
    .set({ status: "canceled", updatedAt: new Date() })
    .where(eq(subscriptionsTable.organizationId, orgId));

  res.json({ message: "Subscription canceled" });
}
