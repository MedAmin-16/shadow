import type { Request, Response, NextFunction } from "express";
import { db } from "../../db";
import { subscriptionsTable, organizationMembersTable } from "../../../shared/schema";
import { eq, and, gt } from "drizzle-orm";

const TIER_SCAN_QUOTA: Record<string, number> = {
  pro: 200,
  ultimate: 2000,
};

export async function getActiveSubscription(userId: string) {
  const [membership] = await db
    .select({ orgId: organizationMembersTable.organizationId })
    .from(organizationMembersTable)
    .where(eq(organizationMembersTable.userId, userId));

  if (!membership) return null;

  const [sub] = await db
    .select()
    .from(subscriptionsTable)
    .where(
      and(
        eq(subscriptionsTable.organizationId, membership.orgId),
        eq(subscriptionsTable.status, "active")
      )
    );

  return sub ?? null;
}

export async function hasFeatureAccess(userId: string, _feature: string): Promise<boolean> {
  const sub = await getActiveSubscription(userId);
  if (!sub) return false;
  if (sub.status !== "active" && sub.status !== "trialing") return false;
  if (sub.expiresAt && sub.expiresAt < new Date()) return false;
  return true;
}

export function requireActivePlan() {
  return async (req: Request, res: Response, next: NextFunction) => {
    const userId = (req as any).userId;
    if (!userId) return res.status(401).json({ error: "Authentication required" });

    try {
      const sub = await getActiveSubscription(userId);

      if (!sub) {
        return res.status(402).json({
          error: "Payment required",
          code: "NO_ACTIVE_SUBSCRIPTION",
          message: "Upgrade your plan to access this feature.",
          upgradeUrl: "/billing",
        });
      }

      if (sub.status !== "active" && sub.status !== "trialing") {
        return res.status(402).json({
          error: "Subscription expired or canceled",
          code: "SUBSCRIPTION_INACTIVE",
          status: sub.status,
          upgradeUrl: "/billing",
        });
      }

      if (sub.expiresAt && sub.expiresAt < new Date()) {
        return res.status(402).json({
          error: "Subscription expired",
          code: "SUBSCRIPTION_EXPIRED",
          expiredAt: sub.expiresAt,
          upgradeUrl: "/billing",
        });
      }

      const quota = TIER_SCAN_QUOTA[sub.tier] ?? 0;
      if (sub.scanQuotaUsed >= quota) {
        return res.status(402).json({
          error: "Scan quota exhausted",
          code: "QUOTA_EXHAUSTED",
          used: sub.scanQuotaUsed,
          limit: quota,
          tier: sub.tier,
          upgradeUrl: "/billing",
        });
      }

      (req as any).subscription = sub;
      next();
    } catch (err) {
      console.error("[PlanEnforcer] Check failed:", err);
      res.status(500).json({ error: "Plan enforcement check failed" });
    }
  };
}

export async function incrementScanQuota(organizationId: string) {
  await db
    .update(subscriptionsTable)
    .set({ scanQuotaUsed: db.$count(subscriptionsTable) })
    .where(eq(subscriptionsTable.organizationId, organizationId));
}
