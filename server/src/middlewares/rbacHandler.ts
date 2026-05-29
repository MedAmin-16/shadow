import type { Request, Response, NextFunction } from "express";
import { db } from "../../db";
import { organizationMembersTable } from "../../../shared/schema";
import { eq, and } from "drizzle-orm";

export type OrgRole = "owner" | "admin" | "member" | "viewer";

const ROLE_HIERARCHY: Record<OrgRole, number> = {
  owner: 4,
  admin: 3,
  member: 2,
  viewer: 1,
};

export function requireOrgRole(minRole: OrgRole) {
  return async (req: Request, res: Response, next: NextFunction) => {
    const userId = (req as any).userId;
    if (!userId) return res.status(401).json({ error: "Authentication required" });

    const orgId = req.params.orgId || req.body.organizationId;
    if (!orgId) return res.status(400).json({ error: "Organization ID required" });

    try {
      const [member] = await db
        .select()
        .from(organizationMembersTable)
        .where(
          and(
            eq(organizationMembersTable.organizationId, orgId),
            eq(organizationMembersTable.userId, userId)
          )
        );

      if (!member) {
        return res.status(403).json({ error: "Not a member of this organization" });
      }

      const userRank = ROLE_HIERARCHY[member.role as OrgRole] ?? 0;
      const requiredRank = ROLE_HIERARCHY[minRole];

      if (userRank < requiredRank) {
        return res.status(403).json({
          error: `Insufficient permissions. Required: ${minRole}, current: ${member.role}`,
        });
      }

      (req as any).orgRole = member.role;
      (req as any).orgMember = member;
      next();
    } catch (err) {
      console.error("[RBAC] Role check failed:", err);
      res.status(500).json({ error: "Authorization check failed" });
    }
  };
}

export function requireAdminOrOwner() {
  return requireOrgRole("admin");
}
