import type { Request, Response } from "express";
import { db } from "../../db";
import {
  organizationsTable,
  organizationMembersTable,
  invitationsTable,
  subscriptionsTable,
  users,
} from "../../../shared/schema";
import { eq, and } from "drizzle-orm";
import { nanoid } from "nanoid";
import crypto from "crypto";

function slugify(name: string) {
  return name.toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-|-$/g, "");
}

export async function createOrganization(req: Request, res: Response) {
  const userId = (req as any).userId;
  const { name, billingEmail } = req.body;
  if (!name) return res.status(400).json({ error: "Name required" });

  let slug = slugify(name);
  const existing = await db.select().from(organizationsTable).where(eq(organizationsTable.slug, slug));
  if (existing.length) slug = `${slug}-${nanoid(4)}`;

  const [org] = await db.insert(organizationsTable).values({
    name,
    slug,
    billingEmail: billingEmail || null,
    ownerId: userId,
    maxSeats: 5,
  }).returning();

  await db.insert(organizationMembersTable).values({
    organizationId: org.id,
    userId,
    role: "owner",
  });

  res.status(201).json(org);
}

export async function getMyOrganization(req: Request, res: Response) {
  const userId = (req as any).userId;

  const [membership] = await db
    .select()
    .from(organizationMembersTable)
    .where(eq(organizationMembersTable.userId, userId));

  if (!membership) return res.status(404).json({ error: "No organization found" });

  const [org] = await db
    .select()
    .from(organizationsTable)
    .where(eq(organizationsTable.id, membership.organizationId));

  const members = await db
    .select({
      id: organizationMembersTable.id,
      role: organizationMembersTable.role,
      joinedAt: organizationMembersTable.joinedAt,
      userId: organizationMembersTable.userId,
      email: users.email,
      username: users.username,
      full_name: users.full_name,
    })
    .from(organizationMembersTable)
    .innerJoin(users, eq(users.id, organizationMembersTable.userId))
    .where(eq(organizationMembersTable.organizationId, org.id));

  const [subscription] = await db
    .select()
    .from(subscriptionsTable)
    .where(eq(subscriptionsTable.organizationId, org.id));

  const pendingInvites = await db
    .select()
    .from(invitationsTable)
    .where(
      and(
        eq(invitationsTable.organizationId, org.id),
        eq(invitationsTable.acceptedAt, null as any)
      )
    );

  res.json({ org, members, subscription: subscription || null, pendingInvites, myRole: membership.role });
}

export async function inviteMember(req: Request, res: Response) {
  const userId = (req as any).userId;
  const { orgId } = req.params;
  const { email, role = "member" } = req.body;

  if (!email) return res.status(400).json({ error: "Email required" });

  const validRoles = ["admin", "member", "viewer"];
  if (!validRoles.includes(role)) return res.status(400).json({ error: "Invalid role" });

  const token = crypto.randomBytes(32).toString("hex");
  const expiresAt = new Date(Date.now() + 7 * 24 * 60 * 60 * 1000);

  const [invite] = await db.insert(invitationsTable).values({
    organizationId: orgId,
    email,
    role: role as any,
    token,
    invitedBy: userId,
    expiresAt,
  }).returning();

  res.status(201).json({
    message: `Invitation created for ${email}`,
    token,
    expiresAt,
    invite,
  });
}

export async function acceptInvitation(req: Request, res: Response) {
  const userId = (req as any).userId;
  const { token } = req.params;

  const [invite] = await db
    .select()
    .from(invitationsTable)
    .where(eq(invitationsTable.token, token));

  if (!invite) return res.status(404).json({ error: "Invalid invitation token" });
  if (invite.acceptedAt) return res.status(400).json({ error: "Invitation already used" });
  if (invite.expiresAt < new Date()) return res.status(400).json({ error: "Invitation expired" });

  const [existingMember] = await db
    .select()
    .from(organizationMembersTable)
    .where(
      and(
        eq(organizationMembersTable.organizationId, invite.organizationId),
        eq(organizationMembersTable.userId, userId)
      )
    );

  if (!existingMember) {
    await db.insert(organizationMembersTable).values({
      organizationId: invite.organizationId,
      userId,
      role: invite.role,
    });
  }

  await db
    .update(invitationsTable)
    .set({ acceptedAt: new Date() })
    .where(eq(invitationsTable.id, invite.id));

  res.json({ message: "Joined organization successfully", organizationId: invite.organizationId });
}

export async function updateMemberRole(req: Request, res: Response) {
  const { orgId, memberId } = req.params;
  const { role } = req.body;

  const validRoles = ["admin", "member", "viewer"];
  if (!validRoles.includes(role)) return res.status(400).json({ error: "Invalid role" });

  const [updated] = await db
    .update(organizationMembersTable)
    .set({ role: role as any })
    .where(
      and(
        eq(organizationMembersTable.id, memberId),
        eq(organizationMembersTable.organizationId, orgId)
      )
    )
    .returning();

  if (!updated) return res.status(404).json({ error: "Member not found" });
  res.json(updated);
}

export async function removeMember(req: Request, res: Response) {
  const { orgId, memberId } = req.params;
  const userId = (req as any).userId;

  const [target] = await db
    .select()
    .from(organizationMembersTable)
    .where(
      and(
        eq(organizationMembersTable.id, memberId),
        eq(organizationMembersTable.organizationId, orgId)
      )
    );

  if (!target) return res.status(404).json({ error: "Member not found" });
  if (target.userId === userId) return res.status(400).json({ error: "Cannot remove yourself" });
  if (target.role === "owner") return res.status(403).json({ error: "Cannot remove the owner" });

  await db.delete(organizationMembersTable).where(eq(organizationMembersTable.id, memberId));
  res.json({ message: "Member removed" });
}

export async function revokeInvitation(req: Request, res: Response) {
  const { inviteId } = req.params;
  await db.delete(invitationsTable).where(eq(invitationsTable.id, inviteId));
  res.json({ message: "Invitation revoked" });
}
