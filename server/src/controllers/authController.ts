import type { Request, Response } from "express";
import { storage } from "../../storage";
import { hashPassword, verifyPassword } from "../../utils/password";
import { db } from "../../db";
import { users, passwordResetTokensTable } from "../../../shared/schema";
import { eq, and, gt } from "drizzle-orm";
import crypto from "crypto";
import { createRequire } from "module";
import QRCode from "qrcode";

const _require = createRequire(import.meta.url);
const { authenticator } = _require("otplib") as { authenticator: { generateSecret: () => string; keyuri: (user: string, service: string, secret: string) => string; verify: (opts: { token: string; secret: string }) => boolean } };

export async function register(req: Request, res: Response) {
  try {
    const { username, password, email, full_name } = req.body;

    if (!username || !password || !email) {
      return res.status(400).json({ message: "Username, email, and password are required" });
    }

    const existingUser = await storage.getUserByUsername(username);
    if (existingUser) {
      return res.status(409).json({ message: "User already exists" });
    }

    const password_hash = await hashPassword(password);
    const user = await storage.createUser({ username, password_hash, email });

    const session = (req as any).session;
    if (!session) return res.status(500).json({ message: "Session configuration error" });
    session.userId = user.id;

    session.save((err: Error | null) => {
      if (err) return res.status(500).json({ message: "Session save failed" });
      res.status(201).json({
        success: true,
        user: { id: user.id, username: user.username, email: user.email },
        message: "Registration successful",
      });
    });
  } catch (error) {
    const errorMsg = error instanceof Error ? error.message : String(error);
    console.error("[Auth] Registration error:", errorMsg);
    res.status(500).json({ message: "Registration failed", error: errorMsg });
  }
}

export async function login(req: Request, res: Response) {
  try {
    const { username, email, password, totpCode } = req.body;
    const loginField = username || email;

    if (!loginField || !password) {
      return res.status(400).json({ message: "Username/email and password are required" });
    }

    let user = null;
    if (email) user = await storage.getUserByEmail(email);
    if (!user && username) user = await storage.getUserByUsername(username);
    if (!user) return res.status(401).json({ message: "Invalid credentials" });

    const isValidPassword = await verifyPassword(password, user.password_hash);
    if (!isValidPassword) return res.status(401).json({ message: "Invalid credentials" });

    if (req.path.includes("admin") && !user.isAdmin) {
      return res.status(403).json({ message: "Access denied: Admin privileges required" });
    }

    if (user.two_factor_enabled && user.totp_verified) {
      if (!totpCode) {
        return res.status(200).json({ requires2FA: true, message: "TOTP code required" });
      }
      const secret = user.totp_secret;
      if (!secret) return res.status(500).json({ message: "2FA misconfigured" });
      const isValid = authenticator.verify({ token: totpCode, secret });
      if (!isValid) return res.status(401).json({ message: "Invalid 2FA code" });
    }

    const credits = await storage.getUserCredits(user.id);
    const session = (req as any).session;
    if (!session) return res.status(500).json({ message: "Session configuration error" });
    session.userId = user.id;
    session.isAdmin = user.isAdmin;

    session.save((err: Error | null) => {
      if (err) return res.status(500).json({ message: "Session save failed" });

      storage.createAuditLog({
        userId: user.id,
        action: "USER_LOGIN",
        severity: "info",
        metadata: { ip: req.ip, userAgent: req.get("User-Agent"), isAdmin: user.isAdmin },
      }).catch(() => {});

      res.json({
        success: true,
        user: {
          id: user.id,
          username: user.username,
          isAdmin: user.isAdmin,
          balance: credits.balance,
          planLevel: credits.planLevel,
          twoFactorEnabled: user.two_factor_enabled,
        },
      });
    });
  } catch (error) {
    console.error("[Auth] Login error:", error);
    res.status(500).json({ message: "Login failed" });
  }
}

export async function setupTotp(req: Request, res: Response) {
  const userId = (req as any).userId;
  const [user] = await db.select().from(users).where(eq(users.id, userId));
  if (!user) return res.status(404).json({ error: "User not found" });

  const secret = authenticator.generateSecret();
  const appName = "ShadowTwin";
  const otpAuthUrl = authenticator.keyuri(user.email, appName, secret);

  await db.update(users).set({ totp_secret: secret, totp_verified: false }).where(eq(users.id, userId));

  const qrDataUrl = await QRCode.toDataURL(otpAuthUrl);
  res.json({ secret, qrDataUrl, otpAuthUrl });
}

export async function verifyTotp(req: Request, res: Response) {
  const userId = (req as any).userId;
  const { code } = req.body;
  if (!code) return res.status(400).json({ error: "TOTP code required" });

  const [user] = await db.select().from(users).where(eq(users.id, userId));
  if (!user || !user.totp_secret) return res.status(400).json({ error: "TOTP not set up" });

  const isValid = authenticator.verify({ token: code, secret: user.totp_secret });
  if (!isValid) return res.status(401).json({ error: "Invalid code" });

  await db.update(users)
    .set({ totp_verified: true, two_factor_enabled: true })
    .where(eq(users.id, userId));

  res.json({ success: true, message: "2FA enabled successfully" });
}

export async function disableTotp(req: Request, res: Response) {
  const userId = (req as any).userId;
  const { code } = req.body;

  const [user] = await db.select().from(users).where(eq(users.id, userId));
  if (!user?.totp_secret) return res.status(400).json({ error: "2FA not enabled" });

  const isValid = authenticator.verify({ token: code, secret: user.totp_secret });
  if (!isValid) return res.status(401).json({ error: "Invalid code" });

  await db.update(users)
    .set({ totp_secret: null, totp_verified: false, two_factor_enabled: false })
    .where(eq(users.id, userId));

  res.json({ success: true, message: "2FA disabled" });
}

export async function requestPasswordReset(req: Request, res: Response) {
  const { email } = req.body;
  if (!email) return res.status(400).json({ error: "Email required" });

  const user = await storage.getUserByEmail(email);
  if (!user) {
    return res.json({ message: "If that email exists, a reset link was sent" });
  }

  const rawToken = crypto.randomBytes(32).toString("hex");
  const tokenHash = crypto.createHash("sha256").update(rawToken).digest("hex");
  const expiresAt = new Date(Date.now() + 60 * 60 * 1000);

  await db.delete(passwordResetTokensTable).where(eq(passwordResetTokensTable.userId, user.id));
  await db.insert(passwordResetTokensTable).values({ userId: user.id, tokenHash, expiresAt });

  console.log(`[Auth] Password reset token for ${email}: ${rawToken} (dev mode — send via email in production)`);

  res.json({
    message: "If that email exists, a reset link was sent",
    ...(process.env.NODE_ENV !== "production" ? { devToken: rawToken } : {}),
  });
}

export async function resetPassword(req: Request, res: Response) {
  const { token, newPassword } = req.body;
  if (!token || !newPassword) return res.status(400).json({ error: "Token and new password required" });
  if (newPassword.length < 8) return res.status(400).json({ error: "Password must be at least 8 characters" });

  const tokenHash = crypto.createHash("sha256").update(token).digest("hex");

  const [resetRecord] = await db
    .select()
    .from(passwordResetTokensTable)
    .where(
      and(
        eq(passwordResetTokensTable.tokenHash, tokenHash),
        gt(passwordResetTokensTable.expiresAt, new Date())
      )
    );

  if (!resetRecord) return res.status(400).json({ error: "Invalid or expired reset token" });
  if (resetRecord.usedAt) return res.status(400).json({ error: "Token already used" });

  const password_hash = await hashPassword(newPassword);
  await db.update(users).set({ password_hash }).where(eq(users.id, resetRecord.userId));
  await db.update(passwordResetTokensTable)
    .set({ usedAt: new Date() })
    .where(eq(passwordResetTokensTable.id, resetRecord.id));

  res.json({ success: true, message: "Password reset successfully" });
}
