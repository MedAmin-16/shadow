import { Request, Response } from "express";
import { creditService } from "../services/creditService";
import { storage } from "../../storage";

const DEFAULT_USER_ID = "user-1";

export async function getCurrentUser(req: Request, res: Response) {
  try {
    const session = (req as any).session;
    const userId = session?.userId;
    
    if (!userId) {
      console.log("[UserController] No session found, returning anonymous defaults");
      return res.json({
        userId: DEFAULT_USER_ID,
        planLevel: "ULTIMATE",
        balance: 999999,
        email: "guest@shadowtwin.ai",
        name: "Anonymous User"
      });
    }

    const [user, credits] = await Promise.all([
      storage.getUser(userId),
      creditService.getUserCredits(userId)
    ]);
    
    if (!user) {
      return res.status(404).json({ error: "User session valid but user not found in database" });
    }
    
    return res.json({
      userId: user.id,
      planLevel: credits.planLevel,
      balance: credits.balance,
      email: user.email,
      name: user.full_name || user.username
    });
  } catch (error) {
    console.error("[UserController] Get current user error:", error);
    return res.status(500).json({ error: "Failed to retrieve user data" });
  }
}

export async function clientLogout(req: Request, res: Response) {
  try {
    const session = (req as any).session;
    if (session) {
      session.destroy((err: any) => {
        if (err) {
          console.error("[UserController] Session destroy error:", err);
        }
      });
    }
    res.json({ success: true, message: "Logged out successfully" });
  } catch (error) {
    console.error("[UserController] Logout error:", error);
    return res.status(500).json({ error: "Logout failed" });
  }
}
