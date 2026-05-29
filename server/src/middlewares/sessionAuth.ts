import type { Request, Response, NextFunction } from "express";
import type { AuthenticatedRequest } from "../types";
import { z } from "zod";

export function sanitizeInput(req: Request, res: Response, next: NextFunction) {
  const schema = z.object({
    target: z.string().url().optional(),
    scanId: z.string().uuid().optional(),
  }).passthrough();
  
  const result = schema.safeParse({ ...req.body, ...req.params, ...req.query });
  if (!result.success) {
    return res.status(400).json({ error: "Invalid input detected" });
  }
  next();
}

export function sessionAuth(
  req: AuthenticatedRequest,
  res: Response,
  next: NextFunction
): void {
  const session = (req as any).session;
  
  if (!session) {
    console.error("[SessionAuth] No session object on request. Headers:", req.headers);
    res.status(500).json({
      error: "Server configuration error",
    });
    return;
  }
  
  if (!session.userId) {
    console.error("[SessionAuth] No userId in session. Session ID:", req.sessionID, "Session data:", session);
    res.status(401).json({
      error: "Authentication required",
    });
    return;
  }
  
  req.userId = session.userId;
  (req as any).isAdmin = session.isAdmin || false;
  next();
}

export function optionalSessionAuth(
  req: AuthenticatedRequest,
  res: Response,
  next: NextFunction
): void {
  const session = (req as any).session;
  
  if (!session) {
    console.error("[SessionAuth] Session middleware not initialized");
    next();
    return;
  }
  
  if (session.userId) {
    req.userId = session.userId;
  }
  next();
}
