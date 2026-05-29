import type { Request, Response, NextFunction } from "express";

const SECURITY_EVENTS = new Set([401, 403, 429]);

export function securityEventLogger(
  req: Request,
  res: Response,
  next: NextFunction
): void {
  const originalSend = res.send.bind(res);

  (res as any).send = function (body: unknown): Response {
    if (SECURITY_EVENTS.has(res.statusCode)) {
      const label =
        res.statusCode === 401 ? "UNAUTHORIZED" :
        res.statusCode === 403 ? "FORBIDDEN" :
        "RATE_LIMITED";

      const event = {
        timestamp: new Date().toISOString(),
        event: label,
        method: req.method,
        path: req.path,
        ip: req.ip ?? req.socket?.remoteAddress ?? "unknown",
        userAgent: req.get("User-Agent") ?? "unknown",
        userId: (req as any).session?.userId ?? "anonymous",
        statusCode: res.statusCode,
      };

      console.warn(`[SECURITY_EVENT] ${JSON.stringify(event)}`);
    }

    return originalSend(body);
  };

  next();
}
