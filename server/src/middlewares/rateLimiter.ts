/**
 * rateLimiter.ts — Express Rate Limiters (express-rate-limit)
 *
 * Tiers:
 *  authRateLimiter   — /api/auth/*   — 5 req / 15 min per IP (brute-force guard)
 *  devopsRateLimiter — /api/devops/* — 20 req / 15 min per IP (health/backup)
 *  scanRateLimiter   — scan/CSPM     — 20 req / 15 min (API-key or IP)
 *  strictRateLimiter — /api/*        — 300 req / 15 min per IP (global)
 */

import rateLimit, { ipKeyGenerator } from "express-rate-limit";
import type { Request, Response } from "express";

const SUPPRESS_IPV6 = { validate: { xForwardedForHeader: false, ip: false } };

const tooManyRequests = (res: Response, retryAfter?: number) => {
  res.status(429).json({
    error: "Too many requests",
    message: "Rate limit exceeded. Please try again later.",
    ...(retryAfter ? { retryAfterSeconds: retryAfter } : {}),
  });
};

// ── Authentication endpoints — tightest limit: 5 attempts / 15 min ────────────
export const authRateLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 5,
  standardHeaders: true,
  legacyHeaders: false,
  skipSuccessfulRequests: false,
  ...SUPPRESS_IPV6,
  handler: (_req: Request, res: Response) => tooManyRequests(res, 900),
});

// ── DevOps admin endpoints — 20 req / 15 min ─────────────────────────────────
export const devopsRateLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 20,
  standardHeaders: true,
  legacyHeaders: false,
  ...SUPPRESS_IPV6,
  handler: (_req: Request, res: Response) => tooManyRequests(res, 900),
});

// ── Scan/CSPM endpoints — 20 req / 15 min, keyed by API key or IP ────────────
export const scanRateLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 20,
  standardHeaders: true,
  legacyHeaders: false,
  ...SUPPRESS_IPV6,
  keyGenerator: (req: Request): string => {
    const apiKey = req.headers["x-api-key"] as string;
    return apiKey || ipKeyGenerator(req);
  },
  handler: (_req: Request, res: Response) => tooManyRequests(res),
});

// ── Global /api/* limiter — 300 req / 15 min ─────────────────────────────────
export const strictRateLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 300,
  standardHeaders: true,
  legacyHeaders: false,
  ...SUPPRESS_IPV6,
  handler: (_req: Request, res: Response) => tooManyRequests(res),
});
