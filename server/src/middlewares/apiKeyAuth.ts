import type { Response, NextFunction } from "express";
import type { AuthenticatedRequest, ApiKey } from "../types";
import { log } from "../../index";
import { randomUUID } from "crypto";
import { storage } from "../../storage";

const invalidAttempts: { key: string; ip: string; timestamp: Date }[] = [];

export async function generateApiKey(userId: string, name: string): Promise<ApiKey> {
  const key = `stk_${randomUUID().replace(/-/g, "")}`;
  const record = await storage.createDbApiKey({ userId, key, name });
  return {
    id: record.id,
    key: record.key,
    userId: record.userId,
    name: record.name ?? name,
    createdAt: record.createdAt,
    lastUsedAt: record.lastUsedAt ?? null,
    isActive: record.isActive,
  };
}

export async function revokeApiKey(keyId: string): Promise<boolean> {
  return storage.revokeDbApiKey(keyId);
}

export function validateApiKey(key: string): boolean {
  return key.startsWith("stk_") && key.length === 36;
}

export async function getApiKeysByUser(userId: string): Promise<ApiKey[]> {
  const records = await storage.getDbApiKeysByUserId(userId);
  return records.map(r => ({
    id: r.id,
    key: r.key,
    userId: r.userId,
    name: r.name ?? "",
    createdAt: r.createdAt,
    lastUsedAt: r.lastUsedAt ?? null,
    isActive: r.isActive,
  }));
}

export function getInvalidAttempts(limit = 100): typeof invalidAttempts {
  return invalidAttempts.slice(-limit);
}

export async function apiKeyAuth(
  req: AuthenticatedRequest,
  res: Response,
  next: NextFunction
): Promise<void> {
  const apiKeyHeader = req.headers["x-api-key"] as string | undefined;

  if (!apiKeyHeader) {
    res.status(401).json({ error: "Unauthorized", message: "Missing x-api-key header" });
    return;
  }

  const record = await storage.getDbApiKeyByKey(apiKeyHeader);

  if (!record) {
    invalidAttempts.push({
      key: apiKeyHeader.substring(0, 10) + "...",
      ip: req.ip || "unknown",
      timestamp: new Date(),
    });
    log(`Invalid API key attempt from ${req.ip}: ${apiKeyHeader.substring(0, 10)}...`, "security");
    res.status(401).json({ error: "Unauthorized", message: "Invalid API key" });
    return;
  }

  if (!record.isActive) {
    log(`Revoked API key used: ${record.id} by user ${record.userId}`, "security");
    res.status(401).json({ error: "Unauthorized", message: "API key has been revoked" });
    return;
  }

  await storage.updateDbApiKeyLastUsed(record.id);

  req.apiKey = {
    id: record.id,
    key: record.key,
    userId: record.userId,
    name: record.name ?? "",
    createdAt: record.createdAt,
    lastUsedAt: new Date(),
    isActive: record.isActive,
  };
  req.userId = record.userId;

  next();
}

export async function optionalApiKeyAuth(
  req: AuthenticatedRequest,
  _res: Response,
  next: NextFunction
): Promise<void> {
  const apiKeyHeader = req.headers["x-api-key"] as string | undefined;

  if (apiKeyHeader) {
    const record = await storage.getDbApiKeyByKey(apiKeyHeader);
    if (record && record.isActive) {
      await storage.updateDbApiKeyLastUsed(record.id);
      req.apiKey = {
        id: record.id,
        key: record.key,
        userId: record.userId,
        name: record.name ?? "",
        createdAt: record.createdAt,
        lastUsedAt: new Date(),
        isActive: record.isActive,
      };
      req.userId = record.userId;
    }
  }

  next();
}
