import type { Request, Response } from "express";
import { storage } from "../../storage";
import { updateSettingsSchema } from "@shared/schema";
import type { AuthenticatedRequest } from "../types";

export async function getSettings(req: AuthenticatedRequest, res: Response) {
  try {
    const userId = req.userId!;
    const settings = await storage.getSettings(userId);
    res.json(settings);
  } catch (error) {
    console.error("Error fetching settings:", error);
    res.status(500).json({ error: "Failed to fetch settings" });
  }
}

export async function updateSettings(req: AuthenticatedRequest, res: Response) {
  try {
    const userId = req.userId!;
    const parsed = updateSettingsSchema.safeParse(req.body);
    if (!parsed.success) {
      return res.status(400).json({ error: parsed.error.message });
    }

    const settings = await storage.updateSettings(userId, parsed.data);
    res.json(settings);
  } catch (error) {
    console.error("Error updating settings:", error);
    res.status(500).json({ error: "Failed to update settings" });
  }
}
