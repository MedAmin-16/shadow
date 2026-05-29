import { Request, Response } from "express";
import { getPipelineTemplates } from "../services/cicdService";

export const getTemplates = (req: Request, res: Response) => {
  try {
    const templates = getPipelineTemplates();
    res.json(templates);
  } catch (error) {
    res.status(500).json({ message: "Failed to fetch pipeline templates" });
  }
};
