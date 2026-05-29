import { Request, Response } from "express";
import { v4 as uuidv4 } from "uuid";

export function getCyberRangeSessions(_req: Request, res: Response) {
  return res.json({
    sessions: [
      { id: uuidv4(), mode: "APT vs SIEM",          rounds: 5, result: "red_wins",  redScore: 47, blueScore: 38, ts: new Date(Date.now() - 3600000).toISOString() },
      { id: uuidv4(), mode: "Ransomware vs EDR",     rounds: 5, result: "blue_wins", redScore: 31, blueScore: 52, ts: new Date(Date.now() - 7200000).toISOString() },
      { id: uuidv4(), mode: "Insider Threat vs DLP", rounds: 3, result: "red_wins",  redScore: 29, blueScore: 21, ts: new Date(Date.now() - 10800000).toISOString() },
    ],
    totalRed: 2, totalBlue: 1, winRate: { red: 67, blue: 33 },
  });
}
