import { Request, Response } from "express";

export async function getCommandCenterTelemetry(_req: Request, res: Response) {
  return res.json({
    agents: {
      active: 4, total: 6,
      list: [
        { id: "supervisor",   status: "active",  progress: 78 },
        { id: "recon",        status: "active",  progress: 55 },
        { id: "vuln",         status: "standby", progress: 0  },
        { id: "exploit",      status: "active",  progress: 92 },
        { id: "apt",          status: "active",  progress: 34 },
        { id: "memory",       status: "active",  progress: 100 },
      ],
    },
    threats: { active: 8, tracked: 12, critical: 4 },
    system: {
      cpuLoad: Math.round(15 + Math.random() * 30),
      memoryUsage: Math.round(50 + Math.random() * 20),
      networkIO: `${(3 + Math.random() * 3).toFixed(1)}MB/s`,
      queueDepth: Math.floor(Math.random() * 6),
    },
    timestamp: new Date().toISOString(),
  });
}
