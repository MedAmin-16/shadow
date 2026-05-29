import type { Request, Response } from "express";
import { storage } from "../../storage";

export async function getDashboardMetrics(req: Request, res: Response) {
  try {
    const session = (req as any).session;
    const userId = session?.userId;

    if (!userId) {
      return res.status(401).json({ error: "Authentication required" });
    }

    const [projects, scans, reports, credits] = await Promise.all([
      storage.getAllProjects(),
      storage.getAllScans(),
      storage.getReports(userId),
      storage.getUserCredits(userId)
    ]);

    const avgScore = projects.length > 0
      ? Math.round(projects.reduce((sum, p) => sum + (p.securityScore || 0), 0) / projects.length)
      : 0;

    const activeScans = scans.filter(s => s.status === "running" || s.status === "pending");
    const completedScans = scans.filter(s => s.status === "complete");

    const totalVulnerabilities = (reports || []).reduce((sum, r) => sum + (r.vulnerabilities || 0), 0);

    res.json({
      securityScore: avgScore || 0,
      totalProjects: projects.length || 0,
      activeScans: activeScans.length || 0,
      completedScans: completedScans.length || 0,
      totalScans: scans.length || 0,
      totalVulnerabilities,
      totalReports: reports.length || 0,
      balance: credits.balance,
      planLevel: credits.planLevel
    });
  } catch (error) {
    console.error("Error fetching dashboard metrics:", error);
    res.status(500).json({ error: "Failed to fetch dashboard metrics" });
  }
}

export async function getRecentVulnerabilities(req: Request, res: Response) {
  try {
    const session = (req as any).session;
    const userId = session?.userId;

    if (!userId) {
      return res.status(401).json({ error: "Authentication required" });
    }

    const reports = await storage.getReports(userId);
    const vulnerabilities: Array<{
      id: string;
      title: string;
      severity: string;
      project: string;
      date: string;
    }> = [];

    for (const report of reports) {
      const details = report.details as any;
      if (report && details && Array.isArray(details.vulnerabilities)) {
        for (const vuln of details.vulnerabilities) {
          vulnerabilities.push({
            id: vuln.id || 'unknown',
            title: vuln.title || 'Untitled Vulnerability',
            severity: vuln.severity || 'info',
            project: report.projectName || 'Unknown Project',
            date: report.date || new Date().toISOString(),
          });
        }
      }
    }

    res.json(vulnerabilities.slice(0, 10));
  } catch (error) {
    console.error("Error fetching vulnerabilities:", error);
    res.status(500).json({ error: "Failed to fetch vulnerabilities" });
  }
}
