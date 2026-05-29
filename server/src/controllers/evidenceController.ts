import { storage } from "../../storage";
import fs from "fs/promises";
import path from "path";
import { type Request, type Response } from "express";
import PDFDocument from "pdfkit";

export async function getEvidenceFiles(req: Request, res: Response) {
  try {
    const evidenceDir = path.join(process.cwd(), "vulnerabilities", "evidences");
    try {
      await fs.access(evidenceDir);
    } catch {
      return res.json([]);
    }

    const files = await fs.readdir(evidenceDir);
    const evidenceData = await Promise.all(
      files.filter(f => f.endsWith(".json")).map(async (file) => {
        const content = await fs.readFile(path.join(evidenceDir, file), "utf-8");
        return {
          id: file.replace(".json", ""),
          ...JSON.parse(content)
        };
      })
    );

    res.json(evidenceData);
  } catch (error) {
    console.error("Failed to fetch evidence:", error);
    res.status(500).json({ message: "Failed to fetch evidence" });
  }
}

export async function getTacticalBrief(req: Request, res: Response) {
  const { scanId } = req.params;
  try {
    const vulns = await storage.getVulnerabilitiesByScanId(scanId);
    
    const doc = new PDFDocument();
    res.setHeader("Content-Type", "application/pdf");
    res.setHeader("Content-Disposition", `attachment; filename=Tactical_Brief_${scanId}.pdf`);
    
    doc.pipe(res);
    
    doc.fontSize(20).text("SHADOWLOGIC TACTICAL BRIEF", { align: "center" });
    doc.moveDown();
    doc.fontSize(12).text(`Scan ID: ${scanId}`);
    doc.text(`Generated: ${new Date().toLocaleString()}`);
    doc.moveDown();
    
    vulns.forEach((v, i) => {
      doc.fontSize(14).fillColor("red").text(`Finding #${i + 1}: ${v.title}`);
      doc.fillColor("black").fontSize(10).text(`Severity: ${v.severity.toUpperCase()}`);
      doc.text(`Target: ${v.affectedComponent || "N/A"}`);
      doc.moveDown(0.5);
      doc.text("Proof of Concept (Exploit Script):");
      doc.font("Courier").text(v.exploitCode || "No automated PoC available", { indent: 20 });
      doc.font("Helvetica").moveDown();
      doc.text("--------------------------------------------------");
      doc.moveDown();
    });
    
    doc.end();
  } catch (error) {
    console.error("PDF Export failed:", error);
    res.status(500).json({ message: "Failed to generate tactical brief" });
  }
}
