import PDFDocument from "pdfkit";
import { storage } from "../storage";

export async function generateShadowLogicAuditReport(scanId: string): Promise<Buffer> {
  const vulnerabilities = await storage.getVulnerabilitiesByScan(scanId);
  const verifiedHits = vulnerabilities.filter(v => (v.evidenceMetadata as any)?.verified);

  return new Promise((resolve, reject) => {
    const doc = new PDFDocument({ size: "A4", margin: 50 });
    const buffers: Buffer[] = [];
    doc.on("data", chunk => buffers.push(chunk));
    doc.on("end", () => resolve(Buffer.concat(buffers)));
    doc.on("error", reject);

    doc.fontSize(24).font("Helvetica-Bold").text("SHADOWLOGIC SECURITY AUDIT", { align: "center" });
    doc.fontSize(10).text(`Generated: ${new Date().toLocaleDateString()}`, { align: "right" });
    doc.moveDown();

    if (verifiedHits.length === 0) {
      doc.fontSize(14).text("No verified vulnerabilities found during this audit cycle.");
    } else {
      verifiedHits.forEach((v, i) => {
        doc.fontSize(16).font("Helvetica-Bold").fillColor(v.severity === "critical" ? "#d32f2f" : "#f57c00").text(`${i + 1}. ${v.title}`);
        doc.fillColor("#000000").fontSize(10).font("Helvetica");
        doc.text(`Severity: ${v.severity.toUpperCase()}`);
        doc.text(`URL: ${v.affectedComponent}`);
        doc.moveDown(0.5);
        doc.font("Helvetica-Bold").text("Description:");
        doc.font("Helvetica").text(v.description || "N/A");
        doc.moveDown(0.5);
        doc.font("Helvetica-Bold").text("Response Preview (Safe Snippet):");
        doc.font("Courier").fontSize(8).text(v.responsePreview || "N/A", { width: 445 });
        doc.moveDown(0.5);
        doc.font("Helvetica-Bold").text("Automated Payloads (Exploits):");
        const exploits = Array.isArray(v.exploits) ? v.exploits.join("\n") : "N/A";
        doc.font("Courier").fontSize(8).text(exploits, { width: 445 });
        doc.moveDown(0.5);
        doc.font("Helvetica-Bold").text("Proof of Concept:");
        doc.font("Courier").fontSize(8).text(v.poc || "N/A", { width: 445 });
        doc.moveDown(0.5);
        doc.font("Helvetica-Bold").fontSize(10).text("Mitigation:");
        doc.font("Helvetica").text(v.remediation || "N/A");
        doc.moveDown();
        doc.moveTo(50, doc.y).lineTo(545, doc.y).stroke();
        doc.moveDown();
      });
    }

    doc.end();
  });
}
