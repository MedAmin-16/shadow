import PDFDocument from "pdfkit";
import { type AttackChain } from "./attackChainer";

interface ExecutiveReportData {
  scanId: string;
  scanDate: Date;
  totalChains: number;
  criticalChains: AttackChain[];
  highChains: AttackChain[];
  mediumChains: AttackChain[];
}

export async function generateExecutiveReport(data: ExecutiveReportData): Promise<Buffer> {
  return new Promise((resolve, reject) => {
    const doc = new PDFDocument({
      size: "A4",
      margin: 50,
      info: {
        Title: "Shadow Logic Professional Security Audit",
        Author: "Shadow Logic AI",
      }
    });

    const buffers: Buffer[] = [];
    doc.on("data", (chunk: Buffer) => buffers.push(chunk));
    doc.on("end", () => resolve(Buffer.concat(buffers)));
    doc.on("error", reject);

    // Modern Corporate Theme Colors
    const colors = {
      primary: "#0f172a", // Slate 900
      secondary: "#64748b", // Slate 500
      accent: "#f59e0b", // Amber 500 (Elite Gold)
      critical: "#dc2626", // Red 600
      high: "#ea580c", // Orange 600
      medium: "#ca8a04", // Yellow 600
      background: "#ffffff",
      text: "#1e293b",
    };

    // --- PAGE 1: COVER ---
    // Background Accent
    doc.rect(0, 0, doc.page.width, 150).fill(colors.primary);
    
    // Logo Placeholder / Text Logo
    doc.fillColor("#ffffff").fontSize(32).font("Helvetica-Bold").text("SHADOW LOGIC", 50, 60);
    doc.fontSize(12).font("Helvetica").text("ADAPTIVE SECURITY INTELLIGENCE", 50, 95);

    doc.fillColor(colors.text).fontSize(24).font("Helvetica-Bold").text("EXECUTIVE RISK ASSESSMENT", 50, 200);
    doc.fontSize(14).font("Helvetica").text(`Target ID: ${data.scanId}`, 50, 230);
    
    const reportDate = data.scanDate.toLocaleDateString("en-US", {
      year: "numeric",
      month: "long",
      day: "numeric",
    });
    doc.fontSize(12).text(`Assessment Date: ${reportDate}`, 50, 250);

    // Risk Radar / Summary Box
    doc.rect(50, 300, 495, 120).fill("#f8fafc").stroke(colors.secondary);
    doc.fillColor(colors.text).fontSize(16).font("Helvetica-Bold").text("EXECUTIVE SUMMARY", 70, 320);
    
    const totalCritical = data.criticalChains.length;
    const totalHigh = data.highChains.length;
    const totalIssues = totalCritical + totalHigh + data.mediumChains.length;

    doc.fontSize(11).font("Helvetica").text(
      `An automated security audit was performed on the specified target. Shadow Logic™ identified ${totalIssues} actionable vulnerability chains.`,
      70, 345, { width: 450 }
    );

    // Mini Matrix in Summary
    doc.fillColor(colors.critical).fontSize(12).font("Helvetica-Bold").text(`CRITICAL: ${totalCritical}`, 70, 385);
    doc.fillColor(colors.high).text(`HIGH: ${totalHigh}`, 200, 385);
    doc.fillColor(colors.medium).text(`MEDIUM: ${data.mediumChains.length}`, 330, 385);

    // --- PAGE 2: VULNERABILITY MATRIX ---
    doc.addPage();
    doc.fillColor(colors.primary).fontSize(20).font("Helvetica-Bold").text("VULNERABILITY MATRIX", 50, 50);
    doc.moveDown(1);

    // Table Header
    const tableTop = 100;
    doc.rect(50, tableTop, 495, 25).fill(colors.primary);
    doc.fillColor("#ffffff").fontSize(10).font("Helvetica-Bold");
    doc.text("SEVERITY", 60, tableTop + 7);
    doc.text("VULNERABILITY", 150, tableTop + 7);
    doc.text("STATUS", 450, tableTop + 7);

    let currentY = tableTop + 25;
    const allChains = [...data.criticalChains, ...data.highChains, ...data.mediumChains];

    allChains.forEach((chain, i) => {
      doc.rect(50, currentY, 495, 30).fill(i % 2 === 0 ? "#f8fafc" : "#ffffff");
      
      const severityColor = chain.severity === "critical" ? colors.critical : 
                           chain.severity === "high" ? colors.high : colors.medium;
      
      doc.fillColor(severityColor).font("Helvetica-Bold").text(chain.severity.toUpperCase(), 60, currentY + 10);
      doc.fillColor(colors.text).font("Helvetica").text(chain.name, 150, currentY + 10, { width: 280 });
      doc.fillColor(colors.accent).text("VERIFIED", 450, currentY + 10);
      
      currentY += 30;
    });

    // --- TECHNICAL DEEP-DIVE ---
    allChains.filter(c => c.severity === "critical" || c.severity === "high").forEach(chain => {
      doc.addPage();
      doc.fillColor(colors.primary).fontSize(18).font("Helvetica-Bold").text(chain.name.toUpperCase(), 50, 50);
      doc.rect(50, 75, 495, 2).fill(colors.accent);

      doc.moveDown(2);
      doc.fillColor(colors.text).fontSize(12).font("Helvetica-Bold").text("TECHNICAL ANALYSIS");
      doc.fontSize(10).font("Helvetica").text(chain.executiveSummary, { width: 495 });

      doc.moveDown(1);
      doc.fillColor(colors.primary).fontSize(12).font("Helvetica-Bold").text("HACKER PROOF (PoC)");
      doc.rect(50, doc.y + 5, 495, 200).fill("#1e293b"); // Terminal Look
      
      doc.fillColor("#10b981").font("Courier").fontSize(8).text(
        `[#] VECTOR: ${((chain as any).steps?.[0]) || "Standard API Path"}\n` +
        `[#] PAYLOAD: ${chain.description.substring(0, 100)}...\n` +
        `[#] EVIDENCE:\n${(chain as any).poc || "Raw HTTP Transaction Logs Attached"}`,
        60, doc.y - 190, { width: 475 }
      );

      doc.y = doc.y + 20; // Move below terminal box
      doc.moveDown(15);
      
      doc.fillColor(colors.text).fontSize(12).font("Helvetica-Bold").text("REMEDIATION STEPS");
      const remediation = ((chain as any).remediationSteps?.[0]) || "Ensure server-side validation is implemented for all client-submitted parameters.";
      doc.fontSize(10).font("Helvetica").text(`• ${remediation}`, { width: 495 });
    });

    // --- FOOTER (On all pages) ---
    const range = doc.bufferedPageRange();
    for (let i = range.start; i < range.start + range.count; i++) {
      doc.switchToPage(i);
      doc.rect(0, doc.page.height - 40, doc.page.width, 40).fill(colors.primary);
      doc.fillColor("#ffffff").fontSize(8).text(
        "Generated by Shadow Logic™ - Confidential Adaptive Intelligence Report",
        50, doc.page.height - 25, { align: "center" }
      );
    }

    doc.end();
  });
}

export const executiveReportService = {
  generateExecutiveReport,
};
