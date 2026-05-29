import { jsPDF } from "jspdf";
import "jspdf-autotable";

export async function generateExecutiveReport(scanId: string, vulnerabilities: any[]) {
  const doc = new jsPDF() as any;
  const timestamp = new Date().toLocaleString();

  // Header
  doc.setFontSize(22);
  doc.setTextColor(0, 150, 255);
  doc.text("EXECUTIVE AUDIT REPORT", 10, 20);
  
  doc.setDrawColor(0, 150, 255);
  doc.line(10, 25, 200, 25);

  doc.setFontSize(16);
  doc.setTextColor(0);
  doc.text("Verified Hits Summary", 10, 40);

  const tableData = vulnerabilities.map((v: any, index: number) => [
    index + 1,
    v.severity.toUpperCase(),
    v.url || v.affectedComponent || "N/A",
    v.title
  ]);

  doc.autoTable({
    startY: 45,
    head: [["ID", "Severity", "URL", "Vulnerability"]],
    body: tableData,
    theme: "grid",
    headStyles: { fillColor: [0, 150, 255] },
  });

  // Detailed Proof & Mitigation
  vulnerabilities.forEach((v: any, index: number) => {
    doc.addPage();
    doc.setFontSize(18);
    doc.setTextColor(200, 0, 0);
    doc.text(`Verified Hit: \${v.title}`, 10, 20);
    
    doc.setFontSize(12);
    doc.setTextColor(0);
    doc.text(`Severity: \${v.severity.toUpperCase()}`, 10, 35);
    doc.text(`Target URL: \${v.url || "N/A"}`, 10, 45);

    doc.setFontSize(14);
    doc.text("Proof of Concept (PoC)", 10, 60);
    doc.setFont("courier", "normal");
    doc.setFontSize(10);
    const poc = v.poc || (v.exploits && v.exploits[0]) || "No PoC available.";
    const splitPoC = doc.splitTextToSize(poc, 180);
    doc.text(splitPoC, 15, 70);

    doc.setFont("helvetica", "bold");
    doc.setFontSize(14);
    doc.text("Mitigation Recommendation", 10, 120);
    doc.setFont("helvetica", "normal");
    doc.setFontSize(11);
    const remediation = v.remediation || "Review input validation and implement proper security headers.";
    const splitRemediation = doc.splitTextToSize(remediation, 180);
    doc.text(splitRemediation, 10, 130);

    // Patch Section
    if (v.remediationCode) {
      doc.setFont("helvetica", "bold");
      doc.text("The Fixer: Automated Code Patch", 10, 150);
      doc.setFont("courier", "normal");
      doc.setFontSize(9);
      doc.setTextColor(0, 100, 0);
      const splitPatch = doc.splitTextToSize(v.remediationCode, 180);
      doc.text(splitPatch, 10, 160);
      doc.setTextColor(0);
    }
    
    // Response Preview
    if (v.responsePreview) {
      doc.setFont("helvetica", "bold");
      doc.text("Safe Response Preview (First 256 bytes)", 10, 180);
      doc.setFont("courier", "normal");
      doc.setFontSize(9);
      const splitPreview = doc.splitTextToSize(v.responsePreview, 180);
      doc.text(splitPreview, 10, 190);
    }

    // Exploit Script Section (Internal Use Only)
    if (v.exploitCode) {
      doc.addPage();
      doc.setFontSize(18);
      doc.setTextColor(255, 165, 0); // Orange
      doc.text("Internal Reproduction Script (Exploit Studio)", 10, 20);
      
      doc.setFontSize(10);
      doc.setTextColor(100);
      doc.text("INTERNAL ONLY - DO NOT DISTRIBUTE OUTSIDE AUTHORIZED TEAMS", 10, 30);
      
      doc.setFont("courier", "normal");
      doc.setFontSize(8);
      doc.setTextColor(0);
      const splitExploit = doc.splitTextToSize(v.exploitCode, 180);
      doc.text(splitExploit, 10, 40);

      doc.setFont("helvetica", "bold");
      doc.setFontSize(10);
      doc.setTextColor(200, 0, 0);
      doc.text("SAFE-GUARD: ShadowTwin assumes no liability for misuse of this script.", 10, doc.internal.pageSize.height - 20);
    }
  });

  return doc.output('blob');
}
