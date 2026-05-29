/**
 * reportGenerator.ts
 *
 * Fetches scan data from scanService, injects it into reportTemplate.html,
 * and renders a high-quality PDF with Puppeteer.
 *
 * Usage:
 *   const pdfBuffer = await generateScanReport(scanId);
 */

import puppeteer from "puppeteer";
import { readFileSync } from "fs";
import { join, dirname } from "path";
import { fileURLToPath } from "url";
import { scanService } from "../services/scanService";
import type { ScanResult } from "@shared/schema";

// ─── Template loading ─────────────────────────────────────────────────────────

const __filename = fileURLToPath(import.meta.url);
const __dirname  = dirname(__filename);
const TEMPLATE_PATH = join(__dirname, "reportTemplate.html");

function loadTemplate(): string {
  return readFileSync(TEMPLATE_PATH, "utf8");
}

// ─── Helpers ──────────────────────────────────────────────────────────────────

function esc(raw: unknown): string {
  if (raw === null || raw === undefined) return "";
  return String(raw)
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

function formatDate(d: Date | null | undefined): string {
  if (!d) return "—";
  return d.toLocaleString("en-GB", {
    day:    "2-digit",
    month:  "short",
    year:   "numeric",
    hour:   "2-digit",
    minute: "2-digit",
    timeZoneName: "short",
  });
}

function formatDuration(startedAt: Date | null, completedAt: Date | null): string {
  if (!startedAt || !completedAt) return "—";
  const ms  = completedAt.getTime() - startedAt.getTime();
  const sec = Math.round(ms / 1_000);
  if (sec < 60)  return `${sec}s`;
  const min = Math.floor(sec / 60);
  const rem = sec % 60;
  return `${min}m ${rem}s`;
}

const SEVERITY_ORDER: Record<string, number> = {
  critical: 0,
  high:     1,
  medium:   2,
  low:      3,
  info:     4,
};

function sortBySeverity(results: ScanResult[]): ScanResult[] {
  return [...results].sort(
    (a, b) =>
      (SEVERITY_ORDER[a.severity] ?? 99) - (SEVERITY_ORDER[b.severity] ?? 99),
  );
}

function badgeHtml(severity: string): string {
  const s = severity.toLowerCase();
  return `<span class="badge badge-${s}">${esc(severity.toUpperCase())}</span>`;
}

function countBySeverity(results: ScanResult[], sev: string): number {
  return results.filter((r) => r.severity.toLowerCase() === sev).length;
}

/**
 * Simple risk score:  Critical×10 + High×5 + Medium×2 + Low×1
 * Normalised to 0–100 range with a ceiling.
 */
function computeRiskScore(results: ScanResult[]): string {
  const raw =
    countBySeverity(results, "critical") * 10 +
    countBySeverity(results, "high")     * 5  +
    countBySeverity(results, "medium")   * 2  +
    countBySeverity(results, "low")      * 1;
  const score = Math.min(raw, 100);
  if (score >= 70) return `${score} / HIGH`;
  if (score >= 40) return `${score} / MED`;
  if (score > 0)   return `${score} / LOW`;
  return "0 / NONE";
}

function buildExecutiveSummary(
  targetUrl: string,
  results: ScanResult[],
): string {
  const total    = results.length;
  const critical = countBySeverity(results, "critical");
  const high     = countBySeverity(results, "high");
  const medium   = countBySeverity(results, "medium");

  if (total === 0) {
    return `The autonomous scan of <strong>${esc(targetUrl)}</strong> completed without identifying
    any confirmed vulnerabilities. This indicates a reasonably hardened attack surface at the time
    of the assessment. Continued periodic scanning is recommended as the application evolves.`;
  }

  const criticalNote =
    critical > 0
      ? ` <strong>${critical} critical-severity finding${critical > 1 ? "s" : ""}</strong> require immediate remediation
        as they represent directly exploitable attack vectors.`
      : "";

  const highNote =
    high > 0
      ? ` ${high} high-severity finding${high > 1 ? "s" : ""} should be addressed within the next patching cycle.`
      : "";

  const medNote =
    medium > 0
      ? ` ${medium} medium-severity finding${medium > 1 ? "s" : ""} pose a meaningful risk if combined with other weaknesses.`
      : "";

  return `The autonomous scan of <strong>${esc(targetUrl)}</strong> identified a total of
  <strong>${total} security finding${total !== 1 ? "s" : ""}</strong> across the scanned surface.
  ${criticalNote}${highNote}${medNote}
  Each finding is documented with description, technical evidence, and a specific remediation step
  in Section 3 of this report.`;
}

// ─── HTML builders ────────────────────────────────────────────────────────────

function buildFindingsTable(results: ScanResult[]): string {
  if (results.length === 0) {
    return `
    <div class="no-findings">
      <div class="no-findings-icon">✅</div>
      <h3>No Vulnerabilities Found</h3>
      <p>The scan completed without identifying any confirmed security issues.</p>
    </div>`;
  }

  const rows = results
    .map(
      (r, idx) => `
      <tr>
        <td style="text-align:center; color:#94a3b8; font-size:8pt;">${idx + 1}</td>
        <td class="name-col">${esc(r.vulnerabilityName)}</td>
        <td>${badgeHtml(r.severity)}</td>
        <td class="desc-col">${esc(r.description.slice(0, 180))}${r.description.length > 180 ? "…" : ""}</td>
        <td style="font-size:8.5pt; color:#059669; font-weight:600;">
          ${esc(r.solution.slice(0, 100))}${r.solution.length > 100 ? "…" : ""}
        </td>
      </tr>`,
    )
    .join("");

  return `
  <table class="vuln-table">
    <thead>
      <tr>
        <th style="width:36px;">#</th>
        <th style="width:30%;">Vulnerability</th>
        <th style="width:80px;">Severity</th>
        <th>Description</th>
        <th style="width:22%;">Mitigation</th>
      </tr>
    </thead>
    <tbody>${rows}</tbody>
  </table>`;
}

function buildDetailedFindings(results: ScanResult[]): string {
  if (results.length === 0) {
    return `
    <div class="no-findings">
      <div class="no-findings-icon">✅</div>
      <h3>No Vulnerabilities Identified</h3>
      <p>No vulnerabilities were confirmed during this assessment.</p>
    </div>`;
  }

  return results
    .map((r, idx) => {
      const sev = r.severity.toLowerCase();
      let evidenceText = "";
      try {
        const ev = typeof r.evidence === "string" ? JSON.parse(r.evidence) : r.evidence;
        evidenceText = JSON.stringify(ev, null, 2).slice(0, 900);
      } catch {
        evidenceText = String(r.evidence ?? "No evidence captured.");
      }

      return `
      <div class="finding-card">
        <div class="finding-header sev-${sev}">
          <div class="finding-name">${idx + 1}. ${esc(r.vulnerabilityName)}</div>
          ${badgeHtml(r.severity)}
        </div>
        <div class="finding-body">

          <div>
            <div class="finding-field-label">Description</div>
            <div class="finding-field-value">${esc(r.description)}</div>
          </div>

          <div>
            <div class="finding-field-label">Technical Evidence</div>
            <div class="evidence-block">${esc(evidenceText)}</div>
          </div>

          <div>
            <div class="finding-field-label">Recommended Remediation</div>
            <div class="mitigation-box">
              <p>${esc(r.solution)}</p>
            </div>
          </div>

        </div>
      </div>`;
    })
    .join("");
}

// ─── Template renderer ────────────────────────────────────────────────────────

function renderTemplate(
  template: string,
  vars: Record<string, string>,
): string {
  return Object.entries(vars).reduce(
    (html, [key, val]) => html.replaceAll(`{{${key}}}`, val),
    template,
  );
}

// ─── Public API ───────────────────────────────────────────────────────────────

export async function generateScanReport(scanId: number): Promise<Buffer> {
  // 1. Fetch data
  const [scan, rawResults] = await Promise.all([
    scanService.getScan(scanId),
    scanService.getScanResults(scanId),
  ]);

  if (!scan) {
    throw new Error(`Scan #${scanId} not found.`);
  }

  const results = sortBySeverity(rawResults);

  // 2. Compute template variables
  const crit   = countBySeverity(results, "critical");
  const high   = countBySeverity(results, "high");
  const medium = countBySeverity(results, "medium");
  const low    = countBySeverity(results, "low");
  const info   = countBySeverity(results, "info");

  const vars: Record<string, string> = {
    TARGET_URL:         esc(scan.targetUrl),
    SCAN_ID:            String(scan.id),
    SCAN_STATUS:        esc(scan.status.charAt(0).toUpperCase() + scan.status.slice(1)),
    STARTED_AT:         formatDate(scan.startedAt),
    COMPLETED_AT:       formatDate(scan.completedAt),
    DURATION:           formatDuration(scan.startedAt, scan.completedAt),
    REPORT_DATE:        formatDate(new Date()),
    COUNT_CRITICAL:     String(crit),
    COUNT_HIGH:         String(high),
    COUNT_MEDIUM:       String(medium),
    COUNT_LOW:          String(low),
    COUNT_INFO:         String(info),
    COUNT_CRITICAL_HIGH: String(crit + high),
    TOTAL_FINDINGS:     String(results.length),
    RISK_SCORE:         computeRiskScore(results),
    EXECUTIVE_SUMMARY:  buildExecutiveSummary(scan.targetUrl, results),
    FINDINGS_TABLE:     buildFindingsTable(results),
    DETAILED_FINDINGS:  buildDetailedFindings(results),
  };

  const html = renderTemplate(loadTemplate(), vars);

  // 3. Launch Puppeteer and render PDF
  const browser = await puppeteer.launch({
    headless: true,
    args: [
      "--no-sandbox",
      "--disable-setuid-sandbox",
      "--disable-dev-shm-usage",
      "--disable-gpu",
      "--font-render-hinting=none",
    ],
  });

  try {
    const page = await browser.newPage();

    await page.setContent(html, { waitUntil: "networkidle0" });

    const pdf = await page.pdf({
      format:              "A4",
      printBackground:     true,
      preferCSSPageSize:   true,
      margin: {
        top:    "0",
        right:  "0",
        bottom: "0",
        left:   "0",
      },
    });

    return Buffer.from(pdf);
  } finally {
    await browser.close();
  }
}
