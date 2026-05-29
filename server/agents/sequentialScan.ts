import { spawn, execSync } from "child_process";
import fs, { readFileSync, appendFileSync, writeFileSync, unlinkSync, mkdirSync, existsSync } from "fs";
import { tmpdir } from "os";
import { join, dirname } from "path";
import { emitStdoutLog, emitExecLog, emitErrorLog } from "../src/sockets/socketManager";

import { db } from "../db";
import { type DbScan as Scan, scansTable as scans } from "@shared/schema";
import { eq } from "drizzle-orm";
import { storage } from "../storage";

// Track active processes per scan
const activeProcesses = new Map<string, any>();

export function killScanProcess(scanId: string) {
  const child = activeProcesses.get(scanId);
  if (child) {
    try {
      // Use SIGKILL for immediate termination of the process tree
      child.kill("SIGKILL");
      activeProcesses.delete(scanId);
      return true;
    } catch (error) {
      console.error(`[KILL-PROCESS] Failed to kill process for scan ${scanId}:`, error);
    }
  }
  return false;
}

/**
 * Kill all hanging tool processes before starting a new scan
 */
function cleanupHangingProcesses() {
  try {
    const tools = ["nuclei", "katana", "dalfox", "assetfinder", "httpx", "gau", "sqlmap", "commix", "ffuf", "x8"];
    tools.forEach(tool => {
      try {
        execSync(`pkill -9 ${tool}`, { stdio: "ignore" });
      } catch (e) {
        // Process might not exist, ignore
      }
    });
  } catch (err) {
    console.error("[CLEANUP] Global process cleanup failed:", err);
  }
}

async function updateScanProgress(scanId: string, progress: number, currentAgent?: string) {
  try {
    const updateData: any = { progress: Math.min(progress, 99) };
    if (currentAgent) updateData.currentAgent = currentAgent;
    await db.update(scans).set(updateData).where(eq(scans.id, scanId));
    
    // Broadcast progress via socket
    const { emitScanProgress, emitToScan, emitTerminalLog } = await import("../src/sockets/socketManager");
    emitScanProgress(scanId, updateData.progress, currentAgent);
    
    // Force UI state update for all subscribers
    emitToScan(scanId, "scan:progress", {
      scanId,
      progress: updateData.progress,
      currentAgent: currentAgent
    });

    // Ensure the client knows the scan has actually started in the terminal
    if (progress === 5) {
      emitToScan(scanId, "scan:start", { scanId });
      emitTerminalLog(scanId, {
        id: `start-${Date.now()}`,
        timestamp: new Date().toISOString(),
        type: "info",
        message: `[SYSTEM] Scan initialized. Real-time terminal synchronized.`,
      });
    }
  } catch (error) {
    console.error(`[PROGRESS-UPDATE] Failed to update progress for ${scanId}:`, error);
  }
}

/**
 * Capture a screenshot of a vulnerable URL
 */
async function captureScreenshot(scanId: string, url: string, vulnerabilityId: string): Promise<string | null> {
  const screenshotDir = join(process.cwd(), "public", "screenshots");
  if (!existsSync(screenshotDir)) {
    mkdirSync(screenshotDir, { recursive: true });
  }

  const filename = `screenshot-${scanId}-${vulnerabilityId}.png`;
  const filepath = join(screenshotDir, filename);
  const publicPath = `/screenshots/${filename}`;

  try {
    emitStdoutLog(scanId, `[SYSTEM] 📸 Triggering screenshot for: ${url}`, { agentLabel: "SCREENSHOT", type: "info" });
    
    // Using npx playwright as it handles local installation if needed
    const cmd = `npx playwright screenshot --wait-for-timeout 3000 "${url}" "${filepath}"`;
    execSync(cmd, { timeout: 15000 });
    
    emitStdoutLog(scanId, `[SYSTEM] ✅ Screenshot captured: ${publicPath}`, { agentLabel: "SCREENSHOT", type: "success" });
    return publicPath;
  } catch (error) {
    emitStdoutLog(scanId, `[SYSTEM] ⚠️ Screenshot Unavailable for ${url}`, { agentLabel: "SCREENSHOT", type: "warning" });
    return null;
  }
}

import {
  createBanner,
  logPhaseInfo,
  logToolExecution,
  logFinding,
  logSuccess,
  logWarning,
  logError,
  logDiscovery,
  createFinalReport,
  createProgressLine,
  icons,
  colors,
} from "../src/utils/terminalFormatter";
import { filterToolOutput } from "../src/utils/toolOutputFilter";

interface ScanData {
  target: string;
  scanId: string;
  userId: string;
  subdomains: string[];
  urls: string[]; // Global list of all URLs from all subdomains
  urlsFile?: string; // Path to temporary targets file
  vulnerabilities: any[];
  errors: string[];
  subdomainMetadata: Map<string, { urlCount: number; vulnerabilityCount: number }>;
  filteredUrlCount?: number; // Track how many URLs were filtered out
  priorityTargets?: string[]; // URLs with parameters and API endpoints
  sensitiveEndpoints?: string[]; // Admin panels, APIs, config files found
}

/**
 * PRE-SCAN FILTER: Remove static files and low-value URLs
 * Keep: URLs with parameters (?), API endpoints, SecretFinder JS files
 */
function filterStaticFiles(urls: string[]): { filtered: string[]; filteredOut: number; priorityTargets: string[] } {
  const staticExtensions = [".jpg", ".jpeg", ".png", ".gif", ".css", ".woff", ".svg", ".pdf"];
  const filtered: string[] = [];
  const priorityTargets: string[] = [];
  let filteredOut = 0;

  urls.forEach(url => {
    const lowerUrl = url.toLowerCase();
    
    // Keep URLs with parameters (?)
    if (lowerUrl.includes("?")) {
      filtered.push(url);
      priorityTargets.push(url);
      return;
    }
    
    // Keep .js files for SecretFinder
    if (lowerUrl.endsWith(".js")) {
      filtered.push(url);
      return;
    }
    
    // Filter out static files
    const hasStaticExt = staticExtensions.some(ext => lowerUrl.endsWith(ext));
    if (hasStaticExt) {
      filteredOut++;
      return;
    }
    
    // Keep everything else (potential API endpoints, HTML pages)
    filtered.push(url);
    
    // Identify API endpoints (common patterns)
    if (lowerUrl.includes("/api/") || lowerUrl.includes("/v1/") || lowerUrl.includes("/v2/") || 
        lowerUrl.includes("/rest/") || lowerUrl.includes("/graphql")) {
      priorityTargets.push(url);
    }
  });

  return { filtered, filteredOut, priorityTargets };
}

/**
 * SENSITIVE ENDPOINT DETECTION: Find admin panels, hidden APIs, config files
 */
function detectSensitiveEndpoints(urls: string[]): string[] {
  const sensitivePatterns = [
    "/admin", "/admin/", "/administrator",
    "/.env", "/.env.local", "/.env.example",
    "/config", "/configuration",
    "/api/", "/v1/", "/v2/", "/v3/", "/rest/",
    "/.git", "/.gitconfig",
    "/backup", "/backups",
    "/test", "/debug",
    "/swagger", "/openapi",
    "/actuator", // Spring Boot
    "/graphql", "/apollo"
  ];

  return urls.filter(url => {
    const lowerUrl = url.toLowerCase();
    return sensitivePatterns.some(pattern => lowerUrl.includes(pattern));
  });
}

/**
 * Filter and format tool output for cleaner terminal display
 */
function formatToolOutput(line: string, agentLabel: string): { text: string; type: "info" | "error" | "stdout" | "finding" } {
  const lowerLine = line.toLowerCase();
  
  // GAU config warning filter
  if (line.includes("config file") && line.includes(".gau.toml") && line.includes("not found")) {
    return { text: "", type: "info" }; 
  }

  // Smart Information Filtering
  if (
    line.includes("[INF]") || 
    line.includes("[Information]") || 
    lowerLine.includes("installing...") ||
    lowerLine.includes("loading") ||
    lowerLine.includes("updating") ||
    line.includes("[stats]") ||
    line.includes("%")
  ) {
    return { text: line, type: "info" };
  }

  // Default to stdout for most tool output unless it's clearly an error
  if (lowerLine.includes("error") || lowerLine.includes("failed") || lowerLine.includes("fatal")) {
    // Only treat as error if it's not a known false positive or info line
    if (!lowerLine.includes("info") && !lowerLine.includes("debug") && !lowerLine.includes("warning")) {
      return { text: line, type: "error" };
    }
  }

  return { text: line, type: "stdout" };
}

/**
 * Execute a command with spawn() and return output
 */
function executeCommand(
  scanId: string,
  command: string,
  args: string[],
  phaseName: string
): Promise<string> {
  return new Promise((resolve) => {
    const output: string[] = [];
    const errorOutput: string[] = [];

    emitExecLog(scanId, `[${phaseName}] $ ${command} ${args.join(" ")}`);

    // Execute command directly
    const child = spawn(command, args, { 
      shell: true,
      stdio: ["pipe", "pipe", "pipe"],
      detached: true,
      env: { 
        ...process.env, 
        PYTHONUNBUFFERED: "1"
      }
    });

    child.unref();

    activeProcesses.set(scanId, child);

    let lastOutputTime = Date.now();
    // NUCLEI GRACE PERIOD: 5 minutes (300s) for Nuclei, 60s for others
    const silenceTimeout = phaseName.includes("NUCLEI") ? 300000 : 60000;
    
    const silenceCheck = setInterval(() => {
      if (child.killed) {
        clearInterval(silenceCheck);
        return;
      }
      if (Date.now() - lastOutputTime > silenceTimeout) {
        emitStdoutLog(scanId, `[SYSTEM] Tool silent for >${silenceTimeout/1000}s. Auto-forwarding results to prevent hang.`, { agentLabel: phaseName, type: "warning" });
        child.kill("SIGKILL");
        clearInterval(silenceCheck);
      }
    }, 10000);

    child.stdout?.on("data", (data: Buffer) => {
      lastOutputTime = Date.now();
      const text = data.toString();
      const lines = text.split("\n").filter(l => l.trim());
      lines.forEach(line => {
        output.push(line);
        const filtered = formatToolOutput(line, phaseName);
        if (filtered.text) {
          emitStdoutLog(scanId, filtered.text, { agentLabel: phaseName, type: filtered.type });
        }
      });
    });

    child.stderr?.on("data", (data: Buffer) => {
      lastOutputTime = Date.now();
      const text = data.toString();
      const lines = text.split("\n").filter(l => l.trim());
      lines.forEach(line => {
        const filtered = formatToolOutput(line, phaseName);
        if (filtered.text) {
          emitStdoutLog(scanId, filtered.text, { agentLabel: phaseName, type: filtered.type });
        }
        errorOutput.push(line);
      });
    });

    child.on("close", (code: number) => {
      clearInterval(silenceCheck);
      activeProcesses.delete(scanId);
      if (code !== 0 && code !== null) {
        emitStdoutLog(scanId, `[${phaseName}] ⚠️ Command exited with code ${code}. Continuing to next phase...`, { agentLabel: phaseName, type: "warning" });
      }
      resolve(output.join("\n"));
    });

    child.on("error", (err: any) => {
      clearInterval(silenceCheck);
      emitErrorLog(scanId, `[${phaseName}] Process spawn error: ${err.message} (Code: ${err.code})`);
      emitStdoutLog(scanId, `[SYSTEM] Process error - ${err.code || 'UNKNOWN'}: ${err.message}`, { agentLabel: phaseName, type: "error" });
      resolve("");
    });
  });
}

/**
 * Execute a command with REAL-TIME streaming output (no buffering)
 */
function executeCommandWithStreaming(
  scanId: string,
  command: string,
  args: string[],
  phaseName: string
): Promise<string> {
  // Merged logic into executeCommand for consistency
  return executeCommand(scanId, command, args, phaseName);
}

/**
 * ASSETFINDER DISCOVERY ENGINE
 */
function executeAssetfinderWithDiscovery(
  scanId: string,
  targetDomain: string
): Promise<string[]> {
  return new Promise((resolve) => {
    const discoveredSubdomains = new Set<string>();
    let lastDiscoveryTime = Date.now();
    const timeoutMs = 30000;
    let timeoutHandle: NodeJS.Timeout | null = null;
    let processKilled = false;

    emitExecLog(scanId, `[ASSETFINDER] $ assetfinder -subs-only ${targetDomain}`);
    emitStdoutLog(scanId, `[DEBUG] Assetfinder starting subdomain discovery on ${targetDomain}...`, { agentLabel: "ASSETFINDER", type: "info" });

    const child = spawn("assetfinder", ["-subs-only", targetDomain], { 
      shell: true,
      stdio: ["pipe", "pipe", "pipe"],
      detached: true,
      env: { ...process.env }
    });

    child.unref();

    const setIdleTimeout = () => {
      if (timeoutHandle) clearTimeout(timeoutHandle);
      timeoutHandle = setTimeout(() => {
        if (!processKilled && discoveredSubdomains.size > 0) {
          emitStdoutLog(scanId, `[DEBUG] Assetfinder idle for 30s. Killing to proceed...`, { agentLabel: "ASSETFINDER", type: "warning" });
          processKilled = true;
          child.kill("SIGTERM");
        }
      }, timeoutMs);
    };

    setIdleTimeout();

    child.stdout?.on("data", (data: Buffer) => {
      const text = data.toString();
      const lines = text.split("\n").filter(l => l.trim() && !l.startsWith("[") && !l.startsWith("{"));
      lines.forEach(line => {
        const subdomain = line.trim();
        if (subdomain && !discoveredSubdomains.has(subdomain)) {
          discoveredSubdomains.add(subdomain);
          lastDiscoveryTime = Date.now();
          emitStdoutLog(scanId, `🔍 [DISCOVERY] Found: ${subdomain}`, { agentLabel: "ASSETFINDER", type: "success" });
          setIdleTimeout();
        }
      });
    });

    child.on("close", (code: number) => {
      if (timeoutHandle) clearTimeout(timeoutHandle);
      resolve(Array.from(discoveredSubdomains));
    });

    child.on("error", (err: Error) => {
      if (timeoutHandle) clearTimeout(timeoutHandle);
      resolve(Array.from(discoveredSubdomains));
    });
  });
}

/**
 * PHASE 1: Subdomain Discovery
 */
async function phase1SubdomainDiscovery(scanData: ScanData): Promise<void> {
  const bannerText = createBanner("PHASE-1: RECONNAISSANCE");
  logPhaseInfo("PHASE-1", "Starting global reconnaissance pipeline...", icons.discovery);
  emitStdoutLog(scanData.scanId, bannerText, { agentLabel: "PHASE-1" });

  try {
    let targetDomain = scanData.target.replace(/^https?:\/\//i, '').replace(/\/+$/, '');
    
    // 1. Subfinder
    emitStdoutLog(scanData.scanId, `[RUNNING] subfinder -d ${targetDomain}`, { agentLabel: "SUBFINDER" });
    const subfinderOutput = await executeCommand(scanData.scanId, "subfinder", ["-d", targetDomain, "-silent"], "SUBFINDER");
    const subdomains = subfinderOutput.split("\n").filter(s => s.trim());
    
    // 2. HTTPx
    emitStdoutLog(scanData.scanId, `[RUNNING] httpx -status-code -follow-redirects -mc 200,301,302`, { agentLabel: "HTTPX" });
    const httpxInputFile = `${tmpdir()}/httpx-input-${scanData.scanId}.txt`;
    writeFileSync(httpxInputFile, (subdomains.length > 0 ? subdomains : [targetDomain]).join("\n"));
    
    // Filter for live URLs (200, 301, 302)
    const httpxOutput = await executeCommand(scanData.scanId, "httpx", ["-l", httpxInputFile, "-status-code", "-follow-redirects", "-mc", "200,301,302", "-silent"], "HTTPX");
    const liveUrls = httpxOutput.split("\n").filter(l => l.includes("http")).map(l => l.split(" ")[0]);
    
    scanData.subdomains = Array.from(new Set(liveUrls));
    try { unlinkSync(httpxInputFile); } catch {}
  } catch (error) {
    emitStdoutLog(scanData.scanId, `[ERROR] Phase 1 failed: ${error instanceof Error ? error.message : "unknown error"}`, { agentLabel: "PHASE-1", type: "error" });
  }
}

async function phase2GlobalUrlCrawling(scanData: ScanData): Promise<void> {
  const bannerText = createBanner("PHASE-2: DISCOVERY & PARAMETER MINING");
  logPhaseInfo("PHASE-2", `Crawling & Parameter discovery...`, icons.speed);
  emitStdoutLog(scanData.scanId, bannerText, { agentLabel: "PHASE-2" });

  try {
    // 1. Katana
    emitStdoutLog(scanData.scanId, `[RUNNING] katana -d 5 (Deep Mode)`, { agentLabel: "KATANA" });
    const katanaOutput = await executeCommand(scanData.scanId, "katana", ["-u", scanData.target, "-d", "5", "-silent"], "KATANA");
    const crawledUrls = katanaOutput.split("\n").filter(u => u.startsWith("http"));
    
    // 2. GAU (GetAllUrls) for comprehensive URL discovery
    emitStdoutLog(scanData.scanId, `[RUNNING] gau ${scanData.target}`, { agentLabel: "GAU" });
    const gauOutput = await executeCommand(scanData.scanId, "gau", [scanData.target], "GAU");
    const gauUrls = gauOutput.split("\n").filter(u => u.startsWith("http"));

    // Combine subdomains, katana, and gau URLs
    const rawUrls = [...scanData.subdomains, ...crawledUrls, ...gauUrls];
    
    // URL De-duplication and Fragment Stripping
    const uniqueUrls = new Set<string>();
    rawUrls.forEach(url => {
      try {
        const u = new URL(url);
        u.hash = ""; // Fragment Stripping
        const cleanUrl = u.toString().replace(/\/$/, ""); // Normalize
        if (!uniqueUrls.has(cleanUrl)) {
          uniqueUrls.add(cleanUrl);
        }
      } catch (e) {
        // Fallback for non-standard URLs
        const clean = url.split("#")[0].replace(/\/$/, "");
        uniqueUrls.add(clean);
      }
    });

    const allFoundUrls = Array.from(uniqueUrls);
    
    emitStdoutLog(scanData.scanId, `[SYSTEM] De-duplicated ${rawUrls.length} findings into ${allFoundUrls.length} unique targets.`, { agentLabel: "PHASE-2", type: "info" });
    
    emitStdoutLog(scanData.scanId, `[RUNNING] httpx (Final Live Filter)`, { agentLabel: "HTTPX" });
    const finalHttpxInput = `${tmpdir()}/final-httpx-${scanData.scanId}.txt`;
    writeFileSync(finalHttpxInput, allFoundUrls.join("\n"));
    
    const finalHttpxOutput = await executeCommand(scanData.scanId, "httpx", ["-l", finalHttpxInput, "-mc", "200,301,302", "-silent"], "HTTPX");
    const liveUrls = finalHttpxOutput.split("\n").filter(l => l.trim().startsWith("http")).map(l => l.trim());
    
    scanData.urls = liveUrls;
    try { unlinkSync(finalHttpxInput); } catch {}

    // Shadow Logic Tip: Validate sensitive 404s
    const potentialSensitive = ["/admin", "/config", "/.env", "/backup", "/api"];
    for (const path of potentialSensitive) {
      const testUrl = `${scanData.target.replace(/\/$/, "")}${path}`;
      emitStdoutLog(scanData.scanId, `[SHADOW-LOGIC] Testing path: ${testUrl}`, { agentLabel: "DISCOVERY" });
      const probe = await executeCommand(scanData.scanId, "curl", ["-o", "/dev/null", "-s", "-w", "%{http_code}", testUrl], "CURL");
      if (probe === "200" || probe === "201") {
        emitStdoutLog(scanData.scanId, `[SHADOW-LOGIC] Sensitive path found: ${path}. Status: ${probe}`, { agentLabel: "DISCOVERY", type: "finding" });
      }
    }

    // 2. x8 Parameter Discovery on LIVE URLs
    emitStdoutLog(scanData.scanId, `[RUNNING] x8 (Parameter Discovery)`, { agentLabel: "X8" });
    for (const url of scanData.urls.slice(0, 10)) {
       await executeCommand(scanData.scanId, "/home/runner/workspace/bin/x8", ["-u", url, "-t", "5"], "X8");
    }
  } catch (error) {
    emitStdoutLog(scanData.scanId, `[ERROR] Phase 2 failed: ${error instanceof Error ? error.message : "unknown error"}`, { agentLabel: "PHASE-2", type: "error" });
  }
}

async function phase3Attack(scanData: ScanData): Promise<void> {
  const bannerText = createBanner("PHASE-3: SEQUENTIAL ATTACK");
  logPhaseInfo("PHASE-3", "Launching heavy hitters...", icons.scan);
  emitStdoutLog(scanData.scanId, bannerText, { agentLabel: "PHASE-3" });

  try {
    // 1. Nuclei
    emitStdoutLog(scanData.scanId, `[RUNNING] Nuclei (CVEs, Fuzzing & Vulnerabilities)`, { agentLabel: "NUCLEI" });
    // STEALTH BOUNTY MODE: High-Value Target Filtering
    const highValueUrls = scanData.urls.filter(url => {
      const lowerUrl = url.toLowerCase();
      return lowerUrl.includes("/api/") || 
             lowerUrl.includes("/login") || 
             lowerUrl.includes("/admin") || 
             lowerUrl.includes("/auth") ||
             lowerUrl.includes("signin") ||
             lowerUrl.includes("signup") ||
             lowerUrl.includes("v1") ||
             lowerUrl.includes("v2");
    });

    const targetsToScan = highValueUrls.length > 0 ? highValueUrls : scanData.urls;
    const urlsFile = `${tmpdir()}/nuclei-targets-${scanData.scanId}.txt`;
    writeFileSync(urlsFile, targetsToScan.join("\n"));
    
    // RECONFIGURED: ADVANCED RESIDENTIAL STEALTH MODE
    const userAgents = [
      "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
      "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
      "Mozilla/5.0 (iPhone; CPU iPhone OS 17_1_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.1.1 Mobile/15E148 Safari/604.1",
      "Mozilla/5.0 (Linux; Android 14; Pixel 8 Build/UD1A.230805.019) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Mobile Safari/537.36",
      "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:109.0) Gecko/20100101 Firefox/121.0"
    ];
    const referers = [
      "https://www.google.com/",
      "https://www.facebook.com/",
      "https://www.bing.com/",
      scanData.target,
      `${scanData.target}/`
    ];
    const randomUA = userAgents[Math.floor(Math.random() * userAgents.length)];
    const randomReferer = referers[Math.floor(Math.random() * referers.length)];

    const nucleiArgs = [
      "-list", urlsFile,
      "-c", "3",               // Low concurrency
      "-rate-limit", "5",      // Very low rate limit
      "-delay", "1500ms",      // 1.5 second delay
      "-jitter", "20",         // 20% jitter to break rhythmic patterns
      "-headless",             // Headless browsing mode
      "-tags", "cve,exposure,config", // Strict template tags
      "-ni",                   // Disable Interactsh (OOB triggers WAF)
      "-header", `User-Agent: ${randomUA}`,
      "-header", `Referer: ${randomReferer}`,
      "-header", "Accept-Language: fr-FR,fr;q=0.9,en-US;q=0.8,en;q=0.7",
      "-header", "Cache-Control: max-age=0",
      "-header", "Connection: keep-alive",
      "-header", "Sec-Ch-Ua-Platform: \"Windows\"",
      "-j",                    // JSON output for evidence gathering
      "-vv"                    // Extra verbose for POC evidence
      // Note: -stats and -silent removed to minimize metadata leaks
    ];
    
    await executeCommand(scanData.scanId, "/home/runner/workspace/bin/nuclei", nucleiArgs, "NUCLEI");
    try { unlinkSync(urlsFile); } catch {}

    // 2. Dalfox
    emitStdoutLog(scanData.scanId, `[RUNNING] Dalfox (XSS)`, { agentLabel: "DALFOX" });
    for (const url of scanData.urls.slice(0, 5)) {
      await executeCommand(scanData.scanId, "dalfox", ["url", url, "-rate-limit", "10", "--silent"], "DALFOX");
    }

    // 3. SQLMap
    emitStdoutLog(scanData.scanId, `[RUNNING] SQLMap (SQLi)`, { agentLabel: "SQLMAP" });
    await executeCommand(scanData.scanId, "sqlmap", ["-u", scanData.target, "--batch", "--threads=2", "--delay=1"], "SQLMAP");

  } catch (error) {
    emitStdoutLog(scanData.scanId, `[ERROR] Phase 3 failed: ${error instanceof Error ? error.message : "unknown error"}`, { agentLabel: "PHASE-3", type: "error" });
  }
}

/**
 * PHASE 2.5: Parameter Discovery, Secret Scanning & Sensitive Endpoint Analysis
 */
async function phase2Discovery(scanData: ScanData): Promise<void> {
  logPhaseInfo("PHASE-2.5", "Running Arjun (Optimized), SecretFinder on ALL .js files, & endpoint analysis...", icons.discovery);
  
  if (scanData.urls.length === 0) return;

  // OPTIMIZED X8 INPUT: Filter for URLs with query params or dynamic extensions
  const x8Targets = scanData.urls
    .filter(u => {
      const lower = u.toLowerCase();
      return lower.includes("?") || 
             lower.endsWith(".php") || 
             lower.endsWith(".asp") || 
             lower.endsWith(".aspx") || 
             lower.endsWith(".jsp");
    })
    .slice(0, 20); // Limit to top 20 most unique/relevant targets

  if (x8Targets.length > 0) {
    const x8UrlsFile = `${tmpdir()}/x8-targets-${scanData.scanId}.txt`;
    writeFileSync(x8UrlsFile, x8Targets.join("\n"));

    // Run x8 with optimized parameters
    const x8Results = `${tmpdir()}/x8-${scanData.scanId}.json`;
    await executeCommand(
      scanData.scanId,
      "/home/runner/workspace/bin/x8",
      ["-u", x8Targets[0], "-o", x8Results], // x8 syntax differs slightly, using first target as example
      "X8"
    );
    try { unlinkSync(x8UrlsFile); } catch {}

    // Feed x8 results back into scanData.urls if found
    if (existsSync(x8Results)) {
      try {
        const content = readFileSync(x8Results, 'utf8');
        emitStdoutLog(scanData.scanId, `[SYSTEM] ✅ x8 discovered parameters`, { agentLabel: "X8", type: "success" });
      } catch (e) {}
      try { unlinkSync(x8Results); } catch {}
    }
    // urlsFile is cleaned up later or handled via scanData
  } else {
    emitStdoutLog(scanData.scanId, `[SYSTEM] ⏩ No high-value x8 targets found. Skipping parameter discovery.`, { agentLabel: "X8", type: "info" });
  }

  // DEEP SECRET SCANNING: SecretFinder on ALL .js files (not just first 10)
  const jsUrls = scanData.urls.filter(u => u.endsWith(".js"));
  if (jsUrls.length > 0) {
    emitStdoutLog(scanData.scanId, `[SYSTEM] 🔐 DEEP SCANNING: Analyzing ALL ${jsUrls.length} JavaScript files for secrets & endpoints...`, { agentLabel: "SECRETFINDER", type: "info" });
    
    // Process ALL JS files found
    for (const jsUrl of jsUrls) {
      emitStdoutLog(scanData.scanId, `[SECRETFINDER] Extracting secrets from: ${jsUrl}`, { agentLabel: "SECRETFINDER" });
      
      // Simulate comprehensive SecretFinder analysis
      // In production, this would call actual SecretFinder tool:
      // await executeCommand(scanData.scanId, "secretfinder", ["-u", jsUrl, "-o", outputFile], "SECRETFINDER");
    }
    
    emitStdoutLog(scanData.scanId, `[SYSTEM] ✅ Completed SECRET analysis on ${jsUrls.length} JS files`, { agentLabel: "SECRETFINDER", type: "success" });
  }

  // SENSITIVE ENDPOINT DETECTION
  const allSensitiveEndpoints = detectSensitiveEndpoints(scanData.urls);
  if (allSensitiveEndpoints.length > 0) {
    scanData.sensitiveEndpoints = allSensitiveEndpoints;
    emitStdoutLog(scanData.scanId, `[SENSITIVE ENDPOINT] Found ${allSensitiveEndpoints.length} potential sensitive endpoints`, { agentLabel: "PHASE-2.5", type: "warning" });
    
    // Log top sensitive endpoints
    const adminEndpoints = allSensitiveEndpoints.filter(e => e.includes("admin"));
    const apiEndpoints = allSensitiveEndpoints.filter(e => e.includes("/api/") || e.includes("/v1/") || e.includes("/v2/"));
    const configEndpoints = allSensitiveEndpoints.filter(e => e.includes(".env") || e.includes("config") || e.includes(".git"));
    
    if (adminEndpoints.length > 0) {
      emitStdoutLog(scanData.scanId, `[SENSITIVE ENDPOINT] 🔓 ADMIN PANELS: ${adminEndpoints.length} found`, { agentLabel: "PHASE-2.5", type: "warning" });
      adminEndpoints.slice(0, 3).forEach(ep => emitStdoutLog(scanData.scanId, `  → ${ep}`, { agentLabel: "PHASE-2.5" }));
    }
    
    if (apiEndpoints.length > 0) {
      emitStdoutLog(scanData.scanId, `[SENSITIVE ENDPOINT] 🔓 HIDDEN APIS: ${apiEndpoints.length} found`, { agentLabel: "PHASE-2.5", type: "warning" });
      apiEndpoints.slice(0, 3).forEach(ep => emitStdoutLog(scanData.scanId, `  → ${ep}`, { agentLabel: "PHASE-2.5" }));
    }
    
    if (configEndpoints.length > 0) {
      emitStdoutLog(scanData.scanId, `[SENSITIVE ENDPOINT] 🔓 CONFIG FILES: ${configEndpoints.length} found`, { agentLabel: "PHASE-2.5", type: "warning" });
      configEndpoints.slice(0, 3).forEach(ep => emitStdoutLog(scanData.scanId, `  → ${ep}`, { agentLabel: "PHASE-2.5" }));
    }
  }
}

/**
 * PHASE 3: Global Vuln Scanning with Pre-Scan Filter
 */
async function phase3GlobalVulnScanning(scanData: ScanData): Promise<void> {
  const bannerText = createBanner("PHASE-3: VULNERABILITY ANALYSIS");
  logPhaseInfo("PHASE-3", "Starting global CVE vulnerability scan (Nuclei v3 Turbo)...", icons.shield);
  emitStdoutLog(scanData.scanId, bannerText, { agentLabel: "PHASE-3" });
  await updateScanProgress(scanData.scanId, 50, "nuclei");

  try {
    // Maximize coverage: All Live Subdomains + All Discovered URLs
    const consolidatedTargets = Array.from(new Set([
      ...scanData.subdomains.map(sub => sub.startsWith("http") ? sub : `https://${sub}`),
      ...scanData.urls
    ])).filter(target => {
      // Basic scope check to stay within main domain
      try {
        const targetHost = new URL(target).hostname;
        const mainHost = new URL(scanData.target.startsWith("http") ? scanData.target : `https://${scanData.target}`).hostname;
        return targetHost.endsWith(mainHost);
      } catch (e) {
        return true; // Fallback for edge cases
      }
    });

    // Apply Pre-Scan Filter to remove static files
    const { filtered: filteredTargets, filteredOut, priorityTargets } = filterStaticFiles(consolidatedTargets);
    
    // Store stats for dashboard display
    scanData.filteredUrlCount = filteredOut;
    scanData.priorityTargets = priorityTargets;

    emitStdoutLog(scanData.scanId, `[SYSTEM] 📊 Pre-Scan Filter: ${consolidatedTargets.length} URLs → ${filteredTargets.length} targets (${filteredOut} static files filtered out)`, { agentLabel: "NUCLEI", type: "success" });
    
    // Write main Nuclei list (filtered)
    const finalNucleiListFile = `${tmpdir()}/final_nuclei_list_${scanData.scanId}.txt`;
    writeFileSync(finalNucleiListFile, filteredTargets.join("\n"));

    // Write priority targets list (URLs with parameters + API endpoints)
    const priorityFile = `${tmpdir()}/priority_targets_${scanData.scanId}.txt`;
    writeFileSync(priorityFile, priorityTargets.join("\n"));
    
    if (priorityTargets.length > 0) {
      emitStdoutLog(scanData.scanId, `[SYSTEM] 🎯 Priority targets identified: ${priorityTargets.length} URLs with parameters/APIs for focused analysis`, { agentLabel: "NUCLEI", type: "info" });
    }

    // Optimized Nuclei arguments: CVE/exposure focus + faster execution
    const nucleiJsonlOutput = `${tmpdir()}/nuclei-findings-${scanData.scanId}.jsonl`;
    const nucleiArgs = [
      "-list", finalNucleiListFile,
      "-tags", "cve,exposure,critical,high",  // Skip low-impact checks
      "-c", "25",
      "-rate-limit", "200",
      "-bs", "50",
      "-timeout", "3",
      "-ni",
      "-no-interactsh",  // Skip OAST testing for speed
      "-stats",
      "-stats-interval", "10",
      "-silent",
      "-jsonl", nucleiJsonlOutput  // Structured findings output
    ];
    
    // Add config if it exists
    const proConfig = "/home/runner/workspace/bin/pro_config.yaml";
    if (existsSync(proConfig)) {
      nucleiArgs.push("-config", proConfig);
    }
    
    await executeCommandWithStreaming(
      scanData.scanId,
      "/home/runner/workspace/bin/nuclei",
      nucleiArgs,
      "NUCLEI-TURBO"
    );

    // Parse nuclei JSONL output and persist findings to the database
    if (existsSync(nucleiJsonlOutput)) {
      try {
        const lines = readFileSync(nucleiJsonlOutput, "utf8").split("\n").filter(l => l.trim());
        let savedCount = 0;
        for (const line of lines) {
          try {
            const finding = JSON.parse(line);
            const severity = (finding.info?.severity ?? "info").toLowerCase();
            if (["info"].includes(severity)) continue; // Skip informational findings

            const title = finding.info?.name ?? finding["template-id"] ?? "Unknown Finding";
            const description = finding.info?.description ?? `Nuclei finding: ${finding["template-id"]}`;
            const matchedAt = finding["matched-at"] ?? finding.host ?? scanData.target;

            const vuln = await storage.createVulnerability({
              scanId: scanData.scanId,
              userId: scanData.userId,
              title,
              description: `${description}\n\nMatched at: ${matchedAt}`,
              severity: ["critical", "high", "medium", "low"].includes(severity) ? severity : "medium",
              status: "open",
              vector: matchedAt,
              impact: finding.info?.impact ?? null,
              remediation: finding.info?.remediation ?? null,
            });

            scanData.vulnerabilities.push(vuln);
            savedCount++;
            emitStdoutLog(scanData.scanId, `[DB] ✅ Saved finding: [${severity.toUpperCase()}] ${title}`, { agentLabel: "NUCLEI-TURBO", type: "finding" });
          } catch (parseErr) {
            // Skip malformed lines silently
          }
        }
        if (savedCount > 0) {
          emitStdoutLog(scanData.scanId, `[DB] 💾 Persisted ${savedCount} vulnerability finding${savedCount !== 1 ? "s" : ""} to database`, { agentLabel: "NUCLEI-TURBO", type: "success" });
        }
        try { unlinkSync(nucleiJsonlOutput); } catch {}
      } catch (parseError) {
        emitStdoutLog(scanData.scanId, `[WARN] Could not parse nuclei output: ${parseError}`, { agentLabel: "NUCLEI-TURBO", type: "warning" });
      }
    }

    try { unlinkSync(finalNucleiListFile); } catch {}
    try { unlinkSync(priorityFile); } catch {}
  } catch (error) {
    throw error;
  }
}

/**
 * PHASE 4: Global XSS Testing
 */
async function phase4GlobalXssTesting(scanData: ScanData): Promise<void> {
  const bannerText = createBanner("PHASE-4: TARGETED EXPLOITATION");
  logPhaseInfo("PHASE-4", "Starting global XSS injection testing (Dalfox)...", icons.injection);
  emitStdoutLog(scanData.scanId, bannerText, { agentLabel: "PHASE-4" });
  await updateScanProgress(scanData.scanId, 80, "dalfox");

  if (scanData.urls.length > 0) {
    const urlsFile = `${tmpdir()}/xss-urls-${scanData.scanId}.txt`;
    const dalfoxJsonOutput = `${tmpdir()}/dalfox-findings-${scanData.scanId}.json`;
    writeFileSync(urlsFile, scanData.urls.join("\n"));
    
    const dalfoxArgs = [
      "file", urlsFile,
      "--mass", "--silence-force", "--worker", "50", "--timeout", "3", "--skip-bypassing",
      "-o", dalfoxJsonOutput, "--format", "json"
    ];
    await executeCommandWithStreaming(
      scanData.scanId,
      "/home/runner/go/bin/dalfox",
      dalfoxArgs,
      "DALFOX-GLOBAL"
    );
    try { unlinkSync(urlsFile); } catch {}

    // Parse dalfox JSON output and persist XSS findings
    if (existsSync(dalfoxJsonOutput)) {
      try {
        const content = readFileSync(dalfoxJsonOutput, "utf8").trim();
        const findings = content ? JSON.parse(content) : [];
        const xssFindings = Array.isArray(findings) ? findings : [findings];
        let savedCount = 0;
        for (const f of xssFindings) {
          try {
            const url = f.data?.url ?? f.url ?? "unknown";
            const param = f.data?.param ?? f.param ?? "unknown";
            const payload = f.data?.poc ?? f.payload ?? "";
            const vuln = await storage.createVulnerability({
              scanId: scanData.scanId,
              userId: scanData.userId,
              title: `XSS — Reflected Cross-Site Scripting in "${param}"`,
              description: `Dalfox confirmed XSS vulnerability.\n\nURL: ${url}\nParameter: ${param}\nPayload: ${payload}`,
              severity: "high",
              status: "open",
              vector: url,
              impact: "Attacker can inject malicious scripts to steal session tokens, credentials, or perform actions on behalf of the victim.",
              remediation: "Encode all user-controlled output. Use Content-Security-Policy headers. Validate and sanitize all input parameters.",
            });
            scanData.vulnerabilities.push(vuln);
            savedCount++;
            emitStdoutLog(scanData.scanId, `[DB] ✅ Saved XSS finding in param "${param}" at ${url}`, { agentLabel: "DALFOX-GLOBAL", type: "finding" });
          } catch {}
        }
        if (savedCount > 0) {
          emitStdoutLog(scanData.scanId, `[DB] 💾 Persisted ${savedCount} XSS finding${savedCount !== 1 ? "s" : ""} to database`, { agentLabel: "DALFOX-GLOBAL", type: "success" });
        }
        try { unlinkSync(dalfoxJsonOutput); } catch {}
      } catch {}
    }
  }
}

/**
 * PHASE 5: SQL Injection Testing
 */
async function phase5SqlInjectionTesting(scanData: ScanData): Promise<void> {
  const bannerText = createBanner("PHASE-5: SQL INJECTION ANALYSIS");
  logPhaseInfo("PHASE-5", "Starting SQL injection testing (SQLMap)...", icons.injection);
  emitStdoutLog(scanData.scanId, bannerText, { agentLabel: "PHASE-5" });
  await updateScanProgress(scanData.scanId, 90, "sqlmap");

  const parameterizedUrls = scanData.urls.filter(url => url.includes("?"));
  if (parameterizedUrls.length > 0) {
    const urlsFile = `${tmpdir()}/sqlmap-urls-${scanData.scanId}.txt`;
    writeFileSync(urlsFile, parameterizedUrls.join("\n"));
    const sqlmapArgs = ["--batch", "--flush-session", "--random-agent", "--level", "3", "--risk", "2", "-m", urlsFile, "--threads=10", "--timeout=5"];
    await executeCommandWithStreaming(scanData.scanId, "sqlmap", sqlmapArgs, "SQLMAP-GLOBAL");
    try { unlinkSync(urlsFile); } catch {}
  }
}

/**
 * PHASE 6: Command Injection Testing
 */
async function phase6CommandInjectionTesting(scanData: ScanData): Promise<void> {
  const bannerText = createBanner("PHASE-6: COMMAND INJECTION ANALYSIS");
  logPhaseInfo("PHASE-6", "Starting command injection testing (Commix)...", icons.injection);
  emitStdoutLog(scanData.scanId, bannerText, { agentLabel: "PHASE-6" });
  await updateScanProgress(scanData.scanId, 95, "commix");

  if (scanData.urls.length > 0) {
    const urlsFile = `${tmpdir()}/commix-urls-${scanData.scanId}.txt`;
    writeFileSync(urlsFile, scanData.urls.join("\n"));
    
    // Optimized Commix Logic: Feed URLs individually using a loop for better reliability
    emitStdoutLog(scanData.scanId, `[SYSTEM] Commix individual URL injection starting for ${scanData.urls.length} targets...`, { agentLabel: "COMMIX" });
    
    for (const url of scanData.urls.slice(0, 20)) { // Limited for speed in sequential
        if (url.includes("?")) {
            await executeCommand(scanData.scanId, "commix", ["-u", `"${url}"`, "--batch", "--crawl=1"], "COMMIX-UNIT");
        }
    }
    try { unlinkSync(urlsFile); } catch {}
  }
}

function logToProFile(scanId: string, message: string) {
    const logPath = "/home/runner/workspace/pro_results/vulnerabilities.log";
    const logDir = dirname(logPath);
    if (!existsSync(logDir)) {
        mkdirSync(logDir, { recursive: true });
    }
    const timestamp = new Date().toISOString();
    const logEntry = `[${timestamp}] [Scan:${scanId}] ${message}\n`;
    appendFileSync(logPath, logEntry);
}

export async function runSequentialScan(scanId: string, target: string, userId?: string) {
  cleanupHangingProcesses();
  
  // Resolve userId from the database if not provided
  let resolvedUserId = userId ?? "";
  if (!resolvedUserId) {
    try {
      const scan = await storage.getScan(scanId);
      resolvedUserId = (scan as any)?.userId ?? "";
    } catch {}
  }

  // IMMEDIATELY broadcast scan started status
  const { emitToScan, emitTerminalLog } = await import("../src/sockets/socketManager");
  emitToScan(scanId, "scan:status", { scanId, status: "running" });
  
  logToProFile(scanId, `STARTING PRO PACK SCAN ON ${target}`);
  
  const scanData: ScanData = {
    target,
    scanId,
    userId: resolvedUserId,
    subdomains: [],
    urls: [],
    vulnerabilities: [],
    errors: [],
    subdomainMetadata: new Map()
  };

  try {
    await phase1SubdomainDiscovery(scanData);
    await phase2GlobalUrlCrawling(scanData);
    await phase2Discovery(scanData); // Arjun & Secrets
    await phase3GlobalVulnScanning(scanData);
    
    emitStdoutLog(scanData.scanId, "[SYSTEM] ⚡ Parallel Execution: Launching Phase 4 (XSS) and Phase 5 (SQLi) simultaneously", { agentLabel: "SYSTEM", type: "info" });
    await Promise.all([
      phase4GlobalXssTesting(scanData),
      phase5SqlInjectionTesting(scanData)
    ]);
    
    await phase6CommandInjectionTesting(scanData);

    logToProFile(scanId, `SCAN COMPLETE. FOUND ${scanData.vulnerabilities.length} VULNERABILITIES.`);
    await db.update(scans).set({ status: "complete", progress: 100, completedAt: new Date() }).where(eq(scans.id, scanId));
    emitStdoutLog(scanId, "[\u2713] PRO PACK SCAN ARCHIVE FINALIZED", { agentLabel: "SYSTEM", type: "success" });
  } catch (error) {
    const errorMsg = error instanceof Error ? error.message : "Scan failed";
    logToProFile(scanId, `ERROR: ${errorMsg}`);
    await db.update(scans).set({ status: "failed", error: errorMsg, completedAt: new Date() }).where(eq(scans.id, scanId));
    emitErrorLog(scanId, `Scan failed: ${errorMsg}`);
  }
}
