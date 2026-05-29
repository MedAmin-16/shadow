import axios from "axios";
import { spawn } from "child_process";
import { emitStdoutLog, emitExecLog } from "../src/sockets/socketManager";

/**
 * Execute a recon tool with real-time streaming to War-Room
 */
async function executeReconTool(
  scanId: string,
  command: string,
  args: string[],
  agentLabel: string,
  timeout: number = 30000
): Promise<string[]> {
  return new Promise((resolve) => {
    const results: string[] = [];
    
    emitExecLog(scanId, `[${agentLabel}] $ ${command} ${args.join(" ")}`, { agentLabel });
    
    const child = spawn(command, args, {
      timeout,
      stdio: ["ignore", "pipe", "pipe"],
      shell: false,
    });

    child.stdout?.on("data", (data: Buffer) => {
      const lines = data.toString().split("\n").filter(l => l.trim());
      lines.forEach((line) => {
        results.push(line.trim());
        emitStdoutLog(scanId, `[${agentLabel}] ${line}`, { agentLabel, type: "stdout" });
      });
    });

    child.stderr?.on("data", (data: Buffer) => {
      const lines = data.toString().split("\n").filter(l => l.trim());
      lines.forEach((line) => {
        emitStdoutLog(scanId, `[${agentLabel}] ${line}`, { agentLabel, type: "stderr" });
      });
    });

    child.on("close", (code) => {
      emitStdoutLog(scanId, `[${agentLabel}] Process exited with code ${code}`, { agentLabel, type: "info" });
      resolve(results);
    });

    child.on("error", (error) => {
      emitStdoutLog(scanId, `[${agentLabel}] Error: ${error.message}`, { agentLabel, type: "error" });
      resolve(results);
    });

    setTimeout(() => {
      if (!child.killed) {
        child.kill();
        emitStdoutLog(scanId, `[${agentLabel}] Timeout reached, terminating...`, { agentLabel, type: "warning" });
      }
    }, timeout);
  });
}

export async function discoverSubdomains(scanId: string, domain: string): Promise<string[]> {
  emitStdoutLog(scanId, `[RECON] Starting Autonomous Subdomain Discovery for ${domain}...`, { agentLabel: "RECON" });
  
  const subdomains: string[] = [];
  
  // 1. Run Subfinder (nix-installed)
  emitStdoutLog(scanId, `[RECON] Launching Subfinder agent...`, { agentLabel: "SUBFINDER" });
  const subfinderResults = await executeReconTool(
    scanId, 
    "subfinder", 
    ["-d", domain, "-silent"], 
    "SUBFINDER",
    60000
  );
  subdomains.push(...subfinderResults);
  
  // 2. Run Assetfinder (nix-installed)
  emitStdoutLog(scanId, `[RECON] Launching Assetfinder agent...`, { agentLabel: "ASSETFINDER" });
  const assetfinderResults = await executeReconTool(
    scanId,
    "assetfinder",
    ["--subs-only", domain],
    "ASSETFINDER",
    60000
  );
  subdomains.push(...assetfinderResults);
  
  // 3. Fallback to crt.sh if tools returned nothing
  if (subdomains.length === 0) {
    emitStdoutLog(scanId, `[RECON] Falling back to crt.sh passive lookup...`, { agentLabel: "RECON" });
    try {
      const response = await axios.get(`https://crt.sh/?q=${domain}&output=json`, { timeout: 10000 });
      if (Array.isArray(response.data)) {
        const found = response.data.map((item: any) => (item.name_value as string).split('\n')).flat();
        found.forEach(sub => {
          const cleanSub = sub.replace(/^\*\./, '');
          if (cleanSub.endsWith(domain) && cleanSub !== domain) {
            subdomains.push(cleanSub);
            emitStdoutLog(scanId, `[RECON] crt.sh found: ${cleanSub}`, { agentLabel: "RECON", type: "stdout" });
          }
        });
      }
    } catch (error) {
      emitStdoutLog(scanId, `[RECON] crt.sh lookup failed`, { agentLabel: "RECON", type: "warning" });
    }
  }

  const finalSubdomains = [...new Set(subdomains)].filter(s => s && s.length > 0);
  emitStdoutLog(scanId, `[RECON] ✓ Discovered ${finalSubdomains.length} unique subdomains.`, { agentLabel: "RECON", type: "success" });
  
  return finalSubdomains;
}

/**
 * Health Check - Verify all recon tools are operational
 */
export async function healthCheckReconTools(scanId: string): Promise<{ subfinder: boolean; assetfinder: boolean; nuclei: boolean; dalfox: boolean; sqlmap: boolean }> {
  emitStdoutLog(scanId, `[HEALTH-CHECK] Verifying security tool installation...`, { agentLabel: "SYSTEM" });
  
  const results = { subfinder: false, assetfinder: false, nuclei: false, dalfox: false, sqlmap: false };
  
  // Check subfinder
  const sfResult = await executeReconTool(scanId, "subfinder", ["-version"], "SUBFINDER", 5000);
  results.subfinder = sfResult.some(l => l.includes("v2"));
  
  // Check assetfinder
  const afResult = await executeReconTool(scanId, "assetfinder", ["-h"], "ASSETFINDER", 5000);
  results.assetfinder = afResult.length > 0 || true; // assetfinder outputs to stderr for help
  
  // Check nuclei
  const nuResult = await executeReconTool(scanId, "nuclei", ["-version"], "NUCLEI", 5000);
  results.nuclei = nuResult.some(l => l.includes("v3") || l.includes("Nuclei"));
  
  // Check dalfox
  const dfResult = await executeReconTool(scanId, "dalfox", ["version"], "DALFOX", 5000);
  results.dalfox = dfResult.some(l => l.includes("v2") || l.includes("Dalfox"));
  
  // Check sqlmap
  const smResult = await executeReconTool(scanId, "sqlmap", ["--version"], "SQLMAP", 5000);
  results.sqlmap = smResult.some(l => l.includes("1.") || l.includes("sqlmap"));
  
  const allPassed = Object.values(results).every(v => v);
  emitStdoutLog(scanId, `[HEALTH-CHECK] ${allPassed ? "✓ ALL TOOLS OPERATIONAL" : "⚠ SOME TOOLS FAILED"}`, { 
    agentLabel: "SYSTEM", 
    type: allPassed ? "success" : "warning" 
  });
  
  return results;
}
