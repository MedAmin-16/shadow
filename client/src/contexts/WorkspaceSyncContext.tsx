import { useState, createContext, useContext, useCallback, useEffect } from 'react';
import { useQuery } from '@tanstack/react-query';
import { Vulnerability, DbScan } from '@shared/schema';
import { useForensic } from './ForensicContext';

type WorkspaceType = "red-ops" | "blue-guard" | null;

interface ScanResult {
  id: string;
  agent: string;
  target: string;
  findings: any[];
  timestamp: string;
  status: "pending" | "running" | "completed" | "failed";
}

interface DefenseTicket {
  id: string;
  title: string;
  businessImpact: string;
  estimatedCost: number;
  remediationSteps: string[];
  severity: string;
  status: "open" | "in_progress" | "resolved";
  source: string;
  createdAt: string;
  priority: "P1" | "P2" | "P3" | "P4";
}

interface LiveVulnerability {
  id: string;
  title: string;
  severity: string;
  category?: string;
  description?: string;
  source: string;
  target: string;
  timestamp: string;
}

interface WorkspaceSyncContextType {
  vulnerabilities: Vulnerability[];
  liveVulnerabilities: LiveVulnerability[];
  activeScans: DbScan[];
  scanResults: ScanResult[];
  defenseTickets: DefenseTicket[];
  currentWorkspace: WorkspaceType;
  setCurrentWorkspace: (workspace: WorkspaceType) => void;
  quantumActive: boolean;
  toggleQuantum: (active: boolean) => void;
  githubConnected: boolean;
  setGithubStatus: (connected: boolean) => void;
  dnsActive: boolean;
  setDnsStatus: (active: boolean) => void;
  metrics: {
    totalVulnerabilities: number;
    criticalCount: number;
    highCount: number;
    mediumCount: number;
    lowCount: number;
    securityScore: number;
    riskExposure: number;
    complianceScore: number;
    patchedCount: number;
    meanTimeToRemediate: number;
    openTickets: number;
  };
  addVulnerability: (vuln: LiveVulnerability) => void;
  addScanResult: (result: ScanResult) => void;
  translateToBusinessTerms: (vuln: any) => DefenseTicket;
  startScan: (target: string, scanType: string, agents: string[]) => void;
  exportExecutiveReport: () => void;
  handleGlobalExport: () => void;
  syncStatus: "synced" | "syncing" | "error";
  lastSyncTime: string | null;
}

const WorkspaceSyncContext = createContext<WorkspaceSyncContextType | undefined>(undefined);

export function WorkspaceSyncProvider({ children }: { children: React.ReactNode }) {
  const [currentWorkspace, setCurrentWorkspace] = useState<WorkspaceType>(null);
  const [liveVulnerabilities, setLiveVulnerabilities] = useState<LiveVulnerability[]>([]);
  const [scanResults, setScanResults] = useState<ScanResult[]>([]);
  const [quantumActive, setQuantumActive] = useState(true);
  const [githubConnected, setGithubConnected] = useState(true);
  const [dnsActive, setDnsActive] = useState(true);
  const [syncStatus, setSyncStatus] = useState<"synced" | "syncing" | "error">("synced");
  const [lastSyncTime, setLastSyncTime] = useState<string | null>(new Date().toISOString());

  useEffect(() => {
    const savedQuantum = localStorage.getItem('shadowtwin_quantum_active');
    const savedGithub = localStorage.getItem('shadowtwin_github_connected');
    const savedDns = localStorage.getItem('shadowtwin_dns_active');
    
    if (savedQuantum === 'false') setQuantumActive(false);
    if (savedGithub === 'false') setGithubConnected(false);
    if (savedDns === 'false') setDnsActive(false);
  }, []);

  const toggleQuantum = useCallback((active: boolean) => {
    setQuantumActive(active);
    localStorage.setItem('shadowtwin_quantum_active', active ? 'true' : 'false');
  }, []);

  const setGithubStatus = useCallback((connected: boolean) => {
    setGithubConnected(connected);
    localStorage.setItem('shadowtwin_github_connected', connected ? 'true' : 'false');
  }, []);

  const setDnsStatus = useCallback((active: boolean) => {
    setDnsActive(active);
    localStorage.setItem('shadowtwin_dns_active', active ? 'true' : 'false');
  }, []);

  const { data: vulnerabilities = [] } = useQuery<Vulnerability[]>({
    queryKey: ['/api/dashboard/vulnerabilities'],
  });

  const { data: scans = [] } = useQuery<DbScan[]>({
    queryKey: ['/api/scans'],
  });

  const activeScans = scans.filter(s => s.status === 'in_progress');

  const allVulns = [...vulnerabilities, ...liveVulnerabilities.map(v => ({
    ...v,
    scanId: 'live',
    userId: 'current',
    discoveredAt: new Date(v.timestamp),
    isArchived: false
  }))];

  const criticalCount = allVulns.filter(v => v.severity === 'critical').length;
  const highCount = allVulns.filter(v => v.severity === 'high').length;
  const mediumCount = allVulns.filter(v => v.severity === 'medium').length;
  const lowCount = allVulns.filter(v => v.severity === 'low').length;
  const securityScore = Math.max(0, 100 - (criticalCount * 15) - (highCount * 5) - (mediumCount * 2));
  const riskExposure = (criticalCount * 50000) + (highCount * 15000) + (mediumCount * 5000);
  const complianceScore = 85;

  const translateToBusinessTerms = useCallback((vuln: any): DefenseTicket => {
    const priorityMap: Record<string, "P1" | "P2" | "P3" | "P4"> = {
      critical: "P1", high: "P2", medium: "P3", low: "P4"
    };

    return {
      id: `DT-${Date.now()}-${Math.random().toString(36).substr(2, 9)}`,
      title: `Defense Ticket: ${vuln.title}`,
      businessImpact: "Critical infrastructure risk",
      estimatedCost: 50000,
      remediationSteps: ["Isolate", "Patch", "Verify"],
      severity: vuln.severity,
      status: 'open',
      source: vuln.source || 'shadowlogic',
      createdAt: new Date().toISOString(),
      priority: priorityMap[vuln.severity] || "P3"
    };
  }, []);

  const defenseTickets = [...vulnerabilities, ...liveVulnerabilities].map(v => translateToBusinessTerms(v));

  const handleGlobalExport = useCallback(() => {
    window.alert('Initializing Global Intelligence Engine... Gathering multi-module data for Master Report.');

    const displayRisk = riskExposure > 0 ? `$${(riskExposure / 1000).toFixed(0)}K` : "Optimized";
    const quantumStatus = quantumActive ? "CRYSTALS-KYBER (PQC) ACTIVE" : "STANDARD RSA-2048";
    const infraStatus = githubConnected ? "CONNECTED" : "OFFLINE";
    const dnsStatusText = dnsActive ? "PROTECTED" : "BYPASS";

    const reportHtml = `
      <!DOCTYPE html>
      <html>
        <head>
          <title>ShadowTwin Master Intelligence Report</title>
          <style>
            @import url('https://fonts.googleapis.com/css2?family=Inter:wght@400;600;700;800&display=swap');
            body { background: #020617; color: #f8fafc; font-family: 'Inter', sans-serif; margin: 0; padding: 0; line-height: 1.5; }
            .page { min-height: 297mm; padding: 40px; box-sizing: border-box; page-break-after: always; position: relative; }
            .header { border-bottom: 2px solid #10b981; padding-bottom: 20px; margin-bottom: 30px; display: flex; justify-content: space-between; align-items: center; }
            .brand { color: #10b981; font-size: 28px; font-weight: 800; text-transform: uppercase; margin: 0; }
            .brand-sub { color: #64748b; font-size: 10px; font-weight: 600; letter-spacing: 2px; }
            .meta { text-align: right; }
            .meta-label { color: #64748b; font-size: 10px; font-weight: 700; text-transform: uppercase; }
            .section { border-radius: 12px; padding: 25px; margin-bottom: 30px; background: rgba(255, 255, 255, 0.02); border: 1px solid rgba(255, 255, 255, 0.05); }
            .section-title { font-size: 20px; font-weight: 800; color: #10b981; margin-bottom: 20px; border-bottom: 1px solid rgba(16, 185, 129, 0.2); padding-bottom: 10px; }
            .grid { display: grid; grid-template-columns: 1fr 1fr; gap: 20px; }
            .card { background: rgba(0,0,0,0.3); padding: 20px; border-radius: 8px; border: 1px solid rgba(255,255,255,0.05); }
            .card-label { color: #64748b; font-size: 10px; text-transform: uppercase; }
            .card-value { color: #f8fafc; font-size: 32px; font-weight: 800; margin-top: 5px; }
            .vuln-list { font-family: monospace; font-size: 12px; }
            .vuln-item { padding: 10px; border-bottom: 1px solid rgba(255,255,255,0.05); display: flex; justify-content: space-between; }
            .severity-critical { color: #ef4444; }
            .footer { position: absolute; bottom: 40px; left: 40px; right: 40px; border-top: 1px solid rgba(255,255,255,0.1); padding-top: 20px; display: flex; justify-content: space-between; color: #64748b; font-size: 10px; font-weight: 700; }
            @media print { body { background: white; color: black; } .section, .card { border: 1px solid #ddd; background: none; color: black; } .card-value { color: black; } .brand { color: black; } }
          </style>
        </head>
        <body>
          <div class="page">
            <div class="header">
              <div><h1 class="brand">ShadowTwin</h1><p class="brand-sub">GLOBAL MASTER INTELLIGENCE</p></div>
              <div class="meta"><p class="meta-label">Classification: TOP SECRET</p><p class="meta-value">${new Date().toLocaleDateString()}</p></div>
            </div>
            <div class="section">
              <h2 class="section-title">PAGE 1: EXECUTIVE SUMMARY</h2>
              <div class="grid">
                <div class="card"><p class="card-label">Global Security Score</p><p class="card-value">${securityScore}/100</p></div>
                <div class="card"><p class="card-label">Financial Risk Exposure</p><p class="card-value" style="color: #ef4444;">${displayRisk}</p></div>
              </div>
              <p style="margin-top: 30px; font-size: 14px; color: #94a3b8;">This master report aggregates intelligence from Red-Ops offensive operations, Blue-Guard strategic defense, and infrastructure sync status. System is currently monitoring ${allVulns.length} vulnerabilities across active environments.</p>
            </div>
            <div class="footer"><div>CONFIDENTIAL | SHADOWTWIN MASTER AUDIT</div><div>PAGE 01 / 04</div></div>
          </div>
          <div class="page">
            <div class="header">
              <div><h1 class="brand">Red-Ops</h1><p class="brand-sub">OFFENSIVE THREAT LANDSCAPE</p></div>
            </div>
            <div class="section">
              <h2 class="section-title">PAGE 2: THREAT INTELLIGENCE & ATTRIBUTION</h2>
              <div class="card" style="margin-bottom: 20px;"><p class="card-label">Active Scans Running</p><p class="card-value">${activeScans.length}</p></div>
              <div class="vuln-list">
                <p style="font-weight: 800; color: #ef4444; margin-bottom: 10px;">[TOP CRITICAL THREATS]</p>
                ${allVulns.filter(v => v.severity === 'critical').slice(0, 8).map(v => `
                  <div class="vuln-item"><span>${v.title}</span><span class="severity-critical">CRITICAL</span></div>
                `).join('')}
              </div>
            </div>
            <div class="footer"><div>CONFIDENTIAL | RED-OPS INTELLIGENCE</div><div>PAGE 02 / 04</div></div>
          </div>
          <div class="page">
            <div class="header">
              <div><h1 class="brand">Blue-Guard</h1><p class="brand-sub">DEFENSIVE STRATEGY & QUANTUM AUDIT</p></div>
            </div>
            <div class="section">
              <h2 class="section-title">PAGE 3: DEFENSE TICKETS & QUANTUM STATUS</h2>
              <div class="grid">
                <div class="card"><p class="card-label">Open Defense Tickets</p><p class="card-value">${defenseTickets.filter(t => t.status === 'open').length}</p></div>
                <div class="card"><p class="card-label">Quantum Resilience</p><p class="card-value" style="font-size: 18px; color: #10b981;">${quantumStatus}</p></div>
              </div>
            </div>
            <div class="footer"><div>CONFIDENTIAL | BLUE-GUARD AUDIT</div><div>PAGE 03 / 04</div></div>
          </div>
          <div class="page">
            <div class="header">
              <div><h1 class="brand">Infrastructure</h1><p class="brand-sub">SYSTEM CONNECTIVITY & SYNC</p></div>
            </div>
            <div class="section">
              <h2 class="section-title">PAGE 4: HYBRID INFRASTRUCTURE STATUS</h2>
              <div class="grid">
                <div class="card"><p class="card-label">GitHub Integration</p><p class="card-value" style="color: ${githubConnected ? '#10b981' : '#ef4444'};">${infraStatus}</p></div>
                <div class="card"><p class="card-label">DNS Proxy Protection</p><p class="card-value" style="color: ${dnsActive ? '#10b981' : '#f59e0b'};">${dnsStatusText}</p></div>
              </div>
            </div>
            <div class="footer"><div>CONFIDENTIAL | INFRASTRUCTURE STATUS</div><div>PAGE 04 / 04</div></div>
          </div>
          <script>window.onload = function() { setTimeout(() => { window.print(); }, 1500); };</script>
        </body>
      </html>
    `;

    const printWindow = window.open('', '_blank');
    if (printWindow) {
      printWindow.document.write(reportHtml);
      printWindow.document.close();
    }
  }, [allVulns, activeScans, defenseTickets, securityScore, riskExposure, quantumActive, githubConnected, dnsActive]);

  const exportExecutiveReport = useCallback(() => {
    handleGlobalExport();
  }, [handleGlobalExport]);

  const addVulnerability = useCallback((vuln: LiveVulnerability) => {
    setLiveVulnerabilities(prev => [...prev, vuln]);
  }, []);

  const addScanResult = useCallback((result: ScanResult) => {
    setScanResults(prev => [...prev, result]);
  }, []);

  const { triggerIncident } = useForensic();

  const startScan = useCallback((target: string, scanType: string, agents: string[]) => {
    const scanId = `SCAN-${Date.now()}`;
    setScanResults(prev => [...prev, { id: scanId, agent: agents.join(", "), target, findings: [], timestamp: new Date().toISOString(), status: "running" }]);
    triggerIncident({ target, scanType });
  }, [triggerIncident]);

  const metrics = {
    totalVulnerabilities: allVulns.length,
    criticalCount,
    highCount,
    mediumCount,
    lowCount,
    securityScore,
    riskExposure,
    complianceScore,
    patchedCount: vulnerabilities.filter(v => (v as any).status === 'patched').length,
    meanTimeToRemediate: 4.2,
    openTickets: defenseTickets.filter(t => t.status === 'open').length
  };

  return (
    <WorkspaceSyncContext.Provider value={{
      vulnerabilities, liveVulnerabilities, activeScans, scanResults, defenseTickets,
      currentWorkspace, setCurrentWorkspace, quantumActive, toggleQuantum,
      githubConnected, setGithubStatus, dnsActive, setDnsStatus, metrics,
      addVulnerability, addScanResult, translateToBusinessTerms, startScan,
      exportExecutiveReport, handleGlobalExport,
      syncStatus, lastSyncTime
    }}>
      {children}
    </WorkspaceSyncContext.Provider>
  );
}

export const useWorkspaceSync = () => {
  const context = useContext(WorkspaceSyncContext);
  if (!context) throw new Error('useWorkspaceSync must be used within WorkspaceSyncProvider');
  return context;
};
