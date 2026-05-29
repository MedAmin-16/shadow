import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { useWorkspaceSync } from "@/contexts/WorkspaceSyncContext";
import { Shield, FileText, Lock, CheckCircle2, Search, Clock } from "lucide-react";

interface AuditLog {
  id: string;
  timestamp: string;
  module: "RED-OPS" | "BLUE-GUARD" | "SYSTEM";
  action: string;
  status: "VERIFIED" | "SIGNED";
  hash: string;
}

const auditLogs: AuditLog[] = [
  {
    id: "LOG-PQ-8821",
    timestamp: new Date(Date.now() - 1000 * 60 * 5).toISOString(),
    module: "SYSTEM",
    action: "Neural-Sync: PQC Migration initiated for Legacy RSA-2048 nodes",
    status: "SIGNED",
    hash: "8f3e2b1c...9a0d"
  },
  {
    id: "LOG-FI-2290",
    timestamp: new Date(Date.now() - 1000 * 60 * 15).toISOString(),
    module: "BLUE-GUARD",
    action: "Financial Impact: Risk Assessment updated ($520k mitigated)",
    status: "VERIFIED",
    hash: "4d1a9c8b...e3f2"
  },
  {
    id: "LOG-AI-7742",
    timestamp: new Date(Date.now() - 1000 * 60 * 30).toISOString(),
    module: "RED-OPS",
    action: "AI-Remediation: Patch deployed for CVE-2024-X on Edge-Node-01",
    status: "SIGNED",
    hash: "1b2c3d4e...5f6a"
  },
  {
    id: "LOG-QS-1102",
    timestamp: new Date(Date.now() - 1000 * 60 * 45).toISOString(),
    module: "SYSTEM",
    action: "Quantum-Safe Handshake: NIST FIPS-203 protocol verified",
    status: "SIGNED",
    hash: "a1b2c3d4...e5f6"
  },
  {
    id: "LOG-AT-5581",
    timestamp: new Date(Date.now() - 1000 * 60 * 60).toISOString(),
    module: "RED-OPS",
    action: "Neural Attack Chainer: Multi-vector path mapped (Recon -> Exploit)",
    status: "SIGNED",
    hash: "f1e2d3c4...b5a6"
  },
  {
    id: "LOG-BG-9912",
    timestamp: new Date(Date.now() - 1000 * 60 * 90).toISOString(),
    module: "BLUE-GUARD",
    action: "Strategic Intelligence: Compliance gap reconciled (ISO 27001:2022)",
    status: "VERIFIED",
    hash: "9a8b7c6d...5e4f"
  },
  {
    id: "LOG-SM-3321",
    timestamp: new Date(Date.now() - 1000 * 60 * 120).toISOString(),
    module: "RED-OPS",
    action: "Stealth Morphing: Payload polymorphism enabled (WAF Bypass Active)",
    status: "SIGNED",
    hash: "2d3e4f5a...6b7c"
  },
  {
    id: "LOG-SY-4410",
    timestamp: new Date(Date.now() - 1000 * 60 * 150).toISOString(),
    module: "SYSTEM",
    action: "Infrastructure Sync: DNS Proxy handshake established",
    status: "SIGNED",
    hash: "c1d2e3f4...a5b6"
  },
  {
    id: "LOG-BG-2210",
    timestamp: new Date(Date.now() - 1000 * 60 * 180).toISOString(),
    module: "BLUE-GUARD",
    action: "Remediation Lab: Autonomous patch simulation completed",
    status: "VERIFIED",
    hash: "b9a8c7d6...e5f4"
  },
  {
    id: "LOG-PQ-1111",
    timestamp: new Date(Date.now() - 1000 * 60 * 210).toISOString(),
    module: "SYSTEM",
    action: "Audit Integrity: Ledger immutable state confirmed (PQC-Encrypted)",
    status: "SIGNED",
    hash: "7e8f9a0b...c1d2"
  }
];

export default function AuditTrail() {
  const { handleGlobalExport } = useWorkspaceSync();

  return (
    <div className="min-h-screen bg-[#020617] p-6 space-y-6">
      <div className="flex items-center justify-between">
        <div className="flex items-center gap-3">
          <div className="p-2 bg-emerald-500/10 rounded-lg border border-emerald-500/20">
            <Shield className="w-6 h-6 text-emerald-500" />
          </div>
          <div>
            <h1 className="text-2xl font-bold text-white tracking-tight">Enterprise Audit Trail</h1>
            <p className="text-xs text-slate-500 font-mono uppercase tracking-widest">Quantum-Resistant Immutable Ledger</p>
          </div>
        </div>
        <Button 
          variant="outline" 
          className="bg-emerald-500/10 border-emerald-500/30 text-emerald-400 hover:bg-emerald-500/20 hover:text-emerald-300 gap-2"
          onClick={() => handleGlobalExport()}
        >
          <FileText className="w-4 h-4" />
          Export Audit Log
        </Button>
      </div>

      <Card className="bg-slate-900/40 border-slate-800 backdrop-blur-md">
        <CardHeader className="flex flex-row items-center justify-between border-b border-slate-800/50 pb-4">
          <CardTitle className="text-sm font-semibold text-slate-300 flex items-center gap-2">
            <Clock className="w-4 h-4 text-emerald-500" />
            System Event Logs
          </CardTitle>
          <div className="flex items-center gap-4 text-[10px] text-slate-500 font-mono uppercase tracking-wider">
            <span>Filter: All Modules</span>
            <span className="text-emerald-500/50">|</span>
            <span>Ledger: Encrypted</span>
          </div>
        </CardHeader>
        <CardContent className="p-0">
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse">
              <thead>
                <tr className="bg-slate-950/50 text-slate-500 text-[10px] uppercase tracking-widest font-bold">
                  <th className="px-6 py-4 border-b border-slate-800/50">Timestamp</th>
                  <th className="px-6 py-4 border-b border-slate-800/50">Event ID</th>
                  <th className="px-6 py-4 border-b border-slate-800/50">Module</th>
                  <th className="px-6 py-4 border-b border-slate-800/50">Action Taken</th>
                  <th className="px-6 py-4 border-b border-slate-800/50 text-center">Status</th>
                  <th className="px-6 py-4 border-b border-slate-800/50">Cryptographic Hash</th>
                </tr>
              </thead>
              <tbody>
                {auditLogs.map((log) => (
                  <tr key={log.id} className="hover:bg-slate-800/20 transition-colors group">
                    <td className="px-6 py-4 border-b border-slate-800/50 text-xs text-slate-400 font-mono">
                      {new Date(log.timestamp).toLocaleTimeString([], { hour12: false })}
                    </td>
                    <td className="px-6 py-4 border-b border-slate-800/50 text-xs font-semibold text-slate-200">
                      {log.id}
                    </td>
                    <td className="px-6 py-4 border-b border-slate-800/50">
                      <Badge variant="outline" className={`
                        text-[10px] uppercase font-bold
                        ${log.module === 'RED-OPS' ? 'border-red-500/20 text-red-400 bg-red-500/5' : 
                          log.module === 'BLUE-GUARD' ? 'border-blue-500/20 text-blue-400 bg-blue-500/5' : 
                          'border-emerald-500/20 text-emerald-400 bg-emerald-500/5'}
                      `}>
                        {log.module}
                      </Badge>
                    </td>
                    <td className="px-6 py-4 border-b border-slate-800/50 text-sm text-slate-300">
                      {log.action}
                    </td>
                    <td className="px-6 py-4 border-b border-slate-800/50 text-center">
                      <div className="flex flex-col items-center gap-1">
                        <Badge className="bg-emerald-500/10 text-emerald-400 border-emerald-500/30 text-[9px] px-1.5 py-0">
                          {log.status}
                        </Badge>
                        <span className="text-[8px] text-emerald-500/50 font-bold tracking-tighter uppercase">PQC-SIGNED</span>
                      </div>
                    </td>
                    <td className="px-6 py-4 border-b border-slate-800/50 text-[10px] font-mono text-slate-500 group-hover:text-emerald-500/70 transition-colors">
                      {log.hash}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </CardContent>
      </Card>

      <div className="grid grid-cols-3 gap-6">
        <Card className="bg-slate-900/40 border-slate-800 p-4 space-y-2">
          <p className="text-[10px] text-slate-500 uppercase font-bold tracking-widest">Audit Integrity</p>
          <div className="flex items-center gap-3">
            <div className="p-2 bg-emerald-500/10 rounded-full">
              <Lock className="w-4 h-4 text-emerald-500" />
            </div>
            <p className="text-xl font-bold text-white">100% Secure</p>
          </div>
          <p className="text-[10px] text-emerald-500/60 font-mono italic">Validated by ML-KEM Kyber-1024</p>
        </Card>
        <Card className="bg-slate-900/40 border-slate-800 p-4 space-y-2">
          <p className="text-[10px] text-slate-500 uppercase font-bold tracking-widest">Verified Events</p>
          <div className="flex items-center gap-3">
            <div className="p-2 bg-blue-500/10 rounded-full">
              <CheckCircle2 className="w-4 h-4 text-blue-500" />
            </div>
            <p className="text-xl font-bold text-white">2,491 total</p>
          </div>
          <p className="text-[10px] text-blue-500/60 font-mono italic">Zero reconciliation gaps detected</p>
        </Card>
        <Card className="bg-slate-900/40 border-slate-800 p-4 space-y-2">
          <p className="text-[10px] text-slate-500 uppercase font-bold tracking-widest">Ledger Search</p>
          <div className="relative">
            <Search className="absolute left-2.5 top-2.5 h-3 w-3 text-slate-500" />
            <input 
              type="text" 
              placeholder="Search IDs or Hashes..." 
              className="w-full bg-slate-950/50 border border-slate-800 rounded-md py-2 pl-8 pr-4 text-[10px] text-slate-300 focus:outline-none focus:ring-1 focus:ring-emerald-500/50"
            />
          </div>
        </Card>
      </div>
    </div>
  );
}
