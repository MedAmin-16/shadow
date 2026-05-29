import { createContext, useContext, useState, useCallback, ReactNode } from "react";
import { useToast } from "@/hooks/use-toast";

export type OperationState = "IDLE" | "RECON" | "ANALYSIS" | "EXPLOIT" | "FINALIZING" | "HALTED";

interface OperationData {
  reconData?: any;
  analysisResults?: any;
  exploitFindings?: any;
  error?: string;
}

interface OperationStateContextType {
  state: OperationState;
  data: OperationData;
  progress: number;
  startOperation: (target: string) => void;
  stopOperation: () => void;
  updateData: (updates: Partial<OperationData>) => void;
  transitionTo: (nextState: OperationState) => void;
  haltOperation: (error: string) => void;
}

const OperationStateContext = createContext<OperationStateContextType | undefined>(undefined);

export function OperationStateProvider({ children }: { children: ReactNode }) {
  const [state, setState] = useState<OperationState>("IDLE");
  const [data, setData] = useState<OperationData>({});
  const [progress, setProgress] = useState(0);
  const { toast } = useToast();

  const haltOperation = useCallback((error: string) => {
    setState("HALTED");
    setData(prev => ({ ...prev, error }));
    toast({
      title: "OPERATION HALTED",
      description: error,
      variant: "destructive",
    });
  }, [toast]);

  const updateData = useCallback((updates: Partial<OperationData>) => {
    setData(prev => ({ ...prev, ...updates }));
  }, []);

  const transitionTo = useCallback((nextState: OperationState) => {
    setState(nextState);
    // Auto-update progress based on state
    const progressMap: Record<OperationState, number> = {
      IDLE: 0,
      RECON: 20,
      ANALYSIS: 50,
      EXPLOIT: 80,
      FINALIZING: 95,
      HALTED: 100,
    };
    setProgress(progressMap[nextState]);
  }, []);

  const startOperation = useCallback(async (target: string) => {
    setState("RECON");
    setProgress(10);
    setData({});
    
    // Sequential Execution Simulation (31 modules across 5 states)
    // In a production environment, these would be individual socket-driven events
    
    // 1. RECON STATE (Modules 1-8: Subfinder, Assetfinder, etc.)
    setTimeout(() => {
      console.log("RECON complete, saving discovery data to global store");
      const reconResults = { 
        subdomains: ["api.target.io", "dev.target.io", "staging.target.io"], 
        ip_ranges: ["192.168.1.0/24"],
        tech_stack: ["Nginx", "Node.js", "PostgreSQL"]
      };
      updateData({ reconData: reconResults });
      transitionTo("ANALYSIS");

      // 2. ANALYSIS STATE (Modules 9-20: Nuclei, Custom Vuln Scanners)
      setTimeout(() => {
        // Real-time Data Passing: Analysis reads Recon data
        console.log(`ANALYSIS reading recon data for ${reconResults.subdomains.length} targets`);
        const analysisResults = { 
          vulnerabilities: [
            { id: "VULN-01", type: "SQLi", severity: "CRITICAL", path: "/api/v1/user" },
            { id: "VULN-02", type: "Broken Auth", severity: "HIGH", path: "/admin/login" }
          ],
          attack_surface_score: 78
        };
        updateData({ analysisResults });
        transitionTo("EXPLOIT");

        // 3. EXPLOIT STATE (Modules 21-28: SQLMap, Dalfox, Chaos Engine)
        // Sequential Execution: Chaos Engine triggers only after Analysis reports CRITICAL/HIGH success
        setTimeout(() => {
          const hasCritical = analysisResults.vulnerabilities.some(v => v.severity === "CRITICAL");
          if (hasCritical) {
            console.log("CRITICAL vulnerability confirmed. Triggering Chaos Engine for post-exploitation...");
            updateData({ 
              exploitFindings: { 
                status: "Success", 
                evidence: "Admin session hijacked",
                chaos_findings: ["Persistence established", "Credential vault decrypted"]
              } 
            });
            transitionTo("FINALIZING");
          } else {
            console.log("No critical vulnerabilities found. Skipping Chaos Engine.");
            transitionTo("FINALIZING");
          }

          // 4. FINALIZING STATE (Modules 29-31: Reporter, Cleanup)
          setTimeout(() => {
            transitionTo("IDLE");
            toast({ 
              title: "OPERATION COMPLETE", 
              description: "All 31 offensive modules executed. Executive report generated.",
            });
          }, 3000);
        }, 5000);
      }, 5000);
    }, 4000);
  }, [transitionTo, updateData, toast]);

  const stopOperation = useCallback(() => {
    setState("IDLE");
    setProgress(0);
    setData({});
  }, []);

  return (
    <OperationStateContext.Provider 
      value={{ 
        state, 
        data, 
        progress, 
        startOperation, 
        stopOperation, 
        updateData, 
        transitionTo,
        haltOperation
      }}
    >
      {children}
    </OperationStateContext.Provider>
  );
}

export function useOperationState() {
  const context = useContext(OperationStateContext);
  if (context === undefined) {
    throw new Error("useOperationState must be used within an OperationStateProvider");
  }
  return context;
}
