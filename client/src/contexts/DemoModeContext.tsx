import { createContext, useContext, type ReactNode } from "react";
import { useQuery } from "@tanstack/react-query";

interface DemoMetrics {
  isDemoMode: boolean;
  securityScore: number;
  riskExposure: number;
  threatLevel: string;
  completedScans: number;
  activeScans: number;
  totalVulnerabilities: number;
  criticalVulnerabilities: number;
  highVulnerabilities: number;
  mediumVulnerabilities: number;
  lowVulnerabilities: number;
  attackChainsDiscovered: number;
  lootItemsHarvested: number;
  shadowLogicFindings: number;
  securityAlerts: number;
  openAlerts: number;
  remediationTickets: number;
  appliedPatches: number;
  pendingPatches: number;
  activeInvestigations: number;
  mtdRotations: number;
  ashRestores: number;
  interdictionsBlocked: number;
  executiveReports: number;
  complianceScore: number;
  estimatedFinancialExposure: number;
  assetsMonitored: number;
  agentsDeployed: number;
  storyStage: string;
  storyProgress: number;
}

interface DemoStatus {
  enabled: boolean;
  version: string;
  story: string;
  badge: string;
}

interface DemoModeContextValue {
  isDemo: boolean;
  metrics: DemoMetrics | null;
  status: DemoStatus | null;
  isLoading: boolean;
}

const DemoModeContext = createContext<DemoModeContextValue>({
  isDemo: false,
  metrics: null,
  status: null,
  isLoading: true,
});

export function DemoModeProvider({ children }: { children: ReactNode }) {
  const { data: status, isLoading: statusLoading } = useQuery<DemoStatus>({
    queryKey: ["/api/demo/status"],
    staleTime: Infinity,
    retry: false,
  });

  const { data: metrics, isLoading: metricsLoading } = useQuery<DemoMetrics>({
    queryKey: ["/api/demo/metrics"],
    enabled: status?.enabled === true,
    staleTime: Infinity,
    retry: false,
  });

  return (
    <DemoModeContext.Provider
      value={{
        isDemo: status?.enabled ?? false,
        metrics: metrics ?? null,
        status: status ?? null,
        isLoading: statusLoading || metricsLoading,
      }}
    >
      {children}
    </DemoModeContext.Provider>
  );
}

export function useDemoMode() {
  return useContext(DemoModeContext);
}
