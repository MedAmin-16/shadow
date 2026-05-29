import { useQuery } from "@tanstack/react-query";
import type { PlanLevel, FeatureId, GatedAgentId } from "@shared/schema";

interface FeatureAccessResponse {
  success: boolean;
  planLevel: PlanLevel;
  features: FeatureId[];
  agents: GatedAgentId[];
  monitoringFrequency: "none" | "weekly" | "daily";
  maxScansPerMonth: number;
}

export function useFeatureAccess() {
  return useQuery<FeatureAccessResponse>({
    queryKey: ["/api/features/access"],
    retry: false,
    staleTime: 60000,
  });
}

export function useHasFeature(feature: FeatureId): boolean {
  const { data } = useFeatureAccess();
  if (!data) return false;
  return data.features.includes(feature);
}

export function useHasAgent(agent: GatedAgentId): boolean {
  const { data } = useFeatureAccess();
  if (!data) return false;
  return data.agents.includes(agent);
}

export function usePlanLevel(): PlanLevel | undefined {
  const { data } = useFeatureAccess();
  return data?.planLevel;
}

export function getRequiredPlan(feature: FeatureId): "STANDARD" | "ULTIMATE" {
  const ultimateFeatures: FeatureId[] = [
    "ai_threat_intel",
    "database_sandbox", 
    "ai_remediation",
    "compliance_reports",
    "phishing_simulation",
    "daily_monitoring",
    "rl_exploiter",
    "autonomous_defense",
    "cloud_security",
    "visual_attack_path",
    "weekly_monitoring",
    "exploiter_agent",
    "prophet_agent",
    "shadow_logic",
    "waf_automation",
  ];

  if (ultimateFeatures.includes(feature)) return "ULTIMATE";
  return "STANDARD";
}
