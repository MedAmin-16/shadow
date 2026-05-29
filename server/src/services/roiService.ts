import { getBreachMetrics } from "./breachMetrics";

export interface RoiMetrics {
  avoidedCosts: number;
  protectionCost: number;
  resilienceRoi: number;
}

export class RoiService {
  private static readonly PROTECTION_FEE_MONTHLY = 12500; // Hypothetical cost of the platform

  static calculateAvoidedCosts(
    industry: string,
    blockedIps: number,
    neutralizedAnomalies: number,
  ): number {
    const metrics = getBreachMetrics(industry);

    // Every blocked IP = Estimated saving from potential DDOS downtime (assuming 0.1% chance of actual downtime per IP)
    const ddosSaving = blockedIps * 0.001 * metrics.avgDowntimeCostPerHour * 2; // Average 2 hours downtime

    // Every neutralized anomaly = Estimated saving from Account Takeover (ATO)
    // Assuming 5% of anomalies lead to ATO, and each ATO costs 1000 records
    const atoSaving = neutralizedAnomalies * 0.05 * 1000 * metrics.avgCostPerRecord;

    return ddosSaving + atoSaving;
  }

  static getRoi(avoidedCosts: number): RoiMetrics {
    const protectionCost = this.PROTECTION_FEE_MONTHLY;
    const resilienceRoi = avoidedCosts > 0 ? (avoidedCosts / protectionCost) * 100 : 0;

    return {
      avoidedCosts,
      protectionCost,
      resilienceRoi,
    };
  }
}
