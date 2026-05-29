export interface BreachMetrics {
  industry: string;
  avgCostPerRecord: number;
  avgRansomwareCost: number;
  avgDowntimeCostPerHour: number;
  detectionContainmentTime: number; // in days
  globalRevenuePcntFine: number; // GDPR max fine percentage
}

export const globalBreachData: BreachMetrics[] = [
  {
    industry: "finance",
    avgCostPerRecord: 212,
    avgRansomwareCost: 5970000,
    avgDowntimeCostPerHour: 450000,
    detectionContainmentTime: 233,
    globalRevenuePcntFine: 0.04,
  },
  {
    industry: "healthcare",
    avgCostPerRecord: 408,
    avgRansomwareCost: 4660000,
    avgDowntimeCostPerHour: 300000,
    detectionContainmentTime: 255,
    globalRevenuePcntFine: 0.04,
  },
  {
    industry: "technology",
    avgCostPerRecord: 170,
    avgRansomwareCost: 5200000,
    avgDowntimeCostPerHour: 250000,
    detectionContainmentTime: 210,
    globalRevenuePcntFine: 0.04,
  },
  {
    industry: "government",
    avgCostPerRecord: 115,
    avgRansomwareCost: 2500000,
    avgDowntimeCostPerHour: 150000,
    detectionContainmentTime: 280,
    globalRevenuePcntFine: 0.02,
  },
  {
    industry: "retail",
    avgCostPerRecord: 143,
    avgRansomwareCost: 3800000,
    avgDowntimeCostPerHour: 200000,
    detectionContainmentTime: 195,
    globalRevenuePcntFine: 0.04,
  },
  {
    industry: "manufacturing",
    avgCostPerRecord: 161,
    avgRansomwareCost: 4900000,
    avgDowntimeCostPerHour: 350000,
    detectionContainmentTime: 220,
    globalRevenuePcntFine: 0.04,
  },
];

export const getBreachMetrics = (industry: string): BreachMetrics => {
  return (
    globalBreachData.find((b) => b.industry === industry) || globalBreachData[2]
  ); // Default to tech
};
