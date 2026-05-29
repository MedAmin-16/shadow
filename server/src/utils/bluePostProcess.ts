export const bluePostProcessMap: Record<string, string> = {
  "DISCOVERY": "IDENTIFY_ASSET",
  "SCANNING": "TRAFFIC_ANALYSIS",
  "VULNERABILITY": "RISK_ASSESSMENT",
  "EXPLOIT": "INTERCEPT",
  "EXFILTRATION": "DATA_ISOLATION",
  "LATERAL_MOVEMENT": "SEGMENTATION_LOCK",
  "STEALTH": "ANOMALY_DETECTION",
  "SUCCESS": "QUARANTINE",
  "FAILURE": "LOG_INCIDENT"
};

export const getBlueResponse = (redState: string): string => {
  return bluePostProcessMap[redState.toUpperCase()] || "MONITOR";
};
