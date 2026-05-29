import { ShadowLogic } from "./shadow-logic";
import { storage } from "./storage";
import { randomUUID } from "crypto";

async function runAudit() {
  const adminUser = await storage.getUserByUsername("admin") || { id: "system-admin" };
  const scanId = randomUUID();
  
  // Create a placeholder scan record if needed
  await storage.createScan({
    target: "Internal Business Logic Audit",
    userId: adminUser.id as string,
    status: "in_progress",
    scanType: "shadow_logic",
    progress: 0,
  });

  const auditor = new ShadowLogic(adminUser.id as string, scanId);
  await auditor.executeAllVectors();
  
  process.exit(0);
}

runAudit().catch(err => {
  console.error("Audit failed:", err);
  process.exit(1);
});
