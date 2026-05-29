import { storage } from "./storage";
import { IS_DEMO_MODE } from "./pro_auth_engine";
import { insertShadowFindingSchema, type ShadowFinding } from "../shared/schema";

export class DemoSyncEngine {
  private static instance: DemoSyncEngine;
  private active: boolean = false;
  private stage: 'trace' | 'red' | 'blue' | 'idle' = 'idle';

  static getInstance() {
    if (!DemoSyncEngine.instance) {
      DemoSyncEngine.instance = new DemoSyncEngine();
    }
    return DemoSyncEngine.instance;
  }

  async startGlobalScan() {
    if (!IS_DEMO_MODE) return;
    if (process.env.ALLOW_DEMO_SEEDING !== "true") {
      console.log("[DemoSyncEngine] Blocked: ALLOW_DEMO_SEEDING is not 'true'. Set env var to enable live simulation.");
      return;
    }
    this.active = true;
    
    // Stage 1: Trace (Network Mapping)
    this.stage = 'trace';
    await this.simulateTrace();

    // Stage 2: Red (Attacking)
    this.stage = 'red';
    await this.simulateRed();

    // Stage 3: Blue (Defending/Logging)
    this.stage = 'blue';
    await this.simulateBlue();

    this.active = false;
    this.stage = 'idle';
  }

  private async simulateTrace() {
    const nodes = [
      { id: "Gateway-01", type: "router", ip: "10.0.0.1", label: "External Firewall" },
      { id: "Internal-Server-01", type: "server", ip: "10.0.0.10", vulnerable: true, parent: "Gateway-01", label: "Internal Server" },
      { id: "SRV-DB-01", type: "database", ip: "10.0.0.20", parent: "Internal-Server-01", label: "Production DB" },
      { id: "Cloud-Storage-Primary", type: "cloud", ip: "S3-Bucket-US-East", vulnerable: true, parent: "Gateway-01", label: "Cloud-Storage" },
      { id: "Workstation-Admin", type: "desktop", ip: "10.0.0.50", parent: "Gateway-01", label: "Admin Terminal" },
      { id: "IoT-Sensor-Node", type: "iot", ip: "10.0.0.99", vulnerable: true, parent: "Workstation-Admin", label: "IoT Controller" }
    ];

    for (const node of nodes) {
      await storage.createShadowFinding({
        userId: "demo-user",
        scanId: "demo-scan",
        type: "RECON",
        severity: node.vulnerable ? "CRITICAL" : "INFO",
        description: `Discovered node: ${node.label} (${node.ip})`,
        findingType: "node",
        data: node,
        metadata: { source: "Autonomous Discovery", parent: node.parent },
        target: node.id
      } as any);
      await new Promise(r => setTimeout(r, 600));
    }
  }

  private async simulateRed() {
    const attacks = ["FGSM_PAYLOAD", "GHOST_SWARM", "NEURAL_POISON", "SHADOW_CLONE"];
    for (const attack of attacks) {
      if (attack === "SHADOW_CLONE") {
        for (let i = 1; i <= 5; i++) {
          await storage.createShadowFinding({
            type: "EXPLOIT",
            severity: "MEDIUM",
            description: `Shadow-Clone Worker #${i} spawned from primary node`,
            details: { parent: "SRV-Web-01", workerId: i },
            metadata: { engine: "Chaos Engine", parent: "SRV-Web-01" },
            target: `Worker-${i}`,
            findingType: "worker"
          } as any);
          await new Promise(r => setTimeout(r, 200));
        }
      }
      
      // Self-Healing Simulation: Randomly trigger a 'Node Blocked' event
      if (Math.random() > 0.5) {
        await storage.createShadowFinding({
          type: "DEFENSE",
          severity: "HIGH",
          description: "NODE_BLOCK_DETECTED: Firewall auto-segmentation active.",
          details: { target: "SRV-Web-01", reason: "Excessive Traffic" },
          metadata: { source: "Sentinel-IDS" },
          target: "SRV-Web-01",
          findingType: "alert"
        } as any);
        await new Promise(r => setTimeout(r, 800));
        await storage.createShadowFinding({
          type: "PATCH",
          severity: "INFO",
          description: "SELF_HEALING: Deploying fresh container instance with new IP.",
          details: { oldIp: "192.168.1.10", newIp: `192.168.1.${Math.floor(Math.random() * 254)}` },
          metadata: { source: "Blue-Guard" },
          target: "SRV-Web-01",
          findingType: "patch"
        } as any);
      }

      await storage.createShadowFinding({
        type: "EXPLOIT",
        severity: "CRITICAL",
        description: `Adversarial attack sequence: ${attack}`,
        details: { vector: attack, status: "SUCCESS" },
        metadata: { engine: "Chaos Engine" },
        target: "SRV-Web-01",
        findingType: "exploit"
      } as any);
      await new Promise(r => setTimeout(r, 1200));
    }
  }

  private async simulateBlue() {
    await storage.createShadowFinding({
      type: "PATCH",
      severity: "LOW",
      description: "Self-healing module engaged. Rotating IP for compromised node.",
      details: { action: "IP_ROTATION", target: "SRV-Web-01" },
      metadata: { source: "Blue-Guard" },
      target: "SRV-Web-01",
      findingType: "patch"
    } as any);
  }

  getStatus() {
    return { active: this.active, stage: this.stage };
  }
}

export const demoSyncEngine = DemoSyncEngine.getInstance();
