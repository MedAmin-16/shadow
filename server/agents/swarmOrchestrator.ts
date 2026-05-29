import { nanoid } from "nanoid";
import { emitTerminalLog } from "../src/sockets/socketManager";

export type AgentRole = "recon" | "infiltration" | "privilege" | "xss";

export interface SwarmRequest {
  url: string;
  role: AgentRole;
  priority: number;
}

export interface SharedSession {
  id: string;
  token: string;
  status: "active" | "burnt";
  lastUsed: number;
}

export class SwarmOrchestrator {
  private static instance: SwarmOrchestrator;
  private requestQueue: SwarmRequest[] = [];
  private activeRequests: number = 0;
  private readonly MAX_CONCURRENT = 5;
  private readonly RATE_LIMIT_MS = 500;
  private subdomains: Set<string> = new Set();
  
  // Stealth & Rotation State (Multi-Token Rotation)
  public activeTokens: SharedSession[] = [];
  private currentTokenIndex: number = 0;
  private isRecovering: boolean = false;
  private strategicDirectives: string[] = [];

  private constructor() {}

  public static getInstance(): SwarmOrchestrator {
    if (!SwarmOrchestrator.instance) {
      SwarmOrchestrator.instance = new SwarmOrchestrator();
    }
    return SwarmOrchestrator.instance;
  }

  public issueStrategicDirective(scanId: string, directive: string) {
    this.strategicDirectives.push(directive);
    this.broadcast(scanId, "action", `\x1b[35m[PROPHET-DIRECTIVE]\x1b[0m ${directive}`);
    // Prioritize requests matching the directive
    this.reorderQueueBasedOnDirective(directive);
  }

  private reorderQueueBasedOnDirective(directive: string) {
    const directiveLower = directive.toLowerCase();
    this.requestQueue.sort((a, b) => {
      const aMatch = directiveLower.includes(a.role) || directiveLower.includes(a.url);
      const bMatch = directiveLower.includes(b.role) || directiveLower.includes(b.url);
      if (aMatch && !bMatch) return -1;
      if (!aMatch && bMatch) return 1;
      return 0;
    });
  }

  public registerSubdomain(scanId: string, subdomain: string) {
    if (!this.subdomains.has(subdomain)) {
      this.subdomains.add(subdomain);
      this.broadcast(scanId, "discovery", `[RECON-AGENT] New subdomain inherited: ${subdomain}. Swarming all agents.`);
      this.queueSwarm(subdomain);
    }
  }

  public shareSession(scanId: string, token: string) {
    const session: SharedSession = {
      id: nanoid(),
      token,
      status: "active",
      lastUsed: Date.now()
    };
    
    this.activeTokens.push(session);
    
    // Maintain at least 3 valid tokens if possible
    this.broadcast(scanId, "success", `[PRIVILEGE-AGENT] New identity synthesized. Active identities: ${this.activeTokens.length}/3`);
    
    // Global Broadcast of updated shared state
    this.broadcast(scanId, "action", `[SWARM-BRAIN] Broadcasting updated session matrix to all active agents.`);
  }

  public getNextToken(): string | null {
    if (this.activeTokens.length === 0) return null;
    
    // Round-Robin Rotation
    const session = this.activeTokens[this.currentTokenIndex];
    this.currentTokenIndex = (this.currentTokenIndex + 1) % this.activeTokens.length;
    session.lastUsed = Date.now();
    return session.token;
  }

  public async handleResponse(scanId: string, status: number) {
    // 1. Monitor & Detect: Intercept 401/403
    if (status === 401 || status === 403) {
      this.broadcast(scanId, "warning", `[SWARM-BRAIN] TOKEN_EXPIRED (Status ${status}). Identity compromised. Triggering recovery protocol.`);
      
      // Mark current token as burnt
      const burntIndex = (this.currentTokenIndex - 1 + this.activeTokens.length) % this.activeTokens.length;
      if (this.activeTokens[burntIndex]) {
        this.activeTokens.splice(burntIndex, 1);
      }

      if (!this.isRecovering) {
        this.isRecovering = true;
        // 2. Privilege-Agent Recovery: Cool-down of 2s
        this.broadcast(scanId, "action", `[PRIVILEGE-AGENT] Cooling down for 2s to evade WAF suspicion...`);
        
        await new Promise(resolve => setTimeout(resolve, 2000));
        
        // 3. Trigger Privilege-Agent refreshSession
        this.broadcast(scanId, "action", `[PRIVILEGE-AGENT] Recovery period ended. Triggering refreshSession()...`);
        try {
          const newToken = await this.refreshSession(scanId);
          if (newToken) {
            this.shareSession(scanId, newToken);
          }
        } catch (error) {
          this.broadcast(scanId, "error", `[PRIVILEGE-AGENT] Failed to re-authenticate: ${error}`);
        }
        this.isRecovering = false;
      }
    }
  }

  private async refreshSession(scanId: string): Promise<string | null> {
    // Implement re-authentication or burner account registration
    this.broadcast(scanId, "action", "[PRIVILEGE-AGENT] Synthesizing fresh burner identity for JWT/Cookie extraction...");
    // Simulation of fresh token acquisition
    await new Promise(resolve => setTimeout(resolve, 1000));
    return `JWT_BURNER_${nanoid(10)}`;
  }

  private queueSwarm(url: string) {
    const roles: AgentRole[] = ["infiltration", "privilege", "xss"];
    roles.forEach(role => {
      this.requestQueue.push({ url, role, priority: 1 });
    });
    this.processQueue();
  }

  private async processQueue() {
    if (this.activeRequests >= this.MAX_CONCURRENT || this.requestQueue.length === 0) return;

    const request = this.requestQueue.shift()!;
    this.activeRequests++;
    
    const token = this.getNextToken();
    console.log(`[SWARM] Executing ${request.role} on ${request.url} using token: ${token ? 'ACTIVE_SESSION' : 'ANONYMOUS'}`);
    
    await new Promise(resolve => setTimeout(resolve, this.RATE_LIMIT_MS));
    
    this.activeRequests--;
    this.processQueue();
  }

  private broadcast(scanId: string, type: string, message: string) {
    emitTerminalLog(scanId, {
      id: `swarm-${nanoid()}`,
      timestamp: new Date().toISOString(),
      type: "ai_thought",
      message: `\x1b[33m[🐝 SWARM-BRAIN]\x1b[0m ${message}`,
      isAiLog: true,
      agentLabel: "SwarmManager"
    });
  }
}
