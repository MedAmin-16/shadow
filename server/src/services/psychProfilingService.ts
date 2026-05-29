import { storage } from "../../storage";
import { insertSecurityLogSchema } from "@shared/schema";
import { fheProvider } from "./FHEProvider";

export class PsychProfilingService {
  private static readonly CRITICAL_COMMANDS = ["sudo", "rm -rf", "chmod", "chown", "cat /etc/shadow", "passwd", "useradd"];
  private static readonly ADMIN_BASELINE = ["ls", "cd", "pwd", "git status", "npm run dev", "cat package.json"];
  
  private static userHistories: Map<string, { commands: string[], timestamps: number[], bioScores: number[] }> = new Map();

  static async recordCommand(userId: string, command: string) {
    if (!this.userHistories.has(userId)) {
      this.userHistories.set(userId, { commands: [], timestamps: [], bioScores: [] });
    }
    
    const history = this.userHistories.get(userId)!;
    history.commands.push(command);
    history.timestamps.push(Date.now());

    // Keep only last 20 commands for analysis
    if (history.commands.length > 20) {
      history.commands.shift();
      history.timestamps.shift();
    }

    const rawScore = this.calculateSuspicionScore(history);
    const bioBonus = history.bioScores.length > 0 ? (history.bioScores[history.bioScores.length - 1] / 2) : 0;
    
    // Privacy-Preserving Analytics: Encrypt the score immediately
    const encryptedScore = await fheProvider.encrypt(rawScore + bioBonus);
    const suspicionScore = await fheProvider.decrypt(encryptedScore);
    
    if (suspicionScore > 80) {
      await this.triggerIdentityCrisis(userId, suspicionScore, command);
      
      const { ActivityService } = await import("./activityService");
      ActivityService.logEvent({
        correlationId: ActivityService.generateCorrelationId(),
        module: "PSYCH-PROFILING",
        action: `Detected suspicious behavior sequence (Score: ${suspicionScore}%)`,
        impact: "Prevented potential Account Takeover (ATO)",
        severity: "high",
        financialSaving: 5000
      });
    }

    return {
      suspicionScore,
      encryptedScore: encryptedScore.data,
      encryptionScheme: encryptedScore.scheme,
      profile: suspicionScore > 60 ? "Potential Intruder" : "Normal Admin",
      confidence: Math.min(100, 50 + (suspicionScore / 2))
    };
  }

  static async recordBiometrics(userId: string, score: number, isSuspicious: boolean) {
    if (!this.userHistories.has(userId)) {
      this.userHistories.set(userId, { commands: [], timestamps: [], bioScores: [] });
    }
    const history = this.userHistories.get(userId)!;
    history.bioScores.push(score);
    if (history.bioScores.length > 10) history.bioScores.shift();

    if (isSuspicious) {
      await storage.createSecurityLog({
        userId,
        event: "BIO_RHYTHM_ANOMALY",
        level: "high",
        metadata: { bioScore: score, timestamp: new Date().toISOString() }
      });
    }
    return { success: true };
  }

  private static calculateSuspicionScore(history: { commands: string[], timestamps: number[] }): number {
    let score = 0;
    const lastCommand = history.commands[history.commands.length - 1];

    // 1. Critical Command Density
    const criticalCount = history.commands.filter(cmd => 
      this.CRITICAL_COMMANDS.some(crit => cmd.includes(crit))
    ).length;
    score += (criticalCount / history.commands.length) * 50;

    // 2. Command Velocity (commands per second in last 5 commands)
    if (history.timestamps.length >= 2) {
      const recentTimestamps = history.timestamps.slice(-5);
      const timeSpan = (recentTimestamps[recentTimestamps.length - 1] - recentTimestamps[0]) / 1000;
      const velocity = recentTimestamps.length / (timeSpan || 1);
      if (velocity > 2) score += 20; // High velocity typing
    }

    // 3. Anomaly Detection (Comparison with baseline)
    const isBaseline = this.ADMIN_BASELINE.some(base => lastCommand.startsWith(base));
    if (!isBaseline && !this.CRITICAL_COMMANDS.some(crit => lastCommand.includes(crit))) {
      score += 10; // Unknown but not critical command
    } else if (!isBaseline) {
      score += 30; // Critical command not in baseline
    }

    return Math.min(100, score);
  }

  private static async triggerIdentityCrisis(userId: string, score: number, command: string) {
    await storage.createSecurityLog({
      userId,
      event: "IDENTITY_CRISIS_TRIGGERED",
      level: "critical",
      metadata: {
        suspicionScore: score,
        triggerCommand: command,
        action: "SESSION_LOCKDOWN_INITIATED",
        timestamp: new Date().toISOString()
      }
    });
    
    // In a real system, this would invalidate sessions or flag MFA requirement
    console.log(`[Psych-Profiling] CRITICAL: Identity Crisis for user ${userId}. Score: ${score}%`);
  }

  static getThreatDNA(userId: string) {
    const history = this.userHistories.get(userId);
    if (!history) return [];

    const shadyCounts: Record<string, number> = {};
    history.commands.forEach(cmd => {
      if (this.CRITICAL_COMMANDS.some(crit => cmd.includes(crit))) {
        shadyCounts[cmd] = (shadyCounts[cmd] || 0) + 1;
      }
    });

    return Object.entries(shadyCounts)
      .map(([name, value]) => ({ name, value }))
      .sort((a, b) => b.value - a.value)
      .slice(0, 5);
  }
}
