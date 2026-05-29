import { randomUUID } from "crypto";

export interface ActivityEvent {
  id: string;
  correlationId: string;
  module: "MTD" | "ASH" | "ZERO-DELAY" | "NEURAL-SYNC" | "PSYCH-PROFILING" | "FHE" | "BIO-IDENTITY" | "BLACK-OPS" | "QUANTUM";
  action: string;
  impact: string;
  severity: "critical" | "high" | "medium" | "low" | "roi";
  financialSaving: number;
  timestamp: Date;
}

export class ActivityService {
  private static events: ActivityEvent[] = [];
  private static totalSavings: number = 0;

  static logEvent(event: Omit<ActivityEvent, "id" | "timestamp">): ActivityEvent {
    const newEvent: ActivityEvent = {
      ...event,
      id: randomUUID(),
      timestamp: new Date(),
    };
    this.events.unshift(newEvent);
    this.totalSavings += event.financialSaving;
    
    // Keep last 1000 events
    if (this.events.length > 1000) {
      this.events.pop();
    }
    
    return newEvent;
  }

  static getEvents(filters?: { module?: string; severity?: string }): ActivityEvent[] {
    let filtered = this.events;
    if (filters?.module) {
      filtered = filtered.filter(e => e.module === filters.module);
    }
    if (filters?.severity) {
      filtered = filtered.filter(e => e.severity === filters.severity);
    }
    return filtered;
  }

  static getTotalSavings(): number {
    return this.totalSavings;
  }

  static generateCorrelationId(): string {
    return `TRAC-${Math.random().toString(36).substring(2, 10).toUpperCase()}`;
  }
}
