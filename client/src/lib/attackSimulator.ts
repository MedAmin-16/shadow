import { interdictionService } from './interdictionService';
import { ashService } from './ashService';
import { queryClient } from '@/lib/queryClient';

export type AttackType = 'ddos' | 'quantum_breach' | 'identity_theft' | 'psych_profiling' | 'system_corruption';

interface AttackSimulation {
  id: string;
  type: AttackType;
  correlationId: string;
  timestamp: Date;
}

class AttackSimulator {
  async triggerAttack(type: AttackType) {
    const correlationId = `CR-${Math.random().toString(36).substring(2, 9).toUpperCase()}`;
    const id = Math.random().toString(36).substring(2, 9);
    
    const attack: AttackSimulation = {
      id,
      type,
      correlationId,
      timestamp: new Date(),
    };

    // Narrate via Strategic Feed
    this.broadcastToFeed(attack);

    switch (type) {
      case 'ddos':
        await interdictionService.simulateFlood(correlationId);
        break;
      case 'system_corruption':
        await ashService.triggerRestoration(correlationId);
        break;
      default:
        // Logic handled via UI event listeners in specific components
        break;
    }

    return attack;
  }

  private broadcastToFeed(attack: AttackSimulation) {
    queryClient.invalidateQueries({ queryKey: ['/api/strategic-feed'] });
    window.dispatchEvent(new CustomEvent('attack_started', { detail: attack }));
  }

  getLossAvoided(type: AttackType): number {
    const losses = {
      ddos: 15000,
      quantum_breach: 2500000,
      identity_theft: 45000,
      psych_profiling: 12000,
      system_corruption: 85000,
    };
    return (losses[type] || 5000) + Math.floor(Math.random() * 5000);
  }
}

export const attackSimulator = new AttackSimulator();
