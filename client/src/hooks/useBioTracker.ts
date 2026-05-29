import { useState, useEffect, useRef } from 'react';
import { apiRequest } from '@/lib/queryClient';

export interface BioMetrics {
  keystrokes: { key: string; duration: number }[];
  mouseVectors: { x: number; y: number; velocity: number; acceleration: number }[];
  isSuspicious: boolean;
  score: number;
}

export function useBioTracker() {
  const [metrics, setMetrics] = useState<BioMetrics>({
    keystrokes: [],
    mouseVectors: [],
    isSuspicious: false,
    score: 0
  });

  const lastKeyTime = useRef<number | null>(null);
  const lastMousePosition = useRef<{ x: number; y: number; time: number } | null>(null);
  const lastVelocity = useRef<number>(0);

  useEffect(() => {
    const handleKeyDown = (e: KeyboardEvent) => {
      lastKeyTime.current = performance.now();
    };

    const handleKeyUp = (e: KeyboardEvent) => {
      if (lastKeyTime.current !== null) {
        const duration = performance.now() - lastKeyTime.current;
        setMetrics(prev => {
          const newKeystrokes = [...prev.keystrokes, { key: e.key, duration }].slice(-10);
          return { ...prev, keystrokes: newKeystrokes };
        });
        lastKeyTime.current = null;
      }
    };

    const handleMouseMove = (e: MouseEvent) => {
      const now = performance.now();
      if (lastMousePosition.current) {
        const dx = e.clientX - lastMousePosition.current.x;
        const dy = e.clientY - lastMousePosition.current.y;
        const dt = (now - lastMousePosition.current.time) / 1000;
        
        if (dt > 0) {
          const velocity = Math.sqrt(dx * dx + dy * dy) / dt;
          const acceleration = (velocity - lastVelocity.current) / dt;
          
          setMetrics(prev => {
            const newVectors = [...prev.mouseVectors, { x: e.clientX, y: e.clientY, velocity, acceleration }].slice(-20);
            
            // Simple Frontend Classifier
            const isBotMouse = newVectors.length > 5 && newVectors.every(v => Math.abs(v.acceleration) < 0.1);
            const isBotTyping = prev.keystrokes.length > 5 && 
              Math.max(...prev.keystrokes.map(k => k.duration)) - Math.min(...prev.keystrokes.map(k => k.duration)) < 2;

            return { 
              ...prev, 
              mouseVectors: newVectors,
              isSuspicious: isBotMouse || isBotTyping,
              score: (isBotMouse ? 50 : 0) + (isBotTyping ? 50 : 0)
            };
          });
          lastVelocity.current = velocity;
        }
      }
      lastMousePosition.current = { x: e.clientX, y: e.clientY, time: now };
    };

    window.addEventListener('keydown', handleKeyDown);
    window.addEventListener('keyup', handleKeyUp);
    window.addEventListener('mousemove', handleMouseMove);

    return () => {
      window.removeEventListener('keydown', handleKeyDown);
      window.removeEventListener('keyup', handleKeyUp);
      window.removeEventListener('mousemove', handleMouseMove);
    };
  }, []);

  const transmitMetrics = async () => {
    if (metrics.keystrokes.length === 0 && metrics.mouseVectors.length === 0) return;
    
    try {
      await apiRequest("POST", "/api/psych-profiling/biometrics", {
        score: metrics.score,
        isSuspicious: metrics.isSuspicious,
        timestamp: Date.now()
      });
    } catch (error) {
      console.error("Failed to transmit biometrics", error);
    }
  };

  useEffect(() => {
    const interval = setInterval(transmitMetrics, 5000);
    return () => clearInterval(interval);
  }, [metrics]);

  return metrics;
}
