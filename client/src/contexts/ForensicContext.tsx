import { useState, createContext, useContext, useCallback, useEffect } from 'react';
import { useQuery } from '@tanstack/react-query';

type ForensicSystemStatus = 'idle' | 'incident_in_progress' | 'analyzing' | 'complete';

interface IncidentDetails {
  target: string;
  scanType: string;
}

interface ForensicContextType {
  systemStatus: ForensicSystemStatus;
  analysisProgress: number;
  incidentDetails: IncidentDetails | null;
  triggerIncident: (details?: IncidentDetails) => void;
  startForensicAnalysis: () => void;
  resetSystem: () => void;
  timeline: any[];
  lastSyncTime: string | null;
}

const ForensicContext = createContext<ForensicContextType | undefined>(undefined);

export function ForensicProvider({ children }: { children: React.ReactNode }) {
  const [systemStatus, setSystemStatus] = useState<ForensicSystemStatus>('idle');
  const [analysisProgress, setAnalysisProgress] = useState(0);
  const [incidentDetails, setIncidentDetails] = useState<IncidentDetails | null>(null);
  const [timeline, setTimeline] = useState<any[]>([]);
  const [lastSyncTime, setLastSyncTime] = useState<string | null>(null);

  const { data: forensicLogs = [] } = useQuery<any[]>({
    queryKey: ['/api/forensics/timeline'],
    refetchInterval: 5000,
  });

  useEffect(() => {
    if (forensicLogs.length > 0) {
      setTimeline(forensicLogs);
      setLastSyncTime(new Date().toISOString());
    }
  }, [forensicLogs]);

  const triggerIncident = useCallback((details?: IncidentDetails) => {
    if (details) setIncidentDetails(details);
    setSystemStatus(prev => prev === 'idle' ? 'incident_in_progress' : prev);
  }, []);

  const startForensicAnalysis = useCallback(() => {
    setSystemStatus('analyzing');
    setAnalysisProgress(0);
    
    const duration = 5000;
    const interval = 50;
    const steps = duration / interval;
    const increment = 100 / steps;
    
    const timer = setInterval(() => {
      setAnalysisProgress(prev => {
        if (prev >= 100) {
          clearInterval(timer);
          setSystemStatus('complete');
          return 100;
        }
        return prev + increment;
      });
    }, interval);
  }, []);

  const resetSystem = useCallback(() => {
    setSystemStatus('idle');
    setAnalysisProgress(0);
  }, []);

  return (
    <ForensicContext.Provider value={{
      systemStatus,
      analysisProgress,
      incidentDetails,
      triggerIncident,
      startForensicAnalysis,
      resetSystem,
      timeline,
      lastSyncTime
    }}>
      {children}
    </ForensicContext.Provider>
  );
}

export const useForensic = () => {
  const context = useContext(ForensicContext);
  if (!context) throw new Error('useForensic must be used within ForensicProvider');
  return context;
};
