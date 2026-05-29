import { createContext, useContext, useState, useEffect, type ReactNode } from "react";

export type DashboardMode = "red-ops" | "blue-guard";

interface DashboardModeContextType {
  mode: DashboardMode;
  setMode: (mode: DashboardMode) => void;
  toggleMode: () => void;
}

const DashboardModeContext = createContext<DashboardModeContextType | undefined>(undefined);

export function DashboardModeProvider({ children }: { children: ReactNode }) {
  const [mode, setMode] = useState<DashboardMode>(() => {
    const stored = localStorage.getItem("shadowtwin-dashboard-mode");
    return (stored as DashboardMode) || "red-ops";
  });

  useEffect(() => {
    localStorage.setItem("shadowtwin-dashboard-mode", mode);
    document.documentElement.setAttribute("data-dashboard-mode", mode);
  }, [mode]);

  const toggleMode = () => {
    setMode(prev => prev === "red-ops" ? "blue-guard" : "red-ops");
  };

  return (
    <DashboardModeContext.Provider value={{ mode, setMode, toggleMode }}>
      {children}
    </DashboardModeContext.Provider>
  );
}

export function useDashboardMode() {
  const context = useContext(DashboardModeContext);
  if (!context) {
    throw new Error("useDashboardMode must be used within a DashboardModeProvider");
  }
  return context;
}
