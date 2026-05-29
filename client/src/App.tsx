import { Switch, Route, useLocation } from "wouter";
import { Component, type ReactNode, type ErrorInfo } from "react";
import { queryClient } from "./lib/queryClient";
import { QueryClientProvider } from "@tanstack/react-query";
import { Toaster } from "@/components/ui/toaster";
import { AttackOverlay } from "@/components/red-ops/AttackOverlay";
import { TooltipProvider } from "@/components/ui/tooltip";
import { SidebarProvider, SidebarTrigger } from "@/components/ui/sidebar";
import { AppSidebar } from "@/components/AppSidebar";
import { Footer } from "@/components/Footer";
import { GlobalSecurityCopilot } from "@/components/GlobalSecurityCopilot";
import { Button } from "@/components/ui/button";
import { MessageSquare } from "lucide-react";
import { useState } from "react";
import SecurityDashboard from "@/pages/security-dashboard";
import NotFound from "@/pages/not-found";
import LandingPage from "@/pages/landing";
import LoginPage from "@/pages/login";
import SignupPage from "@/pages/signup";
import DashboardPage from "@/pages/dashboard";
import ProjectsPage from "@/pages/projects";
import ScansPage from "@/pages/scans";
import ScanDashboard from "@/pages/ScanDashboard";
import HistoryPage from "@/pages/history";
import ReportsPage from "@/pages/reports";
import SettingsPage from "@/pages/settings";
import DomainsPage from "@/pages/domains";
import AdminPage from "@/pages/admin";
import MasterAdminDashboard from "@/pages/admin/master-dashboard";
import AdminLoginPage from "@/pages/admin-login";
import IntegrationsPage from "@/pages/integrations";
import ShadowLogicPage from "@/pages/shadow-logic";
import ShadowLogicGraph from "@/pages/ShadowLogicGraph";
import CICDIntegrationsPage from "@/pages/cicd-integrations";
import StealthDiscoveryDashboard from "@/pages/stealth-discovery";
import GenericProductPage from "@/pages/generic-product";
import MarketingLandingPage from "@/pages/marketing-landing";
import RedOpsDashboard from "@/pages/red-ops/dashboard";
import BlueGuardDashboard from "@/pages/blue-guard/dashboard";
import WorkspacePortal from "@/pages/portal/index";
import { DashboardModeProvider, useDashboardMode } from "@/contexts/DashboardModeContext";
import { WorkspaceSyncProvider } from "@/contexts/WorkspaceSyncContext";
import { DemoModeProvider } from "@/contexts/DemoModeContext";
import { ForensicProvider } from "@/contexts/ForensicContext";
import { RedOpsLayout } from "@/components/workspaces/RedOpsLayout";
import { BlueGuardLayout } from "@/components/workspaces/BlueGuardLayout";
import { OperationStateProvider } from "@/contexts/OperationStateContext";
import StealthOps from "@/pages/red-ops/stealth-ops";
import ShadowLogicOps from "@/pages/red-ops/shadowlogic-ops";
import LootVaultOps from "@/pages/red-ops/loot-vault-ops";
import SourceCodeAudit from "@/pages/red-ops/source-audit";
import RedOpsReport from "@/pages/red-ops/red-ops-report";
import CommandCenterPage from "@/pages/command-center";
import AttackGraph from "@/pages/red-ops/attack-graph";
import ThreatIntel from "@/pages/red-ops/threat-intel";
import CyberRange from "@/pages/red-ops/cyber-range";
import AgentMemory from "@/pages/red-ops/agent-memory";
import ExecutiveReports from "@/pages/blue-guard/executive-reports";
import RiskAnalysis from "@/pages/blue-guard/risk-analysis";
import PatchTracker from "@/pages/blue-guard/patch-tracker";
import Compliance from "@/pages/blue-guard/compliance";
import AuditTrail from "@/pages/blue-guard/AuditTrail";
import SOCCenter from "@/pages/blue-guard/soc-center";
import CyberRangeDefense from "@/pages/blue-guard/cyber-range-defense";
import ThreatShield from "@/pages/blue-guard/threat-shield";
import SourceCodeRemediation from "@/pages/blue-guard/source-code-remediation";
import FutureOps from "@/pages/FutureOps";
import ProfilePage from "@/pages/profile";
import BillingPage from "@/pages/billing";
import OrganizationPage from "@/pages/organization";
import { FeaturesPage, PricingPage, SecurityPage, EnterprisePage } from "@/pages/public/product";
import { AboutPage, BlogPage, CareersPage, ContactPage } from "@/pages/public/company";
import { DocumentationPage, ApiReferencePage, StatusPage, ChangelogPage } from "@/pages/public/resources";
import { PrivacyPage, TermsPage, CookiePolicyPage, LicensesPage } from "@/pages/public/legal";
import { Shield, Target, Cpu, Zap, Search, Code, Lock, Book, CreditCard, Building, FileText, Brain, Users, Terminal, Github } from "lucide-react";
import { ThemeProvider } from "@/components/theme-provider";
import { ThemeToggle } from "@/components/ThemeToggle";
import { useQuery } from "@tanstack/react-query";
import { UserSettings } from "@shared/schema";

class ErrorBoundary extends Component<{ children: ReactNode }, { hasError: boolean; error: Error | null }> {
  constructor(props: { children: ReactNode }) {
    super(props);
    this.state = { hasError: false, error: null };
  }
  static getDerivedStateFromError(error: Error) {
    return { hasError: true, error };
  }
  componentDidCatch(error: Error, info: ErrorInfo) {
    console.error("[ErrorBoundary] Uncaught error:", error, info);
  }
  render() {
    if (this.state.hasError) {
      return (
        <div className="min-h-screen bg-background flex flex-col items-center justify-center p-8 text-center">
          <div className="max-w-md space-y-4">
            <div className="text-4xl">⚠️</div>
            <h2 className="text-xl font-bold text-foreground">Something went wrong</h2>
            <p className="text-muted-foreground text-sm">{this.state.error?.message ?? "An unexpected error occurred."}</p>
            <button
              onClick={() => { this.setState({ hasError: false, error: null }); window.location.reload(); }}
              className="px-4 py-2 bg-primary text-primary-foreground rounded-md text-sm font-medium hover:opacity-90 transition-opacity"
            >
              Reload Page
            </button>
          </div>
        </div>
      );
    }
    return this.props.children;
  }
}

const featuresData = {
  scouting: {
    title: "Autonomous Scouting",
    description: "Deep-reconnaissance engine that autonomously maps subdomains, cloud assets, and hidden endpoints without human intervention.",
    features: [
      { title: "Subdomain Enumeration", description: "Multi-threaded discovery of all public-facing assets.", icon: Search },
      { title: "Cloud Mapping", description: "Discovery of misconfigured AWS, GCP, and Azure buckets.", icon: Target },
      { title: "Shadow IT Detection", description: "Identify unmanaged assets within your infrastructure.", icon: Shield },
      { title: "Smart Fingerprinting", description: "AI-driven technology stack identification.", icon: Cpu },
    ]
  },
  poc: {
    title: "AI-Powered PoC Engine",
    description: "Validate findings instantly with automatically generated Proof-of-Concept scripts that prove exploitability safely.",
    features: [
      { title: "Safe Validation", description: "Non-destructive exploitation techniques.", icon: Lock },
      { title: "Forensic Evidence", description: "Full HTTP request/response artifacts for reports.", icon: Code },
      { title: "Multi-Vector Tests", description: "SQLi, XSS, SSRF, and Logic Flaw validation.", icon: Zap },
      { title: "Custom Payload Gen", description: "AI-crafted payloads for specific tech stacks.", icon: Cpu },
    ]
  }
};

function PublicRouter() {
  return (
    <Switch>
      <Route path="/" component={LandingPage} />
      <Route path="/login" component={LoginPage} />
      <Route path="/signup" component={SignupPage} />
      <Route path="/portal" component={WorkspacePortal} />
      <Route path="/features/scouting">
        <GenericProductPage {...featuresData.scouting} />
      </Route>
      <Route path="/features/poc-engine">
        <GenericProductPage {...featuresData.poc} />
      </Route>
      <Route path="/features/mapping">
        <GenericProductPage 
          title="Attack Surface Mapping" 
          description="Real-time visual map of your entire security perimeter, highlighting critical weak points and exploitation paths."
          features={[
            { title: "Visual Topology", description: "Interactive network graph of all assets.", icon: Target },
            { title: "Risk Scoring", description: "Dynamic scoring based on vulnerability density.", icon: Shield },
            { title: "Path Analysis", description: "Discover how attackers chain small flaws.", icon: Zap },
            { title: "Drift Detection", description: "Track changes in your infrastructure over time.", icon: Cpu },
          ]}
        />
      </Route>
      <Route path="/features/copilot">
        <GenericProductPage 
          title="Real-time Security Copilot" 
          description="A strategic AI advisor that lives in your dashboard, providing remediation code and security advice instantly."
          features={[
            { title: "Strategic Chat", description: "Direct dialogue with the Shadow-Logic brain.", icon: MessageSquare },
            { title: "Code Remediation", description: "Instant patches for detected vulnerabilities.", icon: Code },
            { title: "Attack Insights", description: "Deep analysis of complex exploitation logic.", icon: Zap },
            { title: "Interactive Audit", description: "Real-time auditing of your security decisions.", icon: Cpu },
          ]}
        />
      </Route>
      
      <Route path="/features" component={FeaturesPage} />
      <Route path="/pricing" component={PricingPage} />
      <Route path="/security" component={SecurityPage} />
      <Route path="/enterprise" component={EnterprisePage} />
      <Route path="/about" component={AboutPage} />
      <Route path="/blog" component={BlogPage} />
      <Route path="/careers" component={CareersPage} />
      <Route path="/contact" component={ContactPage} />
      <Route path="/documentation" component={DocumentationPage} />
      <Route path="/docs" component={DocumentationPage} />
      <Route path="/api-reference" component={ApiReferencePage} />
      <Route path="/docs/api" component={ApiReferencePage} />
      <Route path="/status" component={StatusPage} />
      <Route path="/changelog" component={ChangelogPage} />
      <Route path="/privacy" component={PrivacyPage} />
      <Route path="/terms" component={TermsPage} />
      <Route path="/cookie-policy" component={CookiePolicyPage} />
      <Route path="/licenses" component={LicensesPage} />

      <Route component={NotFound} />
    </Switch>
  );
}

function AdminRouter() {
  return (
    <Switch>
      <Route path="/admin/login" component={AdminLoginPage} />
      <Route path="/admin" component={MasterAdminDashboard} />
      <Route component={NotFound} />
    </Switch>
  );
}

function RedOpsRouter() {
  return (
    <RedOpsLayout>
      <Switch>
        <Route path="/red-ops" component={RedOpsDashboard} />
        <Route path="/red-ops/stealth" component={StealthOps} />
        <Route path="/red-ops/shadowlogic" component={ShadowLogicOps} />
        <Route path="/red-ops/loot" component={LootVaultOps} />
        <Route path="/red-ops/attack-graph" component={AttackGraph} />
        <Route path="/red-ops/threat-intel" component={ThreatIntel} />
        <Route path="/red-ops/cyber-range" component={CyberRange} />
        <Route path="/red-ops/agent-memory" component={AgentMemory} />
        <Route path="/red-ops/source-audit" component={SourceCodeAudit} />
        <Route path="/red-ops/report" component={RedOpsReport} />
        <Route path="/red-ops/audit" component={AuditTrail} />
        <Route path="/red-ops/future" component={FutureOps} />
        <Route path="/red-ops/settings" component={SettingsPage} />
        <Route path="/red-ops/profile" component={ProfilePage} />
        <Route component={NotFound} />
      </Switch>
    </RedOpsLayout>
  );
}

function BlueGuardRouter() {
  return (
    <BlueGuardLayout>
      <Switch>
        <Route path="/blue-guard" component={BlueGuardDashboard} />
        <Route path="/blue-guard/soc" component={SOCCenter} />
        <Route path="/blue-guard/cyber-range" component={CyberRangeDefense} />
        <Route path="/blue-guard/threat-shield" component={ThreatShield} />
        <Route path="/blue-guard/risk" component={RiskAnalysis} />
        <Route path="/blue-guard/patches" component={PatchTracker} />
        <Route path="/blue-guard/compliance" component={Compliance} />
        <Route path="/blue-guard/audit" component={AuditTrail} />
        <Route path="/blue-guard/future" component={FutureOps} />
        <Route path="/blue-guard/reports" component={ExecutiveReports} />
        <Route path="/blue-guard/source-remediation" component={SourceCodeRemediation} />
        <Route path="/blue-guard/settings" component={SettingsPage} />
        <Route path="/blue-guard/profile" component={ProfilePage} />
        <Route component={NotFound} />
      </Switch>
    </BlueGuardLayout>
  );
}

function DashboardRouter() {
  return (
    <Switch>
      <Route path="/dashboard" component={DashboardPage} />
      <Route path="/projects" component={ProjectsPage} />
      <Route path="/scans" component={ScansPage} />
      <Route path="/engine/scans/:id" component={ScanDashboard} />
      <Route path="/history" component={HistoryPage} />
      <Route path="/stealth-discovery" component={StealthDiscoveryDashboard} />
      <Route path="/security-dashboard" component={SecurityDashboard} />
      <Route path="/shadow-logic" component={ShadowLogicPage} />
      <Route path="/shadow-logic/graph" component={ShadowLogicGraph} />
      <Route path="/reports" component={ReportsPage} />
      <Route path="/domains" component={DomainsPage} />
      <Route path="/settings" component={SettingsPage} />
      <Route path="/profile" component={ProfilePage} />
      <Route path="/billing" component={BillingPage} />
      <Route path="/organization" component={OrganizationPage} />
      <Route path="/integrations" component={IntegrationsPage} />
      <Route path="/cicd" component={CICDIntegrationsPage} />
      <Route component={NotFound} />
    </Switch>
  );
}

function DashboardLayout() {
  const [isCopilotOpen, setIsCopilotOpen] = useState(false);
  const [location] = useLocation();

  const { data: settings } = useQuery<UserSettings>({
    queryKey: ["/api/settings"],
  });

  const githubConnected = settings?.integrations?.github?.connected;

  const style = {
    "--sidebar-width": "16rem",
    "--sidebar-width-icon": "3rem",
  };

  const projectId = location.includes("stealth-discovery") ? "active-scan" : undefined;

  return (
    <DashboardModeProvider>
      <SidebarProvider style={style as React.CSSProperties}>
        <div className="flex h-screen w-full relative">
          <AppSidebar />
          <div className="flex flex-col flex-1 overflow-hidden">
            <header className="flex items-center justify-between gap-4 p-4 border-b bg-background/50 backdrop-blur-md sticky top-0 z-50">
              <div className="flex items-center gap-4">
                <SidebarTrigger data-testid="button-sidebar-toggle" />
              </div>
              <div className="flex items-center gap-4">
                <div className="flex items-center gap-2 px-3 py-1 bg-slate-900/50 rounded-full border border-slate-800">
                  <Github className={`h-3 w-3 ${githubConnected ? "text-emerald-400" : "text-red-400"}`} />
                  <span className={`text-[10px] font-bold uppercase tracking-widest ${githubConnected ? "text-emerald-400" : "text-red-400"}`}>
                    {githubConnected ? "GitHub Connected" : "GitHub Offline"}
                  </span>
                  <div className={`w-1.5 h-1.5 rounded-full ${githubConnected ? "bg-emerald-400 animate-pulse" : "bg-red-400"}`} />
                </div>
                <ThemeToggle />
              </div>
            </header>
            <main className="flex-1 overflow-auto">
              <DashboardRouter />
              <Footer />
            </main>
          </div>

          <div className="fixed bottom-6 right-6 z-40">
            <Button 
              onClick={() => setIsCopilotOpen(!isCopilotOpen)}
              className="rounded-full w-14 h-14 bg-black border border-[#00ffaa]/50 text-[#00ffaa] shadow-[0_0_20px_rgba(0,255,170,0.3)] hover:scale-105 transition-transform"
            >
              <MessageSquare className="w-6 h-6" />
            </Button>
          </div>

          <GlobalSecurityCopilot 
            projectId={projectId}
            isOpen={isCopilotOpen}
            onClose={() => setIsCopilotOpen(false)}
          />
        </div>
      </SidebarProvider>
    </DashboardModeProvider>
  );
}


const PUBLIC_PATHS = new Set([
  "/", "/login", "/signup", "/landing-page", "/portal",
  "/features", "/pricing", "/security", "/enterprise",
  "/about", "/blog", "/careers", "/contact",
  "/documentation", "/docs", "/api-reference",
  "/status", "/changelog",
  "/privacy", "/terms", "/cookie-policy", "/licenses",
]);

const PUBLIC_PREFIXES = ["/features/", "/docs/"];

function Router() {
  const [location] = useLocation();
  const isPublicRoute =
    PUBLIC_PATHS.has(location) ||
    PUBLIC_PREFIXES.some((p) => location.startsWith(p));
  const isAdminRoute = location.startsWith("/admin");
  const isRedOpsWorkspace = location.startsWith("/red-ops");
  const isBlueGuardWorkspace = location.startsWith("/blue-guard");
  const isCommandCenter = location === "/command-center";
  const isGlobalSettings = location === "/settings" || location === "/profile";

  if (location === "/landing-page") {
    return <MarketingLandingPage />;
  }

  if (location === "/portal") {
    return <WorkspacePortal />;
  }

  if (isPublicRoute) {
    return <PublicRouter />;
  }

  if (isAdminRoute) {
    return <AdminRouter />;
  }

  if (isCommandCenter) {
    return <CommandCenterPage />;
  }

  if (isRedOpsWorkspace) {
    return <RedOpsRouter />;
  }

  if (isBlueGuardWorkspace) {
    return <BlueGuardRouter />;
  }

  if (isGlobalSettings) {
    return <DashboardLayout />;
  }

  // If no other route matches and it's not a workspace, default to portal
  return <WorkspacePortal />;
}

import { useBioTracker } from "@/hooks/useBioTracker";

function App() {
  useBioTracker();
  return (
    <ErrorBoundary>
      <QueryClientProvider client={queryClient}>
        <ThemeProvider defaultTheme="dark" storageKey="shadowtwin-theme">
          <OperationStateProvider>
            <DemoModeProvider>
              <TooltipProvider>
                <ForensicProvider>
                  <WorkspaceSyncProvider>
                    <Toaster />
                    <AttackOverlay />
                    <Router />
                  </WorkspaceSyncProvider>
                </ForensicProvider>
              </TooltipProvider>
            </DemoModeProvider>
          </OperationStateProvider>
        </ThemeProvider>
      </QueryClientProvider>
    </ErrorBoundary>
  );
}

export default App;
