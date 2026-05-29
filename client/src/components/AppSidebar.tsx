import { useLocation, Link } from "wouter";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import {
  Sidebar,
  SidebarContent,
  SidebarGroup,
  SidebarGroupContent,
  SidebarGroupLabel,
  SidebarMenu,
  SidebarMenuButton,
  SidebarMenuItem,
  SidebarHeader,
  SidebarFooter,
} from "@/components/ui/sidebar";
import { Logo } from "./Logo";
import { Avatar, AvatarFallback } from "@/components/ui/avatar";
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuLabel,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
} from "@/components/ui/dropdown-menu";
import {
  LayoutDashboard,
  FolderKanban,
  Radar,
  FileText,
  Settings,
  LogOut,
  Key,
  Brain,
  Clock,
  ShieldCheck,
  Terminal,
  BookOpen,
  Zap,
  Tag,
  Users,
  Swords,
  User,
  Globe,
  Server,
  Database,
  Activity,
  Box,
} from "lucide-react";
import { Button } from "@/components/ui/button";
import { apiRequest, queryClient } from "@/lib/queryClient";

interface UserData {
  userId:    string;
  planLevel: string;
  balance:   number;
  email:     string;
  name:      string;
  isAdmin?:  boolean;
}

interface MenuItem {
  title: string;
  url:   string;
  icon:  React.ComponentType<{ className?: string }>;
}

// ─── Health payload type (mirrors server/src/devops/healthCheck.ts) ───────────

interface HealthBinary {
  name:   string;
  status: "ok" | "degraded" | "offline";
}

interface HealthReport {
  overall:    "ok" | "degraded" | "offline";
  database:   { status: "ok" | "degraded" | "offline"; latencyMs: number };
  playwright: { status: "ok" | "degraded" | "offline"; message: string };
  binaries:   HealthBinary[];
  resources:  { cpuLoadPercent: number; memUsedPercent: number; diskFreeGB: number };
}

// ─── Navigation maps ──────────────────────────────────────────────────────────

const mainMenuItems: MenuItem[] = [
  { title: "Dashboard",        url: "/dashboard",         icon: LayoutDashboard },
  { title: "Command Center",   url: "/command-center",    icon: Swords         },
  { title: "Security Command", url: "/security-dashboard",icon: ShieldCheck    },
  { title: "Stealth Discovery",url: "/stealth-discovery", icon: Radar          },
  { title: "ShadowLogic",      url: "/shadow-logic",      icon: Brain          },
];

const workspaceItems: MenuItem[] = [
  { title: "Projects", url: "/projects", icon: FolderKanban },
  { title: "Scans",    url: "/scans",    icon: Zap           },
  { title: "Domains",  url: "/domains",  icon: Globe         },
  { title: "History",  url: "/history",  icon: Clock         },
  { title: "Reports",  url: "/reports",  icon: FileText      },
];

const resourcesItems: MenuItem[] = [
  { title: "Documentation", url: "/docs",         icon: BookOpen },
  { title: "Pricing",       url: "/pricing",      icon: Tag      },
  { title: "Enterprise",    url: "/enterprise",   icon: Users    },
  { title: "Integrations",  url: "/integrations", icon: Key      },
  { title: "CI/CD Pipelines",url: "/cicd",        icon: Terminal },
];

const settingsItems: MenuItem[] = [
  { title: "Settings", url: "/settings", icon: Settings },
];

// ─── Admin health status bar ──────────────────────────────────────────────────

function StatusPill({
  label, status,
}: { label: string; status: "ok" | "degraded" | "offline" | undefined }) {
  const color =
    status === "ok"       ? "bg-emerald-500 shadow-[0_0_5px_#10b981]" :
    status === "degraded" ? "bg-amber-400  shadow-[0_0_5px_#f59e0b]" :
    status === "offline"  ? "bg-red-500    shadow-[0_0_5px_#ef4444]" :
    "bg-zinc-700";

  return (
    <div className="flex items-center gap-1.5 px-2 py-0.5 rounded-sm border border-white/5 bg-black/20">
      <div className={`w-1.5 h-1.5 rounded-full shrink-0 ${color}`} />
      <span className="text-[9px] font-mono tracking-wider uppercase text-zinc-400 truncate">
        {label}
      </span>
    </div>
  );
}

function AdminHealthBar() {
  const { data: health, isError } = useQuery<HealthReport>({
    queryKey: ["/api/devops/health"],
    refetchInterval: 30_000,
    retry: false,
    staleTime: 25_000,
  });

  // 403 / 401 → not admin, render nothing
  if (isError) return null;

  // Loading state — show a minimal pulsing indicator
  if (!health) {
    return (
      <div className="mx-3 mb-2 px-2 py-1.5 rounded-sm border border-zinc-800 bg-black/30">
        <div className="flex items-center gap-2">
          <Server className="h-3 w-3 text-zinc-700 animate-pulse" />
          <span className="text-[9px] text-zinc-700 font-mono tracking-widest uppercase">
            Loading sys status…
          </span>
        </div>
      </div>
    );
  }

  // Key binaries to surface in the compact bar
  const keyBinaries: Record<string, string> = {
    nuclei:     "NUCLEI",
    subfinder:  "SUBFINDER",
    dalfox:     "DALFOX",
  };

  return (
    <div className="mx-3 mb-2 rounded-sm border border-zinc-800/80 bg-black/40 overflow-hidden">
      {/* Header */}
      <div className="flex items-center justify-between px-2 py-1 border-b border-zinc-800/60">
        <div className="flex items-center gap-1.5">
          <Activity className="h-3 w-3 text-zinc-500" />
          <span className="text-[9px] text-zinc-500 font-mono tracking-[0.2em] uppercase">
            System Health
          </span>
        </div>
        <div className={`flex items-center gap-1 text-[9px] font-mono uppercase tracking-widest ${
          health.overall === "ok"       ? "text-emerald-400" :
          health.overall === "degraded" ? "text-amber-400"   : "text-red-400"
        }`}>
          <div className={`w-1.5 h-1.5 rounded-full animate-pulse ${
            health.overall === "ok"       ? "bg-emerald-400" :
            health.overall === "degraded" ? "bg-amber-400"   : "bg-red-500"
          }`} />
          {health.overall === "ok" ? "ALL SYSTEMS ONLINE" :
           health.overall === "degraded" ? "DEGRADED" : "SYSTEM OFFLINE"}
        </div>
      </div>

      {/* Core service pills */}
      <div className="px-2 py-1.5 grid grid-cols-2 gap-1">
        <StatusPill label="DATABASE"   status={health.database.status} />
        <StatusPill label="PLAYWRIGHT" status={health.playwright.status} />
        {Object.entries(keyBinaries).map(([key, label]) => {
          const bin = health.binaries.find(b => b.name === key);
          return <StatusPill key={key} label={label} status={bin?.status} />;
        })}
        <div className="col-span-2 flex items-center gap-2 px-2 py-0.5 rounded-sm border border-white/5 bg-black/20">
          <Box className="h-3 w-3 text-zinc-600 shrink-0" />
          <span className="text-[9px] font-mono text-zinc-500 truncate">
            CPU {health.resources.cpuLoadPercent}% · MEM {health.resources.memUsedPercent}% · {health.resources.diskFreeGB}GB free
          </span>
        </div>
      </div>
    </div>
  );
}

// ─── Main sidebar component ───────────────────────────────────────────────────

export function AppSidebar() {
  const [location, setLocation] = useLocation();

  const { data: user } = useQuery<UserData>({
    queryKey: ["/api/user/me"],
    select: (data: any) => ({ ...data, planLevel: "ULTIMATE" }),
  });

  const handleLogout = async () => {
    try {
      await apiRequest("POST", "/api/user/logout", {});
      queryClient.clear();
      setLocation("/");
      window.location.href = "/";
    } catch (error) {
      console.error("Logout failed:", error);
    }
  };

  const getInitials = (name: string) =>
    name.split(" ").map(n => n[0]).join("").toUpperCase().slice(0, 2);

  const renderMenuItems = (items: MenuItem[]) => (
    <SidebarMenu>
      {items.map((item) => (
        <SidebarMenuItem key={item.title}>
          <SidebarMenuButton
            asChild
            isActive={location === item.url || (item.url === "/dashboard" && location === "/")}
            className="hover-elevate transition-all duration-200 rounded-lg py-6"
          >
            <Link href={item.url} data-testid={`nav-${item.title.toLowerCase()}`}>
              <item.icon className="h-5 w-5" />
              <span className="font-medium">{item.title}</span>
            </Link>
          </SidebarMenuButton>
        </SidebarMenuItem>
      ))}
    </SidebarMenu>
  );

  const { data: demoStatus } = useQuery<{ active: boolean }>({
    queryKey: ["/api/devops/demo-status"],
    refetchInterval: 30_000,
    retry: false,
  });

  return (
    <Sidebar className="border-r border-border bg-sidebar transition-colors duration-300">
      <SidebarHeader className="p-6 bg-sidebar/50 border-b border-border">
        <Logo size="md" />
        {demoStatus?.active && (
          <div
            data-testid="badge-demo-mode"
            className="mt-3 flex items-center gap-1.5 rounded-md border border-amber-500/40 bg-amber-500/10 px-2 py-1 text-xs font-semibold text-amber-400"
          >
            <span className="relative flex h-2 w-2">
              <span className="absolute inline-flex h-full w-full animate-ping rounded-full bg-amber-400 opacity-75" />
              <span className="relative inline-flex h-2 w-2 rounded-full bg-amber-400" />
            </span>
            DEMO MODE ACTIVE
          </div>
        )}
      </SidebarHeader>

      <SidebarContent className="bg-sidebar space-y-4">
        <SidebarGroup>
          <SidebarGroupLabel className="px-6 text-muted-foreground uppercase tracking-widest text-[10px] font-bold">
            Main Operations
          </SidebarGroupLabel>
          <SidebarGroupContent className="px-4">
            {renderMenuItems(mainMenuItems)}
          </SidebarGroupContent>
        </SidebarGroup>

        <SidebarGroup>
          <SidebarGroupLabel className="px-6 text-muted-foreground uppercase tracking-widest text-[10px] font-bold">
            Workspace
          </SidebarGroupLabel>
          <SidebarGroupContent className="px-4">
            {renderMenuItems(workspaceItems)}
          </SidebarGroupContent>
        </SidebarGroup>

        <SidebarGroup>
          <SidebarGroupLabel className="px-6 text-muted-foreground uppercase tracking-widest text-[10px] font-bold">
            Resources
          </SidebarGroupLabel>
          <SidebarGroupContent className="px-4">
            {renderMenuItems(resourcesItems)}
          </SidebarGroupContent>
        </SidebarGroup>

        <SidebarGroup>
          <SidebarGroupLabel className="px-6 text-muted-foreground uppercase tracking-widest text-[10px] font-bold">
            Configuration
          </SidebarGroupLabel>
          <SidebarGroupContent className="px-4">
            {renderMenuItems(settingsItems)}
          </SidebarGroupContent>
        </SidebarGroup>
      </SidebarContent>

      <SidebarFooter className="p-0 pb-0 bg-sidebar/50 border-t border-border">
        {/* Admin health bar — only renders when /api/devops/health returns 200 */}
        <div className="pt-3">
          <AdminHealthBar />
        </div>

        <div className="flex flex-col gap-1 mb-2 px-2 pt-1">
          <SidebarMenu>
            <SidebarMenuItem>
              <SidebarMenuButton asChild className="hover-elevate transition-all duration-200 rounded-lg">
                <Link href="/settings" className="flex items-center gap-2">
                  <Settings className="h-4 w-4" />
                  <span className="font-medium">Settings</span>
                </Link>
              </SidebarMenuButton>
            </SidebarMenuItem>
          </SidebarMenu>
        </div>

        <div className="px-4 pb-4">
          <DropdownMenu>
            <DropdownMenuTrigger asChild>
              <Button
                variant="ghost"
                className="w-full justify-start gap-3 px-2 hover:bg-sidebar-accent group"
              >
                <Avatar className="h-8 w-8 text-white border border-border">
                  <AvatarFallback className="bg-primary">
                    {user ? getInitials(user.name || "CU") : "CU"}
                  </AvatarFallback>
                </Avatar>
                <div className="flex-1 min-w-0 text-left">
                  <p className="text-sm font-medium truncate leading-tight group-hover:text-primary transition-colors">
                    {user?.name || "Client User"}
                  </p>
                  <p className="text-xs text-muted-foreground truncate leading-tight">
                    {user?.email || "client@company.com"}
                  </p>
                </div>
              </Button>
            </DropdownMenuTrigger>
            <DropdownMenuContent className="w-[200px]" align="end" side="right">
              <DropdownMenuLabel>My Account</DropdownMenuLabel>
              <DropdownMenuSeparator />
              <DropdownMenuItem asChild>
                <Link href="/settings" className="cursor-pointer flex items-center gap-2">
                  <Settings className="h-4 w-4" />
                  <span>Settings</span>
                </Link>
              </DropdownMenuItem>
              <DropdownMenuItem asChild>
                <Link href="/profile" className="cursor-pointer flex items-center gap-2">
                  <User className="h-4 w-4" />
                  <span>Profile</span>
                </Link>
              </DropdownMenuItem>
              <DropdownMenuSeparator />
              <DropdownMenuItem
                className="text-destructive focus:text-destructive cursor-pointer flex items-center gap-2"
                onClick={handleLogout}
              >
                <LogOut className="h-4 w-4" />
                <span>Log out</span>
              </DropdownMenuItem>
            </DropdownMenuContent>
          </DropdownMenu>
        </div>
      </SidebarFooter>
    </Sidebar>
  );
}
