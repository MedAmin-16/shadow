import { useState } from "react";
import { useLocation, Link } from "wouter";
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
import { UserProfileDropdown } from "./UserProfileDropdown";
import {
  Shield, TrendingUp, Brain, AlertTriangle, Wrench, Scale,
  FileText, Download, MonitorCheck, Sword, ShieldCheck,
  ChevronDown, ChevronRight as ChevronRight2, BarChart3,
  Activity, Target, Tv2, GitPullRequest,
} from "lucide-react";
import { useWorkspaceSync } from "@/contexts/WorkspaceSyncContext";

// ─── Types ────────────────────────────────────────────────────────────────────

interface MenuItem {
  title: string;
  url: string;
  icon: React.ComponentType<{ className?: string }>;
  hint?: string;
  onClick?: () => void;
}

interface MenuGroup {
  label: string;
  defaultOpen: boolean;
  items: MenuItem[];
}

// ─── Sidebar item ─────────────────────────────────────────────────────────────

function NavItem({ item, isActive }: { item: MenuItem; isActive: boolean }) {
  return (
    <SidebarMenuItem>
      <SidebarMenuButton
        asChild
        isActive={isActive}
        className={`
          py-2.5 px-3 rounded-lg transition-all duration-200 h-auto
          ${isActive
            ? "bg-blue-500/15 border border-blue-500/30 text-blue-400"
            : "hover:bg-slate-900 text-slate-400 hover:text-slate-200"
          }
        `}
        onClick={(e) => {
          if (item.onClick) { e.preventDefault(); item.onClick(); }
        }}
      >
        <Link href={item.url} data-testid={`nav-${item.title.toLowerCase().replace(/\s+/g, "-")}`}>
          <div className="flex items-center gap-2 w-full min-w-0">
            <item.icon className={`h-4 w-4 flex-none ${isActive ? "text-blue-400" : ""}`} />
            <div className="flex-1 min-w-0">
              <span className="text-[12px] truncate block">{item.title}</span>
              {item.hint && (
                <p className="text-[9px] text-slate-600 mt-0.5 truncate leading-tight">{item.hint}</p>
              )}
            </div>
          </div>
        </Link>
      </SidebarMenuButton>
    </SidebarMenuItem>
  );
}

// ─── Collapsible Group ────────────────────────────────────────────────────────

function NavGroup({
  group, openGroups, toggleGroup, isActive,
}: {
  group: MenuGroup;
  openGroups: Record<string, boolean>;
  toggleGroup: (label: string) => void;
  isActive: (url: string) => boolean;
}) {
  const isOpen = openGroups[group.label] ?? group.defaultOpen;
  const hasActive = group.items.some(i => isActive(i.url));

  return (
    <SidebarGroup className="pb-0">
      <button
        onClick={() => toggleGroup(group.label)}
        data-testid={`group-toggle-${group.label.toLowerCase().replace(/\s+/g, "-")}`}
        className={`w-full flex items-center justify-between px-3 py-2 rounded-lg transition-colors duration-150 ${
          hasActive ? "text-blue-400/80" : "text-blue-400/40 hover:text-blue-400/60"
        }`}
      >
        <SidebarGroupLabel className={`text-[9px] uppercase tracking-[0.22em] font-bold p-0 m-0 h-auto ${
          hasActive ? "text-blue-400/80" : "text-blue-400/40"
        }`}>
          {group.label}
        </SidebarGroupLabel>
        {isOpen
          ? <ChevronDown className="w-3 h-3 opacity-60" />
          : <ChevronRight2 className="w-3 h-3 opacity-60" />
        }
      </button>

      {isOpen && (
        <SidebarGroupContent>
          <SidebarMenu className="gap-0.5">
            {group.items.map(item => (
              <NavItem key={item.title} item={item} isActive={isActive(item.url)} />
            ))}
          </SidebarMenu>
        </SidebarGroupContent>
      )}
    </SidebarGroup>
  );
}

// ─── Main sidebar ─────────────────────────────────────────────────────────────

export function BlueGuardSidebar() {
  const [location] = useLocation();
  const { handleGlobalExport } = useWorkspaceSync();

  const isActive = (url: string) => {
    if (url === "/blue-guard") return location === "/blue-guard" || location === "/blue-guard/";
    return location.startsWith(url);
  };

  const groups: MenuGroup[] = [
    {
      label: "Security Operations",
      defaultOpen: true,
      items: [
        {
          title: "SOC Center",
          url: "/blue-guard/soc",
          icon: MonitorCheck,
          hint: "Recommended starting point",
        },
        {
          title: "Strategy Center",
          url: "/blue-guard",
          icon: TrendingUp,
          hint: "Security posture overview",
        },
        {
          title: "Audit Trail",
          url: "/blue-guard/audit",
          icon: Activity,
          hint: "Defensive event log",
        },
      ],
    },
    {
      label: "Threat Defense",
      defaultOpen: true,
      items: [
        {
          title: "Threat Shield",
          url: "/blue-guard/threat-shield",
          icon: ShieldCheck,
          hint: "CVE exposure & patching",
        },
        {
          title: "Risk Analysis",
          url: "/blue-guard/risk",
          icon: AlertTriangle,
          hint: "Risk scoring & heatmaps",
        },
        {
          title: "Patch Tracker",
          url: "/blue-guard/patches",
          icon: Wrench,
          hint: "Remediation queue",
        },
        {
          title: "Source Remediation",
          url: "/blue-guard/source-remediation",
          icon: GitPullRequest,
          hint: "DevSecOps audit ticket pipeline",
        },
      ],
    },
    {
      label: "Simulation",
      defaultOpen: false,
      items: [
        {
          title: "Cyber Range",
          url: "/blue-guard/cyber-range",
          icon: Sword,
          hint: "Blue AI defense simulation",
        },
        {
          title: "Future-Ops",
          url: "/blue-guard/future",
          icon: Brain,
          hint: "Experimental / Preview capabilities",
        },
      ],
    },
    {
      label: "Command Center",
      defaultOpen: true,
      items: [
        {
          title: "Command Center",
          url: "/command-center",
          icon: Tv2,
          hint: "Cross-workspace intelligence hub",
        },
      ],
    },
    {
      label: "Analytics",
      defaultOpen: false,
      items: [
        {
          title: "Compliance",
          url: "/blue-guard/compliance",
          icon: Scale,
          hint: "Regulatory framework status",
        },
        {
          title: "Executive Reports",
          url: "/blue-guard/reports",
          icon: FileText,
          hint: "AI-generated C-suite briefs",
        },
        {
          title: "Export Intelligence",
          url: "#export",
          icon: Download,
          hint: "Download all data",
          onClick: () => handleGlobalExport(),
        },
      ],
    },
  ];

  const [openGroups, setOpenGroups] = useState<Record<string, boolean>>(
    Object.fromEntries(groups.map(g => [g.label, g.defaultOpen]))
  );

  const toggleGroup = (label: string) => {
    setOpenGroups(prev => ({ ...prev, [label]: !prev[label] }));
  };

  return (
    <Sidebar className="border-r border-blue-500/20 bg-slate-950">
      <SidebarHeader className="p-4 bg-slate-950 border-b border-blue-500/20">
        <div className="flex items-center gap-3">
          <div className="p-2 bg-gradient-to-br from-blue-500/30 to-cyan-500/20 rounded-xl border border-blue-500/30">
            <Shield className="w-5 h-5 text-blue-400" />
          </div>
          <div>
            <h2 className="text-[15px] font-bold bg-gradient-to-r from-blue-400 to-cyan-400 bg-clip-text text-transparent tracking-wider">
              BLUE-GUARD
            </h2>
            <p className="text-[9px] text-slate-500 uppercase tracking-[0.2em]">Defensive Security</p>
          </div>
        </div>

        {/* Quick-nav back to Hub */}
        <Link href="/portal" data-testid="link-back-to-hub-bg">
          <div className="mt-3 flex items-center gap-1.5 text-[9px] text-slate-700 hover:text-slate-500 transition-colors uppercase tracking-wider cursor-pointer">
            <ChevronRight2 className="w-2.5 h-2.5 rotate-180" />
            Back to Hub
          </div>
        </Link>
      </SidebarHeader>

      <SidebarContent className="bg-slate-950 px-1 py-2 space-y-0.5 overflow-y-auto">
        {groups.map(group => (
          <NavGroup
            key={group.label}
            group={group}
            openGroups={openGroups}
            toggleGroup={toggleGroup}
            isActive={isActive}
          />
        ))}
      </SidebarContent>

      <SidebarFooter className="p-3 bg-slate-950 border-t border-blue-500/20">
        <UserProfileDropdown variant="blue-guard" />
      </SidebarFooter>
    </Sidebar>
  );
}
