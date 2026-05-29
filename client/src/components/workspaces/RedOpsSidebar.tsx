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
  Skull, Radar, Brain, Vault, LogOut, Zap, Shield, ShieldCheck,
  FileBarChart2, Tv2, GitBranch, ShieldAlert, Sword, MemoryStick,
  ChevronDown, ChevronRight as ChevronRight2, Target,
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

// ─── Sidebar Item ─────────────────────────────────────────────────────────────

function NavItem({ item, isActive }: { item: MenuItem; isActive: boolean }) {
  return (
    <SidebarMenuItem>
      <SidebarMenuButton
        asChild
        isActive={isActive}
        className={`
          py-2.5 px-3 rounded-lg transition-all duration-200 h-auto
          ${isActive
            ? "bg-red-500/20 border border-red-500/30 text-red-400"
            : "hover:bg-zinc-900 text-zinc-400 hover:text-zinc-200"
          }
        `}
        onClick={(e) => {
          if (item.onClick) { e.preventDefault(); item.onClick(); }
        }}
      >
        <Link href={item.url} data-testid={`nav-${item.title.toLowerCase().replace(/\s+/g, "-")}`}>
          <div className="flex items-center gap-2 w-full min-w-0">
            <item.icon className={`h-4 w-4 flex-none ${isActive ? "text-red-400" : ""}`} />
            <div className="flex-1 min-w-0">
              <span className="font-mono text-[12px] truncate block">{item.title}</span>
              {item.hint && (
                <p className="text-[9px] text-zinc-600 mt-0.5 truncate leading-tight">{item.hint}</p>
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
          hasActive ? "text-red-400/80" : "text-red-500/50 hover:text-red-500/70"
        }`}
      >
        <SidebarGroupLabel className={`text-[9px] uppercase tracking-[0.22em] font-bold p-0 m-0 h-auto ${
          hasActive ? "text-red-400/80" : "text-red-500/50"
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

export function RedOpsSidebar() {
  const [location] = useLocation();
  const { handleGlobalExport } = useWorkspaceSync();

  const isActive = (url: string) => {
    if (url === "/red-ops") return location === "/red-ops" || location === "/red-ops/";
    return location.startsWith(url);
  };

  const groups: MenuGroup[] = [
    {
      label: "Attack Operations",
      defaultOpen: true,
      items: [
        {
          title: "Stealth Discovery",
          url: "/red-ops/stealth",
          icon: Radar,
          hint: "Recommended starting point",
        },
        {
          title: "Source Code Audit",
          url: "/red-ops/source-audit",
          icon: ShieldCheck,
          hint: "Static analysis engine",
        },
        {
          title: "Attack Graph",
          url: "/red-ops/attack-graph",
          icon: GitBranch,
          hint: "Visual attack path mapping",
        },
        {
          title: "Cyber Range",
          url: "/red-ops/cyber-range",
          icon: Sword,
          hint: "AI vs AI simulation",
        },
      ],
    },
    {
      label: "Intelligence",
      defaultOpen: true,
      items: [
        {
          title: "Agent Memory",
          url: "/red-ops/agent-memory",
          icon: MemoryStick,
          hint: "Persistent op context",
        },
        {
          title: "Loot Vault",
          url: "/red-ops/loot",
          icon: Vault,
          hint: "Post-exploitation data",
        },
        {
          title: "Threat Intel",
          url: "/red-ops/threat-intel",
          icon: ShieldAlert,
          hint: "CVE & actor intelligence",
        },
        {
          title: "ShadowLogic",
          url: "/red-ops/shadowlogic",
          icon: Brain,
          hint: "Business logic AI analysis",
        },
      ],
    },
    {
      label: "Reporting",
      defaultOpen: false,
      items: [
        {
          title: "Intel Report",
          url: "/red-ops/report",
          icon: FileBarChart2,
          hint: "AI-generated findings",
        },
        {
          title: "Audit Trail",
          url: "/red-ops/audit",
          icon: Shield,
          hint: "Operation logs",
        },
      ],
    },
    {
      label: "Advanced",
      defaultOpen: false,
      items: [
        {
          title: "Command Center",
          url: "/command-center",
          icon: Tv2,
          hint: "Global ops overview",
        },
        {
          title: "Export Intelligence",
          url: "#export",
          icon: Zap,
          hint: "Download all findings",
          onClick: () => handleGlobalExport(),
        },
      ],
    },
  ];

  const allLabels = groups.map(g => g.label);
  const [openGroups, setOpenGroups] = useState<Record<string, boolean>>(
    Object.fromEntries(groups.map(g => [g.label, g.defaultOpen]))
  );

  const toggleGroup = (label: string) => {
    setOpenGroups(prev => ({ ...prev, [label]: !prev[label] }));
  };

  return (
    <Sidebar className="border-r border-red-500/20 bg-zinc-950">
      <SidebarHeader className="p-4 bg-zinc-950 border-b border-red-500/20">
        <div className="flex items-center gap-3">
          <div className="relative">
            <div className="p-2 bg-gradient-to-br from-red-500/30 to-orange-500/20 rounded-lg border border-red-500/30">
              <Skull className="w-5 h-5 text-red-500" />
            </div>
            <div className="absolute -top-1 -right-1 w-2 h-2 bg-red-500 rounded-full animate-pulse" />
          </div>
          <div>
            <h2 className="text-[15px] font-bold text-red-400 tracking-wider font-mono">RED-OPS</h2>
            <p className="text-[9px] text-zinc-600 uppercase tracking-[0.2em]">Offensive Security</p>
          </div>
        </div>

        {/* Quick-nav back to Hub */}
        <Link href="/portal" data-testid="link-back-to-hub">
          <div className="mt-3 flex items-center gap-1.5 text-[9px] text-zinc-700 hover:text-zinc-500 transition-colors uppercase tracking-wider font-mono cursor-pointer">
            <ChevronRight2 className="w-2.5 h-2.5 rotate-180" />
            Back to Hub
          </div>
        </Link>
      </SidebarHeader>

      <SidebarContent className="bg-zinc-950 px-1 py-2 space-y-0.5 overflow-y-auto">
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

      <SidebarFooter className="p-3 bg-zinc-950 border-t border-red-500/20">
        <UserProfileDropdown variant="red-ops" />
      </SidebarFooter>
    </Sidebar>
  );
}
