import { useState } from "react";
import { Link, useLocation } from "wouter";
import { useQuery } from "@tanstack/react-query";
import { Avatar, AvatarFallback } from "@/components/ui/avatar";
import { Button } from "@/components/ui/button";
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
} from "@/components/ui/dropdown-menu";
import { User, Settings, Github, LogOut, ChevronUp } from "lucide-react";
import { apiRequest, queryClient } from "@/lib/queryClient";
import type { UserSettings } from "@shared/schema";

interface UserData {
  userId: string;
  planLevel: string;
  balance: number;
  email: string;
  name: string;
}

interface UserProfileDropdownProps {
  variant: "red-ops" | "blue-guard";
}

export function UserProfileDropdown({ variant }: UserProfileDropdownProps) {
  const [isOpen, setIsOpen] = useState(false);
  const [location] = useLocation();

  const { data: user } = useQuery<UserData>({
    queryKey: ["/api/user/me"],
    select: (data: any) => ({ ...data, planLevel: "ULTIMATE" })
  });

  const { data: settings } = useQuery<UserSettings>({
    queryKey: ["/api/settings"],
  });

  const githubConnected = settings?.integrations?.github?.connected;

  const handleLogout = async () => {
    try {
      await apiRequest("POST", "/api/user/logout", {});
      queryClient.clear();
      window.location.href = "/";
    } catch (error) {
      console.error("Logout failed:", error);
    }
  };

  const getInitials = (name: string) => {
    return name.split(" ").map(n => n[0]).join("").toUpperCase().slice(0, 2);
  };

  const isRedOps = variant === "red-ops";
  const baseRoute = isRedOps ? "/red-ops" : "/blue-guard";
  const bgColor = isRedOps ? "bg-zinc-950" : "bg-slate-950";
  const borderColor = isRedOps ? "border-red-500/30" : "border-blue-500/20";
  const avatarBg = isRedOps ? "bg-red-500/20" : "bg-blue-500/20";
  const avatarText = isRedOps ? "text-red-400" : "text-blue-400";
  const hoverBg = isRedOps ? "hover:bg-zinc-900" : "hover:bg-slate-900";
  const textPrimary = isRedOps ? "text-zinc-200" : "text-slate-200";
  const textSecondary = isRedOps ? "text-zinc-500" : "text-slate-500";

  return (
    <DropdownMenu open={isOpen} onOpenChange={setIsOpen}>
      <DropdownMenuTrigger asChild>
        <Button
          variant="ghost"
          className={`w-full justify-start gap-3 p-2 h-auto ${hoverBg} ${borderColor} border rounded-lg`}
          data-testid="button-user-profile-dropdown"
        >
          <Avatar className={`h-9 w-9 border ${borderColor}`}>
            <AvatarFallback className={`${avatarBg} ${avatarText}`}>
              {user ? getInitials(user.name || (isRedOps ? "RO" : "BG")) : (isRedOps ? "RO" : "BG")}
            </AvatarFallback>
          </Avatar>
          <div className="flex-1 min-w-0 text-left">
            <p className={`text-sm font-medium ${textPrimary} truncate ${isRedOps ? "font-mono" : ""}`}>
              {user?.name || (isRedOps ? "Red Operator" : "Security Manager")}
            </p>
            <p className={`text-[10px] ${textSecondary} truncate`}>
              {user?.email || (isRedOps ? "operator@shadowtwin.io" : "manager@company.com")}
            </p>
          </div>
          <ChevronUp className={`h-4 w-4 ${textSecondary} transition-transform ${isOpen ? "rotate-180" : ""}`} />
        </Button>
      </DropdownMenuTrigger>
      <DropdownMenuContent
        side="top"
        align="start"
        className={`w-56 ${bgColor} border ${borderColor} mb-2`}
        data-testid="dropdown-user-profile"
      >
        <DropdownMenuItem asChild className={`${hoverBg} cursor-pointer`}>
          <Link href={`${baseRoute}/profile`} className="flex items-center gap-2 w-full" data-testid="link-profile">
            <User className={`h-4 w-4 ${avatarText}`} />
            <span className={textPrimary}>Profile</span>
          </Link>
        </DropdownMenuItem>
        <DropdownMenuItem asChild className={`${hoverBg} cursor-pointer`}>
          <Link href={`${baseRoute}/settings`} className="flex items-center gap-2 w-full" data-testid="link-settings">
            <Settings className={`h-4 w-4 ${avatarText}`} />
            <span className={textPrimary}>Settings</span>
          </Link>
        </DropdownMenuItem>
        <DropdownMenuItem asChild className={`${hoverBg} cursor-pointer`}>
          <Link href={`${baseRoute}/settings`} className="flex items-center gap-2 w-full justify-between" data-testid="link-github">
            <div className="flex items-center gap-2">
              <Github className={`h-4 w-4 ${avatarText}`} />
              <span className={textPrimary}>GitHub</span>
            </div>
            <div className="flex items-center gap-1.5">
              <div className={`w-2 h-2 rounded-full ${githubConnected ? "bg-emerald-400" : "bg-red-400"}`} />
              <span className={`text-[10px] ${githubConnected ? "text-emerald-400" : "text-red-400"}`}>
                {githubConnected ? "Connected" : "Offline"}
              </span>
            </div>
          </Link>
        </DropdownMenuItem>
        <DropdownMenuSeparator className={borderColor} />
        <DropdownMenuItem
          onClick={handleLogout}
          className={`${hoverBg} cursor-pointer text-red-400 focus:text-red-400`}
          data-testid="button-logout"
        >
          <LogOut className="h-4 w-4 mr-2" />
          <span>Logout</span>
        </DropdownMenuItem>
      </DropdownMenuContent>
    </DropdownMenu>
  );
}
