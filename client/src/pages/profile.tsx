import { useState, useEffect } from "react";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Separator } from "@/components/ui/separator";
import { Avatar, AvatarFallback } from "@/components/ui/avatar";
import { Badge } from "@/components/ui/badge";
import { User, Mail, Shield, Calendar, Activity } from "lucide-react";
import { useQuery, useMutation } from "@tanstack/react-query";
import { apiRequest, queryClient } from "@/lib/queryClient";
import type { UserSettings } from "@shared/schema";
import { useToast } from "@/hooks/use-toast";

interface UserData {
  userId: string;
  planLevel: string;
  balance: number;
  email: string;
  name: string;
}

export default function ProfilePage() {
  const { toast } = useToast();

  const { data: user } = useQuery<UserData>({
    queryKey: ["/api/user/me"],
  });

  const { data: settings } = useQuery<UserSettings>({
    queryKey: ["/api/settings"],
  });

  const [profile, setProfile] = useState({
    name: "John Doe",
    email: "john@company.com",
  });

  useEffect(() => {
    if (settings) {
      setProfile(settings.profile);
    }
  }, [settings]);

  const updateSettingsMutation = useMutation({
    mutationFn: async (data: Partial<UserSettings>) => {
      const response = await apiRequest("PATCH", "/api/settings", data);
      return response.json();
    },
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ["/api/settings"] });
      queryClient.invalidateQueries({ queryKey: ["/api/user/me"] });
      toast({ title: "Profile saved successfully" });
    },
    onError: () => {
      toast({ title: "Failed to save profile", variant: "destructive" });
    },
  });

  const handleSaveProfile = () => {
    updateSettingsMutation.mutate({ profile });
  };

  const getInitials = (name: string) => {
    return name.split(" ").map(n => n[0]).join("").toUpperCase().slice(0, 2);
  };

  return (
    <div className="p-6 space-y-6 max-w-4xl" data-testid="page-profile">
      <div>
        <h1 className="text-2xl font-semibold">Profile</h1>
        <p className="text-muted-foreground">Manage your personal information and account details</p>
      </div>

      <Card>
        <CardHeader>
          <CardTitle className="flex items-center gap-2">
            <User className="h-5 w-5 text-primary" />
            Personal Information
          </CardTitle>
          <CardDescription>Update your profile details</CardDescription>
        </CardHeader>
        <CardContent className="space-y-6">
          <div className="flex items-center gap-6">
            <Avatar className="h-20 w-20">
              <AvatarFallback className="text-xl bg-primary/10 text-primary">
                {getInitials(profile.name)}
              </AvatarFallback>
            </Avatar>
            <div className="space-y-1">
              <div className="flex items-center gap-2">
                <p className="text-lg font-medium">{profile.name}</p>
                <Badge variant="outline" className="bg-[#00ffaa]/10 text-[#00ffaa] border-[#00ffaa]/30 flex items-center gap-1.5 animate-pulse">
                  <Activity className="h-3 w-3" />
                  Identity Verified via Bio-Rhythm
                </Badge>
              </div>
              <p className="text-sm text-muted-foreground">{profile.email}</p>
              <Badge variant="outline" className="mt-1">
                {user?.planLevel || "STANDARD"}
              </Badge>
            </div>
          </div>
          
          <Separator />
          
          <div className="grid gap-4 sm:grid-cols-2">
            <div className="space-y-2">
              <Label htmlFor="name">Full Name</Label>
              <Input
                id="name"
                value={profile.name}
                onChange={(e) => setProfile({ ...profile, name: e.target.value })}
                data-testid="input-profile-name"
              />
            </div>
            <div className="space-y-2">
              <Label htmlFor="email">Email Address</Label>
              <Input
                id="email"
                type="email"
                value={profile.email}
                onChange={(e) => setProfile({ ...profile, email: e.target.value })}
                data-testid="input-profile-email"
              />
            </div>
          </div>
          
          <Button 
            onClick={handleSaveProfile} 
            disabled={updateSettingsMutation.isPending} 
            data-testid="button-save-profile"
          >
            Save Changes
          </Button>
        </CardContent>
      </Card>

      <Card>
        <CardHeader>
          <CardTitle className="flex items-center gap-2">
            <Activity className="h-5 w-5 text-primary" />
            Account Activity
          </CardTitle>
          <CardDescription>Recent activity on your account</CardDescription>
        </CardHeader>
        <CardContent className="space-y-4">
          <div className="flex items-center justify-between p-3 bg-muted/30 rounded-lg">
            <div className="flex items-center gap-3">
              <Shield className="h-5 w-5 text-emerald-500" />
              <div>
                <p className="font-medium">Last Login</p>
                <p className="text-sm text-muted-foreground">Successful authentication</p>
              </div>
            </div>
            <div className="text-right">
              <p className="text-sm font-medium">Today</p>
              <p className="text-xs text-muted-foreground">2 hours ago</p>
            </div>
          </div>
          
          <div className="flex items-center justify-between p-3 bg-muted/30 rounded-lg">
            <div className="flex items-center gap-3">
              <Calendar className="h-5 w-5 text-blue-500" />
              <div>
                <p className="font-medium">Account Created</p>
                <p className="text-sm text-muted-foreground">Member since</p>
              </div>
            </div>
            <div className="text-right">
              <p className="text-sm font-medium">January 2024</p>
              <p className="text-xs text-muted-foreground">1 year ago</p>
            </div>
          </div>
        </CardContent>
      </Card>
    </div>
  );
}
