import { useQuery, useMutation } from "@tanstack/react-query";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { useState } from "react";
import { apiRequest, queryClient } from "@/lib/queryClient";
import { useToast } from "@/hooks/use-toast";
import { Shield, Target, Play, History, Bug } from "lucide-react";
import ScanHistory from "@/components/ScanHistory";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";

export default function SecurityDashboard() {
  const [target, setTarget] = useState("");
  const { toast } = useToast();

  const { data: tests, isLoading } = useQuery({
    queryKey: ["/api/security/tests"],
  });

  const testMutation = useMutation({
    mutationFn: async (target: string) => {
      const res = await apiRequest("POST", "/api/security/test", { target, vector: "business_logic_chain" });
      return res.json();
    },
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ["/api/security/tests"] });
      queryClient.invalidateQueries({ queryKey: ["/api/scans/history/compare", { target }] });
      toast({ title: "Test Started", description: "Stateful logic exploitation chain initiated." });
    },
  });

  return (
    <div className="p-8 space-y-8">
      <div className="flex items-center justify-between">
        <div>
          <h1 className="text-3xl font-bold tracking-tight">Security Command Center</h1>
          <p className="text-muted-foreground">Stateful Logic Exploitation & API Fuzzing</p>
        </div>
        <Shield className="h-12 w-12 text-primary" />
      </div>

      <Card className="hover-elevate">
        <CardHeader>
          <CardTitle className="flex items-center gap-2">
            <Target className="h-5 w-5" />
            Launch New Exploitation Chain
          </CardTitle>
        </CardHeader>
        <CardContent>
          <div className="flex gap-4">
            <Input 
              placeholder="https://target-api.com" 
              value={target}
              onChange={(e) => setTarget(e.target.value)}
              className="flex-1"
            />
            <Button 
              onClick={() => testMutation.mutate(target)}
              disabled={!target || testMutation.isPending}
            >
              <Play className="mr-2 h-4 w-4" />
              Start Attack Chain
            </Button>
          </div>
        </CardContent>
      </Card>

      <Tabs defaultValue="vulnerabilities" className="w-full">
        <TabsList className="mb-4">
          <TabsTrigger value="vulnerabilities" className="flex items-center gap-2">
            <Bug className="h-4 w-4" />
            Vulnerabilities
          </TabsTrigger>
          <TabsTrigger value="history" className="flex items-center gap-2">
            <History className="h-4 w-4" />
            Trend Analysis
          </TabsTrigger>
        </TabsList>
        
        <TabsContent value="vulnerabilities">
          <div className="grid gap-6 md:grid-cols-2">
            <Card>
              <CardHeader>
                <CardTitle className="flex items-center gap-2 text-primary">
                  <Bug className="h-5 w-5" />
                  Active Logic Vulnerabilities
                </CardTitle>
              </CardHeader>
              <CardContent>
                {isLoading ? (
                  <p>Loading forensic logs...</p>
                ) : (
                  <div className="space-y-4">
                    {Array.isArray(tests) && tests.map((test: any) => (
                      <div key={test.id} className="p-4 border rounded-md bg-muted/30">
                        <div className="flex justify-between items-center mb-2">
                          <span className="font-mono text-sm">{test.target}</span>
                          <span className="px-2 py-0.5 rounded text-xs bg-red-500/10 text-red-500 border border-red-500/20">
                            {test.status}
                          </span>
                        </div>
                        <p className="text-sm font-semibold text-destructive">{test.stateChange}</p>
                        <pre className="mt-2 p-2 bg-black text-green-400 text-xs overflow-x-auto rounded">
                          {test.rawHttp}
                        </pre>
                      </div>
                    ))}
                  </div>
                )}
              </CardContent>
            </Card>

            <Card>
              <CardHeader>
                <CardTitle className="flex items-center gap-2">
                  <History className="h-5 w-5" />
                  Exploitation History
                </CardTitle>
              </CardHeader>
              <CardContent>
                <p className="text-sm text-muted-foreground italic">Showing last 28 forensic gates...</p>
              </CardContent>
            </Card>
          </div>
        </TabsContent>

        <TabsContent value="history">
          <ScanHistory target={target} />
        </TabsContent>
      </Tabs>
    </div>
  );
}
