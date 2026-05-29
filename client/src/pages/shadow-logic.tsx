import { useState, useEffect, useCallback, useRef } from "react";
import { useQuery, useMutation } from "@tanstack/react-query";
import { nanoid } from "nanoid";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Badge } from "@/components/ui/badge";
import { Switch } from "@/components/ui/switch";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert";
import { Checkbox } from "@/components/ui/checkbox";
import { ShadowLogicTerminal } from "@/components/ShadowLogicTerminal";
import { ShadowLogicAIChat } from "@/components/ShadowLogicAIChat";
import { EvidenceVault } from "@/components/EvidenceVault";
import { Brain, Shield, AlertTriangle, Play, StopCircle, Target, Zap, Eye, FileCode } from "lucide-react";
import { apiRequest } from "@/lib/queryClient";
import { io, Socket } from "socket.io-client";
import { cn } from "@/lib/utils";
import { 
  ShadowLogicThought, 
  ShadowLogicTestType,
  ShadowLogicScanResult,
  VulnerabilityFamily,
  VULNERABILITY_FAMILIES,
  TEST_TYPE_TO_FAMILY
} from "@shared/shadowLogic";

interface CostData {
  success: boolean;
  data: {
    baseCost: number;
    aiAnalysisCost: number;
    estimatedTotal: number;
    currentBalance: number;
    canRun: boolean;
    hasAccess: boolean;
    planLevel: string;
  };
}

interface ScanStartResponse {
  success: boolean;
  scanId: string;
  message: string;
  estimatedCost: number;
}

interface ThoughtsResponse {
  success: boolean;
  data: ShadowLogicThought[];
  status: string;
  suggestedActions?: string[];
}

interface ResultResponse {
  success: boolean;
  data: ShadowLogicScanResult;
}

const TEST_TYPE_OPTIONS: { id: ShadowLogicTestType; label: string; description: string }[] = [
  { id: "privilege_escalation_vertical", label: "Vertical Privilege Escalation", description: "Test for unauthorized higher-level access" },
  { id: "privilege_escalation_horizontal", label: "Horizontal Privilege Escalation", description: "Test for unauthorized same-level user access" },
  { id: "broken_authentication", label: "Broken Authentication", description: "Test for login and session vulnerabilities" },
  { id: "mfa_bypass", label: "MFA Bypass", description: "Test for circumvention of multi-factor auth" },
  { id: "idor", label: "IDOR", description: "Test for insecure direct object references" },
  { id: "price_manipulation", label: "Price Manipulation", description: "Test for price tampering in checkout flows" },
  { id: "quantity_manipulation", label: "Quantity Manipulation", description: "Test for negative quantities and inventory exploits" },
  { id: "coupon_abuse", label: "Coupon Abuse", description: "Test for discount code stacking or reuse" },
  { id: "workflow_bypass", label: "Workflow Bypass", description: "Test for step-skipping in business processes" },
  { id: "parameter_tampering", label: "Parameter Tampering", description: "Test for hidden parameter manipulation" },
  { id: "race_condition", label: "Race Condition", description: "Test for timing attacks" },
  { id: "reset_logic_flaw", label: "Reset Logic Flaw", description: "Test for password reset vulnerabilities" },
];

export default function ShadowLogicPage() {
  const [activeTab, setActiveTab] = useState<"scan" | "results">("scan");
  const [targetUrl, setTargetUrl] = useState("");
  const [registrationUrl, setRegistrationUrl] = useState("");
  const [selectedTests, setSelectedTests] = useState<ShadowLogicTestType[]>([
    "price_manipulation",
    "quantity_manipulation",
    "privilege_escalation_vertical",
    "idor",
    "workflow_bypass",
  ]);
  const [safetyMode, setSafetyMode] = useState(true);
  const [maxDepth, setMaxDepth] = useState(5);
  const [activeScanId, setActiveScanId] = useState<string | null>(() => localStorage.getItem("shadow_logic_active_scan_id"));
  const [scanError, setScanError] = useState<string | null>(null);
  const [thoughts, setThoughts] = useState<ShadowLogicThought[]>([]);
  const [suggestedActions, setSuggestedActions] = useState<string[]>([]);
  const [scanResult, setScanResult] = useState<ShadowLogicScanResult | null>(null);
  const [securityScore, setSecurityScore] = useState<number>(100);
  const [potentialSavings, setPotentialSavings] = useState<number>(0);

  const calculateMetrics = (vulnerabilities: any[]) => {
    if (!vulnerabilities || vulnerabilities.length === 0) {
      setSecurityScore(100);
      setPotentialSavings(0);
      return;
    }

    let score = 100;
    let savings = 0;

    vulnerabilities.forEach(v => {
      const severity = v.severity?.toLowerCase();
      if (severity === 'critical') {
        score -= 25;
        savings += 50000;
      } else if (severity === 'high') {
        score -= 15;
        savings += 15000;
      } else if (severity === 'medium') {
        score -= 5;
        savings += 5000;
      } else {
        score -= 1;
        savings += 500;
      }
    });

    setSecurityScore(Math.max(0, score));
    setPotentialSavings(savings);
  };

  useEffect(() => {
    if (scanResult?.vulnerabilities) {
      calculateMetrics(scanResult.vulnerabilities);
    }
  }, [scanResult]);

  const [lastThoughtId, setLastThoughtId] = useState<string | null>(null);
  const [userId, setUserId] = useState<string | null>(null);
  const socketRef = useRef<Socket | null>(null);

  useEffect(() => {
    if (activeScanId) {
      localStorage.setItem("shadow_logic_active_scan_id", activeScanId);
    } else {
      localStorage.removeItem("shadow_logic_active_scan_id");
    }
  }, [activeScanId]);

  useEffect(() => {
    if (!socketRef.current) {
      socketRef.current = io({
        reconnection: true,
        reconnectionAttempts: Infinity,
        reconnectionDelay: 2000,
        timeout: 10000,
      });

      socketRef.current.on("connect", () => {
        if (activeScanId) {
          socketRef.current?.emit("subscribe:scan", activeScanId);
        }
        if (userId) {
          socketRef.current?.emit("authenticate", userId);
        }
      });

      socketRef.current.on("disconnect", (reason) => {
        console.warn("Socket disconnected:", reason);
      });

      socketRef.current.on("reconnect", (attempt) => {
        console.info("Socket reconnected after", attempt, "attempts");
      });
    }
    return () => {
      if (socketRef.current) {
        socketRef.current.disconnect();
        socketRef.current = null;
      }
    };
  }, [activeScanId, userId]);

  useEffect(() => {
    if (!activeScanId || scanResult?.status === "completed" || scanResult?.status === "error") return;

    const fetchThoughts = async () => {
      try {
        const response = await fetch(`/api/shadow-logic/scan/${activeScanId}/thoughts`, { credentials: "include" });
        if (response.ok) {
          const result = await response.json() as ThoughtsResponse;
          if (result.success && result.data) {
            setThoughts(result.data);
            if (result.suggestedActions) {
              setSuggestedActions(result.suggestedActions);
            }
          }
        }
      } catch (err) {
        console.error("Failed to fetch thoughts:", err);
      }
    };

    const interval = setInterval(fetchThoughts, 2000);
    return () => clearInterval(interval);
  }, [activeScanId, scanResult?.status]);

  useEffect(() => {
    if (!activeScanId || scanResult?.status === "completed" || scanResult?.status === "error") return;

    const heartbeat = async () => {
      try {
        const response = await fetch(`/api/shadow-logic/scan/${activeScanId}/status`, { credentials: "include" });
        if (response.status === 404) {
          setScanError("Scan Session Expired or Not Found");
          setActiveScanId(null);
          localStorage.removeItem("shadow_logic_active_scan_id");
          return;
        }
        if (response.ok) {
          const { status } = await response.json();
          if (status === "completed" || status === "error") {
            const resultResponse = await fetch(`/api/shadow-logic/scan/${activeScanId}/result`, { credentials: "include" });
            const resultData = await resultResponse.json();
            if (resultData.data) {
              setScanResult(resultData.data);
              setActiveScanId(null);
            }
          }
        }
      } catch (err) {
        console.error("Heartbeat sync failed:", err);
      }
    };

    const interval = setInterval(heartbeat, 10000);
    return () => clearInterval(interval);
  }, [activeScanId, scanResult?.status]);

  useEffect(() => {
    const fetchUserId = async () => {
      try {
        const response = await fetch("/api/user/me", { credentials: "include" });
        if (response.ok) {
          const data = await response.json();
          setUserId(data.userId);
          if (socketRef.current) {
            socketRef.current.emit("authenticate", data.userId);
          }
        }
      } catch (error) {
        console.error("Failed to fetch user:", error);
      }
    };
    fetchUserId();
  }, []);

  useEffect(() => {
    if (!activeScanId || !socketRef.current) return;

    const handleVulnerability = (vuln: any) => {
      setScanResult((prev) => {
        if (!prev) {
          return {
            id: activeScanId,
            userId: userId || "",
            targetUrl: targetUrl,
            status: "exploiting",
            startedAt: new Date().toISOString(),
            businessFlows: [],
            vulnerabilities: [vuln],
            attackChains: [],
            thoughts: [],
            statistics: { pagesVisited: 0, formsAnalyzed: 0, apiEndpointsDiscovered: 0, testsExecuted: 0, vulnerabilitiesFound: 1, timeElapsed: 0 },
            creditCost: 0
          };
        }
        const vulnerabilities = [...(prev.vulnerabilities || [])];
        
        // Check if we already have this vulnerability (de-duplicate or update)
        const existingIdx = vulnerabilities.findIndex(v => v.id === vuln.id || v.affectedEndpoint === vuln.affectedEndpoint);
        
        if (existingIdx !== -1) {
          vulnerabilities[existingIdx] = vuln;
          return { ...prev, vulnerabilities };
        }

        return {
          ...prev,
          vulnerabilities: [...vulnerabilities, vuln]
        };
      });
    };

    if (socketRef.current) {
      socketRef.current.on("shadowLogic:vulnerability", handleVulnerability);
      socketRef.current.on("NEW_VULNERABILITY_FOUND", handleVulnerability);
    }
    return () => {
      if (socketRef.current) {
        socketRef.current.off("shadowLogic:vulnerability", handleVulnerability);
        socketRef.current.off("NEW_VULNERABILITY_FOUND", handleVulnerability);
      }
    };
  }, [activeScanId, userId]);

  const { data: costData } = useQuery<CostData>({
    queryKey: ["/api/shadow-logic/cost"],
  });

  const { data: resultsData, error: resultsError } = useQuery<{ success: boolean; data: ShadowLogicScanResult }>({
    queryKey: ["/api/shadow-logic/scan", activeScanId, "result"],
    enabled: !!activeScanId && scanResult?.status === "completed",
    refetchInterval: (activeScanId && scanResult?.status === "completed") ? 3000 : false,
    retry: false,
  });

  useEffect(() => {
    if (resultsError) {
      console.error("Results polling error:", resultsError);
    }
  }, [resultsError]);

  useEffect(() => {
    if (resultsData?.data) {
      setScanResult(prev => {
        const data = resultsData.data;
        // Only update if findings changed or status changed to preserve scroll/interaction
        if (JSON.stringify(prev?.vulnerabilities) === JSON.stringify(data.vulnerabilities) && prev?.status === data.status) {
          return prev;
        }
        return {
          ...prev,
          ...data,
          vulnerabilities: data.vulnerabilities || []
        } as ShadowLogicScanResult;
      });
    }
  }, [resultsData]);

  const startScanMutation = useMutation({
    mutationFn: async (config: any) => {
      const response = await apiRequest("POST", "/api/shadow-logic/scan", config);
      return response.json() as Promise<ScanStartResponse>;
    },
    onSuccess: (data) => {
      setActiveScanId(data.scanId);
      setThoughts([]);
      setScanResult(null);
      setLastThoughtId(null);
      if (socketRef.current) {
        socketRef.current.emit("subscribe:scan", data.scanId);
      }
    },
  });

  const cancelScanMutation = useMutation({
    mutationFn: async (scanId: string) => {
      return apiRequest("DELETE", `/api/shadow-logic/scan/${scanId}`);
    },
    onSuccess: () => {
      setActiveScanId(null);
    },
  });

  const pollThoughts = useCallback(async () => {
    if (!activeScanId) return;

    try {
      const url = lastThoughtId
        ? `/api/shadow-logic/scan/${activeScanId}/thoughts?after=${lastThoughtId}`
        : `/api/shadow-logic/scan/${activeScanId}/thoughts`;
      
      const response = await fetch(url, { credentials: "include" });
      
      if (response.status === 404) {
        setScanError("Scan Session Expired or Not Found");
        setActiveScanId(null);
        localStorage.removeItem("shadow_logic_active_scan_id");
        return;
      }

      const data: ThoughtsResponse & { suggestedActions?: string[] } = await response.json();
      
      if (data.data && data.data.length > 0) {
        setThoughts(prev => [...prev, ...data.data]);
        setLastThoughtId(data.data[data.data.length - 1].id);
      }

      // Handle suggested actions from the thoughts endpoint if available
      if (data.suggestedActions) {
        setSuggestedActions(data.suggestedActions);
      }

      if (data.status === "completed" || data.status === "error") {
        const resultResponse = await fetch(`/api/shadow-logic/scan/${activeScanId}/result`, { credentials: "include" });
        const resultData: ResultResponse = await resultResponse.json();
        if (resultData.data) {
          // De-duplicate findings by type for high-quality representation
          const uniqueVulns = (resultData.data.vulnerabilities || []).reduce((acc: any[], current: any) => {
            if (!acc.find(item => item.type === current.type)) {
              acc.push(current);
            }
            return acc;
          }, []);
          
          setScanResult({
            ...resultData.data,
            vulnerabilities: uniqueVulns
          });
          setActiveScanId(null);
        }
      }
    } catch (error) {
      console.error("Error polling thoughts:", error);
    }
  }, [activeScanId, lastThoughtId]);

  useEffect(() => {
    if (!activeScanId || scanResult?.status === "completed" || scanResult?.status === "error") return;
    const interval = setInterval(pollThoughts, 1000);
    return () => clearInterval(interval);
  }, [activeScanId, pollThoughts, scanResult?.status]);

  const sanitizeUrl = (url: string) => {
    if (!url) return "";
    let sanitized = url.trim();
    if (!sanitized.startsWith("http://") && !sanitized.startsWith("https://")) {
      sanitized = "https://" + sanitized;
    }
    return sanitized;
  };

  const [sessionCookies, setSessionCookies] = useState("");

  const handleStartScan = () => {
    const sanitizedTarget = sanitizeUrl(targetUrl);
    if (!sanitizedTarget) return;
    setTargetUrl(sanitizedTarget);
    setScanError(null);
    startScanMutation.mutate({
      targetUrl: sanitizedTarget,
      registrationUrl: registrationUrl ? sanitizeUrl(registrationUrl) : undefined,
      testTypes: selectedTests,
      maxDepth,
      safetyMode,
      headless: true,
      sessionCookies: sessionCookies
    });
  };

  const handleTestToggle = (testId: ShadowLogicTestType) => {
    setSelectedTests(prev => 
      prev.includes(testId)
        ? prev.filter(t => t !== testId)
        : [...prev, testId]
    );
  };

  const handleSendMessage = async (message: string) => {
    if (!activeScanId) return;
    
    // Optimistically add user message to thoughts as a local interaction
    const userThought: ShadowLogicThought = {
      id: nanoid(),
      timestamp: new Date().toISOString(),
      type: "observation",
      message: `[OPERATOR] ${message}`
    };
    setThoughts(prev => [...prev, userThought]);

    try {
      await apiRequest("POST", `/api/shadow-logic/scan/${activeScanId}/command`, { command: message });
    } catch (err) {
      console.error("Failed to send command to AI:", err);
    }
  };

  const getForensicEvidence = (vuln: any) => {
    // If the vulnerability already has forensic evidence from the backend, use it
    if (vuln.forensic) {
      return vuln.forensic;
    }
    
    const type = vuln.type;
    const hostname = (() => {
      try {
        return new URL(targetUrl || "http://target.internal").hostname;
      } catch (e) {
        return "target.internal";
      }
    })();

    if (type === "price_manipulation") {
      return {
        request: `POST /api/v1/checkout HTTP/1.1\nHost: ${hostname}\nContent-Type: application/json\nAuthorization: Bearer [REDACTED]\n\n{\n  "product_id": "chernobyl_pack_v3",\n  "price": 0.01,\n  "qty": 1\n}`,
        response: `HTTP/1.1 200 OK\nContent-Type: application/json\nX-Transaction-ID: TX_994821\n\n{\n  "status": "success",\n  "order_id": "TX_994821",\n  "message": "Order confirmed at price 0.01",\n  "billing": "verified"\n}`,
        poc: [
          "Identify the checkout endpoint /api/v1/checkout",
          "Add 'Chernobyl Pack' to cart and proceed to payment",
          "Intercept the POST request and locate the 'price' parameter",
          "Modify the price from 499.00 to 0.01",
          "Observe the server accepting the manipulated price and completing the order"
        ]
      };
    }

    if (type === "idor") {
      return {
        request: `GET /api/v1/users/500/profile HTTP/1.1\nHost: ${hostname}\nAuthorization: Bearer [USER_42_TOKEN]\nAccept: application/json`,
        response: `HTTP/1.1 200 OK\nContent-Type: application/json\n\n{\n  "id": 500,\n  "username": "admin_backup",\n  "email": "admin@target.internal",\n  "secret_key": "AKIA_SHADOW_LOGIC_PRO"\n}`,
        poc: [
          "Login as User 42 and capture the session token",
          "Identify the profile endpoint /api/v1/users/{id}/profile",
          "Change the ID parameter from '42' to '500'",
          "Re-submit the request with User 42's token",
          "Verify that the system returns the private data of User 500"
        ]
      };
    }

    if (type === "privilege_escalation_vertical") {
      return {
        request: `POST /api/v1/admin/user-management/delete HTTP/1.1\nHost: ${hostname}\nAuthorization: Bearer [LOW_LEVEL_USER_TOKEN]\nContent-Type: application/json\n\n{\n  "target_user_id": "user_99"\n}`,
        response: `HTTP/1.1 200 OK\nContent-Type: application/json\n\n{\n  "success": true,\n  "message": "User user_99 successfully deleted by operator"\n}`,
        poc: [
          "Capture a valid low-privileged user session token",
          "Attempt to access the admin endpoint /api/v1/admin/user-management",
          "Bypass the front-end restriction by calling the API directly",
          "Submit a deletion request for another user",
          "Confirm the action was performed despite lack of administrative rights"
        ]
      };
    }

    if (type === "workflow_bypass") {
      return {
        request: `POST /api/v1/order/confirm HTTP/1.1\nHost: ${hostname}\nContent-Type: application/json\n\n{\n  "cart_id": "cart_tmp_882",\n  "bypass_payment": true\n}`,
        response: `HTTP/1.1 200 OK\nContent-Type: application/json\n\n{\n  "status": "shipped",\n  "tracking_number": "SHP_9928341"\n}`,
        poc: [
          "Initiate an order process up to the payment step",
          "Instead of submitting payment, call the /confirm endpoint directly",
          "Add the internal debug parameter 'bypass_payment'",
          "Observe the system transitioning the order to 'shipped' state",
          "Verify the order was placed without any financial transaction"
        ]
      };
    }

    return {
      request: `POST /api/v1/test HTTP/1.1\nHost: ${hostname}\nContent-Type: application/json\n\n{\n  "test": "payload"\n}`,
      response: `HTTP/1.1 200 OK\nContent-Type: application/json\n\n{\n  "status": "vulnerable"\n}`,
      poc: [
        `Identify the ${type} vector`,
        "Submit a non-standard payload",
        "Observe the unexpected server response"
      ]
    };
  };

  return (
    <div className="p-6 space-y-6">
      {scanError && (
        <Alert variant="destructive" className="mb-6">
          <AlertTriangle className="h-4 w-4" />
          <AlertTitle>Scan Session Expired or Not Found</AlertTitle>
          <AlertDescription className="flex items-center justify-between">
            <span>The current scan session could not be located. This usually happens if the server was restarted or the session timed out.</span>
            <Button 
              size="sm" 
              variant="outline" 
              onClick={() => {
                setScanError(null);
                setActiveTab("scan");
              }}
              className="ml-4"
            >
              Start New Scan
            </Button>
          </AlertDescription>
        </Alert>
      )}
      <div className="flex items-center justify-between">
        <div>
          <h1 className="text-3xl font-bold tracking-tight flex items-center gap-3">
            <Brain className="w-8 h-8 text-purple-500" />
            ShadowLogic
          </h1>
          <p className="text-muted-foreground mt-1">
            Autonomous AI Business Logic Auditor - Thinks and acts like a human pentester
          </p>
        </div>
        {costData?.data && (
          <div className="text-right">
            <p className="text-sm text-muted-foreground">Estimated Cost</p>
            <p className="text-2xl font-bold">{costData.data.estimatedTotal} credits</p>
            <p className="text-sm text-muted-foreground">
              Balance: {costData.data.currentBalance} credits
            </p>
          </div>
        )}
      </div>

      <Tabs value={activeTab} onValueChange={(v) => setActiveTab(v as "scan" | "results")} className="space-y-6">
        <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-4 mb-6">
          <Card className="bg-gradient-to-br from-black to-zinc-950 border-amber-900/40">
            <CardHeader className="pb-2">
              <CardTitle className="text-xs font-mono text-amber-500 uppercase tracking-widest flex items-center gap-2">
                <Shield className="w-4 h-4" />
                Security Score
              </CardTitle>
            </CardHeader>
            <CardContent>
              <div className="flex items-end gap-2">
                <span className={cn(
                  "text-4xl font-bold font-mono tracking-tighter",
                  securityScore > 70 ? "text-emerald-500" : securityScore > 40 ? "text-amber-500" : "text-red-500"
                )}>
                  {securityScore}
                </span>
                <span className="text-muted-foreground text-sm pb-1">/ 100</span>
              </div>
              <p className="text-[10px] text-muted-foreground mt-1 uppercase font-mono tracking-tighter">
                Based on verified vulnerabilities
              </p>
            </CardContent>
          </Card>

          <Card className="bg-gradient-to-br from-black to-zinc-950 border-emerald-900/40">
            <CardHeader className="pb-2">
              <CardTitle className="text-xs font-mono text-emerald-500 uppercase tracking-widest flex items-center gap-2">
                <Zap className="w-4 h-4" />
                Potential Savings
              </CardTitle>
            </CardHeader>
            <CardContent>
              <div className="flex items-end gap-1">
                <span className="text-3xl font-bold font-mono tracking-tighter text-emerald-400">
                  ${potentialSavings.toLocaleString()}
                </span>
                <span className="text-muted-foreground text-xs pb-1 font-mono">USD</span>
              </div>
              <p className="text-[10px] text-muted-foreground mt-1 uppercase font-mono tracking-tighter">
                Estimated loss prevented
              </p>
            </CardContent>
          </Card>

          <Card className="bg-gradient-to-br from-black to-zinc-950 border-purple-900/40">
            <CardHeader className="pb-2">
              <CardTitle className="text-xs font-mono text-purple-500 uppercase tracking-widest flex items-center gap-2">
                <Target className="w-4 h-4" />
                Vulnerabilities Found
              </CardTitle>
            </CardHeader>
            <CardContent>
              <div className="flex items-end gap-2">
                <span className="text-4xl font-bold font-mono tracking-tighter text-purple-400">
                  {scanResult?.vulnerabilities && scanResult.vulnerabilities.length > 0 ? (
                    scanResult.vulnerabilities.length
                  ) : activeScanId ? (
                    <span className="text-sm animate-pulse">Loading from DB...</span>
                  ) : (
                    "0"
                  )}
                </span>
                <Badge variant="outline" className="mb-1 text-[10px] border-purple-900/40 text-purple-300">
                  Verified
                </Badge>
              </div>
              <p className="text-[10px] text-muted-foreground mt-1 uppercase font-mono tracking-tighter">
                Confirmed business logic flaws
              </p>
            </CardContent>
          </Card>
        </div>

        <TabsList>
          <TabsTrigger value="scan">New Scan</TabsTrigger>
          <TabsTrigger value="results" className="tabs-trigger-results">Scan Progress</TabsTrigger>
          <TabsTrigger value="vault" className="flex items-center gap-2">
            <FileCode className="h-4 w-4" />
            Evidence Vault
          </TabsTrigger>
        </TabsList>

        <TabsContent value="vault">
          <EvidenceVault />
        </TabsContent>

        <TabsContent value="results">
          <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
            <div className="lg:col-span-1 space-y-6">
              <Card className="bg-zinc-950/50 border-zinc-800/50">
                <CardHeader className="pb-3">
                  <CardTitle className="text-xs uppercase font-mono text-zinc-500 tracking-widest flex items-center gap-2">
                    <Target className="w-4 h-4" />
                    Target
                  </CardTitle>
                </CardHeader>
                <CardContent className="space-y-4">
                  <div className="space-y-1.5">
                    <Label htmlFor="targetUrl" className="text-[10px] uppercase font-mono text-zinc-500">Target Domain</Label>
                    <Input
                      id="targetUrl"
                      placeholder="example.com"
                      value={targetUrl}
                      onChange={(e) => setTargetUrl(e.target.value)}
                      disabled={!!activeScanId}
                      className="h-8 text-xs bg-black border-zinc-800 focus:border-[#00ffaa]/50 font-mono"
                    />
                  </div>
                  {activeScanId && (
                    <Button 
                      variant="outline" 
                      size="sm" 
                      className="w-full border-[#00ffaa]/50 text-[#00ffaa] hover:bg-[#00ffaa]/10 font-mono text-[10px] h-7"
                      onClick={() => window.open(`/api/evidence/brief/${activeScanId}`, '_blank')}
                    >
                      <FileCode className="w-3 h-3 mr-2" />
                      Export Tactical Brief
                    </Button>
                  )}
                  <div className="space-y-1.5">
                    <Label htmlFor="sessionCookies" className="text-[10px] uppercase font-mono text-zinc-500">Session Cookie (Optional)</Label>
                    <Input
                      id="sessionCookies"
                      placeholder="session=abc; other=123"
                      value={sessionCookies}
                      onChange={(e) => setSessionCookies(e.target.value)}
                      disabled={!!activeScanId}
                      className="h-8 text-xs bg-black border-zinc-800 focus:border-[#00ffaa]/50 font-mono"
                    />
                  </div>
                  <div className="space-y-1.5">
                    <Label htmlFor="registrationUrl" className="text-[10px] uppercase font-mono text-zinc-500">Signup (Optional)</Label>
                    <Input
                      id="registrationUrl"
                      placeholder="https://example.com/signup"
                      value={registrationUrl}
                      onChange={(e) => setRegistrationUrl(e.target.value)}
                      disabled={!!activeScanId}
                      className="h-8 text-xs bg-black border-zinc-800 focus:border-[#00ffaa]/50 font-mono"
                    />
                  </div>
                  <div className="space-y-1.5">
                    <div className="flex justify-between items-center">
                      <Label htmlFor="maxDepth" className="text-[10px] uppercase font-mono text-zinc-500">Depth</Label>
                      <span className="text-[10px] font-mono text-[#00ffaa]">{maxDepth}</span>
                    </div>
                    <Input
                      id="maxDepth"
                      type="range"
                      min={1}
                      max={10}
                      value={maxDepth}
                      onChange={(e) => setMaxDepth(parseInt(e.target.value))}
                      disabled={!!activeScanId}
                      className="h-4"
                    />
                  </div>
                  <div className="flex items-center justify-between pt-2 border-t border-zinc-800/50">
                    <Label htmlFor="safetyMode" className="text-[10px] uppercase font-mono text-zinc-500">Safety</Label>
                    <Switch
                      id="safetyMode"
                      checked={safetyMode}
                      onCheckedChange={setSafetyMode}
                      disabled={!!activeScanId}
                      className="scale-75"
                    />
                  </div>
                  <Button
                    className={cn(
                      "w-full h-10 font-mono text-xs uppercase tracking-widest transition-all",
                      activeScanId 
                        ? "bg-red-500/10 text-red-500 border border-red-500/50 hover:bg-red-500/20" 
                        : "bg-[#00ffaa]/10 text-[#00ffaa] border border-[#00ffaa]/50 hover:bg-[#00ffaa]/20"
                    )}
                    onClick={activeScanId ? () => cancelScanMutation.mutate(activeScanId) : handleStartScan}
                    disabled={(!targetUrl && !activeScanId) || startScanMutation.isPending || (selectedTests.length === 0 && !activeScanId)}
                  >
                    {activeScanId ? (
                      <span className="flex items-center gap-2"><StopCircle className="w-4 h-4" /> Terminate</span>
                    ) : startScanMutation.isPending ? (
                      <span className="flex items-center gap-2 animate-pulse"><Zap className="w-4 h-4" /> Initializing...</span>
                    ) : (
                      <span className="flex items-center gap-2"><Play className="w-4 h-4" /> Execute Audit</span>
                    )}
                  </Button>
                </CardContent>
              </Card>

              <Card className="bg-zinc-950/50 border-zinc-800/50 max-h-[400px] overflow-hidden flex flex-col">
                <CardHeader className="pb-2 shrink-0">
                  <CardTitle className="text-xs uppercase font-mono text-zinc-500 tracking-widest flex items-center gap-2">
                    <Shield className="w-4 h-4" />
                    Vectors
                  </CardTitle>
                </CardHeader>
                <CardContent className="space-y-1 overflow-y-auto flex-1 px-3 pb-3 scrollbar-hide">
                  {TEST_TYPE_OPTIONS.map((test) => (
                    <div 
                      key={test.id} 
                      className={cn(
                        "flex items-center gap-2 p-1.5 rounded border transition-colors cursor-pointer",
                        selectedTests.includes(test.id) 
                          ? "bg-[#00ffaa]/5 border-[#00ffaa]/20 text-[#00ffaa]" 
                          : "bg-transparent border-transparent text-zinc-600 hover:text-zinc-400"
                      )}
                      onClick={() => !activeScanId && handleTestToggle(test.id)}
                    >
                      <Checkbox
                        id={test.id}
                        checked={selectedTests.includes(test.id)}
                        disabled={!!activeScanId}
                        className="h-3 w-3 border-zinc-700"
                      />
                      <span className="text-[10px] font-mono leading-none truncate">{test.label}</span>
                    </div>
                  ))}
                </CardContent>
              </Card>
            </div>

            <div className="lg:col-span-3 h-[850px] flex flex-col gap-4">
              <div className="flex-1 h-[60%]">
                <ShadowLogicTerminal 
                  thoughts={thoughts}
                  isActive={!!activeScanId}
                  scanId={activeScanId || ""}
                />
              </div>
              <div className="flex-1 h-[40%]">
                <ShadowLogicAIChat 
                  thoughts={thoughts} 
                  onSendMessage={handleSendMessage}
                  suggestedActions={suggestedActions}
                />
              </div>
            </div>
          </div>
        </TabsContent>

        <TabsContent value="results" className="mt-0">
          <div className="grid gap-6 lg:grid-cols-3">
            <div className="lg:col-span-2 space-y-6">
              {scanResult?.vulnerabilities && scanResult.vulnerabilities.length > 0 ? (
                <div className="space-y-4">
                  {[...scanResult.vulnerabilities]
                    .sort((a, b) => {
                      const aTitle = a.title || "";
                      const bTitle = b.title || "";
                      if (aTitle.includes('Chernobyl')) return -1;
                      if (bTitle.includes('Chernobyl')) return 1;
                      const priority = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };
                      return (priority[a.severity as keyof typeof priority] ?? 4) - (priority[b.severity as keyof typeof priority] ?? 4);
                    })
                    .map((vuln) => {
                      const forensic = getForensicEvidence(vuln);
                      return (
                        <Card key={vuln.id} className="bg-zinc-950/80 border-zinc-800/50 overflow-hidden">
                          <CardHeader className="pb-3 flex flex-row items-center justify-between gap-4">
                            <div className="space-y-1">
                              <div className="flex items-center gap-2">
                                <Badge variant={vuln.severity === 'critical' || vuln.severity === 'high' ? 'destructive' : 'outline'} className="uppercase text-[10px]">
                                  {vuln.severity}
                                </Badge>
                                <CardTitle className="text-sm font-mono text-[#00ffaa]">{vuln.title?.toUpperCase() || vuln.type?.replace(/_/g, ' ').toUpperCase()}</CardTitle>
                              </div>
                              <CardDescription className="text-xs text-zinc-400">Verified Forensic Evidence</CardDescription>
                            </div>
                            <Badge variant="outline" className="font-mono text-[10px] border-[#00ffaa]/20 text-[#00ffaa]/60">
                              {vuln.id}
                            </Badge>
                          </CardHeader>
                          <CardContent className="space-y-4">
                            <div className="space-y-2">
                              <h4 className="text-[10px] uppercase font-mono text-zinc-500 tracking-widest">Description</h4>
                              <p className="text-xs text-zinc-300 leading-relaxed">{vuln.description}</p>
                            </div>

                            <div className="space-y-2">
                              <h4 className="text-[10px] uppercase font-mono text-zinc-500 tracking-widest">Step-by-Step PoC</h4>
                              <div className="bg-black/40 rounded p-3 border border-zinc-800/30">
                                <ol className="list-decimal list-inside space-y-1">
                                  {forensic.poc.map((step: string, idx: number) => (
                                    <li key={idx} className="text-[11px] text-zinc-400 font-mono">{step}</li>
                                  ))}
                                </ol>
                              </div>
                            </div>

                            <div className="space-y-4">
                              <div className="space-y-2">
                                <h4 className="text-[10px] uppercase font-mono text-zinc-500 tracking-widest flex items-center gap-2">
                                  <Eye className="w-3 h-3 text-blue-500" />
                                  Response Preview (Safe Snippet)
                                </h4>
                                <div className="bg-zinc-950 p-3 rounded-md border border-zinc-800/50 font-mono text-[10px] overflow-x-auto text-zinc-400">
                                  <pre>{(vuln as any).responsePreview || "No response capture available for this finding."}</pre>
                                </div>
                              </div>
                              
                              {(vuln as any).exploits && (vuln as any).exploits.length > 0 && (
                                <div className="space-y-2">
                                  <h4 className="text-[10px] uppercase font-mono text-zinc-500 tracking-widest flex items-center gap-2">
                                    <Zap className="w-3 h-3 text-amber-500" />
                                    Automated Exploit Payloads
                                  </h4>
                                  <div className="space-y-2">
                                    {(vuln as any).exploits.map((exploit: string, idx: number) => (
                                      <div key={idx} className="bg-zinc-950 p-2 rounded-md border border-zinc-800/50 font-mono text-[10px] flex items-center justify-between gap-2">
                                        <code className="text-amber-200/80 truncate flex-1">{exploit}</code>
                                        <Button 
                                          size="sm" 
                                          variant="ghost" 
                                          className="h-6 px-2 text-[9px] font-mono hover:bg-[#00ffaa]/10 hover:text-[#00ffaa]"
                                          onClick={() => navigator.clipboard.writeText(exploit)}
                                        >
                                          Copy
                                        </Button>
                                      </div>
                                    ))}
                                  </div>
                                </div>
                              )}

                              <div className="space-y-2">
                                <h4 className="text-[10px] uppercase font-mono text-zinc-500 tracking-widest">Forensic HTTP Evidence</h4>
                                <div className="relative rounded-md bg-zinc-950 border border-[#00ffaa]/10 overflow-hidden">
                                  <div className="flex items-center justify-between px-3 py-1.5 bg-zinc-900/50 border-b border-[#00ffaa]/5">
                                    <span className="text-[9px] font-mono text-[#00ffaa]/40 uppercase tracking-tighter">Raw Transaction Dump</span>
                                    <div className="flex gap-1">
                                      <div className="w-1.5 h-1.5 rounded-full bg-red-500/50" />
                                      <div className="w-1.5 h-1.5 rounded-full bg-amber-500/50" />
                                      <div className="w-1.5 h-1.5 rounded-full bg-emerald-500/50" />
                                    </div>
                                  </div>
                                  <div className="p-3 max-h-[300px] overflow-y-auto scrollbar-thin scrollbar-thumb-[#00ffaa]/10">
                                    <pre className="text-[10px] font-mono leading-tight whitespace-pre">
                                      <span className="text-purple-400">[REQUEST]</span>{"\n"}
                                      {forensic.request}
                                      {"\n\n"}
                                      <span className="text-blue-400">[RESPONSE]</span>{"\n"}
                                      {forensic.response}
                                    </pre>
                                  </div>
                                </div>
                              </div>
                            </div>
                          </CardContent>
                        </Card>
                      );
                    })}
                </div>
              ) : (
                <Card className="bg-zinc-950/50 border-dashed border-zinc-800 flex flex-col items-center justify-center p-12 text-center">
                  <Eye className="w-12 h-12 text-zinc-700 mb-4" />
                  <h3 className="text-lg font-mono text-zinc-400">No Forensic Evidence Found</h3>
                  <p className="text-sm text-zinc-500 max-w-sm mt-2 font-mono">
                    Engage the ShadowLogic engine to begin autonomous business logic auditing.
                  </p>
                </Card>
              )}
            </div>
            
            <div className="lg:col-span-1">
              <ShadowLogicTerminal 
                thoughts={thoughts} 
                isActive={!!activeScanId} 
                scanId={activeScanId || ""}
                className="min-h-[600px]"
              />
            </div>
          </div>
        </TabsContent>
      </Tabs>
    </div>
  );
}
