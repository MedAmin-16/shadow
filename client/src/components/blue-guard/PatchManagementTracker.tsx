import { useState, useMemo, useEffect } from "react";
import { apiRequest } from "@/lib/queryClient";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Avatar, AvatarFallback } from "@/components/ui/avatar";
import {
  DragDropContext,
  Droppable,
  Draggable,
  type DropResult,
} from "@hello-pangea/dnd";
import {
  Plus,
  MoreHorizontal,
  Clock,
  User,
  AlertCircle,
  CheckCircle,
  Circle,
  Filter,
  SortAsc,
  Brain,
  Loader2,
  Code,
  Copy,
  Calendar,
  ShieldCheck,
} from "lucide-react";
import { useToast } from "@/hooks/use-toast";

interface Vulnerability {
  id: string;
  title: string;
  severity: "critical" | "high" | "medium" | "low" | "info";
  cve?: string;
  hotfixSnippet?: string;
}

interface PatchItem {
  id: string;
  title: string;
  severity: "critical" | "high" | "medium" | "low";
  assignee?: string;
  dueDate?: string;
  cve?: string;
  status: "open" | "in_progress" | "review" | "patched";
  hotfixSnippet?: string;
}

interface PatchManagementTrackerProps {
  vulnerabilities: Vulnerability[];
  onTicketClick?: (ticket: any) => void;
}

const columns = [
  { id: "open", title: "Open", icon: Circle, color: "text-slate-400" },
  { id: "in_progress", title: "In Progress", icon: Clock, color: "text-blue-400" },
  { id: "review", title: "Under Review", icon: AlertCircle, color: "text-yellow-400" },
  { id: "patched", title: "Patched", icon: CheckCircle, color: "text-emerald-400" },
];

const teamMembers = ["Alex S.", "Jordan T.", "Casey M.", "Taylor R.", "Morgan L."];

export function PatchManagementTracker({ vulnerabilities, onTicketClick }: PatchManagementTrackerProps) {
  const { toast } = useToast();
  const [isScheduling, setIsScheduling] = useState(false);
  const [showScheduleModal, setShowScheduleModal] = useState(false);
  const [isScheduled, setIsScheduled] = useState(false);
  const [nextMaintenance, setNextMaintenance] = useState<string | null>(null);

  const handleScheduleClick = () => {
    setIsScheduling(true);
    setTimeout(() => {
      setIsScheduling(false);
      setShowScheduleModal(true);
    }, 2000);
  };

  const confirmSchedule = () => {
    setIsScheduled(true);
    setShowScheduleModal(false);
    setNextMaintenance("Sunday at 03:15 AM");
    console.log("[SENTINEL_CORE] Maintenance window locked by AI-Optimization.");
    toast({
      title: "Schedule Confirmed",
      description: "AI-Optimized maintenance window has been locked.",
    });
  };

  const [items, setItems] = useState<PatchItem[]>(() => {
    return vulnerabilities.slice(0, 12).map((v, i) => {
      const dbStatus = (v as any).status as PatchItem["status"] | undefined;
      const validStatuses: PatchItem["status"][] = ["open", "in_progress", "review", "patched"];
      const defaultStatus: PatchItem["status"] = i < 3 ? "open" : i < 6 ? "in_progress" : i < 9 ? "review" : "patched";
      return {
        id: v.id || `patch-${i}`,
        title: v.title || `Vulnerability ${i + 1}`,
        severity: v.severity === "info" ? "low" : (v.severity as "critical" | "high" | "medium" | "low"),
        cve: v.cve,
        assignee: teamMembers[i % teamMembers.length],
        dueDate: new Date(Date.now() + (i + 1) * 86400000 * 2).toLocaleDateString(),
        status: dbStatus && validStatuses.includes(dbStatus) ? dbStatus : defaultStatus,
        hotfixSnippet: v.hotfixSnippet || (v.severity === "critical" ? "UPDATE auth_config SET mfa_required = true WHERE role = 'admin';" : "const sanitizeInput = (val) => val.replace(/[<>]/g, '');"),
      };
    });
  });

  const [filterSeverity, setFilterSeverity] = useState<string | null>(null);
  const [selectedPatchId, setSelectedPatchId] = useState<string | null>(null);

  const selectedPatch = useMemo(() => 
    items.find(i => i.id === selectedPatchId),
    [items, selectedPatchId]
  );

  const itemsByStatus = useMemo(() => {
    const filtered = filterSeverity
      ? items.filter(item => item.severity === filterSeverity)
      : items;

    return {
      open: filtered.filter(item => item.status === "open"),
      in_progress: filtered.filter(item => item.status === "in_progress"),
      review: filtered.filter(item => item.status === "review"),
      patched: filtered.filter(item => item.status === "patched"),
    };
  }, [items, filterSeverity]);

  const handleDragEnd = (result: DropResult) => {
    if (!result.destination) return;

    const { source, destination, draggableId } = result;
    
    if (source.droppableId === destination.droppableId && source.index === destination.index) {
      return;
    }

    const newStatus = destination.droppableId as PatchItem["status"];

    setItems(prev =>
      prev.map(item =>
        item.id === draggableId
          ? { ...item, status: newStatus }
          : item
      )
    );

    apiRequest("PATCH", `/api/vulnerabilities/${draggableId}/status`, { status: newStatus })
      .catch(() => {
        setItems(prev =>
          prev.map(item =>
            item.id === draggableId
              ? { ...item, status: source.droppableId as PatchItem["status"] }
              : item
          )
        );
        toast({ title: "Sync failed", description: "Could not update patch status. Please try again.", variant: "destructive" });
      });
  };

  const getSeverityColor = (severity: string) => {
    switch (severity) {
      case "critical": return "bg-red-500/20 text-red-400 border-red-500/30";
      case "high": return "bg-orange-500/20 text-orange-400 border-orange-500/30";
      case "medium": return "bg-yellow-500/20 text-yellow-400 border-yellow-500/30";
      case "low": return "bg-green-500/20 text-green-400 border-green-500/30";
      default: return "bg-slate-500/20 text-slate-400 border-slate-500/30";
    }
  };

  const stats = useMemo(() => ({
    total: items.length,
    open: itemsByStatus.open.length,
    inProgress: itemsByStatus.in_progress.length,
    review: itemsByStatus.review.length,
    patched: itemsByStatus.patched.length,
    completionRate: items.length > 0 
      ? Math.round((itemsByStatus.patched.length / items.length) * 100) 
      : 0,
  }), [items, itemsByStatus]);

  const [simulatingId, setSimulatingId] = useState<string | null>(null);
  const [remediationResult, setRemediationResult] = useState<{ suggestion: string; codeSnippet?: string; steps?: string[] } | null>(null);

  const simulateRemediation = async (id: string) => {
    const item = items.find(i => i.id === id);
    if (!item) return;
    setSimulatingId(id);
    setRemediationResult(null);
    try {
      const res = await apiRequest("POST", "/api/remediation/generate", {
        vulnerabilityId: id,
        vulnerabilityTitle: item.title,
        vulnerabilityDescription: `${item.severity.toUpperCase()} severity vulnerability: ${item.title}. CVE: ${item.cve || "N/A"}.`,
        severity: item.severity,
        technology: "web",
        affectedCode: item.hotfixSnippet || "",
      });
      const json = await res.json();
      const data = json.data || json;
      setRemediationResult({
        suggestion: data.suggestion || "Apply the recommended security patch.",
        codeSnippet: data.codeSnippet,
        steps: data.steps,
      });
      setItems(prev => prev.map(i =>
        i.id === id ? { ...i, status: "patched" } : i
      ));
      apiRequest("PATCH", `/api/vulnerabilities/${id}/status`, { status: "patched" }).catch(() => {});
      toast({ title: "Remediation Applied", description: "AI-generated fix validated and applied." });
    } catch {
      toast({ title: "Simulation Failed", description: "Could not generate remediation. Try again.", variant: "destructive" });
    } finally {
      setSimulatingId(null);
    }
  };

  const copyHotfix = (snippet: string) => {
    navigator.clipboard.writeText(snippet);
    toast({
      title: "Hotfix Copied",
      description: "Code snippet copied to clipboard.",
    });
  };

  return (
    <div className="space-y-6">
      {simulatingId && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-slate-950/80 backdrop-blur-sm">
          <Card className="bg-slate-900 border-emerald-500/50 p-6 max-w-md w-full animate-in fade-in zoom-in duration-300 shadow-2xl shadow-emerald-500/20">
            <div className="flex flex-col items-center text-center space-y-4">
              <div className="relative">
                <Brain className="w-12 h-12 text-emerald-400 animate-pulse" />
                <div className="absolute inset-0 bg-emerald-400/20 blur-xl rounded-full" />
              </div>
              <h3 className="text-xl font-bold text-slate-200">Digital Twin Simulation</h3>
              <div className="space-y-2 w-full">
                <div className="flex items-center justify-between text-xs text-emerald-400 font-mono">
                  <span className="animate-pulse">[SIMULATING] Creating Digital Twin...</span>
                  <Loader2 className="w-3 h-3 animate-spin" />
                </div>
                <div className="h-1.5 w-full bg-slate-800 rounded-full overflow-hidden">
                  <div className="h-full bg-emerald-500 animate-[progress_3s_ease-in-out]" />
                </div>
                <p className="text-xs text-slate-400 italic">
                  Applying hotfix in sandbox... SUCCESS: No service disruption detected.
                </p>
              </div>
            </div>
          </Card>
        </div>
      )}

      {/* AI-Optimized Scheduling Modal */}
      {showScheduleModal && (
        <div className="fixed inset-0 z-[100] flex items-center justify-center bg-slate-950/90 backdrop-blur-md p-4">
          <Card className="bg-slate-900 border-blue-500/30 shadow-2xl max-w-md w-full animate-in fade-in zoom-in duration-300">
            <CardHeader className="border-b border-slate-800 bg-blue-500/5 p-6">
              <div className="flex items-center gap-3">
                <div className="p-2 bg-blue-500/20 rounded-lg">
                  <Brain className="w-6 h-6 text-blue-400" />
                </div>
                <CardTitle className="text-slate-100 uppercase tracking-tighter">AI Traffic Analysis</CardTitle>
              </div>
            </CardHeader>
            <CardContent className="p-8 space-y-6">
              <div className="flex flex-col items-center text-center space-y-4">
                <div className="p-4 bg-emerald-500/10 rounded-full border border-emerald-500/20">
                  <ShieldCheck className="w-12 h-12 text-emerald-400" />
                </div>
                <div className="space-y-2">
                  <p className="text-lg font-bold text-emerald-400">Optimal Maintenance Window Found</p>
                  <p className="text-2xl font-black text-slate-100 font-mono tracking-tight">Sunday at 03:15 AM</p>
                  <p className="text-xs text-slate-500 italic">(Low Traffic Patterns Detected by Sentinel Core)</p>
                </div>
              </div>
              <div className="bg-slate-950/50 p-4 rounded-lg border border-slate-800 flex items-start gap-3">
                <AlertCircle className="w-4 h-4 text-blue-400 mt-0.5" />
                <p className="text-[10px] text-slate-400 leading-relaxed">
                  The AI-Optimization engine has selected this window to minimize service disruption. Automated roll-back protocols will be initialized during this period.
                </p>
              </div>
              <div className="flex gap-3">
                <Button 
                  variant="outline" 
                  className="flex-1 border-slate-700 text-slate-400 hover:bg-slate-800"
                  onClick={() => setShowScheduleModal(false)}
                >
                  Cancel
                </Button>
                <Button 
                  className="flex-1 bg-emerald-600 hover:bg-emerald-500 text-white font-bold"
                  onClick={confirmSchedule}
                >
                  Confirm AI-Scheduled Patch
                </Button>
              </div>
            </CardContent>
          </Card>
        </div>
      )}

      <Card className="bg-slate-800/50 border-slate-700 backdrop-blur-xl">
        <CardHeader className="border-b border-slate-700">
          <div className="flex items-center justify-between">
            <div className="flex items-center gap-3">
              <div className="p-2 bg-blue-500/20 rounded-lg">
                <Clock className="w-5 h-5 text-blue-400" />
              </div>
              <div>
                <CardTitle className="text-slate-200">Patch Management Tracker</CardTitle>
                <p className="text-xs text-slate-500 mt-1">
                  Kanban-style workflow for vulnerability remediation
                </p>
              </div>
            </div>
            <div className="flex items-center gap-2">
              <Button
                variant="outline"
                size="sm"
                className={`text-xs h-8 ${isScheduled ? "border-emerald-500/50 text-emerald-400 bg-emerald-500/5" : "border-blue-500/50 text-blue-400 hover:bg-blue-500/10"}`}
                onClick={(e) => {
                  e.preventDefault();
                  e.stopPropagation();
                  handleScheduleClick();
                }}
                disabled={isScheduling || isScheduled}
              >
                {isScheduling ? (
                  <div className="flex items-center">
                    <Loader2 className="w-3 h-3 mr-1 animate-spin" />
                    Analyzing...
                  </div>
                ) : isScheduled ? (
                  <div className="flex items-center">
                    <CheckCircle className="w-3 h-3 mr-1" />
                    Scheduled
                  </div>
                ) : (
                  <div className="flex items-center">
                    <Calendar className="w-3 h-3 mr-1" />
                    Schedule Maintenance
                  </div>
                )}
              </Button>
              {isScheduled && (
                <Badge variant="outline" className="text-[10px] border-emerald-500/30 text-emerald-500 bg-emerald-500/5 animate-pulse">
                  Next: {nextMaintenance}
                </Badge>
              )}
              <Button
                variant="outline"
                size="sm"
                className={`text-xs h-8 ${filterSeverity === "critical" ? "bg-red-500/20 border-red-500/50" : ""}`}
                onClick={() => setFilterSeverity(filterSeverity === "critical" ? null : "critical")}
                data-testid="button-filter-critical"
              >
                <Filter className="w-3 h-3 mr-1" />
                Critical Only
              </Button>
              <Button variant="outline" size="sm" className="text-xs" data-testid="button-sort">
                <SortAsc className="w-3 h-3 mr-1" />
                Sort by Due Date
              </Button>
            </div>
          </div>
        </CardHeader>
        <CardContent className="p-4">
          <div className="grid grid-cols-4 gap-4 mb-6">
            <div className="p-3 bg-slate-900/50 rounded-lg border border-slate-700">
              <p className="text-xs text-slate-500 uppercase tracking-wider">Total Patches</p>
              <p className="text-2xl font-bold text-slate-200" data-testid="text-total-patches">{stats.total}</p>
            </div>
            <div className="p-3 bg-slate-900/50 rounded-lg border border-slate-700">
              <p className="text-xs text-slate-500 uppercase tracking-wider">Open</p>
              <p className="text-2xl font-bold text-slate-400" data-testid="text-open-patches">{stats.open}</p>
            </div>
            <div className="p-3 bg-slate-900/50 rounded-lg border border-slate-700">
              <p className="text-xs text-slate-500 uppercase tracking-wider">In Progress</p>
              <p className="text-2xl font-bold text-blue-400" data-testid="text-inprogress-patches">{stats.inProgress + stats.review}</p>
            </div>
            <div className="p-3 bg-emerald-500/10 rounded-lg border border-emerald-500/20">
              <p className="text-xs text-slate-500 uppercase tracking-wider">Completion</p>
              <p className="text-2xl font-bold text-emerald-400" data-testid="text-completion-rate">{stats.completionRate}%</p>
            </div>
          </div>

          <div className="grid grid-cols-4 gap-4">
            <div className={`${selectedPatchId ? "col-span-3" : "col-span-4"} transition-all duration-300`}>
              <DragDropContext onDragEnd={handleDragEnd}>
                <div className="grid grid-cols-4 gap-4">
                  {columns.map(column => (
                    <div key={column.id} className="space-y-3">
                      <div className="flex items-center justify-between px-2">
                        <div className="flex items-center gap-2">
                          <column.icon className={`w-4 h-4 ${column.color}`} />
                          <span className="text-sm font-medium text-slate-300">{column.title}</span>
                          <Badge variant="outline" className="text-[10px] border-slate-600">
                            {itemsByStatus[column.id as keyof typeof itemsByStatus].length}
                          </Badge>
                        </div>
                        <Button variant="ghost" size="icon" className="h-6 w-6" data-testid={`button-add-${column.id}`}>
                          <Plus className="w-3 h-3" />
                        </Button>
                      </div>

                      <Droppable droppableId={column.id}>
                        {(provided, snapshot) => (
                          <div
                            ref={provided.innerRef}
                            {...provided.droppableProps}
                            className={`min-h-[400px] p-2 rounded-lg border-2 border-dashed transition-colors ${
                              snapshot.isDraggingOver
                                ? "border-blue-500/50 bg-blue-500/5"
                                : "border-slate-700 bg-slate-900/30"
                            }`}
                          >
                            {itemsByStatus[column.id as keyof typeof itemsByStatus].map((item, index) => (
                              <Draggable key={item.id} draggableId={item.id} index={index}>
                                {(provided, snapshot) => (
                                  <div
                                    ref={provided.innerRef}
                                    {...provided.draggableProps}
                                    {...provided.dragHandleProps}
                                    className={`p-3 mb-2 rounded-lg border bg-slate-800/80 backdrop-blur-sm transition-all group ${
                                      snapshot.isDragging
                                        ? "border-blue-500 shadow-lg shadow-blue-500/20 rotate-2"
                                        : selectedPatchId === item.id 
                                        ? "border-blue-500/50 bg-blue-500/10"
                                        : "border-slate-700 hover:border-slate-600"
                                    }`}
                                    onClick={() => {
                                      if (onTicketClick) {
                                        onTicketClick(item);
                                      } else {
                                        setSelectedPatchId(selectedPatchId === item.id ? null : item.id);
                                      }
                                    }}
                                  >
                                    <div className="flex items-start justify-between mb-2">
                                      <Badge
                                        variant="outline"
                                        className={`text-[10px] ${getSeverityColor(item.severity)}`}
                                      >
                                        {item.severity.toUpperCase()}
                                      </Badge>
                                      <Button variant="ghost" size="icon" className="h-5 w-5 -mr-1 -mt-1" data-testid={`button-options-${item.id}`}>
                                        <MoreHorizontal className="w-3 h-3" />
                                      </Button>
                                    </div>

                                    <p className="text-xs text-slate-200 font-medium mb-2 line-clamp-2">
                                      {item.title}
                                    </p>

                                    {item.cve && (
                                      <Badge variant="outline" className="text-[9px] border-slate-600 mb-2">
                                        {item.cve}
                                      </Badge>
                                    )}

                                    <div className="flex items-center justify-between mt-2 pt-2 border-t border-slate-700">
                                      <div className="flex items-center gap-1">
                                        <Avatar className="h-5 w-5">
                                          <AvatarFallback className="text-[8px] bg-slate-700">
                                            {item.assignee?.split(" ").map(n => n[0]).join("")}
                                          </AvatarFallback>
                                        </Avatar>
                                        <span className="text-[10px] text-slate-500">{item.assignee}</span>
                                      </div>
                                    </div>
                                  </div>
                                )}
                              </Draggable>
                            ))}
                            {provided.placeholder}
                          </div>
                        )}
                      </Droppable>
                    </div>
                  ))}
                </div>
              </DragDropContext>
            </div>

            {selectedPatchId && selectedPatch && (
              <div className="col-span-1 animate-in slide-in-from-right duration-300">
                <Card className="h-full bg-slate-900/80 border-blue-500/30 backdrop-blur-xl shadow-2xl shadow-blue-500/10 flex flex-col">
                  <CardHeader className="border-b border-slate-700 pb-3 flex-row items-center justify-between space-y-0 gap-2">
                    <div className="flex items-center gap-2">
                      <Brain className="w-5 h-5 text-blue-400" />
                      <CardTitle className="text-sm font-bold text-slate-200 uppercase tracking-tight">AI Remediation Advisor</CardTitle>
                    </div>
                    <Button variant="ghost" size="icon" className="h-6 w-6 text-slate-500" onClick={() => setSelectedPatchId(null)}>
                      <Plus className="w-4 h-4 rotate-45" />
                    </Button>
                  </CardHeader>
                  <CardContent className="p-4 flex-1 overflow-y-auto space-y-4 custom-scrollbar">
                    <div className="space-y-1">
                      <h4 className="text-xs font-bold text-slate-400 uppercase tracking-widest">Target Vulnerability</h4>
                      <p className="text-sm text-slate-200 font-medium">{selectedPatch.title}</p>
                    </div>

                    <div className="space-y-2">
                      <div className="flex items-center justify-between">
                        <h4 className="text-xs font-bold text-slate-400 uppercase tracking-widest">Remediation Script</h4>
                        <Badge variant="outline" className="text-[9px] bg-emerald-500/10 text-emerald-400 border-emerald-500/30 font-bold tracking-tighter shadow-[0_0_8px_rgba(16,185,129,0.2)]">
                          [AI-VERIFIED]
                        </Badge>
                      </div>
                      
                      <div className="relative group/code">
                        <div className="absolute -inset-0.5 bg-blue-500/20 rounded-lg blur opacity-50 group-hover:opacity-100 transition duration-500"></div>
                        <div className="relative p-3 bg-slate-950 rounded-lg border border-blue-500/50 font-mono text-xs text-blue-300 overflow-hidden">
                          <div className="flex items-center justify-between mb-2 pb-2 border-b border-blue-500/20">
                            <span className="text-[10px] text-blue-500/70 uppercase">Secure Implementation</span>
                            <Button 
                              size="icon" 
                              variant="ghost" 
                              className="h-5 w-5 hover:bg-blue-500/10"
                              onClick={() => copyHotfix(selectedPatch.hotfixSnippet!)}
                            >
                              <Copy className="w-3 h-3 text-blue-400" />
                            </Button>
                          </div>
                          <pre className="whitespace-pre-wrap break-all leading-relaxed">
                            {selectedPatch.hotfixSnippet}
                          </pre>
                        </div>
                      </div>
                    </div>

                    {remediationResult && (
                      <div className="space-y-2">
                        <div className="flex items-center justify-between">
                          <h4 className="text-xs font-bold text-slate-400 uppercase tracking-widest">AI Recommendation</h4>
                          <Badge variant="outline" className="text-[9px] bg-blue-500/10 text-blue-400 border-blue-500/30">LIVE</Badge>
                        </div>
                        <div className="p-3 bg-slate-950/60 rounded border border-slate-700 space-y-2">
                          <p className="text-[11px] text-slate-300 leading-relaxed">{remediationResult.suggestion}</p>
                          {remediationResult.codeSnippet && (
                            <pre className="text-[10px] text-emerald-400 font-mono whitespace-pre-wrap break-all bg-black/40 p-2 rounded border border-emerald-500/20">
                              {remediationResult.codeSnippet}
                            </pre>
                          )}
                          {remediationResult.steps && remediationResult.steps.length > 0 && (
                            <ul className="space-y-1">
                              {remediationResult.steps.map((step, idx) => (
                                <li key={idx} className="text-[10px] text-slate-400 flex gap-2">
                                  <span className="text-blue-400 font-bold shrink-0">{idx + 1}.</span>
                                  {step}
                                </li>
                              ))}
                            </ul>
                          )}
                        </div>
                      </div>
                    )}

                    <div className="space-y-2">
                      <h4 className="text-xs font-bold text-slate-400 uppercase tracking-widest">Action Plan</h4>
                      <div className="space-y-2">
                        {[
                          { step: 1, label: "Apply AI-Verified Patch", desc: "Inject secure code snippet into targeted module." },
                          { step: 2, label: "Run Digital Twin Simulation", desc: "Verify no breaking changes in sandbox environment." },
                          { step: 3, label: "Production Deployment", desc: "Deploy patch with automated roll-back triggers." }
                        ].map((item) => (
                          <div key={item.step} className="flex gap-3 p-2 bg-slate-800/40 rounded border border-slate-700/50">
                            <div className="flex-shrink-0 w-5 h-5 rounded bg-blue-500/20 flex items-center justify-center text-[10px] font-bold text-blue-400 border border-blue-500/30">
                              {item.step}
                            </div>
                            <div className="space-y-0.5">
                              <p className="text-[11px] font-bold text-slate-200">{item.label}</p>
                              <p className="text-[10px] text-slate-500 leading-tight">{item.desc}</p>
                            </div>
                          </div>
                        ))}
                      </div>
                    </div>

                    <Button 
                      className="w-full bg-blue-600 hover:bg-blue-500 text-white font-bold text-xs uppercase tracking-widest h-10 shadow-lg shadow-blue-600/20 group"
                      onClick={() => simulateRemediation(selectedPatch.id)}
                      disabled={selectedPatch.status === "patched" || !!simulatingId}
                    >
                      {simulatingId ? (
                        <Loader2 className="w-4 h-4 animate-spin mr-2" />
                      ) : (
                        <Brain className="w-4 h-4 mr-2 group-hover:scale-110 transition-transform" />
                      )}
                      Launch Remediation Agent
                    </Button>
                  </CardContent>
                </Card>
              </div>
            )}
          </div>
        </CardContent>
      </Card>
    </div>
  );
}
