import { useState, useEffect } from "react";
import { useLocation } from "wouter";
import { 
  Shield, Users, Activity, Zap, TrendingUp, 
  BarChart3, Globe, Database, CreditCard, 
  FileJson, LayoutDashboard, History, Settings, 
  ChevronRight, ArrowUpRight, ArrowDownRight,
  Download, Search, Filter, MoreHorizontal
} from "lucide-react";
import { 
  Card, CardContent, CardHeader, CardTitle, CardDescription 
} from "@/components/ui/card";
import { Button } from "@/components/ui/button";
import { Badge } from "@/components/ui/badge";
import { 
  Table, TableBody, TableCell, TableHead, TableHeader, TableRow 
} from "@/components/ui/table";
import { 
  LineChart, Line, AreaChart, Area, PieChart, Pie, Cell, 
  ResponsiveContainer, XAxis, YAxis, CartesianGrid, Tooltip 
} from "recharts";
import { 
  DropdownMenu, DropdownMenuContent, DropdownMenuItem, DropdownMenuTrigger 
} from "@/components/ui/dropdown-menu";
import { useToast } from "@/hooks/use-toast";

// --- MOCK DATA ---
const scanHistoryData = [
  { time: "00:00", scans: 120 }, { time: "04:00", scans: 250 },
  { time: "08:00", scans: 450 }, { time: "12:00", scans: 800 },
  { time: "16:00", scans: 600 }, { time: "20:00", scans: 950 },
  { time: "23:59", scans: 1100 },
];

const scanTypeData = [
  { name: "Web", value: 45, color: "#10b981" },
  { name: "Network", value: 30, color: "#3b82f6" },
  { name: "Cloud", value: 25, color: "#8b5cf6" },
];

const topTargets = [
  { company: "Tesla Corp", scans: 1450, risk: "High", status: "Active" },
  { company: "Global Bank", scans: 1200, risk: "Critical", status: "Monitoring" },
  { company: "Defense Systems", scans: 980, risk: "Medium", status: "Paused" },
  { company: "HealthCare Plus", scans: 850, risk: "Low", status: "Active" },
];

const userAccounts = [
  { id: 1, email: "ceo@tesla.com", tier: "Enterprise", status: "Active", sessions: 5, credits: 45000 },
  { id: 2, email: "admin@globalbank.io", tier: "Pro", status: "Active", sessions: 2, credits: 12000 },
  { id: 3, email: "sec@defense.gov", tier: "Ultimate", status: "Active", sessions: 12, credits: 89000 },
  { id: 4, email: "dev@health.org", tier: "Starter", status: "Inactive", sessions: 0, credits: 500 },
];

export default function MasterAdminDashboard() {
  const [, setLocation] = useLocation();
  const { toast } = useToast();
  const [activeTab, setActiveTab] = useState("overview");

  // Check auth
  useEffect(() => {
    const isAuth = localStorage.getItem("adminAuthenticated") === "true";
    if (!isAuth) {
      setLocation("/admin/login");
    }
  }, [setLocation]);

  const handleGenerateReport = (format: "PDF" | "JSON") => {
    toast({
      title: "Report Generation Started",
      description: `Compiling global command center stats into ${format} format...`,
    });
  };

  const SidebarItem = ({ id, icon: Icon, label }: { id: string, icon: any, label: string }) => (
    <button
      onClick={() => setActiveTab(id)}
      className={`w-full flex items-center gap-3 px-4 py-3 rounded-lg transition-all duration-300 group ${
        activeTab === id 
          ? "bg-emerald-500/10 text-emerald-400 border-l-2 border-emerald-500" 
          : "text-zinc-500 hover:text-emerald-400 hover:bg-zinc-900/50"
      }`}
    >
      <Icon className={`w-5 h-5 ${activeTab === id ? "text-emerald-400" : "group-hover:text-emerald-400"}`} />
      <span className="font-medium text-sm tracking-wide">{label}</span>
      {activeTab === id && <ChevronRight className="w-4 h-4 ml-auto animate-pulse" />}
    </button>
  );

  return (
    <div className="min-h-screen bg-[#0a0a0c] text-zinc-100 flex font-sans selection:bg-emerald-500/30">
      {/* Sidebar Navigation */}
      <aside className="w-64 border-r border-emerald-500/10 bg-[#0c0c0e] flex flex-col p-6 sticky top-0 h-screen">
        <div className="flex items-center gap-3 mb-10 px-2">
          <div className="w-8 h-8 bg-emerald-500 rounded flex items-center justify-center shadow-[0_0_15px_rgba(16,185,129,0.4)]">
            <Shield className="text-black w-5 h-5" />
          </div>
          <span className="font-black text-xl tracking-tighter italic text-white">MASTER<span className="text-emerald-500">OPS</span></span>
        </div>

        <nav className="space-y-2 flex-1">
          <SidebarItem id="overview" icon={LayoutDashboard} label="Overview" />
          <SidebarItem id="users" icon={Users} label="Accounts" />
          <SidebarItem id="logs" icon={History} label="System Logs" />
          <SidebarItem id="billing" icon={CreditCard} label="Revenue & Billing" />
          <SidebarItem id="settings" icon={Settings} label="System Settings" />
        </nav>

        <div className="pt-6 border-t border-emerald-500/10">
          <Button 
            variant="ghost" 
            className="w-full justify-start text-zinc-500 hover:text-red-400 hover:bg-red-400/5"
            onClick={() => {
              localStorage.removeItem("adminAuthenticated");
              setLocation("/admin/login");
            }}
          >
            <Shield className="w-4 h-4 mr-2" />
            Terminal Exit
          </Button>
        </div>
      </aside>

      {/* Main Content Area */}
      <main className="flex-1 p-8 overflow-y-auto">
        <header className="flex items-center justify-between mb-10">
          <div>
            <h1 className="text-3xl font-black text-white tracking-tight uppercase italic flex items-center gap-3">
              Global Command Center
              <Badge className="bg-emerald-500/20 text-emerald-400 border-emerald-500/30 text-[10px] tracking-widest px-2 py-0">LIVE_OPS</Badge>
            </h1>
            <p className="text-zinc-500 text-sm font-medium mt-1">Real-time surveillance & account telemetry active.</p>
          </div>

          <div className="flex items-center gap-4">
            <DropdownMenu>
              <DropdownMenuTrigger asChild>
                <Button className="bg-emerald-500 hover:bg-emerald-400 text-black font-bold gap-2 px-6 shadow-[0_0_20px_rgba(16,185,129,0.2)] transition-all hover:scale-105">
                  <Download className="w-4 h-4" />
                  Generate Global Report
                </Button>
              </DropdownMenuTrigger>
              <DropdownMenuContent className="bg-zinc-950 border-emerald-500/30 text-zinc-100">
                <DropdownMenuItem onClick={() => handleGenerateReport("PDF")} className="hover:bg-emerald-500/10 hover:text-emerald-400 cursor-pointer">
                  <FileJson className="w-4 h-4 mr-2" /> PDF Document
                </DropdownMenuItem>
                <DropdownMenuItem onClick={() => handleGenerateReport("JSON")} className="hover:bg-emerald-500/10 hover:text-emerald-400 cursor-pointer">
                  <Database className="w-4 h-4 mr-2" /> JSON Raw Data
                </DropdownMenuItem>
              </DropdownMenuContent>
            </DropdownMenu>
          </div>
        </header>

        {/* Bento Grid Dashboard */}
        <div className="grid grid-cols-12 gap-6 auto-rows-max">
          
          {/* Top Row: Quick Metrics */}
          <div className="col-span-12 lg:col-span-3">
            <Card className="bg-zinc-900/40 border-emerald-500/10 backdrop-blur-xl h-full group hover:border-emerald-500/30 transition-all">
              <CardContent className="pt-6">
                <div className="flex justify-between items-start mb-4">
                  <div className="p-2 bg-emerald-500/10 rounded-lg">
                    <Users className="text-emerald-400 w-5 h-5" />
                  </div>
                  <Badge className="bg-emerald-500/10 text-emerald-400 border-emerald-500/20 text-[10px]">+12.5%</Badge>
                </div>
                <h3 className="text-zinc-400 text-xs font-bold uppercase tracking-widest mb-1">New Users Today</h3>
                <div className="text-3xl font-black text-white italic">4,289</div>
                <div className="mt-4 flex items-center gap-1 text-[10px] font-bold text-zinc-500">
                  <ArrowUpRight className="text-emerald-400 w-3 h-3" />
                  <span className="text-emerald-400">452</span> INCREASE FROM YESTERDAY
                </div>
              </CardContent>
            </Card>
          </div>

          <div className="col-span-12 lg:col-span-3">
            <Card className="bg-zinc-900/40 border-emerald-500/10 backdrop-blur-xl h-full group hover:border-emerald-500/30 transition-all">
              <CardContent className="pt-6">
                <div className="flex justify-between items-start mb-4">
                  <div className="p-2 bg-blue-500/10 rounded-lg">
                    <Activity className="text-blue-400 w-5 h-5" />
                  </div>
                  <Badge className="bg-red-500/10 text-red-400 border-red-500/20 text-[10px]">-2.1%</Badge>
                </div>
                <h3 className="text-zinc-400 text-xs font-bold uppercase tracking-widest mb-1">Churn Rate</h3>
                <div className="text-3xl font-black text-white italic">0.84%</div>
                <div className="mt-4 flex items-center gap-1 text-[10px] font-bold text-zinc-500">
                  <ArrowDownRight className="text-red-400 w-3 h-3" />
                  <span className="text-red-400">OPTIMIZED</span> TARGET REACHED
                </div>
              </CardContent>
            </Card>
          </div>

          <div className="col-span-12 lg:col-span-3">
            <Card className="bg-zinc-900/40 border-emerald-500/10 backdrop-blur-xl h-full group hover:border-emerald-500/30 transition-all">
              <CardContent className="pt-6">
                <div className="flex justify-between items-start mb-4">
                  <div className="p-2 bg-purple-500/10 rounded-lg">
                    <Zap className="text-purple-400 w-5 h-5" />
                  </div>
                  <Badge className="bg-purple-500/10 text-purple-400 border-purple-500/20 text-[10px]">PEAK_LOAD</Badge>
                </div>
                <h3 className="text-zinc-400 text-xs font-bold uppercase tracking-widest mb-1">AI Chaos Calls</h3>
                <div className="text-3xl font-black text-white italic">1.2M</div>
                <div className="mt-4 flex items-center gap-1 text-[10px] font-bold text-zinc-500">
                  <ArrowUpRight className="text-purple-400 w-3 h-3" />
                  <span className="text-purple-400">89k</span> REQ / MIN CURRENT
                </div>
              </CardContent>
            </Card>
          </div>

          <div className="col-span-12 lg:col-span-3">
            <Card className="bg-zinc-900/40 border-emerald-500/10 backdrop-blur-xl h-full group hover:border-emerald-500/30 transition-all">
              <CardContent className="pt-6">
                <div className="flex justify-between items-start mb-4">
                  <div className="p-2 bg-yellow-500/10 rounded-lg">
                    <TrendingUp className="text-yellow-400 w-5 h-5" />
                  </div>
                  <Badge className="bg-yellow-500/10 text-yellow-400 border-yellow-500/20 text-[10px]">GOAL: 98%</Badge>
                </div>
                <h3 className="text-zinc-400 text-xs font-bold uppercase tracking-widest mb-1">Revenue Today</h3>
                <div className="text-3xl font-black text-white italic">$24,980</div>
                <div className="mt-4 flex items-center gap-1 text-[10px] font-bold text-zinc-500">
                  <ArrowUpRight className="text-emerald-400 w-3 h-3" />
                  <span className="text-emerald-400">+$2.4k</span> SINCE LAST SYNC
                </div>
              </CardContent>
            </Card>
          </div>

          {/* Second Row: Charts & Analytics */}
          <div className="col-span-12 lg:col-span-8">
            <Card className="bg-zinc-900/40 border-emerald-500/10 backdrop-blur-xl h-[400px]">
              <CardHeader className="flex flex-row items-center justify-between pb-8">
                <div>
                  <CardTitle className="text-lg font-black text-white uppercase italic tracking-wider">Global Scanning Velocity</CardTitle>
                  <CardDescription className="text-zinc-500 text-xs uppercase tracking-widest">Real-time scan throughput across all nodes</CardDescription>
                </div>
                <div className="flex gap-2">
                  <Button variant="outline" size="sm" className="bg-zinc-950 border-emerald-500/20 text-[10px] h-7 px-3 text-emerald-400">24H</Button>
                  <Button variant="ghost" size="sm" className="text-zinc-500 text-[10px] h-7 px-3 hover:text-emerald-400">7D</Button>
                </div>
              </CardHeader>
              <CardContent>
                <div className="h-[280px] w-full">
                  <ResponsiveContainer width="100%" height="100%">
                    <AreaChart data={scanHistoryData}>
                      <defs>
                        <linearGradient id="colorScans" x1="0" y1="0" x2="0" y2="1">
                          <stop offset="5%" stopColor="#10b981" stopOpacity={0.3}/>
                          <stop offset="95%" stopColor="#10b981" stopOpacity={0}/>
                        </linearGradient>
                      </defs>
                      <CartesianGrid strokeDasharray="3 3" stroke="#ffffff05" vertical={false} />
                      <XAxis 
                        dataKey="time" 
                        stroke="#52525b" 
                        fontSize={10} 
                        tickLine={false} 
                        axisLine={false} 
                      />
                      <YAxis 
                        stroke="#52525b" 
                        fontSize={10} 
                        tickLine={false} 
                        axisLine={false} 
                        tickFormatter={(value) => `${value}`}
                      />
                      <Tooltip 
                        contentStyle={{ backgroundColor: '#0c0c0e', border: '1px solid #10b98130', borderRadius: '8px', fontSize: '10px' }}
                        itemStyle={{ color: '#10b981' }}
                      />
                      <Area 
                        type="monotone" 
                        dataKey="scans" 
                        stroke="#10b981" 
                        strokeWidth={2}
                        fillOpacity={1} 
                        fill="url(#colorScans)" 
                        animationDuration={2000}
                      />
                    </AreaChart>
                  </ResponsiveContainer>
                </div>
              </CardContent>
            </Card>
          </div>

          <div className="col-span-12 lg:col-span-4">
            <Card className="bg-zinc-900/40 border-emerald-500/10 backdrop-blur-xl h-[400px]">
              <CardHeader>
                <CardTitle className="text-lg font-black text-white uppercase italic tracking-wider">Scan Distribution</CardTitle>
                <CardDescription className="text-zinc-500 text-xs uppercase tracking-widest">Target vector categorization</CardDescription>
              </CardHeader>
              <CardContent className="flex flex-col items-center">
                <div className="h-[200px] w-full mt-4">
                  <ResponsiveContainer width="100%" height="100%">
                    <PieChart>
                      <Pie
                        data={scanTypeData}
                        cx="50%"
                        cy="50%"
                        innerRadius={60}
                        outerRadius={80}
                        paddingAngle={5}
                        dataKey="value"
                      >
                        {scanTypeData.map((entry, index) => (
                          <Cell key={`cell-${index}`} fill={entry.color} />
                        ))}
                      </Pie>
                      <Tooltip 
                         contentStyle={{ backgroundColor: '#0c0c0e', border: '1px solid #ffffff10', borderRadius: '8px', fontSize: '10px' }}
                      />
                    </PieChart>
                  </ResponsiveContainer>
                </div>
                <div className="w-full space-y-3 mt-6">
                  {scanTypeData.map((item) => (
                    <div key={item.name} className="flex items-center justify-between">
                      <div className="flex items-center gap-2">
                        <div className="w-2 h-2 rounded-full" style={{ backgroundColor: item.color }} />
                        <span className="text-xs text-zinc-400 font-bold uppercase tracking-wider">{item.name} Operations</span>
                      </div>
                      <span className="text-xs text-white font-black italic">{item.value}%</span>
                    </div>
                  ))}
                </div>
              </CardContent>
            </Card>
          </div>

          {/* Third Row: Detailed Tables */}
          <div className="col-span-12 lg:col-span-7">
            <Card className="bg-zinc-900/40 border-emerald-500/10 backdrop-blur-xl h-full">
              <CardHeader className="flex flex-row items-center justify-between">
                <div>
                  <CardTitle className="text-lg font-black text-white uppercase italic tracking-wider">Target Surveillance</CardTitle>
                  <CardDescription className="text-zinc-500 text-xs uppercase tracking-widest">Top organizations currently under surveillance</CardDescription>
                </div>
                <Button variant="ghost" size="icon" className="text-zinc-500 hover:text-emerald-400">
                  <MoreHorizontal className="w-5 h-5" />
                </Button>
              </CardHeader>
              <CardContent>
                <Table>
                  <TableHeader className="border-emerald-500/10">
                    <TableRow className="hover:bg-transparent border-emerald-500/10">
                      <TableHead className="text-zinc-500 text-[10px] uppercase font-bold tracking-[0.2em]">Target Entity</TableHead>
                      <TableHead className="text-zinc-500 text-[10px] uppercase font-bold tracking-[0.2em]">Scan Count</TableHead>
                      <TableHead className="text-zinc-500 text-[10px] uppercase font-bold tracking-[0.2em]">Risk Profile</TableHead>
                      <TableHead className="text-zinc-500 text-[10px] uppercase font-bold tracking-[0.2em]">Status</TableHead>
                    </TableRow>
                  </TableHeader>
                  <TableBody>
                    {topTargets.map((target) => (
                      <TableRow key={target.company} className="border-emerald-500/5 hover:bg-emerald-500/5 transition-colors group">
                        <TableCell className="font-bold text-white tracking-wide text-xs">
                          <div className="flex items-center gap-2">
                            <Globe className="w-3 h-3 text-emerald-500/40 group-hover:text-emerald-400" />
                            {target.company}
                          </div>
                        </TableCell>
                        <TableCell className="text-zinc-400 text-xs font-mono">{target.scans.toLocaleString()}</TableCell>
                        <TableCell>
                          <Badge className={`${
                            target.risk === 'Critical' ? 'bg-red-500/10 text-red-400 border-red-500/20' : 
                            target.risk === 'High' ? 'bg-orange-500/10 text-orange-400 border-orange-500/20' :
                            'bg-zinc-500/10 text-zinc-400 border-zinc-500/20'
                          } text-[9px] font-black italic tracking-widest uppercase`}>
                            {target.risk}
                          </Badge>
                        </TableCell>
                        <TableCell>
                          <div className="flex items-center gap-2">
                            <div className={`w-1 h-1 rounded-full ${target.status === 'Active' ? 'bg-emerald-500 animate-pulse' : 'bg-zinc-700'}`} />
                            <span className="text-[10px] font-bold text-zinc-500 uppercase tracking-widest">{target.status}</span>
                          </div>
                        </TableCell>
                      </TableRow>
                    ))}
                  </TableBody>
                </Table>
              </CardContent>
            </Card>
          </div>

          <div className="col-span-12 lg:col-span-5">
            <Card className="bg-zinc-900/40 border-emerald-500/10 backdrop-blur-xl h-full">
              <CardHeader>
                <CardTitle className="text-lg font-black text-white uppercase italic tracking-wider">Account Telemetry</CardTitle>
                <CardDescription className="text-zinc-500 text-xs uppercase tracking-widest">Real-time user status & session monitoring</CardDescription>
              </CardHeader>
              <CardContent>
                <div className="space-y-4">
                  {userAccounts.map((account) => (
                    <div key={account.id} className="p-4 rounded-lg bg-zinc-950/50 border border-emerald-500/5 hover:border-emerald-500/20 transition-all group">
                      <div className="flex items-center justify-between mb-3">
                        <div className="flex items-center gap-3">
                          <div className="w-8 h-8 rounded-full bg-zinc-900 flex items-center justify-center border border-emerald-500/10 group-hover:border-emerald-500/30">
                            <Users className="w-4 h-4 text-emerald-400" />
                          </div>
                          <div>
                            <div className="text-xs font-black text-white tracking-wide uppercase italic">{account.email}</div>
                            <div className="text-[9px] font-bold text-zinc-500 uppercase tracking-[0.2em]">{account.tier} Plan</div>
                          </div>
                        </div>
                        <Badge className={`${account.status === 'Active' ? 'bg-emerald-500/10 text-emerald-400' : 'bg-zinc-900 text-zinc-600'} border-transparent text-[8px] font-black italic`}>
                          {account.status}
                        </Badge>
                      </div>
                      <div className="flex items-center justify-between text-[9px] font-bold uppercase tracking-widest text-zinc-500 pt-3 border-t border-emerald-500/5">
                        <div className="flex items-center gap-1">
                          <Zap className="w-3 h-3 text-emerald-500/40" />
                          <span>{account.sessions} Active Sessions</span>
                        </div>
                        <div className="flex items-center gap-1">
                          <Database className="w-3 h-3 text-yellow-500/40" />
                          <span className="text-white">{account.credits.toLocaleString()} Credits</span>
                        </div>
                      </div>
                    </div>
                  ))}
                </div>
                <Button variant="ghost" className="w-full mt-6 text-emerald-500/60 hover:text-emerald-400 hover:bg-emerald-500/5 font-black text-[10px] uppercase tracking-widest">
                  View All Accounts
                </Button>
              </CardContent>
            </Card>
          </div>

        </div>
      </main>
    </div>
  );
}
