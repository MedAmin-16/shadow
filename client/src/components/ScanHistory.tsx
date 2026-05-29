import { useQuery } from "@tanstack/react-query";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { Badge } from "@/components/ui/badge";
import { Loader2, TrendingUp, TrendingDown, Minus } from "lucide-react";
import { LineChart, Line, XAxis, YAxis, CartesianGrid, Tooltip, ResponsiveContainer, Legend } from "recharts";
import { format } from "date-fns";

export default function ScanHistory({ target }: { target: string }) {
  const { data: history, isLoading } = useQuery<any[]>({
    queryKey: ["/api/scans/history/compare", { target }],
    enabled: !!target,
  });

  if (isLoading) {
    return (
      <div className="flex items-center justify-center h-64">
        <Loader2 className="h-8 w-8 animate-spin text-primary" />
      </div>
    );
  }

  if (!history || history.length === 0) {
    return (
      <Card>
        <CardContent className="py-10 text-center text-muted-foreground">
          No scan history found for this target.
        </CardContent>
      </Card>
    );
  }

  const chartData = [...history].reverse().map(scan => ({
    date: format(new Date(scan.startedAt), "MMM d, HH:mm"),
    critical: scan.vulnerabilities.filter((v: any) => v.severity === "critical").length,
    high: scan.vulnerabilities.filter((v: any) => v.severity === "high").length,
    medium: scan.vulnerabilities.filter((v: any) => v.severity === "medium").length,
    low: scan.vulnerabilities.filter((v: any) => v.severity === "low").length,
  }));

  const latestScan = history[0];
  const previousScan = history[1];

  const getTrend = (severity: string) => {
    if (!previousScan) return <Minus className="h-4 w-4 text-muted-foreground" />;
    const current = latestScan.vulnerabilities.filter((v: any) => v.severity === severity).length;
    const prev = previousScan.vulnerabilities.filter((v: any) => v.severity === severity).length;
    if (current > prev) return <TrendingUp className="h-4 w-4 text-destructive" />;
    if (current < prev) return <TrendingDown className="h-4 w-4 text-green-500" />;
    return <Minus className="h-4 w-4 text-muted-foreground" />;
  };

  return (
    <div className="space-y-6">
      <div className="grid md:grid-cols-2 gap-6">
        <Card>
          <CardHeader>
            <CardTitle className="text-sm font-medium">Vulnerability Trends</CardTitle>
          </CardHeader>
          <CardContent className="h-[300px]">
            <ResponsiveContainer width="100%" height="100%">
              <LineChart data={chartData}>
                <CartesianGrid strokeDasharray="3 3" vertical={false} stroke="hsl(var(--border))" />
                <XAxis dataKey="date" fontSize={12} tickLine={false} axisLine={false} />
                <YAxis fontSize={12} tickLine={false} axisLine={false} />
                <Tooltip 
                  contentStyle={{ backgroundColor: "hsl(var(--card))", border: "1px solid hsl(var(--border))" }}
                  labelStyle={{ color: "hsl(var(--foreground))" }}
                />
                <Legend />
                <Line type="monotone" dataKey="critical" stroke="#ef4444" strokeWidth={2} dot={false} />
                <Line type="monotone" dataKey="high" stroke="#f97316" strokeWidth={2} dot={false} />
                <Line type="monotone" dataKey="medium" stroke="#eab308" strokeWidth={2} dot={false} />
              </LineChart>
            </ResponsiveContainer>
          </CardContent>
        </Card>

        <Card>
          <CardHeader>
            <CardTitle className="text-sm font-medium">Latest Comparison</CardTitle>
          </CardHeader>
          <CardContent>
            <div className="space-y-4">
              {["critical", "high", "medium", "low"].map((sev) => {
                const count = latestScan.vulnerabilities.filter((v: any) => v.severity === sev).length;
                return (
                  <div key={sev} className="flex items-center justify-between p-3 rounded-lg border bg-muted/30">
                    <div className="flex items-center gap-3">
                      <Badge variant="outline" className={`capitalize ${
                        sev === 'critical' ? 'border-destructive text-destructive' :
                        sev === 'high' ? 'border-orange-500 text-orange-500' :
                        sev === 'medium' ? 'border-yellow-500 text-yellow-500' :
                        'border-blue-500 text-blue-500'
                      }`}>
                        {sev}
                      </Badge>
                      <span className="font-bold text-2xl">{count}</span>
                    </div>
                    {getTrend(sev)}
                  </div>
                );
              })}
            </div>
          </CardContent>
        </Card>
      </div>

      <Card>
        <CardHeader>
          <CardTitle>Scan History</CardTitle>
        </CardHeader>
        <CardContent>
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead>Date</TableHead>
                <TableHead>Status</TableHead>
                <TableHead className="text-right">Critical</TableHead>
                <TableHead className="text-right">High</TableHead>
                <TableHead className="text-right">Medium</TableHead>
                <TableHead className="text-right">Low</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {history.map((scan) => (
                <TableRow key={scan.id}>
                  <TableCell className="font-medium">
                    {format(new Date(scan.startedAt), "MMM d, yyyy HH:mm")}
                  </TableCell>
                  <TableCell>
                    <Badge variant={scan.status === "completed" ? "default" : "secondary"}>
                      {scan.status}
                    </Badge>
                  </TableCell>
                  <TableCell className="text-right text-destructive font-bold">
                    {scan.vulnerabilities.filter((v: any) => v.severity === "critical").length}
                  </TableCell>
                  <TableCell className="text-right text-orange-500 font-bold">
                    {scan.vulnerabilities.filter((v: any) => v.severity === "high").length}
                  </TableCell>
                  <TableCell className="text-right text-yellow-500 font-bold">
                    {scan.vulnerabilities.filter((v: any) => v.severity === "medium").length}
                  </TableCell>
                  <TableCell className="text-right text-blue-500 font-bold">
                    {scan.vulnerabilities.filter((v: any) => v.severity === "low").length}
                  </TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
        </CardContent>
      </Card>
    </div>
  );
}
