import { useQuery } from "@tanstack/react-query";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { ScrollArea } from "@/components/ui/scroll-area";
import { Prism as SyntaxHighlighter } from "react-syntax-highlighter";
import { vscDarkPlus } from "react-syntax-highlighter/dist/esm/styles/prism";
import { Skeleton } from "@/components/ui/skeleton";
import { FileCode, ShieldAlert } from "lucide-react";

export function EvidenceVault() {
  const { data: evidences, isLoading } = useQuery<any[]>({
    queryKey: ["/api/evidence/vault"],
  });

  if (isLoading) {
    return (
      <div className="space-y-4">
        {[1, 2, 3].map((i) => (
          <Skeleton key={i} className="h-48 w-full" />
        ))}
      </div>
    );
  }

  if (!evidences || evidences.length === 0) {
    return (
      <Card className="border-[#00ffaa]/20 bg-black/40 backdrop-blur-sm">
        <CardContent className="flex flex-col items-center justify-center py-12 text-center">
          <ShieldAlert className="mb-4 h-12 w-12 text-[#00ffaa]/50" />
          <h3 className="text-lg font-semibold text-[#00ffaa]">Vault Empty</h3>
          <p className="text-sm text-muted-foreground">No evidence artifacts have been archived yet.</p>
        </CardContent>
      </Card>
    );
  }

  return (
    <div className="grid gap-6">
      {evidences.map((evidence) => (
        <Card key={evidence.id} className="border-[#00ffaa]/20 bg-black/40 backdrop-blur-sm overflow-hidden">
          <CardHeader className="border-b border-[#00ffaa]/10 bg-[#00ffaa]/5 px-4 py-3">
            <div className="flex items-center justify-between">
              <div className="flex items-center gap-2">
                <FileCode className="h-4 w-4 text-[#00ffaa]" />
                <CardTitle className="text-sm font-mono text-[#00ffaa]">
                  {evidence.verb} {evidence.url}
                </CardTitle>
              </div>
              <span className="text-xs font-mono text-muted-foreground">ID: {evidence.id}</span>
            </div>
          </CardHeader>
          <CardContent className="p-0">
            <ScrollArea className="h-[300px] w-full">
              <SyntaxHighlighter
                language="json"
                style={vscDarkPlus}
                customStyle={{
                  margin: 0,
                  padding: "1.5rem",
                  background: "transparent",
                  fontSize: "0.85rem",
                }}
              >
                {JSON.stringify({ headers: evidence.headers, body: evidence.body }, null, 2)}
              </SyntaxHighlighter>
            </ScrollArea>
          </CardContent>
        </Card>
      ))}
    </div>
  );
}
