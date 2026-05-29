import { useState, useRef, useEffect } from "react";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { ScrollArea } from "@/components/ui/scroll-area";
import { Avatar, AvatarFallback } from "@/components/ui/avatar";
import { useMutation } from "@tanstack/react-query";
import { apiRequest } from "@/lib/queryClient";
import {
  Brain,
  Send,
  Code,
  Copy,
  Check,
  Sparkles,
  AlertTriangle,
  Lightbulb,
  Terminal,
  Shield,
  User,
  Loader2,
  ExternalLink,
} from "lucide-react";

interface Vulnerability {
  id: string;
  title: string;
  severity: "critical" | "high" | "medium" | "low" | "info";
  cve?: string;
}

interface AIRemediationBotProps {
  vulnerabilities: Vulnerability[];
}

interface Message {
  id: string;
  role: "user" | "assistant";
  content: string;
  codeSnippet?: string;
  language?: string;
  timestamp: Date;
}

const suggestedQuestions = [
  "How do I fix SQL injection vulnerabilities?",
  "What's the best way to implement rate limiting?",
  "Generate a patch for CVE-2024-1234",
  "Explain XSS prevention in React",
  "Review my nginx security config",
];

export function AIRemediationBot({ vulnerabilities }: AIRemediationBotProps) {
  const [messages, setMessages] = useState<Message[]>([
    {
      id: "welcome",
      role: "assistant",
      content: "Hello! I'm your AI Security Advisor. I can help you understand vulnerabilities, generate remediation code, and provide security best practices. What would you like help with today?",
      timestamp: new Date(),
    },
  ]);
  const [input, setInput] = useState("");
  const [copiedId, setCopiedId] = useState<string | null>(null);
  const scrollRef = useRef<HTMLDivElement>(null);

  const chatMutation = useMutation({
    mutationFn: async (question: string) => {
      const response = await apiRequest("POST", "/api/ai/chat", {
        message: question,
        context: {
          vulnerabilities: vulnerabilities.slice(0, 5),
        },
      });
      return response;
    },
    onSuccess: (data: any) => {
      const assistantMessage: Message = {
        id: `msg-${Date.now()}`,
        role: "assistant",
        content: data.message || generateMockResponse(input),
        codeSnippet: data.codeSnippet,
        language: data.language,
        timestamp: new Date(),
      };
      setMessages(prev => [...prev, assistantMessage]);
    },
    onError: () => {
      const mockResponse = generateMockResponse(input);
      const assistantMessage: Message = {
        id: `msg-${Date.now()}`,
        role: "assistant",
        content: mockResponse.content,
        codeSnippet: mockResponse.codeSnippet,
        language: mockResponse.language,
        timestamp: new Date(),
      };
      setMessages(prev => [...prev, assistantMessage]);
    },
  });

  function generateMockResponse(question: string): { content: string; codeSnippet?: string; language?: string } {
    const q = question.toLowerCase();

    if (q.includes("sql injection") || q.includes("sqli")) {
      return {
        content: "To fix SQL injection vulnerabilities, you should use parameterized queries (prepared statements) instead of string concatenation. Here's an example:",
        codeSnippet: `// Instead of this (VULNERABLE):
const query = "SELECT * FROM users WHERE id = " + userId;

// Use parameterized queries (SAFE):
const query = "SELECT * FROM users WHERE id = $1";
const result = await db.query(query, [userId]);

// Or with an ORM like Prisma:
const user = await prisma.user.findUnique({
  where: { id: userId }
});`,
        language: "javascript",
      };
    }

    if (q.includes("rate limit")) {
      return {
        content: "Rate limiting is essential for protecting your API from abuse. Here's how to implement it with Express:",
        codeSnippet: `import rateLimit from 'express-rate-limit';

const limiter = rateLimit({
  windowMs: 15 * 60 * 1000, // 15 minutes
  max: 100, // limit each IP to 100 requests per window
  message: 'Too many requests, please try again later.',
  standardHeaders: true,
  legacyHeaders: false,
});

// Apply to all routes
app.use(limiter);

// Or apply to specific routes
app.use('/api/', limiter);`,
        language: "typescript",
      };
    }

    if (q.includes("xss") || q.includes("cross-site scripting")) {
      return {
        content: "To prevent XSS in React applications, follow these best practices:",
        codeSnippet: `// 1. React automatically escapes JSX - this is SAFE:
return <div>{userInput}</div>;

// 2. NEVER use dangerouslySetInnerHTML with untrusted data
// If you must use it, sanitize first:
import DOMPurify from 'dompurify';

const sanitized = DOMPurify.sanitize(userInput);
return <div dangerouslySetInnerHTML={{ __html: sanitized }} />;

// 3. For URLs, validate the protocol:
const isValidUrl = (url) => {
  try {
    const parsed = new URL(url);
    return ['http:', 'https:'].includes(parsed.protocol);
  } catch { return false; }
};`,
        language: "tsx",
      };
    }

    if (q.includes("cve") || q.includes("patch")) {
      return {
        content: "I'll generate a patch based on the vulnerability details. For CVE-2024-1234 (example), here's a recommended fix:",
        codeSnippet: `// Patch for authentication bypass vulnerability
// Before (Vulnerable):
function authenticate(token) {
  if (token == expectedToken) { // Loose comparison!
    return true;
  }
}

// After (Fixed):
function authenticate(token) {
  if (typeof token !== 'string' || token.length === 0) {
    return false;
  }
  // Use timing-safe comparison
  return crypto.timingSafeEqual(
    Buffer.from(token),
    Buffer.from(expectedToken)
  );
}`,
        language: "javascript",
      };
    }

    return {
      content: `I can help you with that! Based on your ${vulnerabilities.length} detected vulnerabilities, here are my recommendations:\n\n1. **Prioritize Critical Issues**: Address the ${vulnerabilities.filter(v => v.severity === "critical").length} critical vulnerabilities first\n2. **Apply Security Headers**: Ensure CSP, X-Frame-Options, and HSTS are configured\n3. **Update Dependencies**: Check for outdated packages with known CVEs\n\nWould you like me to generate specific remediation code for any of these?`,
    };
  }

  const handleSend = () => {
    if (!input.trim()) return;

    const userMessage: Message = {
      id: `msg-${Date.now()}`,
      role: "user",
      content: input,
      timestamp: new Date(),
    };

    setMessages(prev => [...prev, userMessage]);
    chatMutation.mutate(input);
    setInput("");
  };

  const handleCopy = (text: string, id: string) => {
    navigator.clipboard.writeText(text);
    setCopiedId(id);
    setTimeout(() => setCopiedId(null), 2000);
  };

  useEffect(() => {
    if (scrollRef.current) {
      scrollRef.current.scrollTop = scrollRef.current.scrollHeight;
    }
  }, [messages]);

  return (
    <div className="grid grid-cols-12 gap-6">
      <div className="col-span-8">
        <Card className="bg-slate-800/50 border-slate-700 backdrop-blur-xl h-[600px] flex flex-col">
          <CardHeader className="border-b border-slate-700 shrink-0">
            <div className="flex items-center justify-between">
              <div className="flex items-center gap-3">
                <div className="p-2 bg-gradient-to-br from-purple-500/20 to-blue-500/20 rounded-lg">
                  <Brain className="w-5 h-5 text-purple-400" />
                </div>
                <div>
                  <CardTitle className="text-slate-200">AI Security Advisor</CardTitle>
                  <p className="text-xs text-slate-500 mt-1">
                    Powered by Shadow Logic AI
                  </p>
                </div>
              </div>
              <Badge className="bg-emerald-500/20 text-emerald-400 border-emerald-500/30">
                <Sparkles className="w-3 h-3 mr-1" />
                Online
              </Badge>
            </div>
          </CardHeader>

          <ScrollArea ref={scrollRef} className="flex-1 p-4">
            <div className="space-y-4">
              {messages.map((message) => (
                <div
                  key={message.id}
                  className={`flex gap-3 ${message.role === "user" ? "flex-row-reverse" : ""}`}
                >
                  <Avatar className={`h-8 w-8 shrink-0 ${message.role === "assistant" ? "bg-purple-500/20" : "bg-blue-500/20"}`}>
                    <AvatarFallback>
                      {message.role === "assistant" ? (
                        <Brain className="w-4 h-4 text-purple-400" />
                      ) : (
                        <User className="w-4 h-4 text-blue-400" />
                      )}
                    </AvatarFallback>
                  </Avatar>

                  <div className={`max-w-[80%] ${message.role === "user" ? "text-right" : ""}`}>
                    <div
                      className={`p-3 rounded-xl ${
                        message.role === "user"
                          ? "bg-blue-500/20 border border-blue-500/30 text-slate-200"
                          : "bg-slate-900/50 border border-slate-700 text-slate-300"
                      }`}
                    >
                      <p className="text-sm whitespace-pre-wrap">{message.content}</p>

                      {message.codeSnippet && (
                        <div className="mt-3 bg-zinc-900 rounded-lg border border-zinc-700 overflow-hidden">
                          <div className="flex items-center justify-between px-3 py-2 bg-zinc-800 border-b border-zinc-700">
                            <div className="flex items-center gap-2">
                              <Terminal className="w-3 h-3 text-zinc-400" />
                              <span className="text-[10px] text-zinc-400 uppercase">
                                {message.language || "code"}
                              </span>
                            </div>
                            <Button
                              variant="ghost"
                              size="sm"
                              onClick={() => handleCopy(message.codeSnippet!, message.id)}
                              className="h-6 px-2 text-xs"
                            >
                              {copiedId === message.id ? (
                                <Check className="w-3 h-3 text-emerald-400" />
                              ) : (
                                <Copy className="w-3 h-3" />
                              )}
                            </Button>
                          </div>
                          <pre className="p-3 text-xs font-mono text-emerald-400 overflow-x-auto">
                            <code>{message.codeSnippet}</code>
                          </pre>
                        </div>
                      )}
                    </div>
                    <p className="text-[10px] text-slate-500 mt-1 px-2">
                      {message.timestamp.toLocaleTimeString()}
                    </p>
                  </div>
                </div>
              ))}

              {chatMutation.isPending && (
                <div className="flex gap-3">
                  <Avatar className="h-8 w-8 bg-purple-500/20">
                    <AvatarFallback>
                      <Brain className="w-4 h-4 text-purple-400" />
                    </AvatarFallback>
                  </Avatar>
                  <div className="p-3 rounded-xl bg-slate-900/50 border border-slate-700">
                    <div className="flex items-center gap-2 text-slate-400">
                      <Loader2 className="w-4 h-4 animate-spin" />
                      <span className="text-sm">Analyzing...</span>
                    </div>
                  </div>
                </div>
              )}
            </div>
          </ScrollArea>

          <div className="p-4 border-t border-slate-700 shrink-0">
            <div className="flex gap-2">
              <Input
                value={input}
                onChange={(e) => setInput(e.target.value)}
                placeholder="Ask about vulnerabilities, request code fixes..."
                className="bg-slate-900/50 border-slate-600 focus:border-blue-500"
                onKeyDown={(e) => e.key === "Enter" && !e.shiftKey && handleSend()}
                data-testid="input-chat"
              />
              <Button
                onClick={handleSend}
                disabled={!input.trim() || chatMutation.isPending}
                className="bg-blue-600 hover:bg-blue-700"
                data-testid="button-send"
              >
                <Send className="w-4 h-4" />
              </Button>
            </div>
          </div>
        </Card>
      </div>

      <div className="col-span-4 space-y-4">
        <Card className="bg-slate-800/50 border-slate-700 backdrop-blur-xl">
          <CardHeader className="border-b border-slate-700 py-3">
            <CardTitle className="text-sm text-slate-300 flex items-center gap-2">
              <Lightbulb className="w-4 h-4 text-yellow-400" />
              Suggested Questions
            </CardTitle>
          </CardHeader>
          <CardContent className="p-3 space-y-2">
            {suggestedQuestions.map((question, i) => (
              <button
                key={i}
                onClick={() => setInput(question)}
                className="w-full text-left p-2 text-xs text-slate-400 hover:text-slate-200 hover:bg-slate-700/50 rounded-lg transition-colors"
                data-testid={`button-suggestion-${i}`}
              >
                {question}
              </button>
            ))}
          </CardContent>
        </Card>

        <Card className="bg-slate-800/50 border-slate-700 backdrop-blur-xl">
          <CardHeader className="border-b border-slate-700 py-3">
            <CardTitle className="text-sm text-slate-300 flex items-center gap-2">
              <AlertTriangle className="w-4 h-4 text-orange-400" />
              Active Vulnerabilities
            </CardTitle>
          </CardHeader>
          <CardContent className="p-3 space-y-2 max-h-[200px] overflow-auto">
            {vulnerabilities.slice(0, 5).map((vuln, i) => (
              <button
                key={i}
                onClick={() => setInput(`How do I fix: ${vuln.title}?`)}
                className="w-full text-left p-2 bg-slate-900/50 rounded-lg border border-slate-700 hover:border-slate-600 transition-colors"
              >
                <div className="flex items-center justify-between mb-1">
                  <Badge
                    variant="outline"
                    className={`text-[9px] ${
                      vuln.severity === "critical" ? "border-red-500 text-red-400" :
                      vuln.severity === "high" ? "border-orange-500 text-orange-400" :
                      "border-yellow-500 text-yellow-400"
                    }`}
                  >
                    {vuln.severity?.toUpperCase()}
                  </Badge>
                  <ExternalLink className="w-3 h-3 text-slate-500" />
                </div>
                <p className="text-[11px] text-slate-300 line-clamp-2">{vuln.title}</p>
              </button>
            ))}
          </CardContent>
        </Card>

        <Card className="bg-gradient-to-br from-purple-500/10 to-blue-500/10 border-purple-500/20 backdrop-blur-xl">
          <CardContent className="p-4">
            <div className="flex items-center gap-3 mb-3">
              <Shield className="w-5 h-5 text-purple-400" />
              <span className="text-sm font-medium text-slate-200">Pro Tip</span>
            </div>
            <p className="text-xs text-slate-400">
              You can paste your code directly into the chat and ask me to review it for security issues. I'll analyze it and suggest improvements.
            </p>
          </CardContent>
        </Card>
      </div>
    </div>
  );
}
