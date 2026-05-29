import { useState, useEffect, useRef } from "react";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Button } from "@/components/ui/button";
import { ScrollArea } from "@/components/ui/scroll-area";
import { cn } from "@/lib/utils";
import { Send, Bot, Terminal as TerminalIcon, Sparkles, X, Minimize2, Maximize2 } from "lucide-react";
import { apiRequest } from "@/lib/queryClient";

interface Message {
  role: "user" | "assistant";
  content: string;
  timestamp: string;
  suggestedActions?: string[];
}

interface GlobalSecurityCopilotProps {
  projectId?: string;
  isOpen: boolean;
  onClose: () => void;
}

export function GlobalSecurityCopilot({ projectId, isOpen, onClose }: GlobalSecurityCopilotProps) {
  const [messages, setMessages] = useState<Message[]>([
    {
      role: "assistant",
      content: "Security Copilot online. How can I assist with your tactical operations today?",
      timestamp: new Date().toISOString()
    }
  ]);
  const [input, setInput] = useState("");
  const [isLoading, setIsLoading] = useState(false);
  const [isMinimized, setIsMinimized] = useState(false);
  const scrollRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    if (scrollRef.current) {
      scrollRef.current.scrollTop = scrollRef.current.scrollHeight;
    }
  }, [messages, isMinimized]);

  const sendMessage = async (content: string) => {
    if (!content.trim() || isLoading) return;

    const userMessage: Message = {
      role: "user",
      content,
      timestamp: new Date().toISOString()
    };

    setMessages(prev => [...prev, userMessage]);
    setInput("");
    setIsLoading(true);

    try {
      const targetProjectId = projectId || "default";
      console.log(`[Copilot] Sending message to /api/projects/${targetProjectId}/chat:`, content);
      
      const res = await apiRequest("POST", `/api/projects/${targetProjectId}/chat`, {
        message: content,
        history: messages
      });
      
      if (!res.ok) {
        const errorText = await res.text();
        throw new Error(`HTTP ${res.status}: ${errorText}`);
      }
      
      const data = await res.json();
      console.log("[Copilot] Received response:", data);
      setMessages(prev => [...prev, data]);
    } catch (err) {
      console.error("Chat error details:", err);
      setMessages(prev => [...prev, {
        role: "assistant",
        content: `Operational failure: ${err instanceof Error ? err.message : "Strategic brain connection severed."}`,
        timestamp: new Date().toISOString()
      }]);
    } finally {
      setIsLoading(false);
    }
  };

  if (!isOpen) return null;

  return (
    <div className={cn(
      "fixed right-6 bottom-6 z-[9999] flex flex-col transition-all duration-300 ease-in-out rounded-xl overflow-hidden border border-[#00ffaa]/20 bg-black/85 backdrop-blur-xl shadow-[0_0_50px_rgba(0,255,170,0.15)]",
      isMinimized ? "h-14 w-64" : "h-[600px] w-96"
    )}>
      <div className="flex items-center justify-between p-4 border-b border-[#00ffaa]/20 bg-black/60 cursor-pointer" onClick={() => isMinimized && setIsMinimized(false)}>
        <div className="flex items-center gap-2">
          <Bot className="w-5 h-5 text-[#00ffaa]" />
          <div>
            <h3 className="text-sm font-bold text-[#00ffaa] uppercase tracking-widest">Security Copilot</h3>
            {!isMinimized && <p className="text-[10px] text-[#00ffaa]/50 font-mono uppercase">Global Strategic AI</p>}
          </div>
        </div>
        <div className="flex items-center gap-1">
          <Button size="icon" variant="ghost" onClick={(e) => { e.stopPropagation(); setIsMinimized(!isMinimized); }} className="text-[#00ffaa]/50 hover:text-[#00ffaa] h-8 w-8">
            {isMinimized ? <Maximize2 className="w-4 h-4" /> : <Minimize2 className="w-4 h-4" />}
          </Button>
          <Button size="icon" variant="ghost" onClick={(e) => { e.stopPropagation(); onClose(); }} className="text-[#00ffaa]/50 hover:text-[#00ffaa] h-8 w-8">
            <X className="w-4 h-4" />
          </Button>
        </div>
      </div>

      {!isMinimized && (
        <>
          <ScrollArea className="flex-1 p-4 font-mono text-sm">
            <div className="space-y-4" ref={scrollRef}>
              {messages.map((msg, i) => (
                <div key={i} className={cn(
                  "flex flex-col gap-1 max-w-[85%]",
                  msg.role === "user" ? "self-end items-end" : "self-start items-start"
                )}>
                  <div className="flex items-center gap-2">
                    <span className="text-[8px] text-[#00ffaa]/40">
                      {new Date(msg.timestamp).toLocaleTimeString([], { hour12: false, hour: '2-digit', minute: '2-digit' })}
                    </span>
                    <span className={cn(
                      "text-[10px] font-bold uppercase",
                      msg.role === "user" ? "text-cyan-400" : "text-[#00ffaa]"
                    )}>
                      {msg.role === "user" ? "Operator" : "Copilot"}
                    </span>
                  </div>
                  <div className={cn(
                    "p-3 rounded-lg border text-xs leading-relaxed whitespace-pre-wrap",
                    msg.role === "user" 
                      ? "bg-cyan-950/20 border-cyan-900/30 text-cyan-200/90" 
                      : "bg-[#00ffaa]/5 border-[#00ffaa]/10 text-[#00ffaa]/90"
                  )}>
                    {msg.content}
                  </div>
                  {msg.role === "assistant" && msg.suggestedActions && msg.suggestedActions.length > 0 && (
                    <div className="flex flex-wrap gap-2 mt-2">
                      {msg.suggestedActions.map((action) => (
                        <Button
                          key={action}
                          variant="ghost"
                          size="sm"
                          onClick={() => sendMessage(action === "Generate Remediation Script" ? "Provide the Python remediation script for the vulnerability discussed above." : action)}
                          className="bg-slate-800 hover:bg-slate-700 text-white border-none text-[10px] h-7 px-3 rounded-md transition-all duration-200 shadow-sm"
                        >
                          {action}
                        </Button>
                      ))}
                    </div>
                  )}
                </div>
              ))}
              {isLoading && (
                <div className="flex items-center gap-2 text-[#00ffaa]/40 animate-pulse">
                  <Sparkles className="w-3 h-3" />
                  <span className="text-[10px] uppercase font-mono">Synthesizing...</span>
                </div>
              )}
            </div>
          </ScrollArea>

          <div className="p-4 bg-black/40 border-t border-[#00ffaa]/20">
            <form onSubmit={(e) => { e.preventDefault(); sendMessage(input); }} className="relative flex items-center gap-2">
              <TerminalIcon className="absolute left-3 w-3 h-3 text-[#00ffaa]/40" />
              <Input 
                value={input}
                onChange={(e) => setInput(e.target.value)}
                placeholder="CMD > "
                className="flex-1 bg-black/40 border-[#00ffaa]/20 text-[#00ffaa] font-mono text-xs pl-8 h-9 focus-visible:ring-[#00ffaa]/30"
              />
              <Button 
                type="submit" 
                size="icon" 
                className="bg-[#00ffaa]/10 border border-[#00ffaa]/20 text-[#00ffaa] hover:bg-[#00ffaa]/20 h-9 w-9"
              >
                <Send className="w-4 h-4" />
              </Button>
            </form>
          </div>
        </>
      )}
    </div>
  );
}
