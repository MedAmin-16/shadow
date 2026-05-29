import { useState, useEffect, useRef } from "react";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Button } from "@/components/ui/button";
import { ScrollArea } from "@/components/ui/scroll-area";
import { cn } from "@/lib/utils";
import { Send, Bot, Terminal as TerminalIcon, Sparkles, X } from "lucide-react";
import { apiRequest } from "@/lib/queryClient";

interface Message {
  role: "user" | "assistant";
  content: string;
  timestamp: string;
  suggestedActions?: string[];
}

interface ShadowLogicChatSidebarProps {
  projectId: string;
  isOpen: boolean;
  onClose: () => void;
}

export function ShadowLogicChatSidebar({ projectId, isOpen, onClose }: ShadowLogicChatSidebarProps) {
  const [messages, setMessages] = useState<Message[]>([
    {
      role: "assistant",
      content: "Strategic layer online. I have analyzed your attack surface. What would you like to know about your security posture?",
      timestamp: new Date().toISOString()
    }
  ]);
  const [input, setInput] = useState("");
  const [isLoading, setIsLoading] = useState(false);
  const scrollRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    if (scrollRef.current) {
      scrollRef.current.scrollTop = scrollRef.current.scrollHeight;
    }
  }, [messages]);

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
      const res = await apiRequest("POST", `/api/projects/${projectId}/chat`, {
        message: content,
        history: messages
      });
      const data = await res.json();
      setMessages(prev => [...prev, data]);
    } catch (err) {
      console.error("Chat error:", err);
      setMessages(prev => [...prev, {
        role: "assistant",
        content: "Error connecting to strategic brain. Check network connection.",
        timestamp: new Date().toISOString()
      }]);
    } finally {
      setIsLoading(false);
    }
  };

  if (!isOpen) return null;

  return (
    <div className="fixed right-6 bottom-6 w-96 h-[600px] z-50 flex flex-col shadow-[0_0_50px_rgba(0,255,170,0.15)] rounded-xl overflow-hidden border border-[#00ffaa]/20 bg-black/90 backdrop-blur-xl animate-in slide-in-from-right-full">
      <div className="flex items-center justify-between p-4 border-b border-[#00ffaa]/20 bg-black/60">
        <div className="flex items-center gap-2">
          <Bot className="w-5 h-5 text-[#00ffaa]" />
          <div>
            <h3 className="text-sm font-bold text-[#00ffaa] uppercase tracking-widest">Shadow-Logic</h3>
            <p className="text-[10px] text-[#00ffaa]/50 font-mono uppercase">Strategic AI Assistant</p>
          </div>
        </div>
        <Button size="icon" variant="ghost" onClick={onClose} className="text-[#00ffaa]/50 hover:text-[#00ffaa]">
          <X className="w-4 h-4" />
        </Button>
      </div>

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
                  {msg.role === "user" ? "Operator" : "Shadow_Logic"}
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
              <span className="text-[10px] uppercase font-mono">Processing Strategic Insight...</span>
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
            placeholder="TYPE COMMAND..."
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
    </div>
  );
}
