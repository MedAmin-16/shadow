import { useState, useEffect, useRef } from "react";
import { Card, CardContent } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Button } from "@/components/ui/button";
import { cn } from "@/lib/utils";
import { Send, Bot, Terminal as TerminalIcon } from "lucide-react";
import type { ShadowLogicThought } from "@shared/shadowLogic";

interface ShadowLogicAIChatProps {
  thoughts: ShadowLogicThought[];
  onSendMessage: (message: string) => void;
  className?: string;
  suggestedActions?: string[];
}

export function ShadowLogicAIChat({ thoughts, onSendMessage, className, suggestedActions }: ShadowLogicAIChatProps) {
  const [input, setInput] = useState("");
  const scrollRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    if (scrollRef.current) {
      scrollRef.current.scrollTop = scrollRef.current.scrollHeight;
    }
  }, [thoughts]);

  const handleSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    if (input.trim()) {
      onSendMessage(input);
      setInput("");
    }
  };

  // Filter thoughts to show "conversational" AI messages or interesting observations
  const aiMessages = (thoughts || []).filter(t => 
    t.type === 'observation' || 
    t.type === 'action' || 
    t.type === 'success' ||
    t.message.includes("?") // Questions from AI
  );

  return (
    <div className={cn("flex flex-col h-full matrix-terminal border border-[#00ffaa]/20 rounded-lg bg-black/40 backdrop-blur-sm overflow-hidden", className)}>
      <div className="matrix-scanline" />
      
      {/* Chat Header */}
      <div className="flex items-center gap-2 px-4 py-2 border-b border-[#00ffaa]/20 bg-black/60">
        <Bot className="w-4 h-4 text-[#00ffaa]" />
        <span className="text-[10px] font-mono text-[#00ffaa]/80 uppercase tracking-widest">AI Strategic Assistant</span>
      </div>

      {/* Message List */}
      <div 
        ref={scrollRef}
        className="flex-1 overflow-y-auto p-4 font-mono text-[12px] space-y-4 scrollbar-thin scrollbar-thumb-[#00ffaa]/20"
      >
        {aiMessages.length === 0 && (
          <div className="text-[#00ffaa]/20 italic">Waiting for strategic input...</div>
        )}
        {aiMessages.map((msg, i) => (
          <div key={`${msg.id}-${i}`} className={cn(
            "flex flex-col gap-1 max-w-[85%]",
            "self-start"
          )}>
            <div className="flex items-center gap-2">
              <span className="text-[8px] text-[#00ffaa]/40">
                {new Date(msg.timestamp).toLocaleTimeString([], { hour12: false, hour: '2-digit', minute: '2-digit' })}
              </span>
              <span className="text-[10px] text-cyan-400 font-bold">SHADOW_AI</span>
            </div>
            <div className="p-2 rounded bg-[#00ffaa]/5 border border-[#00ffaa]/10 text-[#00ffaa]/90 leading-tight">
              {msg.message}
            </div>
            {i === aiMessages.length - 1 && suggestedActions && suggestedActions.length > 0 && (
              <div className="flex flex-wrap gap-2 mt-2">
                {suggestedActions.map((action) => (
                  <Button
                    key={action}
                    variant="ghost"
                    size="sm"
                    onClick={() => onSendMessage(action === "Generate Remediation Script" ? "Provide the Python remediation script for the vulnerability discussed above." : action)}
                    className="bg-slate-800 hover:bg-slate-700 text-white border-none text-[10px] h-7 px-3 rounded-md transition-all duration-200 shadow-sm no-default-hover-elevate"
                  >
                    {action}
                  </Button>
                ))}
              </div>
            )}
          </div>
        ))}
      </div>

      {/* Input Field */}
      <form onSubmit={handleSubmit} className="p-3 border-t border-[#00ffaa]/20 bg-black/60">
        <div className="relative flex items-center gap-2">
          <TerminalIcon className="absolute left-3 w-3 h-3 text-[#00ffaa]/40" />
          <Input 
            value={input}
            onChange={(e) => setInput(e.target.value)}
            placeholder="TYPE COMMAND OR RESPONSE..."
            className="flex-1 bg-black/40 border-[#00ffaa]/20 text-[#00ffaa] font-mono text-xs pl-8 placeholder:text-[#00ffaa]/20 focus-visible:ring-[#00ffaa]/30"
          />
          <Button 
            type="submit" 
            size="icon" 
            variant="ghost" 
            className="text-[#00ffaa] hover:bg-[#00ffaa]/10"
          >
            <Send className="w-4 h-4" />
          </Button>
        </div>
      </form>
    </div>
  );
}
