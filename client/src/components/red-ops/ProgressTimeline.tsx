import { OperationState, useOperationState } from "@/contexts/OperationStateContext";
import { CheckCircle2, Circle, Loader2, AlertCircle } from "lucide-react";
import { motion } from "framer-motion";
import { cn } from "@/lib/utils";

const STATES: { id: OperationState; label: string; modules: string }[] = [
  { id: "RECON", label: "RECONNAISSANCE", modules: "Modules 1-8: Asset Discovery, Subdomain Enum" },
  { id: "ANALYSIS", label: "VULN ANALYSIS", modules: "Modules 9-20: Nuclei, Template Matching" },
  { id: "EXPLOIT", label: "EXPLOITATION", modules: "Modules 21-28: SQLMap, Dalfox, Chaos Engine" },
  { id: "FINALIZING", label: "FINALIZING", modules: "Modules 29-31: Report Gen, Data Purge" },
];

export function ProgressTimeline() {
  const { state, progress } = useOperationState();

  if (state === "IDLE") return null;

  return (
    <div className="w-full bg-zinc-950/50 border border-red-500/20 p-6 rounded-lg mb-6 backdrop-blur-sm shadow-[0_0_20px_rgba(239,68,68,0.1)] font-mono">
      <div className="flex justify-between items-center mb-8">
        <h3 className="text-red-500 font-mono text-sm tracking-widest flex items-center gap-2">
          <Loader2 className="w-4 h-4 animate-spin" />
          ACTIVE OPERATION PIPELINE
        </h3>
        <span className="text-zinc-500 font-mono text-xs">
          PROGRESS: {progress}%
        </span>
      </div>

      <div className="relative">
        <div className="absolute top-5 left-0 w-full h-[2px] bg-zinc-800" />
        <div 
          className="absolute top-5 left-0 h-[2px] bg-red-500 transition-all duration-1000 ease-in-out"
          style={{ width: `${progress}%` }}
        />

        <div className="relative flex justify-between">
          {STATES.map((step, index) => {
            const isCompleted = progress > (index + 1) * 20 || state === "FINALIZING" && index < 3;
            const isActive = state === step.id;

            return (
              <div key={step.id} className="flex flex-col items-center group">
                <motion.div 
                  initial={false}
                  animate={{
                    scale: isActive ? 1.2 : 1,
                    backgroundColor: isActive ? "rgb(239, 68, 68)" : isCompleted ? "rgb(239, 68, 68)" : "rgb(24, 24, 27)",
                    borderColor: isActive || isCompleted ? "rgb(239, 68, 68)" : "rgb(63, 63, 70)"
                  }}
                  className={cn(
                    "w-10 h-10 rounded-full border-2 flex items-center justify-center z-10 transition-colors duration-500",
                    isActive && "shadow-[0_0_15px_rgba(239,68,68,0.5)]"
                  )}
                >
                  {isCompleted ? (
                    <CheckCircle2 className="w-6 h-6 text-white" />
                  ) : isActive ? (
                    <Loader2 className="w-6 h-6 text-white animate-spin" />
                  ) : (
                    <Circle className="w-6 h-6 text-zinc-600" />
                  )}
                </motion.div>
                
                <div className="mt-4 text-center">
                  <p className={cn(
                    "font-mono text-xs font-bold tracking-tighter transition-colors duration-500",
                    isActive ? "text-red-500" : isCompleted ? "text-red-400" : "text-zinc-600"
                  )}>
                    {step.label}
                  </p>
                  <p className="text-[10px] text-zinc-500 mt-1 max-w-[120px] leading-tight opacity-0 group-hover:opacity-100 transition-opacity">
                    {step.modules}
                  </p>
                </div>
              </div>
            );
          })}
        </div>
      </div>

      {state === "HALTED" && (
        <div className="mt-6 p-3 bg-red-500/10 border border-red-500/50 rounded flex items-center gap-3 animate-pulse">
          <AlertCircle className="text-red-500 w-5 h-5" />
          <p className="text-red-500 font-mono text-xs uppercase">
            System Halted: Domain ownership verification failed. Check tactical logs.
          </p>
        </div>
      )}
    </div>
  );
}
