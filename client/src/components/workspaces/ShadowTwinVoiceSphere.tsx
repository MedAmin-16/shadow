import { useState, useEffect } from "react";
import { Brain, Mic } from "lucide-react";
import { motion, AnimatePresence } from "framer-motion";

export function ShadowTwinVoiceSphere() {
  const [isHovered, setIsHovered] = useState(false);
  const [isListening, setIsListening] = useState(true);

  return (
    <div className="fixed bottom-6 right-6 z-[100] pointer-events-none">
      <AnimatePresence>
        {isHovered && (
          <motion.div
            initial={{ opacity: 0, x: 20 }}
            animate={{ opacity: 1, x: 0 }}
            exit={{ opacity: 0, x: 20 }}
            className="absolute right-20 top-1/2 -translate-y-1/2 bg-black/80 border border-[#00ffaa]/30 text-[#00ffaa] text-[10px] px-3 py-1.5 rounded-full font-mono whitespace-nowrap shadow-[0_0_15px_rgba(0,255,170,0.2)]"
          >
            ShadowTwin AI: Standing by for Voice Commands...
          </motion.div>
        )}
      </AnimatePresence>

      <div 
        className="pointer-events-auto relative group cursor-pointer"
        onMouseEnter={() => setIsHovered(true)}
        onMouseLeave={() => setIsHovered(false)}
      >
        {/* Waveform Animations */}
        <div className="absolute inset-0 -m-4">
          {[...Array(3)].map((_, i) => (
            <motion.div
              key={i}
              className="absolute inset-0 rounded-full border border-[#00ffaa]/20"
              animate={{
                scale: [1, 1.5, 2],
                opacity: [0.5, 0.2, 0],
              }}
              transition={{
                duration: 2,
                repeat: Infinity,
                delay: i * 0.6,
                ease: "easeOut",
              }}
            />
          ))}
        </div>

        {/* The Sphere */}
        <div className="w-16 h-16 rounded-full bg-black border border-[#00ffaa]/40 flex items-center justify-center relative overflow-hidden shadow-[0_0_25px_rgba(0,255,170,0.3)]">
          <div className="absolute inset-0 bg-gradient-to-br from-[#00ffaa]/20 via-transparent to-purple-500/20 animate-pulse" />
          
          <motion.div
            animate={{
              scale: [1, 1.1, 1],
              rotate: [0, 90, 180, 270, 360],
            }}
            transition={{
              duration: 8,
              repeat: Infinity,
              ease: "linear",
            }}
            className="w-10 h-10 rounded-full bg-[#00ffaa]/10 flex items-center justify-center border border-[#00ffaa]/20"
          >
            <Brain className="w-6 h-6 text-[#00ffaa]" />
          </motion.div>

          <div className="absolute bottom-2">
            <div className="flex gap-0.5">
              {[...Array(5)].map((_, i) => (
                <motion.div
                  key={i}
                  className="w-0.5 bg-[#00ffaa]"
                  animate={{
                    height: [4, 12, 4],
                  }}
                  transition={{
                    duration: 0.5 + Math.random(),
                    repeat: Infinity,
                    ease: "easeInOut",
                  }}
                />
              ))}
            </div>
          </div>
        </div>
      </div>
    </div>
  );
}
