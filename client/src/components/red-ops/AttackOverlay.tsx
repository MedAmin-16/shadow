import { useEffect, useState } from 'react';
import { ShieldAlert, Activity } from 'lucide-react';
import { AnimatePresence, motion } from 'framer-motion';

export function AttackOverlay() {
  const [activeAttack, setActiveAttack] = useState<any>(null);

  useEffect(() => {
    const handleAttack = (e: any) => {
      setActiveAttack(e.detail);
      const timer = setTimeout(() => setActiveAttack(null), 8000);
      return () => clearTimeout(timer);
    };
    window.addEventListener('attack_started', handleAttack);
    return () => window.removeEventListener('attack_started', handleAttack);
  }, []);

  return (
    <AnimatePresence>
      {activeAttack && (
        <motion.div
          initial={{ opacity: 0 }}
          animate={{ opacity: 1 }}
          exit={{ opacity: 0 }}
          className="fixed inset-0 pointer-events-none z-[100] flex flex-col items-center justify-start pt-20"
        >
          <div className="absolute inset-0 border-[12px] border-red-600/30 animate-pulse shadow-[inset_0_0_100px_rgba(220,38,38,0.4)]" />
          
          <motion.div
            initial={{ y: -100 }}
            animate={{ y: 0 }}
            exit={{ y: -100 }}
            className="bg-red-600 text-white px-8 py-4 rounded-xl shadow-[0_0_50px_rgba(220,38,38,0.8)] border-4 border-white/20 flex items-center gap-4 relative overflow-hidden"
          >
            <ShieldAlert className="w-8 h-8 animate-bounce" data-testid="icon-attack-alert" />
            <div className="space-y-0.5">
              <h2 className="text-2xl font-black uppercase tracking-[0.2em] leading-none" data-testid="text-attack-title">System Under Attack</h2>
              <p className="text-xs font-mono font-bold opacity-80 uppercase tracking-widest" data-testid="text-attack-correlation">
                Vector: {activeAttack.type.replace('_', ' ')} | ID: {activeAttack.correlationId}
              </p>
            </div>
            <Activity className="w-8 h-8 animate-pulse text-white/50" data-testid="icon-attack-pulse" />
          </motion.div>
        </motion.div>
      )}
    </AnimatePresence>
  );
}
