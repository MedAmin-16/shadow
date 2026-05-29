import { useState, useEffect } from "react";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Badge } from "@/components/ui/badge";
import { Progress } from "@/components/ui/progress";
import { Brain, TrendingUp, AlertTriangle, Shield, Zap } from "lucide-react";

interface CyberForecastingProps {
  criticalCount: number;
  highCount: number;
  totalVulnerabilities: number;
}

export function CyberForecasting({ criticalCount, highCount, totalVulnerabilities }: CyberForecastingProps) {
  const [probability, setProbability] = useState(0);
  const [isCalculating, setIsCalculating] = useState(false);
  const [threatLevel, setThreatLevel] = useState<"low" | "medium" | "high" | "critical">("low");

  useEffect(() => {
    setIsCalculating(true);
    
    const baseProbability = 5;
    const criticalWeight = criticalCount * 25;
    const highWeight = highCount * 12;
    const totalWeight = totalVulnerabilities * 3;
    
    const calculatedProbability = Math.min(
      baseProbability + criticalWeight + highWeight + totalWeight,
      98
    );
    
    const animationDuration = 1500;
    const steps = 30;
    const increment = calculatedProbability / steps;
    let currentStep = 0;
    
    const interval = setInterval(() => {
      currentStep++;
      setProbability(Math.min(increment * currentStep, calculatedProbability));
      
      if (currentStep >= steps) {
        clearInterval(interval);
        setIsCalculating(false);
      }
    }, animationDuration / steps);

    if (calculatedProbability >= 75) setThreatLevel("critical");
    else if (calculatedProbability >= 50) setThreatLevel("high");
    else if (calculatedProbability >= 25) setThreatLevel("medium");
    else setThreatLevel("low");

    return () => clearInterval(interval);
  }, [criticalCount, highCount, totalVulnerabilities]);

  const getThreatColor = () => {
    switch (threatLevel) {
      case "critical": return "text-red-500 border-red-500";
      case "high": return "text-orange-500 border-orange-500";
      case "medium": return "text-yellow-500 border-yellow-500";
      default: return "text-green-500 border-green-500";
    }
  };

  const getProgressColor = () => {
    switch (threatLevel) {
      case "critical": return "[&>div]:bg-gradient-to-r [&>div]:from-red-600 [&>div]:to-red-400";
      case "high": return "[&>div]:bg-gradient-to-r [&>div]:from-orange-600 [&>div]:to-orange-400";
      case "medium": return "[&>div]:bg-gradient-to-r [&>div]:from-yellow-600 [&>div]:to-yellow-400";
      default: return "[&>div]:bg-gradient-to-r [&>div]:from-green-600 [&>div]:to-green-400";
    }
  };

  return (
    <Card className="bg-zinc-900/80 border-purple-500/20 backdrop-blur-xl overflow-hidden">
      <div className="absolute inset-0 bg-gradient-to-br from-purple-500/5 to-transparent pointer-events-none" />
      
      <CardHeader className="border-b border-purple-500/20 py-3 relative">
        <div className="flex items-center justify-between">
          <div className="flex items-center gap-2">
            <div className="relative">
              <Brain className="w-4 h-4 text-purple-500" />
              {isCalculating && (
                <div className="absolute inset-0 border-2 border-purple-500 rounded-full animate-ping opacity-50" />
              )}
            </div>
            <CardTitle className="text-purple-400 font-mono text-xs tracking-wider">
              CYBER FORECASTING
            </CardTitle>
          </div>
          <Badge 
            variant="outline" 
            className={`text-[9px] ${isCalculating ? "border-purple-500/50 text-purple-400 animate-pulse" : "border-zinc-600 text-zinc-500"}`}
          >
            {isCalculating ? "NEURAL COMPUTE" : "LIVE"}
          </Badge>
        </div>
      </CardHeader>
      
      <CardContent className="p-4 relative">
        <div className="text-center mb-4">
          <p className="text-[10px] text-zinc-500 uppercase tracking-widest mb-2">
            Probability of Full System Compromise
          </p>
          <div className="relative inline-flex items-center justify-center">
            <div className={`text-5xl font-black tabular-nums ${getThreatColor()} transition-colors duration-500`}>
              {Math.round(probability)}%
            </div>
            {probability > 50 && (
              <TrendingUp className="absolute -right-6 top-0 w-5 h-5 text-red-500 animate-bounce" />
            )}
          </div>
        </div>

        <Progress 
          value={probability} 
          className={`h-2 bg-zinc-800 ${getProgressColor()}`}
        />

        <div className="mt-4 grid grid-cols-3 gap-2 text-center">
          <div className="p-2 bg-black/30 rounded border border-zinc-800">
            <AlertTriangle className="w-3 h-3 mx-auto mb-1 text-red-500" />
            <p className="text-lg font-bold text-red-400">{criticalCount}</p>
            <p className="text-[9px] text-zinc-600 uppercase">Critical</p>
          </div>
          <div className="p-2 bg-black/30 rounded border border-zinc-800">
            <Zap className="w-3 h-3 mx-auto mb-1 text-orange-500" />
            <p className="text-lg font-bold text-orange-400">{highCount}</p>
            <p className="text-[9px] text-zinc-600 uppercase">High</p>
          </div>
          <div className="p-2 bg-black/30 rounded border border-zinc-800">
            <Shield className="w-3 h-3 mx-auto mb-1 text-yellow-500" />
            <p className="text-lg font-bold text-yellow-400">{totalVulnerabilities}</p>
            <p className="text-[9px] text-zinc-600 uppercase">Total</p>
          </div>
        </div>

        <div className="mt-4 p-2 bg-black/30 rounded border border-zinc-800">
          <div className="flex items-center justify-between">
            <span className="text-[10px] text-zinc-500">Neural Threat Assessment</span>
            <Badge 
              variant="outline" 
              className={`text-[9px] ${getThreatColor()}`}
            >
              {threatLevel.toUpperCase()}
            </Badge>
          </div>
          <p className="text-[10px] text-zinc-600 mt-1">
            {threatLevel === "critical" && "AI predicts imminent system compromise based on attack vectors"}
            {threatLevel === "high" && "Multiple exploitation paths detected. Elevated risk level."}
            {threatLevel === "medium" && "Moderate vulnerabilities present. Monitoring attack surface."}
            {threatLevel === "low" && "System appears secure. Continuous monitoring active."}
          </p>
        </div>
      </CardContent>
    </Card>
  );
}
