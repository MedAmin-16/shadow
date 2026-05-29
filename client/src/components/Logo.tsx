import { Shield } from "lucide-react";

interface LogoProps {
  size?: "sm" | "md" | "lg";
  showText?: boolean;
  className?: string;
}

export function Logo({ size = "md", showText = true, className = "" }: LogoProps) {
  const iconSize = {
    sm: "h-5 w-5",
    md: "h-6 w-6",
    lg: "h-8 w-8",
  }[size];

  const textSize = {
    sm: "text-lg",
    md: "text-xl",
    lg: "text-2xl",
  }[size];

  return (
    <div className={`flex items-center gap-2 ${className}`}>
      <div className="relative">
        <Shield className={`${iconSize} text-blue-500`} />
        <div className="absolute inset-0 bg-blue-500/20 blur-md rounded-full" />
      </div>
      {showText && (
        <span className={`font-bold ${textSize} tracking-tight`}>
          Shadow<span className="text-gray-400">Twin</span>
        </span>
      )}
    </div>
  );
}
