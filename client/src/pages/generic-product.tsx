import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Badge } from "@/components/ui/badge";
import { ArrowRight, Shield, Zap, Target, Cpu } from "lucide-react";

export default function GenericProductPage({ title, description, features }: { title: string, description: string, features: any[] }) {
  return (
    <div className="p-12 space-y-12 max-w-7xl mx-auto">
      <div className="space-y-4">
        <Badge variant="outline" className="text-[#00ffaa] border-[#00ffaa]/30 uppercase tracking-widest px-4 py-1">Enterprise Solution</Badge>
        <h1 className="text-5xl font-bold tracking-tight bg-gradient-to-r from-white to-gray-500 bg-clip-text text-transparent">
          {title}
        </h1>
        <p className="text-xl text-gray-400 max-w-3xl leading-relaxed">
          {description}
        </p>
      </div>

      <div className="grid md:grid-cols-2 lg:grid-cols-4 gap-6">
        {features.map((feature, i) => (
          <Card key={i} className="bg-black/40 border-white/5 hover-elevate group transition-all duration-300">
            <CardHeader>
              <feature.icon className="w-10 h-10 text-[#00ffaa] mb-4 group-hover:scale-110 transition-transform" />
              <CardTitle className="text-lg font-bold">{feature.title}</CardTitle>
            </CardHeader>
            <CardContent>
              <p className="text-sm text-gray-400 mb-6">{feature.description}</p>
              <Badge variant="ghost" className="text-[#00ffaa]/60 group-hover:text-[#00ffaa] transition-colors p-0 flex items-center gap-2">
                Learn More <ArrowRight className="w-3 h-3" />
              </Badge>
            </CardContent>
          </Card>
        ))}
      </div>

      <div className="p-8 rounded-2xl bg-gradient-to-br from-[#00ffaa]/10 to-transparent border border-[#00ffaa]/20 flex flex-col md:flex-row justify-between items-center gap-8">
        <div>
          <h2 className="text-2xl font-bold mb-2">Ready to secure your infrastructure?</h2>
          <p className="text-gray-400">Join the elite organizations using ShadowTwin for autonomous defense.</p>
        </div>
        <button className="px-8 py-3 bg-[#00ffaa] text-black font-bold rounded-lg hover:bg-[#00cc88] transition-colors shadow-[0_0_20px_rgba(0,255,170,0.3)]">
          Contact Sales
        </button>
      </div>
    </div>
  );
}
