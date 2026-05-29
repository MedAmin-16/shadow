import { Link } from "wouter";
import { Logo } from "./Logo";
import { Github, Twitter, Linkedin, Shield } from "lucide-react";

export function Footer() {
  const currentYear = new Date().getFullYear();

  const sections = [
    {
      title: "Product",
      links: [
        { label: "Features", href: "/features" },
        { label: "Pricing", href: "/pricing" },
        { label: "Security", href: "/security" },
        { label: "Enterprise", href: "/enterprise" },
      ],
    },
    {
      title: "Company",
      links: [
        { label: "About", href: "/about" },
        { label: "Blog", href: "/blog" },
        { label: "Careers", href: "/careers" },
        { label: "Contact", href: "/contact" },
      ],
    },
    {
      title: "Resources",
      links: [
        { label: "Documentation", href: "/documentation" },
        { label: "API Reference", href: "/api-reference" },
        { label: "Status", href: "/status" },
        { label: "Changelog", href: "/changelog" },
      ],
    },
    {
      title: "Legal",
      links: [
        { label: "Privacy", href: "/privacy" },
        { label: "Terms", href: "/terms" },
        { label: "Cookie Policy", href: "/cookie-policy" },
        { label: "Licenses", href: "/licenses" },
      ],
    },
  ];

  return (
    <footer className="bg-background border-t border-border py-12 px-6">
      <div className="max-w-7xl mx-auto grid grid-cols-2 md:grid-cols-4 lg:grid-cols-5 gap-8 mb-12">
        <div className="col-span-2 lg:col-span-1">
          <Logo size="sm" className="mb-4" />
          <p className="text-sm text-muted-foreground mb-6 max-w-xs">
            Automating enterprise security with autonomous agents and AI-powered strategic intelligence.
          </p>
          <div className="flex gap-4">
            <a href="#" className="text-muted-foreground hover:text-[#00ffaa] transition-colors"><Twitter className="w-5 h-5" /></a>
            <a href="#" className="text-muted-foreground hover:text-[#00ffaa] transition-colors"><Github className="w-5 h-5" /></a>
            <a href="#" className="text-muted-foreground hover:text-[#00ffaa] transition-colors"><Linkedin className="w-5 h-5" /></a>
          </div>
        </div>
        
        {sections.map((section) => (
          <div key={section.title}>
            <h4 className="text-xs font-bold uppercase tracking-widest text-[#00ffaa] mb-4">{section.title}</h4>
            <ul className="space-y-2">
              {section.links.map((link) => (
                <li key={link.label}>
                  <Link href={link.href} className="text-sm text-muted-foreground hover:text-foreground transition-colors">
                    {link.label}
                  </Link>
                </li>
              ))}
            </ul>
          </div>
        ))}
      </div>
      
      <div className="max-w-7xl mx-auto pt-8 border-t border-border flex flex-col md:flex-row justify-between items-center gap-4">
        <p className="text-xs text-muted-foreground font-mono uppercase tracking-tighter">
          © {currentYear} SHADOWTWIN SYSTEMS. ALL RIGHTS RESERVED.
        </p>
        <div className="flex items-center gap-2 text-[10px] text-muted-foreground font-mono">
          <Shield className="w-3 h-3 text-[#00ffaa]/40" />
          SYSTEM_STATUS: <span className="text-green-500">OPTIMAL</span>
        </div>
      </div>
    </footer>
  );
}

