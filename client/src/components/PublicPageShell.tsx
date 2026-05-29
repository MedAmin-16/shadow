import { type ReactNode } from "react";
import { Link } from "wouter";
import { Shield } from "lucide-react";
import { Button } from "@/components/ui/button";
import { ThemeToggle } from "@/components/ThemeToggle";

const NAV = [
  { label: "Features", href: "/features" },
  { label: "Pricing", href: "/pricing" },
  { label: "Docs", href: "/documentation" },
  { label: "Enterprise", href: "/enterprise" },
];

const FOOTER_SECTIONS = [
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

export function PublicPageShell({ children }: { children: ReactNode }) {
  return (
    <div className="min-h-screen bg-background text-foreground font-sans overflow-x-hidden">
      <header className="flex items-center justify-between px-8 md:px-12 py-5 bg-background/90 sticky top-0 z-[100] backdrop-blur-md border-b border-border">
        <Link href="/">
          <div className="flex items-center gap-2 cursor-pointer select-none">
            <Shield className="h-5 w-5 text-blue-500" />
            <span className="font-bold text-lg tracking-tight">
              Shadow<span className="text-muted-foreground">Twin</span>
            </span>
          </div>
        </Link>
        <nav className="hidden md:flex items-center gap-7">
          {NAV.map((l) => (
            <Link
              key={l.href}
              href={l.href}
              className="text-sm text-muted-foreground hover:text-foreground transition-colors font-medium"
            >
              {l.label}
            </Link>
          ))}
        </nav>
        <div className="flex items-center gap-3">
          <ThemeToggle />
          <Link href="/login">
            <span className="hidden md:inline text-sm font-medium text-muted-foreground hover:text-blue-400 transition-colors cursor-pointer px-2">
              Login
            </span>
          </Link>
          <Link href="/signup">
            <Button size="sm" className="bg-blue-600 hover:bg-blue-700 text-white font-semibold">
              Get Started
            </Button>
          </Link>
        </div>
      </header>

      <main>{children}</main>

      <footer className="border-t border-border bg-background px-8 md:px-12 pt-16 pb-10 mt-24">
        <div className="max-w-5xl mx-auto">
          <div className="grid grid-cols-2 md:grid-cols-4 gap-10 mb-14">
            {FOOTER_SECTIONS.map((s) => (
              <div key={s.title} className="space-y-4">
                <h4 className="text-xs font-bold uppercase tracking-widest text-muted-foreground/60">
                  {s.title}
                </h4>
                <ul className="space-y-2.5">
                  {s.links.map((l) => (
                    <li key={l.label}>
                      <Link
                        href={l.href}
                        className="text-sm text-muted-foreground hover:text-blue-400 transition-colors"
                      >
                        {l.label}
                      </Link>
                    </li>
                  ))}
                </ul>
              </div>
            ))}
          </div>
          <div className="pt-8 border-t border-border flex flex-col md:flex-row justify-between items-center gap-4">
            <div className="flex items-center gap-2">
              <Shield className="h-4 w-4 text-blue-500" />
              <span className="font-bold text-sm tracking-tight">
                Shadow<span className="text-muted-foreground">Twin</span>
              </span>
            </div>
            <p className="text-xs text-muted-foreground">
              © {new Date().getFullYear()} ShadowTwin Systems. All rights reserved.
            </p>
          </div>
        </div>
      </footer>
    </div>
  );
}

export function PageHero({
  badge,
  title,
  description,
}: {
  badge?: string;
  title: string;
  description: string;
}) {
  return (
    <div className="max-w-3xl mx-auto text-center pt-16 pb-12 px-4">
      {badge && (
        <div className="inline-flex items-center gap-2 px-3 py-1 rounded-full bg-blue-500/10 border border-blue-500/20 text-blue-400 text-xs font-bold tracking-widest uppercase mb-6">
          {badge}
        </div>
      )}
      <h1 className="text-4xl md:text-5xl font-bold leading-tight tracking-tight mb-5">{title}</h1>
      <p className="text-lg text-muted-foreground leading-relaxed max-w-2xl mx-auto">{description}</p>
    </div>
  );
}

export function Section({ children, className = "" }: { children: ReactNode; className?: string }) {
  return <section className={`max-w-5xl mx-auto px-6 md:px-8 ${className}`}>{children}</section>;
}
