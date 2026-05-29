import { Card, CardContent, CardHeader, CardTitle, CardDescription } from "@/components/ui/card";
import { Button } from "@/components/ui/button";
import { Badge } from "@/components/ui/badge";
import { Terminal, Github, Gitlab, HardDrive, Copy, Check, Download } from "lucide-react";
import { useState } from "react";
import { useToast } from "@/hooks/use-toast";

const PIPELINE_TEMPLATES = [
  {
    id: "github",
    name: "GitHub Actions",
    icon: Github,
    description: "Automated security scanning for every pull request.",
    file: ".github/workflows/shadowtwin-scan.yml",
    content: `name: ShadowTwin Security Scan
on:
  pull_request:
    branches: [ main ]
  schedule:
    - cron: '0 0 * * *'

jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - name: Checkout code
        uses: actions/checkout@v3
      
      - name: ShadowTwin Scan
        run: |
          curl -X POST https://api.shadowtwin.io/api/scans \\
            -H "Authorization: Bearer \${{ secrets.SHADOWTWIN_API_KEY }}" \\
            -d "target=\${{ github.event.repository.homepage || 'your-site.com' }}" \\
            -d "scan_type=ultimate"`,
  },
  {
    id: "gitlab",
    name: "GitLab CI",
    icon: Gitlab,
    description: "Native GitLab pipeline integration for devsecops.",
    file: ".gitlab-ci.yml",
    content: `shadowtwin_scan:
  stage: test
  image: curlimages/curl:latest
  script:
    - curl -X POST https://api.shadowtwin.io/api/scans
      -H "Authorization: Bearer $SHADOWTWIN_API_KEY"
      -d "target=$CI_ENVIRONMENT_URL"
      -d "scan_type=ultimate"
  only:
    - merge_requests
    - main`,
  },
  {
    id: "jenkins",
    name: "Jenkins",
    icon: HardDrive,
    description: "Classic CI/CD integration using Jenkins pipelines.",
    file: "Jenkinsfile",
    content: `pipeline {
    agent any
    environment {
        SHADOWTWIN_KEY = credentials('shadowtwin-api-key')
    }
    stages {
        stage('Security Scan') {
            steps {
                sh \"\"\"
                    curl -X POST https://api.shadowtwin.io/api/scans \\
                        -H "Authorization: Bearer \$SHADOWTWIN_KEY" \\
                        -d "target=https://your-app.com"
                \"\"\"
            }
        }
    }
}`,
  },
];

export default function CICDIntegrationsPage() {
  const { toast } = useToast();
  const [copiedId, setCopiedId] = useState<string | null>(null);

  const copyToClipboard = (text: string, id: string) => {
    navigator.clipboard.writeText(text);
    setCopiedId(id);
    toast({
      title: "Copied to clipboard",
      description: "Pipeline configuration has been copied.",
    });
    setTimeout(() => setCopiedId(null), 2000);
  };

  return (
    <div className="p-6 space-y-6">
      <div>
        <h1 className="text-2xl font-semibold flex items-center gap-2">
          <Terminal className="h-6 w-6" />
          CI/CD Pipeline Integration
        </h1>
        <p className="text-muted-foreground">Automate security scanning in your development workflow.</p>
      </div>

      <div className="grid grid-cols-1 md:grid-cols-3 gap-6">
        {PIPELINE_TEMPLATES.map((template) => {
          const Icon = template.icon;
          return (
            <Card key={template.id} className="hover-elevate">
              <CardHeader>
                <div className="flex items-center justify-between">
                  <div className="p-2 bg-primary/10 rounded-md">
                    <Icon className="h-6 w-6 text-primary" />
                  </div>
                  <Badge variant="secondary">Production Ready</Badge>
                </div>
                <CardTitle className="mt-4">{template.name}</CardTitle>
                <CardDescription>{template.description}</CardDescription>
              </CardHeader>
              <CardContent className="space-y-4">
                <div className="relative group">
                  <pre className="p-4 bg-slate-950 text-slate-50 rounded-lg text-xs overflow-x-auto font-mono max-h-[200px]">
                    {template.content}
                  </pre>
                  <Button
                    size="icon"
                    variant="ghost"
                    className="absolute top-2 right-2 opacity-0 group-hover:opacity-100 transition-opacity"
                    onClick={() => copyToClipboard(template.content, template.id)}
                  >
                    {copiedId === template.id ? <Check className="h-4 w-4" /> : <Copy className="h-4 w-4" />}
                  </Button>
                </div>
                <div className="flex gap-2">
                  <Button className="w-full" onClick={() => copyToClipboard(template.content, template.id)}>
                    <Copy className="h-4 w-4 mr-2" />
                    Copy Config
                  </Button>
                  <Button variant="outline" size="icon" title="Download config file">
                    <Download className="h-4 w-4" />
                  </Button>
                </div>
              </CardContent>
            </Card>
          );
        })}
      </div>

      <Card className="bg-primary/5 border-primary/20">
        <CardHeader>
          <CardTitle>Security Pipeline Best Practices</CardTitle>
        </CardHeader>
        <CardContent className="grid grid-cols-1 md:grid-cols-2 gap-4 text-sm">
          <div className="space-y-2">
            <h4 className="font-semibold">1. Use Secrets Management</h4>
            <p className="text-muted-foreground">Never hardcode your API keys. Use GitHub Secrets, GitLab CI/CD variables, or Jenkins credentials store.</p>
          </div>
          <div className="space-y-2">
            <h4 className="font-semibold">2. Scan Branch Deployments</h4>
            <p className="text-muted-foreground">Configure scans to run against preview URLs to catch vulnerabilities before they reach production.</p>
          </div>
        </CardContent>
      </Card>
    </div>
  );
}
