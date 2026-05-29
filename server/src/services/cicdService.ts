export interface PipelineTemplate {
  id: string;
  name: string;
  description: string;
  file: string;
  content: string;
}

export const GITHUB_ACTION_TEMPLATE = `name: ShadowTwin Security Scan
on:
  pull_request:
    branches: [ main ]

jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - name: ShadowTwin Scan
        run: |
          curl -X POST https://api.shadowtwin.io/api/scans \\
            -H "Authorization: Bearer \${{ secrets.SHADOWTWIN_API_KEY }}" \\
            -d "target=https://your-site.com"`;

export const getPipelineTemplates = (): PipelineTemplate[] => {
  return [
    {
      id: "github",
      name: "GitHub Actions",
      description: "Automated security scanning for every pull request.",
      file: ".github/workflows/shadowtwin-scan.yml",
      content: GITHUB_ACTION_TEMPLATE
    }
  ];
};
