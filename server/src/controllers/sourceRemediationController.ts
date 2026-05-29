import { Request, Response } from "express";
import Groq from "groq-sdk";
import { db } from "../../db.js";
import { eq, desc } from "drizzle-orm";
import { sourceAuditTicketsTable, users } from "../../../shared/schema.js";

function getGroq(): Groq | null {
  if (!process.env.GROQ_API_KEY) return null;
  return new Groq({ apiKey: process.env.GROQ_API_KEY });
}

export async function listSourceAuditTickets(req: any, res: Response) {
  try {
    const tickets = await db
      .select()
      .from(sourceAuditTicketsTable)
      .where(eq(sourceAuditTicketsTable.userId, req.userId))
      .orderBy(desc(sourceAuditTicketsTable.createdAt));
    return res.json(tickets);
  } catch (err: any) {
    return res.status(500).json({ error: err.message });
  }
}

export async function getSourceAuditTicket(req: any, res: Response) {
  try {
    const [ticket] = await db
      .select()
      .from(sourceAuditTicketsTable)
      .where(eq(sourceAuditTicketsTable.id, req.params.id))
      .limit(1);
    if (!ticket) return res.status(404).json({ error: "Ticket not found" });
    if (ticket.userId !== req.userId) return res.status(403).json({ error: "Forbidden" });
    return res.json(ticket);
  } catch (err: any) {
    return res.status(500).json({ error: err.message });
  }
}

export async function generateAiPatch(req: any, res: Response) {
  try {
    const [ticket] = await db
      .select()
      .from(sourceAuditTicketsTable)
      .where(eq(sourceAuditTicketsTable.id, req.params.id))
      .limit(1);
    if (!ticket) return res.status(404).json({ error: "Ticket not found" });
    if (ticket.userId !== req.userId) return res.status(403).json({ error: "Forbidden" });

    const groq = getGroq();
    if (!groq) {
      return res.status(503).json({ error: "GROQ_API_KEY not configured" });
    }

    const prompt = `You are an elite application security engineer. Analyze this vulnerability and provide a remediation plan.

Vulnerability: ${ticket.title}
Type: ${ticket.vulnType}
File: ${ticket.filePath}${ticket.lineNumber ? ` (line ${ticket.lineNumber})` : ""}
Description: ${ticket.description || "N/A"}
Code Snippet: ${ticket.codeSnippet || "Not provided"}

Respond with ONLY valid JSON (no markdown, no code fences) in this exact format:
{
  "explanation": "A clear 2-3 sentence technical explanation of why this is dangerous and the core fix strategy",
  "steps": ["Step 1: ...", "Step 2: ...", "Step 3: ...", "Step 4: ...", "Step 5: ..."],
  "originalCode": "// Vulnerable code example matching the description\\n<5-15 lines of realistic vulnerable code>",
  "patchedCode": "// Fixed code\\n<same code with the vulnerability remediated>"
}`;

    const response = await groq.chat.completions.create({
      model: "llama-3.3-70b-versatile",
      messages: [{ role: "user", content: prompt }],
      max_tokens: 1200,
      temperature: 0.2,
    });

    const raw = response.choices[0]?.message?.content?.trim() ?? "{}";
    let parsed: { explanation?: string; steps?: string[]; originalCode?: string; patchedCode?: string };
    try {
      parsed = JSON.parse(raw);
    } catch {
      const jsonMatch = raw.match(/\{[\s\S]*\}/);
      parsed = jsonMatch ? JSON.parse(jsonMatch[0]) : {};
    }

    const updated = await db
      .update(sourceAuditTicketsTable)
      .set({
        aiExplanation: parsed.explanation ?? "AI analysis complete.",
        aiSteps: parsed.steps ?? [],
        originalCode: parsed.originalCode ?? ticket.codeSnippet ?? "",
        patchedCode: parsed.patchedCode ?? "",
        status: "ai_patched",
      })
      .where(eq(sourceAuditTicketsTable.id, ticket.id))
      .returning();

    return res.json(updated[0]);
  } catch (err: any) {
    return res.status(500).json({ error: err.message });
  }
}

export async function pushToGitHub(req: any, res: Response) {
  try {
    const [ticket] = await db
      .select()
      .from(sourceAuditTicketsTable)
      .where(eq(sourceAuditTicketsTable.id, req.params.id))
      .limit(1);
    if (!ticket) return res.status(404).json({ error: "Ticket not found" });
    if (ticket.userId !== req.userId) return res.status(403).json({ error: "Forbidden" });
    if (!ticket.patchedCode) return res.status(400).json({ error: "No AI patch generated yet. Run AI patch first." });

    const [userRow] = await db
      .select()
      .from(users)
      .where(eq(users.id, req.userId))
      .limit(1);

    const settings = userRow?.settings as any;
    const githubToken: string | undefined = settings?.integrations?.github?.token;
    const githubRepo: string | undefined = settings?.integrations?.github?.repository || req.body?.repository;

    if (!githubToken) {
      return res.status(400).json({ error: "GitHub token not configured. Add it in Settings → GitHub Integration." });
    }
    if (!githubRepo) {
      return res.status(400).json({ error: "GitHub repository not configured. Add it in Settings → GitHub Integration." });
    }

    const headers: Record<string, string> = {
      Authorization: `Bearer ${githubToken}`,
      Accept: "application/vnd.github+json",
      "X-GitHub-Api-Version": "2022-11-28",
      "Content-Type": "application/json",
    };

    const branch = "shadowtwin-security-fix";
    const filePath = ticket.filePath.replace(/^\//, "");

    const repoRes = await fetch(`https://api.github.com/repos/${githubRepo}`, { headers });
    if (!repoRes.ok) {
      const body = await repoRes.json() as any;
      return res.status(400).json({ error: `GitHub repo not accessible: ${body.message}` });
    }
    const repoData = await repoRes.json() as any;
    const defaultBranch: string = repoData.default_branch ?? "main";

    const defaultBranchRes = await fetch(
      `https://api.github.com/repos/${githubRepo}/git/refs/heads/${defaultBranch}`,
      { headers }
    );
    if (!defaultBranchRes.ok) {
      return res.status(400).json({ error: "Could not fetch default branch ref." });
    }
    const defaultBranchData = await defaultBranchRes.json() as any;
    const baseSha: string = defaultBranchData.object.sha;

    const existingBranchRes = await fetch(
      `https://api.github.com/repos/${githubRepo}/git/refs/heads/${branch}`,
      { headers }
    );
    if (existingBranchRes.status === 404) {
      const createBranchRes = await fetch(
        `https://api.github.com/repos/${githubRepo}/git/refs`,
        {
          method: "POST",
          headers,
          body: JSON.stringify({ ref: `refs/heads/${branch}`, sha: baseSha }),
        }
      );
      if (!createBranchRes.ok) {
        const body = await createBranchRes.json() as any;
        return res.status(400).json({ error: `Failed to create branch: ${body.message}` });
      }
    }

    let currentFileSha: string | undefined;
    const fileRes = await fetch(
      `https://api.github.com/repos/${githubRepo}/contents/${filePath}?ref=${branch}`,
      { headers }
    );
    if (fileRes.ok) {
      const fileData = await fileRes.json() as any;
      currentFileSha = fileData.sha;
    }

    const commitMessage = `fix(security): ${ticket.title} [ShadowTwin Auto-Fix]\n\nVulnerability type: ${ticket.vulnType}\nFile: ${ticket.filePath}${ticket.lineNumber ? ` (line ${ticket.lineNumber})` : ""}\nSeverity: ${ticket.severity.toUpperCase()}\n\nAuto-patched by ShadowTwin Blue Guard.`;
    const contentEncoded = Buffer.from(ticket.patchedCode).toString("base64");

    const commitPayload: Record<string, any> = {
      message: commitMessage,
      content: contentEncoded,
      branch,
    };
    if (currentFileSha) commitPayload.sha = currentFileSha;

    const commitRes = await fetch(
      `https://api.github.com/repos/${githubRepo}/contents/${filePath}`,
      { method: "PUT", headers, body: JSON.stringify(commitPayload) }
    );
    if (!commitRes.ok) {
      const body = await commitRes.json() as any;
      return res.status(400).json({ error: `GitHub commit failed: ${body.message}` });
    }
    const commitData = await commitRes.json() as any;
    const commitSha: string = commitData.commit?.sha ?? "";

    const prRes = await fetch(
      `https://api.github.com/repos/${githubRepo}/pulls`,
      {
        method: "POST",
        headers,
        body: JSON.stringify({
          title: `[ShadowTwin] Security Fix: ${ticket.title}`,
          body: `## ShadowTwin Blue Guard — Auto-Remediation\n\n**Vulnerability:** ${ticket.title}\n**Type:** ${ticket.vulnType}\n**Severity:** ${ticket.severity.toUpperCase()}\n**File:** \`${ticket.filePath}\`\n\n### AI Explanation\n${ticket.aiExplanation}\n\n### Changes\nThis PR was automatically generated by ShadowTwin Blue Guard.`,
          head: branch,
          base: defaultBranch,
        }),
      }
    );
    let prUrl: string | undefined;
    if (prRes.ok) {
      const prData = await prRes.json() as any;
      prUrl = prData.html_url;
    }

    const updated = await db
      .update(sourceAuditTicketsTable)
      .set({
        githubRepo,
        githubBranch: branch,
        githubCommitSha: commitSha,
        githubPrUrl: prUrl ?? null,
        status: "resolved",
        resolvedAt: new Date(),
      })
      .where(eq(sourceAuditTicketsTable.id, ticket.id))
      .returning();

    return res.json({
      ticket: updated[0],
      commitSha,
      branch,
      prUrl: prUrl ?? null,
    });
  } catch (err: any) {
    return res.status(500).json({ error: err.message });
  }
}
