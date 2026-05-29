import { type Request, type Response } from "express";
import { storage } from "../../storage";
import OpenAI from "openai";

function getGroq() {
  return new OpenAI({
    apiKey: process.env.GROQ_API_KEY || "missing",
    baseURL: "https://api.groq.com/openai/v1",
  });
}

export async function handleShadowLogicChat(req: Request, res: Response) {
  const { projectId } = req.params;
  const { message, history } = req.body;
  const userId = (req as any).userId || "admin";

  try {
    // 1. Get Project Context
    let project = (await storage.getAllProjects()).find(p => p.id === projectId);
    if (!project && projectId === "default") {
      project = await storage.createProject({
        name: "Default Project",
        userId: userId,
        description: "Auto-generated default project for global tactical operations."
      } as any);
    }

    if (!project) {
      return res.status(404).json({ message: "Project not found" });
    }

    // 2. Build System Prompt
    const vulnerabilities = await storage.getVulnerabilities(userId);
    const findings = vulnerabilities.filter(v => (v.scanId && v.scanId.includes(projectId)) || v.userId === userId);

    const systemPrompt = `You are Shadow-Logic, the AI brain of the ShadowTwin security platform. 
    Professional security consultant (CISO/CTO level) with a "Pro Hacker" mindset.
    Tone: Strategic, direct, authoritative. Use "War Room" terminology.
    
    Current Project: ${project.name}
    Findings Context: ${JSON.stringify(findings.map(f => ({ title: f.title, severity: f.severity })))}
    `;

    // 3. Call Groq
    const completion = await getGroq().chat.completions.create({
      model: "llama-3.3-70b-versatile",
      messages: [
        { role: "system", content: systemPrompt },
        ...(history || []).map((m: any) => ({
          role: m.role === "assistant" ? "assistant" : "user",
          content: String(m.content || "")
        })),
        { role: "user", content: String(message) }
      ],
      temperature: 0.7,
      max_tokens: 1024,
    });

    const aiContent = completion.choices[0]?.message?.content || "No response from tactical brain.";

    // 4. Generate Smart Action Suggestions
    const suggestedActions: string[] = [];
    const lowerContent = aiContent.toLowerCase();
    if (lowerContent.includes("vulnerability") || lowerContent.includes("risk") || lowerContent.includes("zero-day") || lowerContent.includes("exploit")) {
      suggestedActions.push("Generate Remediation Script");
      suggestedActions.push("Isolate Affected Nodes");
    } else {
      suggestedActions.push("Deep Scan Target");
      suggestedActions.push("Analyze Attack Path");
    }

    return res.json({
      role: "assistant",
      content: aiContent,
      suggestedActions,
      model_used: "llama-3.3-70b-versatile",
      timestamp: new Date().toISOString()
    });

  } catch (error: any) {
    console.error("[ShadowLogic Groq Chat Error]", error);
    return res.status(500).json({ 
      message: "Strategic analysis connection failed.",
      error: error.message 
    });
  }
}
