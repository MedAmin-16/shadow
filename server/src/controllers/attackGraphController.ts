import { Request, Response } from "express";
import Groq from "groq-sdk";

function getGroq(): Groq | null {
  if (!process.env.GROQ_API_KEY) return null;
  return new Groq({ apiKey: process.env.GROQ_API_KEY });
}

export async function getMostDangerousPath(req: Request, res: Response) {
  const { nodes = [], chains = [] } = req.body ?? {};

  const groq = getGroq();
  if (!groq) {
    return res.json({
      analysis: "The most dangerous attack path leads from the public API SQLi vulnerability directly to database credential extraction, AWS key exposure, and full production environment takeover in 5 chained steps. Immediate remediation priority: parameterize all DB queries and rotate AWS credentials.",
    });
  }

  try {
    const prompt = `You are an elite red-team AI. Given this attack graph with ${nodes.length} nodes and ${chains.length} attack chains, identify the single most dangerous path to production compromise.

Chains: ${JSON.stringify(chains.map((c: any) => ({ name: c.name, risk: c.risk, steps: c.steps })))}

Write 2-3 sentences identifying the most dangerous chain, why it is the highest priority, and the estimated attacker dwell time. Be specific and technical.`;

    const result = await groq.chat.completions.create({
      model: "llama-3.3-70b-versatile",
      messages: [{ role: "user", content: prompt }],
      max_tokens: 200, temperature: 0.4,
    });
    return res.json({ analysis: result.choices[0]?.message?.content?.trim() ?? "" });
  } catch (err: any) {
    return res.json({ analysis: `Analysis error: ${err.message}` });
  }
}

export async function getAttackGraphData(_req: Request, res: Response) {
  return res.json({
    nodes: 15, edges: 16, chains: 3,
    criticalPaths: 2, riskScore: 10,
    lastUpdated: new Date().toISOString(),
  });
}
