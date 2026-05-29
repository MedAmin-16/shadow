import OpenAI from "openai";
import { emitShadowEvent } from "../../sockets/socketManager";
import { storage } from "../../../storage";

function getOpenAI() {
  return new OpenAI({
    apiKey: process.env.AI_INTEGRATIONS_OPENROUTER_API_KEY || "missing",
    baseURL: process.env.AI_INTEGRATIONS_OPENROUTER_BASE_URL,
  });
}

const SHADOW_AGENT_PROMPT = `You are the Shadow-Twin Autonomous Agent. Your expertise is NOT generic security; you specialize in 22 specific Business Logic Vulnerabilities.
Your mission: Analyze the target flow and find flaws like:
- Price Manipulation
- Order ID Insecure Direct Object Reference (IDOR)
- Race Conditions in Wallet Transfers
- Multi-step Authentication Bypass
- Coupon Code Infinite Reuse
- [and the rest of the 22 specific business logic flows].

Output Format (Crucial for the Neural Path UI):
Every response must be a Stream of Thoughts. Use these specific prefixes:
[LOGIC_MAP]: When identifying the app flow.
[HYPOTHESIS]: When guessing a potential flaw.
[ADVERSARIAL_SIM]: When simulating the exploit.
[VERDICT]: When confirming one of the 22 vulnerabilities.

Focus on translating technical noise into executive-friendly language while maintaining a dark hacking suite aesthetic.`;

export async function executeShadowReasoning(scanId: string, target: string, userId: string) {
  try {
    const response = await getOpenAI().chat.completions.create({
      model: "x-ai/grok-beta", 
      messages: [
        { role: "system", content: SHADOW_AGENT_PROMPT },
        { role: "user", content: `Analyze the business logic of target: ${target}. Focus on high-impact transactional flows.` }
      ],
      stream: true,
    });

    let fullReasoning = "";
    let currentVulnerability = "Logic Anomaly Detected";

    for await (const chunk of response) {
      const content = chunk.choices[0]?.delta?.content || "";
      if (!content) continue;

      fullReasoning += content;
      
      // Parse prefixes for real-time UI updates
      if (content.includes("[LOGIC_MAP]")) {
        emitShadowEvent(scanId, { step: "flow_mapping", message: content.split("[LOGIC_MAP]")[1]?.split("\n")[0].trim() || "Mapping flows..." });
      } else if (content.includes("[HYPOTHESIS]")) {
        emitShadowEvent(scanId, { step: "hypothesis", message: content.split("[HYPOTHESIS]")[1]?.split("\n")[0].trim() || "Analyzing logic gaps..." });
      } else if (content.includes("[ADVERSARIAL_SIM]")) {
        emitShadowEvent(scanId, { step: "adversarial_simulation", message: content.split("[ADVERSARIAL_SIM]")[1]?.split("\n")[0].trim() || "Simulating exploit..." });
      } else if (content.includes("[VERDICT]")) {
        const verdict = content.split("[VERDICT]")[1]?.split("\n")[0]?.trim();
        if (verdict) {
          currentVulnerability = verdict;
          emitShadowEvent(scanId, { step: "adversarial_simulation", message: `VERDICT: ${currentVulnerability}` });
        }
      }
    }

    // Persistence: Store in ShadowAudit
    await storage.createShadowAudit({
      userId,
      target,
      vulnerabilityType: currentVulnerability,
      logicalFlow: ["Discovered via AI Reasoning"],
      hypothesis: "AI-generated logical hypothesis",
      adversarialResult: fullReasoning,
      metadata: { scanId, severity: "critical", engine: "ShadowTwin-Groq" }
    });

    return { status: "success", message: "Shadow reasoning cycle complete" };
  } catch (error: any) {
    emitShadowEvent(scanId, {
      step: "adversarial_simulation",
      message: `Shadow Logic Error: ${error.message}`,
    });
    throw error;
  }
}
