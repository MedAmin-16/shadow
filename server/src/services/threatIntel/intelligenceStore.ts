import axios from "axios";
import { type InsertIntelligenceFinding, type IntelligenceFinding } from "@shared/schema";
import { storage } from "../../../storage";
import * as cheerio from "cheerio";

export interface IntelligenceStore {
  apiData: any[];
  scraperData: any[];
  unifiedResults: any[];
}

export class HybridIntelligenceEngine {
  private static SHODAN_API_KEY = process.env.SHODAN_API_KEY;
  private static OTX_API_KEY = process.env.OTX_API_KEY;

  static async runEngine(target: string, scanId: string, userId: string): Promise<IntelligenceFinding[]> {
    const findings: IntelligenceFinding[] = [];
    
    // 1. Parallel Execution of APIs
    const apiPromises = [
      this.fetchShodan(target).catch(err => {
        console.error("Shodan failed, triggering scraper fallback");
        return this.scrapeCrtSh(target); // Failover to Scraper
      }),
      this.fetchOTX(target).catch(err => {
        console.error("OTX failed, triggering scraper fallback");
        return this.scrapeWayback(target); // Failover to Scraper
      })
    ];

    const results = await Promise.all(apiPromises);
    
    // 2. Scrapers for Historical/Hidden Data
    const scrapers = [
      this.scrapeGitHubDorks(target),
      this.scrapeWayback(target)
    ];
    const scraperResults = await Promise.all(scrapers);

    // 3. Fusion Logic
    results.flat().forEach(res => {
      if (res) findings.push(this.mapToFinding(res, scanId, userId, 'api'));
    });

    scraperResults.flat().forEach(res => {
      if (res) findings.push(this.mapToFinding(res, scanId, userId, 'scraper'));
    });

    return findings;
  }

  private static mapToFinding(data: any, scanId: string, userId: string, type: 'api' | 'scraper'): any {
    return {
      scanId,
      userId,
      type,
      source: data.source || 'unknown',
      category: data.category || 'general',
      data: data.content || data,
      isLive: type === 'api',
      confidence: type === 'api' ? 100 : 70
    };
  }

  static async fetchShodan(host: string) {
    if (!this.SHODAN_API_KEY) throw new Error("Missing Key");
    const response = await axios.get(`https://api.shodan.io/shodan/host/${host}?key=${this.SHODAN_API_KEY}`);
    return { source: 'shodan', category: 'ports', content: response.data };
  }

  static async fetchOTX(host: string) {
    if (!this.OTX_API_KEY) throw new Error("Missing Key");
    const response = await axios.get(`https://otx.alienvault.com/api/v1/indicators/domain/${host}/general`, {
      headers: { "X-OTX-API-KEY": this.OTX_API_KEY }
    });
    return { source: 'otx', category: 'threat_intel', content: response.data };
  }

  static async scrapeCrtSh(domain: string) {
    const response = await axios.get(`https://crt.sh/?q=${domain}&output=json`);
    return { source: 'crtsh', category: 'subdomains', content: response.data };
  }

  static async scrapeWayback(domain: string) {
    const response = await axios.get(`https://web.archive.org/cdx/search/cdx?url=${domain}/*&output=json&collapse=urlkey`);
    return { source: 'wayback', category: 'paths', content: response.data };
  }

  static async scrapeGitHubDorks(domain: string) {
    // Simple placeholder for GitHub Dorks logic
    return { source: 'github', category: 'leaks', content: ["Searching for config files...", "Searching for env files..."] };
  }
}
