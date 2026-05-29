import axios from "axios";

export interface ThreatIntelData {
  shodan?: any;
  otx?: any;
  reputation?: "clean" | "suspicious" | "malicious";
}

export class ThreatIntelService {
  private static SHODAN_API_KEY = process.env.SHODAN_API_KEY;
  private static OTX_API_KEY = process.env.OTX_API_KEY;

  static async getThreatIntel(targetUrl: string): Promise<ThreatIntelData | null> {
    try {
      if (!targetUrl) return null;
      let host = targetUrl;
      try {
        const url = new URL(targetUrl.startsWith('http') ? targetUrl : `http://${targetUrl}`);
        host = url.hostname;
      } catch (e) {}

      const [shodanData, otxData] = await Promise.all([
        this.fetchShodan(host).catch(() => null),
        this.fetchOTX(host).catch(() => null)
      ]);

      if (!shodanData && !otxData) return null;

      return {
        shodan: shodanData,
        otx: otxData,
        reputation: this.calculateReputation(otxData)
      };
    } catch (error) {
      console.error("[ThreatIntel] Discovery failed:", error);
      return null;
    }
  }

  static async fetchShodan(host: string) {
    if (!this.SHODAN_API_KEY) return null;
    try {
      const response = await axios.get(`https://api.shodan.io/shodan/host/${host}?key=${this.SHODAN_API_KEY}`);
      return response.data;
    } catch (e) {
      return null;
    }
  }

  static async fetchOTX(host: string) {
    if (!this.OTX_API_KEY) return null;
    try {
      const response = await axios.get(`https://otx.alienvault.com/api/v1/indicators/domain/${host}/general`, {
        headers: { "X-OTX-API-KEY": this.OTX_API_KEY }
      });
      return response.data;
    } catch (e) {
      return null;
    }
  }

  private static calculateReputation(otxData: any): "clean" | "suspicious" | "malicious" {
    if (!otxData || !otxData.pulse_info) return "clean";
    const pulseCount = otxData.pulse_info.count || 0;
    if (pulseCount > 10) return "malicious";
    if (pulseCount > 0) return "suspicious";
    return "clean";
  }

  async search(options: any) {
    return [];
  }

  async searchShodan(target: string) {
    return ThreatIntelService.fetchShodan(target);
  }
}

export const threatIntelService = new ThreatIntelService();
