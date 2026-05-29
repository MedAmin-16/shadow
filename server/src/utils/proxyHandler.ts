import { createLogger } from './logger';
const Logger = createLogger('ProxyHandler');

export interface Proxy {
  host: string;
  port: number;
  username?: string;
  password?: string;
  blocked?: boolean;
}

export class ProxyHandler {
  private proxies: Proxy[] = [];
  private currentIndex: number = 0;
  private requestCounter: number = 0;

  constructor(proxies: Proxy[] = []) {
    this.proxies = proxies;
  }

  public async getNextProxy(): Promise<Proxy | null> {
    const availableProxies = this.proxies.filter(p => !p.blocked);
    if (availableProxies.length === 0) return null;
    
    // Rotate every 5 requests
    if (this.requestCounter >= 5) {
      this.currentIndex = (this.currentIndex + 1) % availableProxies.length;
      this.requestCounter = 0;
    }
    
    this.requestCounter++;
    return availableProxies[this.currentIndex];
  }

  public markBlocked(proxy: Proxy) {
    const p = this.proxies.find(x => x.host === proxy.host && x.port === proxy.port);
    if (p) {
      p.blocked = true;
      Logger.warn(`Proxy ${p.host}:${p.port} marked as blocked. Rotating...`);
    }
  }

  public resetProxies() {
    this.proxies.forEach(p => p.blocked = false);
  }
}

export const globalProxyHandler = new ProxyHandler();
