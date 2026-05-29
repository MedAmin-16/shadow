import { emitStdoutLog } from "../src/sockets/socketManager";

export type EncodingType = 'url' | 'double_hex' | 'unicode' | 'base64' | 'raw';

export class PolymorphicEngine {
  private static readonly JUNK_COMMENTS = ["/**/", "/*!50000*/", "/*ghost*/", "--", "#"];

  static mutate(payload: string): { mutated: string; encoding: EncodingType } {
    const encodings: EncodingType[] = ['url', 'double_hex', 'unicode', 'base64', 'raw'];
    const selected = encodings[Math.floor(Math.random() * encodings.length)];

    let mutated = this.injectJunk(payload);

    switch (selected) {
      case 'url':
        mutated = encodeURIComponent(mutated);
        break;
      case 'double_hex':
        mutated = encodeURIComponent(encodeURIComponent(mutated));
        break;
      case 'unicode':
        mutated = mutated.split('').map(char => `\\u${char.charCodeAt(0).toString(16).padStart(4, '0')}`).join('');
        break;
      case 'base64':
        mutated = Buffer.from(mutated).toString('base64');
        break;
    }

    return { mutated, encoding: selected };
  }

  private static injectJunk(payload: string): string {
    // Inject SQL-style junk or path-style junk
    if (payload.includes('SELECT') || payload.includes('UNION') || payload.includes('WHERE')) {
      const junk = this.JUNK_COMMENTS[Math.floor(Math.random() * this.JUNK_COMMENTS.length)];
      return payload.replace(/\s+/g, junk);
    }
    
    if (payload.startsWith('/')) {
      return payload.replace(/\//g, '//');
    }

    return payload;
  }

  static getJitter(): number {
    return Math.floor(Math.random() * 2000) + 500; // 500ms to 2.5s jitter
  }
}
