import axios from 'axios';
import * as cheerio from 'cheerio';

export interface WordlistResult {
  keywords: string[];
  parameters: string[];
  paths: string[];
}

export class WordlistIntelligence {
  private static readonly COMMON_JS_PATTERNS = [
    /["']([\w-]{3,30})["']\s*[:=]/g,
    /get\((["'])([\w-]{1,30})\1\)/gi,
    /post\((["'])([\w-]{1,30})\1\)/gi,
    /params\.([\w-]{1,30})/gi,
    /query\.([\w-]{1,30})/gi,
  ];

  static async generateCustomWordlist(target: string): Promise<WordlistResult> {
    const result: WordlistResult = {
      keywords: [],
      parameters: [],
      paths: []
    };

    try {
      const response = await axios.get(target, { timeout: 10000, headers: { 'User-Agent': 'ShadowTwin-Audit/1.0' } });
      const html = response.data;
      const $ = cheerio.load(html);

      // 1. Extract Keywords (CeWL Style)
      const text = $('body').text();
      const words = text.match(/\b[a-zA-Z]{5,15}\b/g) || [];
      result.keywords = Array.from(new Set(words.map((w: string) => w.toLowerCase()))).slice(0, 500);

      // 2. Meta-tags & Comments
      $('meta').each((_: number, el: any) => {
        const content = $(el).attr('content');
        if (content) {
          const metaWords = content.match(/\b[a-zA-Z]{4,15}\b/g) || [];
          result.keywords.push(...metaWords.map((w: string) => w.toLowerCase()));
        }
      });

      // 3. Extract Paths from scripts & links
      $('script[src], link[href], a[href]').each((_: number, el: any) => {
        const url = $(el).attr('src') || $(el).attr('href');
        if (url && !url.startsWith('http')) {
          result.paths.push(url.split('?')[0]);
        }
      });

      // 4. Parameter Mining from script content
      $('script').each((_: number, el: any) => {
        const scriptContent = $(el).html() || '';
        for (const pattern of this.COMMON_JS_PATTERNS) {
          let match;
          while ((match = pattern.exec(scriptContent)) !== null) {
            result.parameters.push(match[2] || match[1]);
          }
        }
      });

      result.parameters = Array.from(new Set(result.parameters)).filter(p => p.length > 1);
      result.paths = Array.from(new Set(result.paths)).filter(p => p.startsWith('/'));
      result.keywords = Array.from(new Set(result.keywords));

      return result;
    } catch (error) {
      console.error('Wordlist Generation Failed:', error);
      return result;
    }
  }

  static getContextualExtensions(tech: string): string[] {
    const extensions: Record<string, string[]> = {
      'PHP': ['.php', '.php.bak', '.php.old', '.php.swp', '.sql', '.zip'],
      'Node.js': ['.js', '.json', '.env', '.npmrc', '.log'],
      'Python': ['.py', '.pyc', '.bak', '.old', '.env'],
      'Java': ['.jsp', '.war', '.jar', '.class', '.properties']
    };
    return extensions[tech] || ['.bak', '.old', '.zip', '.sql'];
  }
}
