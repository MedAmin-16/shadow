import { Page } from 'playwright';

export interface HumanoidBehavior {
  minDelay: number;
  maxDelay: number;
}

export const DEFAULT_HUMANOID_PROFILE: HumanoidBehavior = {
  minDelay: 500,
  maxDelay: 2500
};

export class HumanoidEmulator {
  static async applyBehavior(page: Page, profile: HumanoidBehavior = DEFAULT_HUMANOID_PROFILE) {
    // Random viewport resizing
    const width = 1280 + Math.floor(Math.random() * 200);
    const height = 720 + Math.floor(Math.random() * 200);
    await page.setViewportSize({ width, height });

    // Simulated mouse movement before interactions
    page.on('console', msg => console.log('PAGE LOG:', msg.text()));
  }

  static async wait(profile: HumanoidBehavior = DEFAULT_HUMANOID_PROFILE) {
    const delay = Math.random() * (profile.maxDelay - profile.minDelay) + profile.minDelay;
    await new Promise(resolve => setTimeout(resolve, delay));
  }

  static async simulateInput(page: Page, selector: string, text: string) {
    await this.wait();
    const element = await page.$(selector);
    if (element) {
      const box = await element.boundingBox();
      if (box) {
        await page.mouse.move(box.x + box.width / 2, box.y + box.height / 2, { steps: 5 });
      }
    }
    await page.type(selector, text, { delay: Math.random() * 100 + 50 });
  }
}
