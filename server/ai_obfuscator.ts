import { spawn } from "child_process";
import { IS_DEMO_MODE } from "./pro_auth_engine";

export class AIObfuscator {
  static async obfuscate(payload: string): Promise<string> {
    if (IS_DEMO_MODE) {
      // Mathematical Simulation for Demo Mode
      return payload.split('').map(char => {
        const mathChars = ['∑', '∏', '∂', '∆', '∇', '∫', '∬', '∭'];
        return Math.random() > 0.8 ? mathChars[Math.floor(Math.random() * mathChars.length)] : char;
      }).join('');
    }

    return new Promise((resolve, reject) => {
      const python = spawn("python3", ["server/adversarial_bridge.py"]);
      let output = "";

      python.stdin.write(JSON.stringify({ command: "obfuscate", payload }));
      python.stdin.end();

      python.stdout.on("data", (data) => {
        output += data.toString();
      });

      python.on("close", (code) => {
        if (code !== 0) {
          reject(`Python process exited with code ${code}`);
        } else {
          try {
            const result = JSON.parse(output);
            resolve(result.result);
          } catch (e) {
            reject("Failed to parse Python output");
          }
        }
      });
    });
  }
}
