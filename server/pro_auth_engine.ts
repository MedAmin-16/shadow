import { 
  generateRegistrationOptions, 
  verifyRegistrationResponse,
  generateAuthenticationOptions,
  verifyAuthenticationResponse
} from '@simplewebauthn/server';
import fs from 'fs';
import path from 'path';

// --- CONFIGURATION ---
// SET THIS TO false TO ACTIVATE WEBAUTHN IN PRODUCTION
export const IS_DEMO_MODE = true;

const VAULT_PATH = path.join(process.cwd(), 'auth_vault.json');
const RP_ID = 'localhost'; // Should be your production domain in real-world
const RP_NAME = 'ShadowTwin Security';
const ORIGIN = `http://${RP_ID}:5000`; 

export class ProAuthEngine {
  constructor() {
    if (!fs.existsSync(VAULT_PATH)) {
      fs.writeFileSync(VAULT_PATH, JSON.stringify({}));
    }
  }

  private getVault() {
    return JSON.parse(fs.readFileSync(VAULT_PATH, 'utf8'));
  }

  private saveVault(vault: any) {
    fs.writeFileSync(VAULT_PATH, JSON.stringify(vault, null, 2));
  }

  /**
   * Step 1: Registration Options
   */
  async getRegistrationOptions(userId: string, username: string) {
    if (IS_DEMO_MODE) throw new Error("ProAuth is deactivated in Demo Mode");

    const vault = this.getVault();
    const userCredentials = vault[userId] || [];

    const options = await generateRegistrationOptions({
      rpName: RP_NAME,
      rpID: RP_ID,
      userID: userId,
      userName: username,
      attestationType: 'none',
      authenticatorSelection: {
        residentKey: 'preferred',
        userVerification: 'preferred',
        authenticatorAttachment: 'platform', // Windows Hello / TouchID
      },
      excludeCredentials: userCredentials.map((cred: any) => ({
        id: cred.id,
        type: 'public-key' as const,
      })),
    });

    return options;
  }

  /**
   * Step 2: Verify Registration
   */
  async verifyRegistration(userId: string, body: any, currentChallenge: string) {
    const verification = await verifyRegistrationResponse({
      response: body,
      expectedChallenge: currentChallenge,
      expectedOrigin: ORIGIN,
      expectedRPID: RP_ID,
    });

    if (verification.verified && verification.registrationInfo) {
      const { credentialPublicKey, credentialID, counter } = verification.registrationInfo;
      const vault = this.getVault();
      
      if (!vault[userId]) vault[userId] = [];
      
      vault[userId].push({
        id: Buffer.from(credentialID).toString('base64url'),
        publicKey: Buffer.from(credentialPublicKey).toString('base64url'),
        counter,
      });

      this.saveVault(vault);
    }

    return verification;
  }

  /**
   * Step 3: Authentication Options
   */
  async getAuthenticationOptions(userId: string) {
    const vault = this.getVault();
    const userCredentials = vault[userId] || [];

    return generateAuthenticationOptions({
      rpID: RP_ID,
      allowCredentials: userCredentials.map((cred: any) => ({
        id: cred.id,
        type: 'public-key' as const,
        transports: cred.transports,
      })),
      userVerification: 'preferred',
    });
  }
}

export const proAuthEngine = new ProAuthEngine();
