/**
 * encryption.ts — ShadowTwin AES-256-GCM Encryption at Rest
 *
 * All sensitive tokens, API keys, and credentials stored in the
 * database are encrypted with AES-256-GCM before persistence and
 * decrypted transparently on retrieval.
 *
 * Key derivation
 * ──────────────
 * Reads ENCRYPTION_KEY env var (must be exactly 32 ASCII chars or
 * 64 hex chars). In dev mode a deterministic fallback key is used
 * and a warning is emitted. Production start-up rejects a missing key.
 *
 * Wire format
 * ───────────
 * "enc:<12-byte IV (24 hex)>:<16-byte auth tag (32 hex)>:<ciphertext (n hex)>"
 *
 * The "enc:" prefix distinguishes encrypted from legacy plaintext so
 * decrypt() can be called safely on existing unencrypted data.
 */

import {
  createCipheriv,
  createDecipheriv,
  randomBytes,
  timingSafeEqual,
} from "crypto";

const ALGORITHM   = "aes-256-gcm";
const IV_BYTES    = 12;   // 96-bit nonce (NIST SP 800-38D recommendation for GCM)
const TAG_BYTES   = 16;
const ENC_PREFIX  = "enc:";

// ─── Key bootstrap ────────────────────────────────────────────────────────────

function deriveKey(): Buffer {
  const raw = process.env.ENCRYPTION_KEY;

  if (!raw) {
    if (process.env.NODE_ENV === "production") {
      throw new Error(
        "[Encryption] ENCRYPTION_KEY is required in production. " +
        "Set a 32-character random ASCII string or 64-char hex string."
      );
    }
    console.warn(
      "[Encryption] WARNING: ENCRYPTION_KEY not set — using insecure dev fallback. " +
      "Set this env var before production deployment."
    );
    return Buffer.from("shadowtwin-dev-key-NOT-for-prod!!", "utf8"); // exactly 32 bytes
  }

  // 64-char hex → 32 bytes
  if (raw.length === 64 && /^[0-9a-fA-F]{64}$/.test(raw)) {
    return Buffer.from(raw, "hex");
  }

  // 32-char ASCII → 32 bytes
  if (raw.length === 32) {
    return Buffer.from(raw, "utf8");
  }

  throw new Error(
    `[Encryption] ENCRYPTION_KEY must be 32 ASCII chars or 64 hex chars (got length ${raw.length}).`
  );
}

let _key: Buffer | null = null;
function getKey(): Buffer {
  if (!_key) _key = deriveKey();
  return _key;
}

// ─── Core encrypt / decrypt ───────────────────────────────────────────────────

/**
 * Encrypt plaintext with AES-256-GCM.
 * Returns "enc:<iv_hex>:<tag_hex>:<ct_hex>"
 */
export function encrypt(plaintext: string): string {
  const key    = getKey();
  const iv     = randomBytes(IV_BYTES);
  const cipher = createCipheriv(ALGORITHM, key, iv);

  const ct  = Buffer.concat([cipher.update(plaintext, "utf8"), cipher.final()]);
  const tag = cipher.getAuthTag();

  return (
    ENC_PREFIX +
    iv.toString("hex") + ":" +
    tag.toString("hex") + ":" +
    ct.toString("hex")
  );
}

/**
 * Decrypt a value produced by encrypt().
 * If the value does NOT start with "enc:" it is returned as-is
 * (transparent legacy plaintext support during migration).
 * Throws on GCM authentication failure (tampered ciphertext).
 */
export function decrypt(value: string): string {
  if (!value.startsWith(ENC_PREFIX)) return value; // legacy plaintext passthrough

  const parts = value.slice(ENC_PREFIX.length).split(":");
  if (parts.length !== 3) {
    throw new Error("[Encryption] Malformed encrypted value — expected enc:iv:tag:ct");
  }

  const [ivHex, tagHex, ctHex] = parts;
  const key = getKey();
  const iv  = Buffer.from(ivHex,  "hex");
  const tag = Buffer.from(tagHex, "hex");
  const ct  = Buffer.from(ctHex,  "hex");

  if (iv.length !== IV_BYTES || tag.length !== TAG_BYTES) {
    throw new Error("[Encryption] Invalid IV or auth-tag length");
  }

  const decipher = createDecipheriv(ALGORITHM, key, iv);
  decipher.setAuthTag(tag);

  try {
    return Buffer.concat([decipher.update(ct), decipher.final()]).toString("utf8");
  } catch {
    throw new Error(
      "[Encryption] GCM authentication failed — ciphertext may be tampered."
    );
  }
}

/** Returns true if the value is already AES-256-GCM encrypted. */
export function isEncrypted(value: string): boolean {
  return value.startsWith(ENC_PREFIX);
}

/** Encrypt only if the value is not already encrypted (idempotent). */
export function encryptIfNeeded(value: string): string {
  return isEncrypted(value) ? value : encrypt(value);
}

/**
 * Constant-time string comparison — prevents timing attacks on
 * API key lookups and HMAC comparisons.
 */
export function safeCompare(a: string, b: string): boolean {
  try {
    const bufA = Buffer.from(a, "utf8");
    const bufB = Buffer.from(b, "utf8");
    if (bufA.length !== bufB.length) return false;
    return timingSafeEqual(bufA, bufB);
  } catch {
    return false;
  }
}
