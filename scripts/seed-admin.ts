/**
 * scripts/seed-admin.ts
 *
 * Creates or updates the admin user on a fresh VPS database.
 * Run once after `npm run db:push`.
 *
 * Usage:
 *   ADMIN_EMAIL=admin@example.com ADMIN_PASS=MySecurePass tsx scripts/seed-admin.ts
 *
 * Or with a .env file:
 *   NODE_ENV=production tsx scripts/seed-admin.ts
 */

import "dotenv/config";
import { Pool } from "pg";
import bcrypt from "bcrypt";

const email = process.env.ADMIN_EMAIL;
const plainPassword = process.env.ADMIN_PASS;

if (!email || !plainPassword) {
  console.error("ERROR: ADMIN_EMAIL and ADMIN_PASS must be set.");
  console.error("  Example: ADMIN_EMAIL=admin@example.com ADMIN_PASS=MySecurePass tsx scripts/seed-admin.ts");
  process.exit(1);
}

if (!process.env.DATABASE_URL) {
  console.error("ERROR: DATABASE_URL must be set.");
  process.exit(1);
}

const pool = new Pool({ connectionString: process.env.DATABASE_URL });

async function main() {
  const client = await pool.connect();
  try {
    console.log(`[seed-admin] Hashing password for ${email}…`);
    const passwordHash = await bcrypt.hash(plainPassword!, 12);

    const existing = await client.query(
      `SELECT id, email, "isAdmin" FROM users WHERE email = $1`,
      [email],
    );

    if (existing.rows.length > 0) {
      await client.query(
        `UPDATE users SET password_hash = $1, "isAdmin" = true WHERE email = $2`,
        [passwordHash, email],
      );
      console.log(`[seed-admin] Updated existing user ${email} — isAdmin=true, password reset.`);
    } else {
      const id = crypto.randomUUID();
      const username = email!.split("@")[0];
      await client.query(
        `INSERT INTO users (id, username, email, password_hash, "isAdmin")
         VALUES ($1, $2, $3, $4, true)`,
        [id, username, email, passwordHash],
      );
      console.log(`[seed-admin] Created admin user ${email} (id=${id})`);
    }

    console.log("[seed-admin] Done.");
    console.log("");
    console.log("  Store this in .env:");
    console.log(`  ADMIN_EMAIL=${email}`);
    console.log(`  ADMIN_PASSWORD_HASH=${await bcrypt.hash(plainPassword!, 12)}`);
  } finally {
    client.release();
    await pool.end();
  }
}

main().catch((err) => {
  console.error("[seed-admin] Failed:", err.message);
  process.exit(1);
});
