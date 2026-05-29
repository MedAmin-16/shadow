import { pgTable, text, varchar, timestamp, jsonb, boolean } from "drizzle-orm/pg-core";
import { createInsertSchema } from "drizzle-zod";
import { sql } from "drizzle-orm";
import { users, scansTable } from "./schema";

export const patchesTable = pgTable("patches", {
  id: varchar("id").primaryKey().default(sql`gen_random_uuid()`),
  userId: varchar("user_id").notNull().references(() => users.id),
  vulnerabilityId: text("vulnerability_id").notNull(),
  correlationId: text("correlation_id"),
  status: varchar("status", { length: 50 }).notNull().default("pending"), // pending, applied, verified
  detectedFlaw: text("detected_flaw").notNull(),
  suggestedFix: text("suggested_fix").notNull(),
  beforeCode: text("before_code"),
  afterCode: text("after_code"),
  isAutoPatched: boolean("is_auto_patched").default(false),
  createdAt: timestamp("created_at").notNull().defaultNow(),
  appliedAt: timestamp("applied_at"),
});

export const insertPatchSchema = createInsertSchema(patchesTable);
export type Patch = typeof patchesTable.$inferSelect;
export type InsertPatch = typeof patchesTable.$inferInsert;
