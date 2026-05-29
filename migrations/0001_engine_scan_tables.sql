-- Migration: Autonomous Scanning Engine tables
-- Tables: engine_scans, scan_results, scan_logs

DO $$ BEGIN
  CREATE TYPE "engine_scan_status" AS ENUM('pending', 'running', 'completed', 'failed');
EXCEPTION WHEN duplicate_object THEN null;
END $$;

DO $$ BEGIN
  CREATE TYPE "scan_result_severity" AS ENUM('critical', 'high', 'medium', 'low', 'info');
EXCEPTION WHEN duplicate_object THEN null;
END $$;

--> statement-breakpoint
CREATE TABLE IF NOT EXISTS "engine_scans" (
  "id"           serial PRIMARY KEY NOT NULL,
  "user_id"      varchar NOT NULL,
  "target_url"   text NOT NULL,
  "status"       "engine_scan_status" NOT NULL DEFAULT 'pending',
  "started_at"   timestamp DEFAULT now(),
  "completed_at" timestamp,
  CONSTRAINT "engine_scans_user_id_users_id_fk"
    FOREIGN KEY ("user_id") REFERENCES "users"("id")
);

--> statement-breakpoint
CREATE TABLE IF NOT EXISTS "scan_results" (
  "id"                 serial PRIMARY KEY NOT NULL,
  "scan_id"            integer NOT NULL,
  "vulnerability_name" text NOT NULL,
  "severity"           "scan_result_severity" NOT NULL,
  "description"        text,
  "evidence"           jsonb,
  "solution"           text,
  CONSTRAINT "scan_results_scan_id_engine_scans_id_fk"
    FOREIGN KEY ("scan_id") REFERENCES "engine_scans"("id")
);

--> statement-breakpoint
CREATE TABLE IF NOT EXISTS "scan_logs" (
  "id"          serial PRIMARY KEY NOT NULL,
  "scan_id"     integer NOT NULL,
  "agent_name"  text NOT NULL,
  "log_message" text NOT NULL,
  "timestamp"   timestamp NOT NULL DEFAULT now(),
  CONSTRAINT "scan_logs_scan_id_engine_scans_id_fk"
    FOREIGN KEY ("scan_id") REFERENCES "engine_scans"("id")
);
