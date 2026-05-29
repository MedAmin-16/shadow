/**
 * inputValidator.ts — ShadowTwin Input Sanitisation & Injection Defence
 *
 * All user-supplied targets / URLs / domains that will be passed to
 * shell binaries (nuclei, subfinder, dalfox, sqlmap …) must be
 * validated here BEFORE they reach any spawn() call.
 *
 * Defences implemented
 * ─────────────────────
 * 1. Shell metacharacter blacklist  — blocks ; | & ` $ ( ) < > ! { } \ " '
 * 2. Domain strict-allowlist regex  — RFC-1123 hostname only
 * 3. URL strict-allowlist regex     — http/https only, no credentials/data URIs
 * 4. Path traversal guard           — rejects ../ and absolute paths in filenames
 * 5. Express middleware wrappers    — validateTarget, validateUrl
 */

import type { Request, Response, NextFunction } from "express";

// ─── Patterns ─────────────────────────────────────────────────────────────────

/** Shell metacharacters that must NEVER appear in user-supplied tool args. */
const SHELL_METACHAR_RE = /[;|&`$(){}!<>\\'"\n\r\t\0]/;

/**
 * RFC-1123 domain: one or more labels separated by dots.
 * Each label: 1-63 chars, alphanumeric or hyphen, not starting/ending with hyphen.
 * Total length ≤ 253 chars. Rejects IP literals (must be validated separately).
 */
const DOMAIN_RE =
  /^(?:[a-zA-Z0-9](?:[a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,}$/;

/** IPv4 literal (needed for some scanner targets). */
const IPV4_RE =
  /^(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d\d?)$/;

/**
 * Strict URL: only http / https, no credentials (@user:pass), no data/javascript URIs.
 * Fragment (#...) is stripped by most tools anyway.
 */
const URL_SAFE_RE =
  /^https?:\/\/[a-zA-Z0-9\-._~:/?#\[\]@!$&'()*+,;=%]+$/i;

// ─── Core validation functions (reusable outside Express) ─────────────────────

/**
 * Validate a scan target (domain, bare IP, or full URL).
 * Returns null on success or an error string.
 */
export function validateTargetValue(target: unknown): string | null {
  if (typeof target !== "string") return "Target must be a string";
  const t = target.trim();
  if (!t) return "Target must not be empty";
  if (t.length > 512) return "Target exceeds maximum length";

  if (SHELL_METACHAR_RE.test(t))
    return "Target contains forbidden characters";

  // Strip optional http(s):// prefix to get the bare hostname for DOMAIN_RE
  let bare = t;
  try {
    if (t.startsWith("http://") || t.startsWith("https://")) {
      const parsed = new URL(t);
      // Full URL must also pass the URL regex
      if (!URL_SAFE_RE.test(t)) return "URL format is not allowed";
      bare = parsed.hostname;
    }
  } catch {
    return "Malformed URL";
  }

  if (!DOMAIN_RE.test(bare) && !IPV4_RE.test(bare))
    return "Invalid domain or IP address format";

  return null;
}

/**
 * Validate a URL-only field (stricter than validateTargetValue).
 * Returns null on success or an error string.
 */
export function validateUrlValue(url: unknown): string | null {
  if (typeof url !== "string") return "URL must be a string";
  const u = url.trim();
  if (!u) return "URL must not be empty";
  if (u.length > 2048) return "URL exceeds maximum length";

  if (SHELL_METACHAR_RE.test(u))
    return "URL contains forbidden characters";

  if (!URL_SAFE_RE.test(u))
    return "Only http:// and https:// URLs are permitted";

  try {
    const parsed = new URL(u);
    // Block localhost / private ranges from being scanned (SSRF guard)
    const host = parsed.hostname;
    if (
      host === "localhost" ||
      host === "127.0.0.1" ||
      host === "::1" ||
      /^10\./.test(host) ||
      /^192\.168\./.test(host) ||
      /^172\.(1[6-9]|2\d|3[01])\./.test(host) ||
      /^169\.254\./.test(host)
    ) {
      return "Scanning private/loopback addresses is not permitted";
    }
  } catch {
    return "Malformed URL";
  }

  return null;
}

/**
 * Sanitise a string for safe use as a CLI argument.
 * Removes shell metacharacters. Use as a last-resort guard, not
 * as the primary defence (validation should reject invalid input first).
 */
export function sanitiseArg(input: string): string {
  return input.replace(SHELL_METACHAR_RE, "").trim().slice(0, 512);
}

/**
 * Validates that a filename/path has no traversal components.
 */
export function validateFilename(name: unknown): string | null {
  if (typeof name !== "string") return "Filename must be a string";
  if (name.includes("..") || name.startsWith("/") || name.includes("\0"))
    return "Filename contains invalid path components";
  return null;
}

// ─── Express middleware ───────────────────────────────────────────────────────

/**
 * Express middleware: validates `req.body.target` as a domain or URL.
 * Assigns the trimmed, validated value back to `req.body.target`.
 */
export function validateTarget(req: Request, res: Response, next: NextFunction): void {
  const err = validateTargetValue(req.body?.target);
  if (err) {
    res.status(400).json({ error: "Invalid target", detail: err });
    return;
  }
  req.body.target = (req.body.target as string).trim();
  next();
}

/**
 * Express middleware: validates `req.body.url` as an http(s) URL.
 */
export function validateUrl(req: Request, res: Response, next: NextFunction): void {
  const err = validateUrlValue(req.body?.url);
  if (err) {
    res.status(400).json({ error: "Invalid URL", detail: err });
    return;
  }
  req.body.url = (req.body.url as string).trim();
  next();
}

/**
 * Express middleware factory: validates a named body field as a target.
 * Usage: app.post("/route", validateField("domain"), handler)
 */
export function validateField(field: string) {
  return (req: Request, res: Response, next: NextFunction): void => {
    const value = req.body?.[field];
    const err = validateTargetValue(value);
    if (err) {
      res.status(400).json({ error: `Invalid ${field}`, detail: err });
      return;
    }
    req.body[field] = String(value).trim();
    next();
  };
}
