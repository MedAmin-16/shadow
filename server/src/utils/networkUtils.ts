/**
 * Network safety utilities — SSRF prevention.
 *
 * Used by the scan submission route and the verifyTargetOwnership middleware
 * to ensure no user-supplied URL resolves to a private / internal address.
 */

export const PRIVATE_IP_PATTERNS: RegExp[] = [
  /^localhost$/i,
  /^127\./,
  /^10\./,
  /^172\.(1[6-9]|2\d|3[01])\./,
  /^192\.168\./,
  /^169\.254\./,
  /^100\.(6[4-9]|[7-9]\d|1[01]\d|12[0-7])\./,
  /^198\.1[89]\./,
  /^203\.0\.113\./,
  /^240\./,
  /^::1$/,
  /^fc[0-9a-f]{2}:/i,
  /^fd[0-9a-f]{2}:/i,
  /^0\./,
];

/**
 * Returns true when `raw` resolves to a private, loopback, or
 * link-local address that must not be scanned (SSRF prevention).
 *
 * Accepts either a bare hostname / IP or a full URL string.
 */
export function isPrivateTarget(raw: string): boolean {
  let hostname = raw;
  try {
    const url = new URL(raw.startsWith("http") ? raw : `https://${raw}`);
    hostname = url.hostname;
  } catch {
    // raw was not a valid URL — use it as-is and let the patterns decide
  }
  return PRIVATE_IP_PATTERNS.some((p) => p.test(hostname));
}
