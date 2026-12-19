/**
 * Pattern matching for entitlement allowlists: a bare `*` allows everything,
 * a pattern containing `*` is a glob (e.g. `orders-*`), and a pattern without
 * `*` is an exact match. Matching is case-sensitive.
 */
export function matchesPattern(allowed: string[], value: string | undefined): boolean {
  if (allowed.includes('*')) return true;
  if (!value) return false;
  return allowed.some((pattern) => globMatches(pattern, value));
}

function globMatches(pattern: string, value: string): boolean {
  if (!pattern.includes('*')) return pattern === value;
  const escaped = pattern.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  return new RegExp(`^${escaped.replaceAll('\\*', '.*')}$`).test(value);
}
