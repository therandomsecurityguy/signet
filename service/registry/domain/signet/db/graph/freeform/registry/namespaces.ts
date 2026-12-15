/** Reserved namespace for records and API keys created before isolation. */
export const GLOBAL_NAMESPACE = 'global';
export const NAMESPACE_ID_PATTERN = /^[a-z][a-z0-9-]{2,62}$/;

/**
 * Writer-isolation metadata is deliberately separate from signed version
 * properties. Logical roots own namespace_id; legacy roots without the field
 * are treated as belonging to the reserved global namespace.
 */
export function isNamespaceId(value: string): boolean {
  return value === GLOBAL_NAMESPACE || NAMESPACE_ID_PATTERN.test(value);
}

export function namespaceIdOrDefault(value: unknown): string {
  return typeof value === 'string' && isNamespaceId(value) ? value : GLOBAL_NAMESPACE;
}

export function effectiveNamespaceId(properties: Record<string, unknown>): string {
  return namespaceIdOrDefault(properties['namespace_id']);
}

export function normalizeNamespaceIds(values: Iterable<string>): string[] {
  return [...new Set([...values].map((value) => value.trim()).filter(isNamespaceId))].sort();
}
