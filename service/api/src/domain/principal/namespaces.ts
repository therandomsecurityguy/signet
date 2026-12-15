import type { Principal } from './principal.js';
import {
  effectiveNamespaceId,
  isNamespaceId,
  normalizeNamespaceIds,
} from '../../../../registry/domain/signet/db/graph/freeform/registry/namespaces.js';

export {
  GLOBAL_NAMESPACE,
  NAMESPACE_ID_PATTERN,
  effectiveNamespaceId,
  isNamespaceId,
  namespaceIdOrDefault,
  normalizeNamespaceIds,
} from '../../../../registry/domain/signet/db/graph/freeform/registry/namespaces.js';

export const NAMESPACE_HEADER = 'X-Signet-Namespace';
export const NAMESPACE_WRITERS_CLAIM = 'signet_namespace_writers';
export const NAMESPACE_ADMIN_CLAIM = 'signet_platform_admin';
export const NAMESPACE_ADMIN_GROUP = 'signet:platform-admin';

export function writerNamespacesFor(principal: Principal): string[] {
  if (principal.type === 'api_key') {
    return principal.namespace_id ? [principal.namespace_id] : [];
  }
  const values = new Set<string>();
  const claim = principal.claims[NAMESPACE_WRITERS_CLAIM];
  if (Array.isArray(claim)) {
    for (const entry of claim) {
      if (typeof entry === 'string' && isNamespaceId(entry)) values.add(entry);
    }
  }
  const prefix = 'signet:ns:';
  const suffix = ':write';
  for (const group of principal.groups) {
    if (group.startsWith(prefix) && group.endsWith(suffix)) {
      const namespace = group.slice(prefix.length, -suffix.length);
      if (isNamespaceId(namespace)) values.add(namespace);
    }
  }
  return normalizeNamespaceIds(values);
}

export function isPlatformNamespaceAdmin(principal: Principal): boolean {
  if (principal.type === 'api_key') return false;
  return (
    principal.claims[NAMESPACE_ADMIN_CLAIM] === true ||
    principal.groups.includes(NAMESPACE_ADMIN_GROUP)
  );
}

/** Existing records predate namespaces and belong to the reserved global namespace. */
export function effectiveNamespace(properties: Record<string, unknown>): string {
  return effectiveNamespaceId(properties);
}
