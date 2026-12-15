import { randomUUID } from 'node:crypto';
import type { Context, MiddlewareHandler, Next } from 'hono';

import type { AuditPublisher } from '../../application/ports/audit-publisher.js';
import type { Principal } from '../../domain/principal/principal.js';
import {
  GLOBAL_NAMESPACE,
  NAMESPACE_HEADER,
  effectiveNamespace,
  isNamespaceId,
  isPlatformNamespaceAdmin,
  normalizeNamespaceIds,
  writerNamespacesFor,
} from '../../domain/principal/namespaces.js';
import type { Env } from '../../infrastructure/config/env.js';
import type { GraphNode, GraphStore } from '../../../../registry/domain/signet/db/graph/freeform/registry/graph-store.js';
import {
  agentUrn,
  skillUrn,
} from '../../../../registry/domain/signet/db/graph/freeform/registry/urn.js';
import { logicalUrnForVersion } from '../../../../registry/application/services/provenance-export.js';
import type { AppEnv } from '../server.js';

/**
 * Writer-isolated public catalog v1. This guard covers the COMPLETE skill/
 * agent mutation plane (including signatures, review, tags, publication
 * attestations, lifecycle, compile) so no route can accidentally opt out. It
 * does not partition public reads or global trust/transparency operations.
 */
export function buildNamespaceWriteMiddleware(input: {
  env: Env;
  graph: GraphStore;
  audit: AuditPublisher;
}): MiddlewareHandler<AppEnv> {
  const configured = normalizeNamespaceIds([
    GLOBAL_NAMESPACE,
    ...(input.env.REGISTRY_NAMESPACES ?? GLOBAL_NAMESPACE).split(',').map((entry) => entry.trim()),
  ]);
  return async (c: Context<AppEnv>, next: Next) => {
    if (!['POST', 'PUT', 'PATCH', 'DELETE'].includes(c.req.method)) return await next();
    if (!input.env.REGISTRY_NAMESPACE_ENFORCEMENT) return await next();
    const principal = c.get('principal');
    if (!principal) {
      return c.json({ error: { code: 'AUTH_UNAUTHENTICATED', message: 'Authentication is required.' } }, 401);
    }

    let target: WriteTarget | null;
    try {
      target = parseWriteTarget(c.req.path);
    } catch {
      // Malformed URL-encoded targets are caller errors, never a bypass.
      return await deny(c, input.audit, 400, 'NAMESPACE_INVALID', 'Invalid namespace target.');
    }
    if (!target) {
      return await deny(c, input.audit, 404, 'NAMESPACE_TARGET_NOT_FOUND', 'Namespace target not found.');
    }

    try {
      const grants = writerNamespacesFor(principal);
      const platformAdmin = isPlatformNamespaceAdmin(principal);
      let namespace: string;
      if (target.kind === 'create' || target.kind === 'compile') {
        namespace = selectCreateNamespace(c, principal);
      } else if (target.kind === 'attestation') {
        const root = await readAttestationRoot(c, input.graph);
        // Malformed payloads/URN shapes remain ordinary validation/not-found
        // errors from the route/core. Only a resolvable logical root carries
        // an enforceable namespace.
        if (root === undefined) return await next();
        if (!root) {
          return await deny(c, input.audit, 404, 'NAMESPACE_TARGET_NOT_FOUND', 'Namespace target not found.');
        }
        namespace = effectiveNamespace(root.properties);
      } else if (target.kind === 'draft') {
        // A first draft allocates the logical root; later drafts inherit it.
        const root = await readLogicalRoot(input.graph, target);
        namespace = root ? effectiveNamespace(root.properties) : selectCreateNamespace(c, principal);
      } else {
        const root = await readLogicalRoot(input.graph, target);
        if (!root) {
          return await deny(c, input.audit, 404, 'NAMESPACE_TARGET_NOT_FOUND', 'Namespace target not found.');
        }
        namespace = effectiveNamespace(root.properties);
      }

      if (!isNamespaceId(namespace)) {
        return await deny(c, input.audit, 400, 'NAMESPACE_INVALID', 'A valid X-Signet-Namespace header (or API-key namespace) is required.');
      }
      if (!configured.includes(namespace) || (!platformAdmin && !grants.includes(namespace))) {
        return await deny(c, input.audit, 403, 'NAMESPACE_FORBIDDEN', 'Principal is not authorized to write this namespace.');
      }
      c.set('namespace', namespace);
      c.set('namespacePlatformAdmin', platformAdmin);
      await next();
    } catch (err) {
      // Backend outages are operational failures, not caller validation
      // errors, and their raw messages must not be disclosed.
      c.get('logger')?.error({ err, path: c.req.path }, 'namespace authorization lookup failed');
      return await deny(c, input.audit, 500, 'INTERNAL_ERROR', 'Namespace authorization could not be evaluated.');
    }
  };
}

type WriteTarget =
  | { kind: 'create'; entity_type: 'skill' | 'agent' }
  | { kind: 'compile'; entity_type: 'skill' }
  | { kind: 'attestation' }
  | { kind: 'draft'; entity_type: 'skill' | 'agent'; logical_key: string }
  | { kind: 'resource'; entity_type: 'skill' | 'agent'; logical_key: string };

function parseWriteTarget(path: string): WriteTarget | null {
  if (path === '/v1/skills' || path === '/v1/agents') {
    return { kind: 'create', entity_type: path === '/v1/skills' ? 'skill' : 'agent' };
  }
  if (path === '/v1/compile/skill') return { kind: 'compile', entity_type: 'skill' };
  if (path === '/v1/attestations') return { kind: 'attestation' };
  const match = /^\/v1\/(skills|agents)\/([^/]+)(?:\/|$)/.exec(path);
  if (!match) return null;
  const logical_key = decodeURIComponent(match[2]!);
  const base = {
    entity_type: match[1] === 'skills' ? 'skill' as const : 'agent' as const,
    logical_key,
  };
  if (path.endsWith('/drafts')) return { kind: 'draft', ...base };
  return { kind: 'resource', ...base };
}

function readLogicalRoot(graph: GraphStore, target: Extract<WriteTarget, { kind: 'draft' | 'resource' }>) {
  const urn = target.entity_type === 'skill' ? skillUrn(target.logical_key) : agentUrn(target.logical_key);
  return graph.getNode(urn);
}

/** undefined = malformed input, delegated to normal route/core validation. */
async function readAttestationRoot(c: Context<AppEnv>, graph: GraphStore): Promise<GraphNode | null | undefined> {
  const raw = await c.req.json().catch(() => undefined);
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return undefined;
  const publicationUrn = (raw as Record<string, unknown>)['publication_urn'];
  if (typeof publicationUrn !== 'string') return undefined;
  const logicalUrn = logicalUrnForVersion(publicationUrn);
  if (!logicalUrn) return undefined;
  return await graph.getNode(logicalUrn);
}

function selectCreateNamespace(c: Context<AppEnv>, principal: Principal): string {
  const fromHeader = c.req.header(NAMESPACE_HEADER)?.trim();
  const principalDefault = principal.type === 'api_key' ? principal.namespace_id : undefined;
  return fromHeader ?? principalDefault ?? '';
}

async function deny(
  c: Context<AppEnv>,
  audit: AuditPublisher,
  status: 400 | 403 | 404 | 500,
  code: string,
  message: string,
) {
  const principal = c.get('principal');
  if (principal && principal.type !== 'anonymous') {
    await audit.publishAuthEvent({
      audit_id: randomUUID(),
      request_id: c.get('requestId'),
      client_name: c.req.header('X-Agent-Client') ?? 'unknown',
      principal_type: principal.type,
      principal_id: principal.id,
      auth_method: principal.authMethod,
      path: c.req.path,
      occurred_at: new Date(),
      policy_effect: 'deny',
      policy_reason: code,
      error_code: code,
    });
  }
  return c.json({ error: { code, message } }, status);
}
