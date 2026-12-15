import { z } from 'zod';

import { NAMESPACE_ID_PATTERN } from '../domain/principal/namespaces.js';

export const NamespaceIdSchema = z.string().regex(NAMESPACE_ID_PATTERN, 'Invalid namespace_id.');

/**
 * Optional creation/compile namespace selector; existing-resource writes ignore
 * it. Validation is conditional on REGISTRY_NAMESPACE_ENFORCEMENT in the
 * namespace middleware, so a stray header remains inert when enforcement is
 * disabled (pre-v1 compatibility).
 */
export const NamespaceHeadersSchema = z.object({
  'x-signet-namespace': z.string().optional(),
});
