import { it } from 'vitest';

import { buildAppDependencies } from '../../../../service/api/src/app/dependencies.js';
import { buildApp } from '../../../../service/api/src/app/server.js';
import { buildRegistryCore } from '../../../../service/registry/application/build-registry-core.js';

// Regression guard for the api Worker: the management-plane module graph —
// composition root, OpenAPI app, registry core — must stay loadable under
// workerd. Loading them exercises the aliases and shims that keep Node-only
// packages inert (platform/cloudflare/shims, vitest.config.ts resolve.alias,
// wrangler.api.toml [alias]); a new Node-only dependency fails here with the
// module name.
it('loads the api service module graph under workerd', () => {
  if (typeof buildAppDependencies !== 'function') throw new Error('buildAppDependencies missing');
  if (typeof buildApp !== 'function') throw new Error('buildApp missing');
  if (typeof buildRegistryCore !== 'function') throw new Error('buildRegistryCore missing');
});
