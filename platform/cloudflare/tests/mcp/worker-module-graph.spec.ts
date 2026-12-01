import { it } from 'vitest';

import { buildAppDependencies } from '../../../../service/mcp/src/app/dependencies.js';
import { buildApp } from '../../../../service/mcp/src/app/server.js';
import { buildRegistryCore } from '../../../../service/registry/application/build-registry-core.js';

// Regression guard for the Workers lane: the shared service module graph —
// the composition root, the HTTP app, and the registry core — must stay
// loadable under workerd. Loading them exercises the aliases and shims
// (platform/cloudflare/shims, vitest.config.ts resolve.alias, wrangler.toml
// [alias]) that keep Node-only packages inert on this target; if a new
// Node-only dependency leaks into the graph, this fails with the module name.
it('loads the shared service module graph under workerd', () => {
  if (typeof buildAppDependencies !== 'function') throw new Error('buildAppDependencies missing');
  if (typeof buildApp !== 'function') throw new Error('buildApp missing');
  if (typeof buildRegistryCore !== 'function') throw new Error('buildRegistryCore missing');
});
