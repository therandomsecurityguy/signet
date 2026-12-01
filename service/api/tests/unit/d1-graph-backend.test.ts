import { describe, expect, it } from 'vitest';

import { buildRegistryCore } from '../../../registry/application/build-registry-core.js';
import { D1GraphStore } from '../../../registry/domain/signet/db/graph/freeform/registry/d1-graph-store.js';
import { buildGraphStore } from '../../src/infrastructure/registry/graph-backend-factory.js';

// The D1 lane is wired through two builders: the api's graph factory (also
// used by the time-aware plane) and the registry core. Both fail closed
// when the injected client is missing.
const fakeClient = {
  query: async () => [],
  execute: async () => undefined,
};

describe('D1 graph backend wiring', () => {
  it('factory: builds a D1GraphStore and fails closed without a client', () => {
    const store = buildGraphStore({ backend: 'd1', d1_client: fakeClient });
    expect(store).toBeInstanceOf(D1GraphStore);
    expect(() => buildGraphStore({ backend: 'd1' })).toThrow(
      'd1_client is required when backend=d1',
    );
  });

  it('registry core: accepts the D1 lane and fails closed without a client', () => {
    expect(() =>
      buildRegistryCore({ graph_backend: 'd1', artifact_backend: 'fs', objects_dir: '/tmp/unused' }),
    ).toThrow('d1_client is required when graph_backend=d1');

    const core = buildRegistryCore({
      graph_backend: 'd1',
      d1_client: fakeClient,
      artifact_backend: 'fs',
      objects_dir: '/tmp/unused',
    });
    expect(core.graph).toBeInstanceOf(D1GraphStore);
    expect(core.service).toBeDefined();
  });
});
