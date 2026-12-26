import { afterEach, describe, expect, it } from 'vitest';
import { createHash, generateKeyPairSync, sign as signBytes } from 'node:crypto';
import { mkdtemp, rm } from 'node:fs/promises';
import * as os from 'node:os';
import * as path from 'node:path';

import { buildRegistryCore } from '../../../registry/application/build-registry-core.js';
import type { RegistryService } from '../../../registry/application/ports/registry-service.js';
import type { TufKey, TufRootSigned } from '../../../registry/application/ports/tuf-metadata.js';
import { TufMetadataService, type TufMetadataServiceConfig } from '../../../registry/application/services/tuf-metadata-service.js';
import { computeTufKeyId } from '../../../registry/application/services/tuf-metadata-verifier.js';
import { canonicalJsonString } from '../../../registry/application/services/canonical-json.js';
import { FsCasArtifactStore } from '../../../registry/domain/signet/db/graph/freeform/registry/artifact-store.js';
import { JsonFileGraphStore } from '../../../registry/domain/signet/db/graph/freeform/registry/json-file-graph-store.js';

const tempDirs: string[] = [];
afterEach(async () => {
  for (const dir of tempDirs.splice(0)) await rm(dir, { recursive: true, force: true });
});

function keyFixture() {
  const { publicKey, privateKey } = generateKeyPairSync('ed25519');
  const der = publicKey.export({ format: 'der', type: 'spki' });
  const key: TufKey = {
    keytype: 'ed25519',
    scheme: 'ed25519',
    keyval: { public: Buffer.from(der).subarray(-32).toString('hex') },
  };
  return {
    key,
    keyid: computeTufKeyId(key),
    sign(signed: TufRootSigned) {
      return signBytes(null, Buffer.from(canonicalJsonString(signed), 'utf8'), privateKey).toString('hex');
    },
  };
}

function rootSeries() {
  const rootSigner = keyFixture();
  const targetsSigner = keyFixture();
  return (version: number, expires: string) => {
    const signed: TufRootSigned = {
      _type: 'root',
      spec_version: '1.0.37',
      consistent_snapshot: false,
      version,
      expires,
      keys: {
        [rootSigner.keyid]: rootSigner.key,
        [targetsSigner.keyid]: targetsSigner.key,
      },
      roles: {
        root: { keyids: [rootSigner.keyid], threshold: 1 },
        targets: { keyids: [targetsSigner.keyid], threshold: 1 },
      },
      signet: { profile: 'signet-root-targets-v1', repository_id: 'signet' },
    };
    return JSON.stringify({
      signed,
      signatures: [{ keyid: rootSigner.keyid, sig: rootSigner.sign(signed) }],
    }, null, 2);
  };
}

async function buildGraph() {
  const dir = await mkdtemp(path.join(os.tmpdir(), 'signet-tuf-json-'));
  tempDirs.push(dir);
  const stateFile = path.join(dir, 'graph.json');
  const objectsDir = path.join(dir, 'objects');
  return {
    stateFile,
    objectsDir,
    graph: new JsonFileGraphStore({ state_file: stateFile }),
    cas: new FsCasArtifactStore(objectsDir),
  };
}

function config(document: string): TufMetadataServiceConfig {
  return {
    enabled: true,
    require_pqc: false,
    bootstrap_root_sha256: { signet: createHash('sha256').update(document).digest('hex') },
    now: () => new Date('2026-12-15T12:00:00.000Z'),
  };
}

const REGISTRY = {} as RegistryService;

describe('TUF metadata persistence and allocation', () => {
  it('requires PQC thresholds by default when service config omits require_pqc', async () => {
    const bootstrap = rootSeries()(1, '2099-01-01T00:00:00Z');
    const { graph, cas } = await buildGraph();
    const service = new TufMetadataService({
      graph,
      cas,
      registry: REGISTRY,
      config: {
        enabled: true,
        bootstrap_root_sha256: {
          signet: createHash('sha256').update(bootstrap).digest('hex'),
        },
        now: () => new Date('2026-12-15T12:00:00.000Z'),
      },
    });

    await expect(service.bootstrap({
      repository_id: 'signet',
      document: Buffer.from(bootstrap, 'utf8'),
      actor: 'operator',
      request_id: 'bootstrap-pqc-default',
    })).rejects.toMatchObject({ code: 'TUF_PQC_THRESHOLD_NOT_MET' });
  });

  it('requires PQC thresholds by default when buildRegistryCore tuf config omits require_pqc', async () => {
    const bootstrap = rootSeries()(1, '2099-01-01T00:00:00Z');
    const dir = await mkdtemp(path.join(os.tmpdir(), 'signet-tuf-core-'));
    tempDirs.push(dir);
    const core = buildRegistryCore({
      graph_backend: 'memory',
      artifact_backend: 'fs',
      objects_dir: path.join(dir, 'objects'),
      tuf: {
        enabled: true,
        bootstrap_root_sha256: {
          signet: createHash('sha256').update(bootstrap).digest('hex'),
        },
      },
    });

    await expect(core.tuf.bootstrap({
      repository_id: 'signet',
      document: Buffer.from(bootstrap, 'utf8'),
      actor: 'operator',
      request_id: 'bootstrap-core-pqc-default',
    })).rejects.toMatchObject({ code: 'TUF_PQC_THRESHOLD_NOT_MET' });
  });

  it('persists accepted roots and the high-water version across service instances', async () => {
    const document = rootSeries();
    const bootstrap = document(1, '2030-01-01T00:00:00Z');
    const { graph, cas, stateFile, objectsDir } = await buildGraph();
    const first = new TufMetadataService({ graph, cas, registry: REGISTRY, config: config(bootstrap) });
    await first.bootstrap({ repository_id: 'signet', document: Buffer.from(bootstrap, 'utf8'), actor: 'operator', request_id: 'bootstrap-1' });

    const second = new TufMetadataService({ graph, cas, registry: REGISTRY, config: config(bootstrap) });
    expect((await second.getStatus('signet')).root_valid).toBe(true);
    expect((await second.getMetadata({ repository_id: 'signet', role: 'root' })).text).toBe(bootstrap);
    await expect(second.bootstrap({
      repository_id: 'signet', document: Buffer.from(bootstrap, 'utf8'), actor: 'operator', request_id: 'bootstrap-replay',
    })).resolves.toMatchObject({ created: false });

    const rotated = document(2, '2031-01-01T00:00:00Z');
    await expect(second.submitRoot({
      repository_id: 'signet', document: Buffer.from(rotated, 'utf8'), actor: 'operator', request_id: 'root-2',
    })).resolves.toMatchObject({ created: true, details: { version: 2 } });
    const restarted = new TufMetadataService({
      graph: new JsonFileGraphStore({ state_file: stateFile }),
      cas: new FsCasArtifactStore(objectsDir),
      registry: REGISTRY,
      config: config(bootstrap),
    });
    expect((await restarted.getStatus('signet')).root).toMatchObject({ version: 2 });
    expect((await restarted.getMetadata({ repository_id: 'signet', role: 'root', version: 1 })).text).toBe(bootstrap);
  });

  it('does not let re-pinning bootstrap bypass dual-threshold root rotation', async () => {
    const document = rootSeries();
    const bootstrap = document(1, '2030-01-01T00:00:00Z');
    const rotated = document(2, '2031-01-01T00:00:00Z');
    const { graph, cas } = await buildGraph();
    const service = new TufMetadataService({ graph, cas, registry: REGISTRY, config: config(bootstrap) });
    await service.bootstrap({ repository_id: 'signet', document: Buffer.from(bootstrap, 'utf8'), actor: 'operator', request_id: 'bootstrap' });

    // An operator can replace the deployment pin, but bootstrap must still not
    // become a single-threshold root-rotation endpoint.
    const rePinned = new TufMetadataService({
      graph,
      cas,
      registry: REGISTRY,
      config: {
        ...config(rotated),
        now: () => new Date('2026-12-15T12:00:00.000Z'),
      },
    });
    await expect(rePinned.bootstrap({
      repository_id: 'signet', document: Buffer.from(rotated, 'utf8'), actor: 'operator', request_id: 'bootstrap-bypass',
    })).rejects.toMatchObject({ code: 'TUF_REPOSITORY_ALREADY_BOOTSTRAPPED' });
    expect((await rePinned.getStatus('signet')).root).toMatchObject({ version: 1 });

    // The normal rotation path still accepts the same bytes after checking
    // both root thresholds.
    await expect(service.submitRoot({
      repository_id: 'signet', document: Buffer.from(rotated, 'utf8'), actor: 'operator', request_id: 'root-2',
    })).resolves.toMatchObject({ created: true, details: { version: 2 } });
  });

  it('allows exactly one conflicting root version to win under concurrent writes', async () => {
    const document = rootSeries();
    const bootstrap = document(1, '2030-01-01T00:00:00Z');
    const left = document(2, '2031-01-01T00:00:00Z');
    const right = document(2, '2032-01-01T00:00:00Z');
    const { graph, cas } = await buildGraph();
    const service = new TufMetadataService({ graph, cas, registry: REGISTRY, config: config(bootstrap) });
    await service.bootstrap({ repository_id: 'signet', document: Buffer.from(bootstrap, 'utf8'), actor: 'operator', request_id: 'bootstrap' });

    const results = await Promise.allSettled([
      service.submitRoot({ repository_id: 'signet', document: Buffer.from(left, 'utf8'), actor: 'operator', request_id: 'left' }),
      service.submitRoot({ repository_id: 'signet', document: Buffer.from(right, 'utf8'), actor: 'operator', request_id: 'right' }),
    ]);
    expect(results.map((result) => result.status).sort()).toEqual(['fulfilled', 'rejected']);
    expect((await service.getStatus('signet')).root?.version).toBe(2);
    expect((await graph.listNodesByType('TUF_METADATA')).filter((node) => node.properties['role'] === 'root')).toHaveLength(2);
    const accepted = await service.getMetadata({ repository_id: 'signet', role: 'root', version: 2 });
    expect([left, right]).toContain(accepted.text);
  });
});
