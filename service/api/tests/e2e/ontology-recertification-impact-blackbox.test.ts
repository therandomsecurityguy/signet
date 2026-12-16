import { afterEach, describe, expect, it } from 'vitest';
import { mkdtemp, rm } from 'node:fs/promises';
import * as os from 'node:os';
import * as path from 'node:path';
import { createServer } from 'node:net';
import { serve, type ServerType } from '@hono/node-server';

import type { AppDependencies } from '../../src/app/dependencies.js';
import { buildAppDependencies } from '../../src/app/dependencies.js';
import { buildApp } from '../../src/app/server.js';
import { loadEnv } from '../../src/infrastructure/config/env.js';
import { canonicalJsonString } from '../../../registry/application/services/canonical-json.js';
import { artifactUrn, skillVersionUrn } from '../../../registry/domain/signet/db/graph/freeform/registry/urn.js';

const IMPACT_PATH = '/v1/recertification/ontology-impact?ontology_kind=skill_area';

describe('ontology recertification impact blackbox', () => {
  const servers: ServerType[] = [];
  const dependencies: AppDependencies[] = [];
  let root: string | undefined;

  afterEach(async () => {
    for (const server of servers.splice(0)) {
      await new Promise<void>((resolve, reject) => {
        server.close((err) => (err ? reject(err) : resolve()));
      });
    }
    for (const deps of dependencies.splice(0)) {
      await deps.db.close();
    }
    if (root) await rm(root, { recursive: true, force: true });
  });

  it('serves exact persisted impact evidence anonymously across a json_file HTTP restart', async () => {
    root = await mkdtemp(path.join(os.tmpdir(), 'signet-impact-blackbox-'));
    const graphStateFile = path.join(root, 'graph', 'state.json');
    const objectsDir = path.join(root, 'objects');
    const databaseUrl = path.join(root, 'api.db');

    const first = await startServer(graphStateFile, objectsDir, databaseUrl, servers, dependencies);
    const { publicationUrn, evidence, declared } = await seedImpact(first.deps);

    const firstResponse = await fetch(`${first.baseUrl}${IMPACT_PATH}`);
    expect(firstResponse.status).toBe(200);
    const firstBody = await firstResponse.json();
    expect(firstBody).toMatchObject({
      advisory: true,
      read_only: true,
      automatic_recertification: false,
      evaluated: true,
      base_ontology_version: null,
      counts: { scanned_count: 1, evidence_invalid_count: 0, impacted_count: 1 },
      items: [{
        publication_urn: publicationUrn,
        certification_evidence_artifact_urn: evidence.artifact_urn,
        certification_evidence_sha256: evidence.sha256,
        drift_ref: {
          bound_ontology_version: 'impact-blackbox/v1',
          changes_sha256: expect.any(String),
        },
      }],
      drift_reports: [{
        bound_ontology_version: 'impact-blackbox/v1',
        report: {
          current_declaration_sha256: declared.declaration_sha256,
          drift_detected: true,
          target_ontology: { ontology_version: 'impact-blackbox/v2' },
        },
      }],
    });

    await closeServer(first.server, servers);
    await first.deps.db.close();
    dependencies.splice(dependencies.indexOf(first.deps), 1);

    const second = await startServer(graphStateFile, objectsDir, databaseUrl, servers, dependencies);
    const secondResponse = await fetch(`${second.baseUrl}${IMPACT_PATH}`);
    expect(secondResponse.status).toBe(200);
    expect(await secondResponse.json()).toEqual(firstBody);
  });
});

async function startServer(
  graphStateFile: string,
  objectsDir: string,
  databaseUrl: string,
  servers: ServerType[],
  dependencies: AppDependencies[],
) {
  const env = loadEnv({
    NODE_ENV: 'test',
    LOG_LEVEL: 'silent',
    HOST: '127.0.0.1',
    PORT: String(await getFreePort()),
    DATABASE_URL: databaseUrl,
    REGISTRY_GRAPH_BACKEND: 'json_file',
    REGISTRY_GRAPH_STATE_FILE: graphStateFile,
    REGISTRY_ARTIFACT_BACKEND: 'fs',
    REGISTRY_OBJECTS_DIR: objectsDir,
  });
  const deps = buildAppDependencies(env);
  await deps.ready();
  dependencies.push(deps);
  const app = buildApp(deps);
  const server = await new Promise<ServerType>((resolve) => {
    const started = serve(
      { fetch: app.fetch, hostname: env.HOST, port: env.PORT },
      () => {
        servers.push(started);
        resolve(started);
      },
    );
  });
  return { server, deps, baseUrl: `http://127.0.0.1:${env.PORT}` };
}

async function closeServer(server: ServerType, servers: ServerType[]) {
  const index = servers.indexOf(server);
  if (index >= 0) servers.splice(index, 1);
  await new Promise<void>((resolve, reject) => {
    server.close((err) => (err ? reject(err) : resolve()));
  });
}

async function seedImpact(deps: AppDependencies) {
  const versionV1 = await deps.registryCore.createOntologyPackage({
    ontology_version: 'impact-blackbox/v1',
    author: 'impact-blackbox',
    ontology: { kind: 'skill_area', concepts: [{ id: 'old-concept' }], disjoint: [] },
  });
  await deps.registryCore.createOntologyPackage({
    ontology_version: 'impact-blackbox/v2',
    author: 'impact-blackbox',
    supersedes_ontology_version: versionV1.value.ontology_version,
    ontology: { kind: 'skill_area', concepts: [{ id: 'new-concept' }], disjoint: [] },
  });
  const declared = await deps.registryCore.declareOntologyCurrent({
    declaration_id: 'impact-blackbox-current',
    ontology_kind: 'skill_area',
    action: 'declare',
    expected_current_declaration_sha256: null,
    rationale: 'Select the exact current package for the blackbox fixture.',
    ontology_version: 'impact-blackbox/v2',
    declared_by: 'impact-blackbox',
    declared_by_type: 'api_key',
  });

  const logicalKey = 'skill:impact-blackbox';
  const publicationUrn = skillVersionUrn(logicalKey, 1);
  const versionProperties = {
    skill_key: logicalKey,
    version: 1,
    lifecycle_status: 'certified',
    certified: true,
    certified_by: 'impact-blackbox',
    certified_at: '2026-01-01T00:00:00.000Z',
    certification_policy_version: 'impact-blackbox/policy-v1',
    certification_ontology_version: versionV1.value.ontology_version,
  };
  const bytes = Buffer.from(canonicalJsonString({
    role: 'certification_evidence',
    logical_key: logicalKey,
    publication_urn: publicationUrn,
    payload: {
      ontology_version: versionV1.value.ontology_version,
      ontology_package_artifact_urn: versionV1.value.artifact_urn,
      ontology_package_sha256: versionV1.value.sha256,
      ontology_canonical_rdf_sha256: versionV1.value.canonical_rdf_sha256,
      policy_version: 'impact-blackbox/policy-v1',
      certified_by: 'impact-blackbox',
    },
  }), 'utf8');
  const artifact = await deps.registryCas.put({ bytes, media_type: 'application/json' });
  const evidence = { artifact_urn: artifactUrn(artifact.sha256), sha256: artifact.sha256 };
  await deps.graph.upsertNode({
    urn: evidence.artifact_urn,
    entity_type: 'ARTIFACT',
    properties: { sha256: evidence.sha256, governance_role: 'certification_evidence' },
  });
  await deps.graph.upsertEdge({
    from_urn: publicationUrn,
    to_urn: evidence.artifact_urn,
    predicate: 'sg:certificationEvidence',
    properties: {},
  });
  await deps.graph.upsertNode({
    urn: publicationUrn,
    entity_type: 'SKILL_VERSION',
    properties: {
      ...versionProperties,
      certification_evidence_artifact_urn: evidence.artifact_urn,
      certification_evidence_sha256: evidence.sha256,
    },
  });
  return { publicationUrn, evidence, declared: declared.declaration };
}

async function getFreePort(): Promise<number> {
  return await new Promise<number>((resolve, reject) => {
    const server = createServer();
    server.listen(0, '127.0.0.1', () => {
      const address = server.address();
      if (!address || typeof address === 'string') {
        server.close();
        reject(new Error('Failed to reserve a free port.'));
        return;
      }
      const port = address.port;
      server.close((err) => {
        if (err) reject(err);
        else resolve(port);
      });
    });
    server.on('error', reject);
  });
}
