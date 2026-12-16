import { afterEach, describe, expect, it } from 'vitest';
import { mkdtemp, readFile, readdir, rm } from 'node:fs/promises';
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

type ImpactItem = { publication_urn: string; lifecycle_status: string };
type ImpactBody = { items: ImpactItem[] };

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

  it('serves exact persisted impact evidence across lifecycle scopes and a json_file HTTP restart without writes', async () => {
    root = await mkdtemp(path.join(os.tmpdir(), 'signet-impact-blackbox-'));
    const graphStateFile = path.join(root, 'graph', 'state.json');
    const objectsDir = path.join(root, 'objects');
    const databaseUrl = path.join(root, 'api.db');

    const first = await startServer(graphStateFile, objectsDir, databaseUrl, servers, dependencies);
    const { versions, declared } = await seedImpact(first.deps);
    const [keptVersion, deprecatedVersion] = versions;
    expect(keptVersion).toBeDefined();
    expect(deprecatedVersion).toBeDefined();

    const stateAfterSeed = await captureState(graphStateFile, objectsDir);
    const firstResponse = await fetch(impactUrl(first.baseUrl));
    expect(firstResponse.status).toBe(200);
    const firstBody = (await firstResponse.json()) as ImpactBody;
    expect(firstBody).toMatchObject({
      advisory: true,
      read_only: true,
      automatic_recertification: false,
      evaluated: true,
      lifecycle: 'certified',
      base_ontology_version: null,
      counts: { scanned_count: 2, evidence_invalid_count: 0, impacted_count: 2 },
      items: expect.arrayContaining([
        expect.objectContaining({
          publication_urn: keptVersion!.publicationUrn,
          lifecycle_status: 'certified',
          certification_evidence_artifact_urn: keptVersion!.evidence.artifact_urn,
          certification_evidence_sha256: keptVersion!.evidence.sha256,
          drift_ref: {
            bound_ontology_version: 'impact-blackbox/v1',
            changes_sha256: expect.any(String),
          },
        }),
        expect.objectContaining({
          publication_urn: deprecatedVersion!.publicationUrn,
          lifecycle_status: 'certified',
          certification_evidence_artifact_urn: deprecatedVersion!.evidence.artifact_urn,
          certification_evidence_sha256: deprecatedVersion!.evidence.sha256,
          drift_ref: {
            bound_ontology_version: 'impact-blackbox/v1',
            changes_sha256: expect.any(String),
          },
        }),
      ]),
      drift_reports: [{
        bound_ontology_version: 'impact-blackbox/v1',
        report: {
          current_declaration_sha256: declared.declaration_sha256,
          drift_detected: true,
          target_ontology: { ontology_version: 'impact-blackbox/v2' },
        },
      }],
    });
    expect(firstBody.items).toHaveLength(2);

    const certifiedResponse = await fetch(impactUrl(first.baseUrl, 'certified'));
    expect(certifiedResponse.status).toBe(200);
    expect(await certifiedResponse.json()).toEqual(firstBody);

    const initiallyDeprecatedResponse = await fetch(impactUrl(first.baseUrl, 'deprecated'));
    expect(initiallyDeprecatedResponse.status).toBe(200);
    expect(await initiallyDeprecatedResponse.json()).toMatchObject({
      evaluated: true,
      lifecycle: 'deprecated',
      counts: { scanned_count: 2, skipped_count: 2, impacted_count: 0 },
      items: [],
      drift_reports: [],
      total: 0,
    });

    const invalidLifecycleResponse = await fetch(impactUrl(first.baseUrl, 'active'));
    expect(invalidLifecycleResponse.status).toBe(400);
    await expect(invalidLifecycleResponse.json()).resolves.toMatchObject({
      error: { code: 'VALIDATION_ERROR' },
    });
    expect(await captureState(graphStateFile, objectsDir)).toEqual(stateAfterSeed);

    const { token } = await first.deps.apiKeys.create({
      owner_label: 'Impact Blackbox Writer',
      scopes: ['skills:write'],
    });
    const deprecateResponse = await fetch(
      `${first.baseUrl}/v1/skills/${encodeURIComponent(deprecatedVersion!.logicalKey)}/versions/1/deprecate`,
      {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          Authorization: `Bearer ${token}`,
        },
        body: JSON.stringify({
          author: 'impact-blackbox',
          note: 'Deprecate one seeded version for lifecycle scope coverage.',
        }),
      },
    );
    expect(deprecateResponse.status).toBe(200);
    const stateAfterDeprecation = await captureState(graphStateFile, objectsDir);

    const postDefaultResponse = await fetch(impactUrl(first.baseUrl));
    expect(postDefaultResponse.status).toBe(200);
    const postDefaultBody = (await postDefaultResponse.json()) as ImpactBody;
    expect(postDefaultBody).toMatchObject({
      evaluated: true,
      lifecycle: 'certified',
      counts: { scanned_count: 2, skipped_count: 1, impacted_count: 1 },
      items: [expect.objectContaining({
        publication_urn: keptVersion!.publicationUrn,
        lifecycle_status: 'certified',
        certification_evidence_artifact_urn: keptVersion!.evidence.artifact_urn,
        certification_evidence_sha256: keptVersion!.evidence.sha256,
      })],
      total: 1,
    });
    expect(postDefaultBody.items.map((item) => item.publication_urn))
      .toEqual([keptVersion!.publicationUrn]);

    const postCertifiedResponse = await fetch(impactUrl(first.baseUrl, 'certified'));
    expect(postCertifiedResponse.status).toBe(200);
    expect(await postCertifiedResponse.json()).toEqual(postDefaultBody);

    const postDeprecatedResponse = await fetch(impactUrl(first.baseUrl, 'deprecated'));
    expect(postDeprecatedResponse.status).toBe(200);
    const postDeprecatedBody = await postDeprecatedResponse.json();
    expect(postDeprecatedBody).toMatchObject({
      evaluated: true,
      lifecycle: 'deprecated',
      counts: { scanned_count: 2, skipped_count: 1, impacted_count: 1 },
      items: [expect.objectContaining({
        publication_urn: deprecatedVersion!.publicationUrn,
        lifecycle_status: 'deprecated',
        certification_evidence_artifact_urn: deprecatedVersion!.evidence.artifact_urn,
        certification_evidence_sha256: deprecatedVersion!.evidence.sha256,
        drift_ref: {
          bound_ontology_version: 'impact-blackbox/v1',
          changes_sha256: expect.any(String),
        },
      })],
      drift_reports: [{
        bound_ontology_version: 'impact-blackbox/v1',
        report: {
          current_declaration_sha256: declared.declaration_sha256,
          drift_detected: true,
        },
      }],
      total: 1,
    });

    const postAllResponse = await fetch(impactUrl(first.baseUrl, 'all'));
    expect(postAllResponse.status).toBe(200);
    const postAllBody = (await postAllResponse.json()) as ImpactBody;
    expect(postAllBody).toMatchObject({
      evaluated: true,
      lifecycle: 'all',
      counts: { scanned_count: 2, impacted_count: 2 },
      total: 2,
    });
    expect(postAllBody.items.map((item) => ({
      publication_urn: item.publication_urn,
      lifecycle_status: item.lifecycle_status,
    })).sort()).toEqual([
      { publication_urn: deprecatedVersion!.publicationUrn, lifecycle_status: 'deprecated' },
      { publication_urn: keptVersion!.publicationUrn, lifecycle_status: 'certified' },
    ].sort((left, right) => left.publication_urn < right.publication_urn ? -1 : 1));
    expect(await captureState(graphStateFile, objectsDir)).toEqual(stateAfterDeprecation);

    await closeServer(first.server, servers);
    await first.deps.db.close();
    dependencies.splice(dependencies.indexOf(first.deps), 1);

    const second = await startServer(graphStateFile, objectsDir, databaseUrl, servers, dependencies);
    const secondDefaultResponse = await fetch(impactUrl(second.baseUrl));
    expect(secondDefaultResponse.status).toBe(200);
    expect(await secondDefaultResponse.json()).toEqual(postDefaultBody);

    const secondDeprecatedResponse = await fetch(impactUrl(second.baseUrl, 'deprecated'));
    expect(secondDeprecatedResponse.status).toBe(200);
    expect(await secondDeprecatedResponse.json()).toEqual(postDeprecatedBody);

    const secondAllResponse = await fetch(impactUrl(second.baseUrl, 'all'));
    expect(secondAllResponse.status).toBe(200);
    expect(await secondAllResponse.json()).toEqual(postAllBody);
    expect(await captureState(graphStateFile, objectsDir)).toEqual(stateAfterDeprecation);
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

function impactUrl(baseUrl: string, lifecycle?: string) {
  return lifecycle === undefined
    ? `${baseUrl}${IMPACT_PATH}`
    : `${baseUrl}${IMPACT_PATH}&lifecycle=${encodeURIComponent(lifecycle)}`;
}

async function captureState(graphStateFile: string, objectsDir: string) {
  let graphState: Buffer | null = null;
  try {
    graphState = await readFile(graphStateFile);
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code !== 'ENOENT') throw error;
  }
  const objects = await captureDirectory(objectsDir);
  return { graphState, objects };
}

async function captureDirectory(directory: string): Promise<Record<string, Buffer>> {
  const files: Record<string, Buffer> = {};
  async function visit(relativeDirectory: string): Promise<void> {
    let entries;
    try {
      entries = await readdir(path.join(directory, relativeDirectory), { withFileTypes: true });
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code === 'ENOENT') return;
      throw error;
    }
    entries.sort((left, right) => left.name < right.name ? -1 : left.name > right.name ? 1 : 0);
    for (const entry of entries) {
      const relativePath = relativeDirectory ? `${relativeDirectory}/${entry.name}` : entry.name;
      if (entry.isDirectory()) {
        await visit(relativePath);
      } else {
        files[relativePath] = await readFile(path.join(directory, relativePath));
      }
    }
  }
  await visit('');
  return files;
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

  const versions: Array<{
    logicalKey: string;
    publicationUrn: string;
    evidence: { artifact_urn: string; sha256: string };
  }> = [];
  for (const logicalKey of ['skill:impact-blackbox-kept', 'skill:impact-blackbox-deprecated']) {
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
    versions.push({ logicalKey, publicationUrn, evidence });
  }
  return { versions, declared: declared.declaration };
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
