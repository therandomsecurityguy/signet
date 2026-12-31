import { afterEach, describe, expect, it } from 'vitest';
import { mkdtemp, readFile, rm, unlink, writeFile } from 'node:fs/promises';
import * as os from 'node:os';
import * as path from 'node:path';

import { buildAppDependencies } from '../../src/app/dependencies.js';
import { buildApp } from '../../src/app/server.js';
import {
  ListPolicyPackagesOutputSchema,
  PolicyPackageDetailsSchema,
} from '../../src/contracts/policy-packages.js';
import { loadEnv } from '../../src/infrastructure/config/env.js';

const cleanupTasks: Array<() => Promise<void>> = [];

afterEach(async () => {
  for (const cleanup of cleanupTasks.splice(0).reverse()) {
    await cleanup();
  }
});

async function buildTestApp() {
  const root = await mkdtemp(path.join(os.tmpdir(), 'signet-policy-gate-details-'));
  const objectsDir = path.join(root, 'objects');
  cleanupTasks.push(() => rm(root, { recursive: true, force: true }));
  const env = loadEnv({
    NODE_ENV: 'test',
    LOG_LEVEL: 'silent',
    DATABASE_URL: ':memory:',
    AUTH_MODE: 'api_key',
    SCOPE_ENFORCEMENT: 'enforce',
    RATE_LIMIT_ENABLED: 'false',
    REGISTRY_GRAPH_BACKEND: 'memory',
    REGISTRY_ARTIFACT_BACKEND: 'fs',
    REGISTRY_OBJECTS_DIR: objectsDir,
    TIME_AWARE_GRAPH_BACKEND: 'memory',
    TIME_AWARE_OBJECTS_DIR: path.join(root, 'time-aware'),
  });
  const deps = buildAppDependencies(env);
  await deps.ready();
  const { token } = await deps.apiKeys.create({ owner_label: 'Policy Gate Details Writer' });
  return { app: buildApp(deps), deps, token, objectsDir };
}

type TestApp = Awaited<ReturnType<typeof buildTestApp>>;

function authHeaders(token: string) {
  return { 'content-type': 'application/json', Authorization: `Bearer ${token}` };
}

async function postPolicy(app: TestApp['app'], token: string, body: Record<string, unknown>) {
  return await app.request('/v1/policy-packages', {
    method: 'POST',
    headers: authHeaders(token),
    body: JSON.stringify(body),
  });
}

async function getPolicy(app: TestApp['app'], policyVersion: string) {
  const response = await app.request(`/v1/policy-packages/${encodeURIComponent(policyVersion)}`);
  expect(response.status).toBe(200);
  return PolicyPackageDetailsSchema.parse(await response.json());
}

async function listPolicies(app: TestApp['app']) {
  const response = await app.request('/v1/policy-packages');
  expect(response.status).toBe(200);
  return ListPolicyPackagesOutputSchema.parse(await response.json());
}

function findListedPolicy(
  list: Awaited<ReturnType<typeof listPolicies>>,
  policyVersion: string,
) {
  const found = list.policy_packages.find((pkg) => pkg.policy_version === policyVersion);
  expect(found).toBeDefined();
  if (!found) throw new Error(`Expected policy ${policyVersion} in list.`);
  return found;
}

async function createDraftBoundToPolicy(
  app: TestApp['app'],
  token: string,
  skillKey: string,
  policyVersion: string,
) {
  const response = await app.request(`/v1/skills/${encodeURIComponent(skillKey)}/drafts`, {
    method: 'POST',
    headers: authHeaders(token),
    body: JSON.stringify({
      author: 'pablo',
      artifact: { content: `# ${skillKey}`, original_path: `skills/${skillKey.replaceAll(':', '-')}.md` },
      governance: { policy_version: policyVersion },
    }),
  });
  expect(response.status).toBe(200);
}

type GateHintsResponse = {
  publication_urn: string;
  policy_version: string | null;
  gates: Array<{
    gate: string;
    operation: string;
    applicable: boolean;
    satisfied: boolean;
    reason: string;
  }>;
  would_publish: boolean;
  would_certify: boolean;
};

async function getGateHints(app: TestApp['app'], skillKey: string): Promise<GateHintsResponse> {
  const response = await app.request(
    `/v1/skills/${encodeURIComponent(skillKey)}/versions/1/gate-hints`,
  );
  expect(response.status).toBe(200);
  return (await response.json()) as GateHintsResponse;
}

function casObjectPath(objectsDir: string, sha256: string) {
  return path.join(objectsDir, sha256.slice(0, 2), sha256);
}

const TRIVIAL_TURTLE = `@prefix sh: <http://www.w3.org/ns/shacl#> .

<urn:policy:gate-details> a sh:NodeShape ;
    sh:targetClass <urn:sg:entity-type:SKILL_VERSION> ;
    sh:property [ sh:path <urn:sg:property:nonexistent> ; sh:minCount 0 ] .
`;

const LEGACY_MINIMAL_SHAPES = [
  { id: 'policy/gate-details', target: { entity_type: 'SKILL_VERSION' } },
];

const ALL_GATES_TRUE = {
  require_human_review: true,
  require_validation: true,
  require_signature: true,
  require_trusted_publisher: true,
  require_build_provenance: true,
  require_sbom: true,
  require_pqc_signature: true,
  required_ontology_version: 'gate-details-ontology/v1',
};

describe('policy package gate details', () => {
  it('returns normalized gates for authored Turtle policies on POST, GET, and list', async () => {
    const { app, token } = await buildTestApp();
    const policyVersion = 'turtle-gate-details-all/v1';
    const response = await postPolicy(app, token, {
      policy_version: policyVersion,
      author: 'pablo',
      description: 'all lifecycle gates declared at the Turtle envelope level',
      shapes_format: 'shacl-turtle',
      shapes: TRIVIAL_TURTLE,
      ...ALL_GATES_TRUE,
    });
    expect(response.status).toBe(201);
    const body = (await response.json()) as { policy_package: unknown; created: boolean };
    expect(body.created).toBe(true);
    const created = PolicyPackageDetailsSchema.parse(body.policy_package);
    expect(created.policy_version).toBe(policyVersion);
    expect(created.shapes_format).toBe('shacl-turtle');
    expect(created.gates).toEqual(ALL_GATES_TRUE);

    const got = await getPolicy(app, policyVersion);
    expect(got.gates).toEqual(created.gates);
    expect(got.gates).toEqual(ALL_GATES_TRUE);

    const listed = findListedPolicy(await listPolicies(app), policyVersion);
    expect(listed.gates).toEqual(created.gates);
  });

  it('normalizes legacy JSON gates declared inside the shape document and defaults undeclared gates', async () => {
    const { app, token } = await buildTestApp();
    const declaredVersion = 'legacy-gate-details-declared/v1';
    const declaredResponse = await postPolicy(app, token, {
      policy_version: declaredVersion,
      author: 'pablo',
      shapes: {
        shapes: LEGACY_MINIMAL_SHAPES,
        ...ALL_GATES_TRUE,
      },
    });
    expect(declaredResponse.status).toBe(201);
    const declaredBody = (await declaredResponse.json()) as {
      policy_package: unknown;
      created: boolean;
    };
    const declared = PolicyPackageDetailsSchema.parse(declaredBody.policy_package);
    expect(declared.shapes_format).toBe('legacy-json-v1');
    expect(declared.gates).toEqual(ALL_GATES_TRUE);
    expect((await getPolicy(app, declaredVersion)).gates).toEqual(ALL_GATES_TRUE);

    const partialVersion = 'legacy-gate-details-partial/v1';
    const partialResponse = await postPolicy(app, token, {
      policy_version: partialVersion,
      author: 'pablo',
      shapes: {
        shapes: LEGACY_MINIMAL_SHAPES,
        require_human_review: true,
        require_build_provenance: true,
        require_pqc_signature: false,
      },
    });
    expect(partialResponse.status).toBe(201);
    const partialBody = (await partialResponse.json()) as {
      policy_package: unknown;
      created: boolean;
    };
    const partial = PolicyPackageDetailsSchema.parse(partialBody.policy_package);
    const expectedPartial = {
      require_human_review: true,
      require_validation: false,
      require_signature: false,
      require_trusted_publisher: false,
      require_build_provenance: true,
      require_sbom: false,
      require_pqc_signature: false,
      required_ontology_version: null,
    };
    expect(partial.gates).toEqual(expectedPartial);
    expect((await getPolicy(app, partialVersion)).gates).toEqual(expectedPartial);
    expect(findListedPolicy(await listPolicies(app), partialVersion).gates).toEqual(expectedPartial);
  });

  it('includes normalized gates on idempotent re-registration for both formats', async () => {
    const { app, token } = await buildTestApp();
    const turtleVersion = 'turtle-gate-details-idempotent/v1';
    const turtleBody = {
      policy_version: turtleVersion,
      author: 'pablo',
      shapes_format: 'shacl-turtle',
      shapes: TRIVIAL_TURTLE,
      ...ALL_GATES_TRUE,
    };
    const firstTurtle = await postPolicy(app, token, turtleBody);
    expect(firstTurtle.status).toBe(201);
    const firstTurtleBody = (await firstTurtle.json()) as {
      policy_package: unknown;
      created: boolean;
    };
    expect(firstTurtleBody.created).toBe(true);
    const firstTurtleDetails = PolicyPackageDetailsSchema.parse(firstTurtleBody.policy_package);
    expect(firstTurtleDetails.gates).toEqual(ALL_GATES_TRUE);

    const replayTurtle = await postPolicy(app, token, turtleBody);
    expect(replayTurtle.status).toBe(200);
    const replayTurtleBody = (await replayTurtle.json()) as {
      policy_package: unknown;
      created: boolean;
    };
    expect(replayTurtleBody.created).toBe(false);
    const replayTurtleDetails = PolicyPackageDetailsSchema.parse(replayTurtleBody.policy_package);
    expect(replayTurtleDetails.gates).toEqual(ALL_GATES_TRUE);

    const legacyVersion = 'legacy-gate-details-idempotent/v1';
    const legacyBody = {
      policy_version: legacyVersion,
      author: 'pablo',
      shapes: {
        shapes: LEGACY_MINIMAL_SHAPES,
        require_human_review: true,
        required_ontology_version: 'gate-details-ontology/v1',
      },
    };
    const firstLegacy = await postPolicy(app, token, legacyBody);
    expect(firstLegacy.status).toBe(201);
    const replayLegacy = await postPolicy(app, token, legacyBody);
    expect(replayLegacy.status).toBe(200);
    const replayLegacyBody = (await replayLegacy.json()) as {
      policy_package: unknown;
      created: boolean;
    };
    expect(replayLegacyBody.created).toBe(false);
    const replayLegacyDetails = PolicyPackageDetailsSchema.parse(replayLegacyBody.policy_package);
    expect(replayLegacyDetails.gates).toEqual({
      require_human_review: true,
      require_validation: false,
      require_signature: false,
      require_trusted_publisher: false,
      require_build_provenance: false,
      require_sbom: false,
      require_pqc_signature: false,
      required_ontology_version: 'gate-details-ontology/v1',
    });
  });

  it('returns null gates for tampered or missing CAS objects without changing stored graph or gate hints', async () => {
    const { app, deps, token, objectsDir } = await buildTestApp();
    const policyVersion = 'turtle-gate-details-tamper/v1';
    const skillKey = 'skill:policy-gate-details-tamper';
    const createdResponse = await postPolicy(app, token, {
      policy_version: policyVersion,
      author: 'pablo',
      shapes_format: 'shacl-turtle',
      shapes: TRIVIAL_TURTLE,
      ...ALL_GATES_TRUE,
    });
    expect(createdResponse.status).toBe(201);
    const createdBody = (await createdResponse.json()) as {
      policy_package: unknown;
      created: boolean;
    };
    const created = PolicyPackageDetailsSchema.parse(createdBody.policy_package);
    expect(created.gates).toEqual(ALL_GATES_TRUE);

    const objectPath = casObjectPath(objectsDir, created.sha256);
    const originalBytes = await readFile(objectPath);

    await createDraftBoundToPolicy(app, token, skillKey, policyVersion);
    const artifactNodesBefore = await deps.graph.listNodesByType('ARTIFACT');
    const policyNodeBefore = await deps.graph.getNode(created.artifact_urn);
    expect(policyNodeBefore?.properties['required_ontology_version']).toBe(
      ALL_GATES_TRUE.required_ontology_version,
    );
    const hintsIntact = await getGateHints(app, skillKey);
    expect(
      hintsIntact.gates.some(
        (hint) => hint.gate === 'require_human_review' && hint.applicable,
      ),
    ).toBe(true);

    const assertReadsReturnNullGates = async (expectedHints: GateHintsResponse) => {
      const got = await getPolicy(app, policyVersion);
      expect(got.gates).toBeNull();
      const listed = findListedPolicy(await listPolicies(app), policyVersion);
      expect(listed.gates).toBeNull();
      expect(await deps.graph.listNodesByType('ARTIFACT')).toEqual(artifactNodesBefore);
      expect(await deps.graph.getNode(created.artifact_urn)).toEqual(policyNodeBefore);
      expect(await getGateHints(app, skillKey)).toEqual(expectedHints);
    };

    // Tampered bytes that still parse as a valid envelope claiming no gates:
    // digest_verified is false, so the reported gates stay null.
    const tamperedEnvelope = {
      policy_version: policyVersion,
      shapes_format: 'shacl-turtle',
      shapes: TRIVIAL_TURTLE,
      require_human_review: false,
      require_validation: false,
      require_signature: false,
      require_trusted_publisher: false,
      require_build_provenance: false,
      require_sbom: false,
      require_pqc_signature: false,
    };
    const tamperedBytes = Buffer.from(JSON.stringify(tamperedEnvelope), 'utf8');
    await writeFile(objectPath, tamperedBytes);
    const hintsAfterTamper = await getGateHints(app, skillKey);
    expect(hintsAfterTamper.would_publish).toBe(false);
    expect(hintsAfterTamper.would_certify).toBe(false);
    expect(
      hintsAfterTamper.gates.some(
        (hint) => hint.gate === 'required_ontology_version' && hint.applicable && !hint.satisfied,
      ),
    ).toBe(true);
    await assertReadsReturnNullGates(hintsAfterTamper);
    expect(await readFile(objectPath)).toEqual(tamperedBytes);

    // Corrupt bytes that cannot be parsed at all.
    const corruptBytes = Buffer.from('{corrupt policy envelope', 'utf8');
    await writeFile(objectPath, corruptBytes);
    const hintsAfterCorrupt = await getGateHints(app, skillKey);
    await assertReadsReturnNullGates(hintsAfterCorrupt);
    expect(await readFile(objectPath)).toEqual(corruptBytes);

    // Missing CAS object.
    await unlink(objectPath);
    const hintsAfterDelete = await getGateHints(app, skillKey);
    await assertReadsReturnNullGates(hintsAfterDelete);
    await expect(readFile(objectPath)).rejects.toMatchObject({ code: 'ENOENT' });

    // Restoring the original bytes makes reads return the original gates
    // again: reads never repaired or overwrote the object or graph node.
    await writeFile(objectPath, originalBytes);
    expect((await getPolicy(app, policyVersion)).gates).toEqual(ALL_GATES_TRUE);
    expect(findListedPolicy(await listPolicies(app), policyVersion).gates).toEqual(ALL_GATES_TRUE);
    expect(await deps.graph.listNodesByType('ARTIFACT')).toEqual(artifactNodesBefore);
    expect(await getGateHints(app, skillKey)).toEqual(hintsIntact);
  });

  it('returns null gate details and blocks lifecycle decisions for unverified or missing policy bytes', async () => {
    const { app, deps, token, objectsDir } = await buildTestApp();
    const policyVersion = 'legacy-gate-details-mock/v1';
    const skillKey = 'skill:policy-gate-details-mock';
    const createdResponse = await postPolicy(app, token, {
      policy_version: policyVersion,
      author: 'pablo',
      shapes: {
        shapes: LEGACY_MINIMAL_SHAPES,
        require_human_review: true,
        require_validation: true,
      },
    });
    expect(createdResponse.status).toBe(201);
    const createdBody = (await createdResponse.json()) as {
      policy_package: unknown;
      created: boolean;
    };
    const created = PolicyPackageDetailsSchema.parse(createdBody.policy_package);
    const expectedGates = {
      require_human_review: true,
      require_validation: true,
      require_signature: false,
      require_trusted_publisher: false,
      require_build_provenance: false,
      require_sbom: false,
      require_pqc_signature: false,
      required_ontology_version: null,
    };
    expect(created.gates).toEqual(expectedGates);

    const objectPath = casObjectPath(objectsDir, created.sha256);
    const originalBytes = await readFile(objectPath);
    await createDraftBoundToPolicy(app, token, skillKey, policyVersion);
    const artifactNodesBefore = await deps.graph.listNodesByType('ARTIFACT');
    const hintsBefore = await getGateHints(app, skillKey);
    expect(
      hintsBefore.gates.some(
        (hint) =>
          hint.gate === 'require_human_review' &&
          hint.operation === 'publish' &&
          hint.applicable,
      ),
    ).toBe(true);

    const originalGetBySha256 = deps.registryCas.getBySha256;
    let mode: 'digest_unverified' | 'missing' = 'digest_unverified';
    try {
      deps.registryCas.getBySha256 = async (sha256: string) => {
        if (sha256 !== created.sha256) {
          return await originalGetBySha256.call(deps.registryCas, sha256);
        }
        if (mode === 'missing') return null;
        const stored = await originalGetBySha256.call(deps.registryCas, sha256);
        if (!stored) return stored;
        return {
          ...stored,
          digest_verified: false,
          computed_sha256: '0'.repeat(64),
        };
      };

      expect((await getPolicy(app, policyVersion)).gates).toBeNull();
      expect(findListedPolicy(await listPolicies(app), policyVersion).gates).toBeNull();
      expect(await getGateHints(app, skillKey)).toMatchObject({ would_publish: false, would_certify: false });
      expect(await readFile(objectPath)).toEqual(originalBytes);
      expect(await deps.graph.listNodesByType('ARTIFACT')).toEqual(artifactNodesBefore);

      mode = 'missing';
      const hintsWithMissingCas = await getGateHints(app, skillKey);
      expect(hintsWithMissingCas).toMatchObject({ would_publish: false, would_certify: false });
      expect((await getPolicy(app, policyVersion)).gates).toBeNull();
      expect(findListedPolicy(await listPolicies(app), policyVersion).gates).toBeNull();
      expect(await getGateHints(app, skillKey)).toEqual(hintsWithMissingCas);
      expect(await readFile(objectPath)).toEqual(originalBytes);
      expect(await deps.graph.listNodesByType('ARTIFACT')).toEqual(artifactNodesBefore);
    } finally {
      deps.registryCas.getBySha256 = originalGetBySha256;
    }

    expect((await getPolicy(app, policyVersion)).gates).toEqual(expectedGates);
    expect(findListedPolicy(await listPolicies(app), policyVersion).gates).toEqual(expectedGates);
    expect(await getGateHints(app, skillKey)).toEqual(hintsBefore);
  });

  it('does not mutate graph nodes, CAS bytes, or payloads while serving single and list reads', async () => {
    const { app, deps, token, objectsDir } = await buildTestApp();
    const turtleVersion = 'readonly-turtle-gates/v1';
    const legacyVersion = 'readonly-legacy-gates/v1';
    const turtleCreate = await postPolicy(app, token, {
      policy_version: turtleVersion,
      author: 'pablo',
      shapes_format: 'shacl-turtle',
      shapes: TRIVIAL_TURTLE,
      ...ALL_GATES_TRUE,
    });
    expect(turtleCreate.status).toBe(201);
    const turtleBody = (await turtleCreate.json()) as {
      policy_package: unknown;
      created: boolean;
    };
    const turtle = PolicyPackageDetailsSchema.parse(turtleBody.policy_package);

    const legacyCreate = await postPolicy(app, token, {
      policy_version: legacyVersion,
      author: 'pablo',
      shapes: {
        shapes: LEGACY_MINIMAL_SHAPES,
        require_human_review: true,
        require_validation: true,
        required_ontology_version: 'gate-details-ontology/v1',
      },
    });
    expect(legacyCreate.status).toBe(201);
    const legacyBody = (await legacyCreate.json()) as {
      policy_package: unknown;
      created: boolean;
    };
    const legacy = PolicyPackageDetailsSchema.parse(legacyBody.policy_package);

    const artifactNodesBefore = await deps.graph.listNodesByType('ARTIFACT');
    const turtleNodeBefore = await deps.graph.getNode(turtle.artifact_urn);
    const legacyNodeBefore = await deps.graph.getNode(legacy.artifact_urn);
    const turtleBytesBefore = await readFile(casObjectPath(objectsDir, turtle.sha256));
    const legacyBytesBefore = await readFile(casObjectPath(objectsDir, legacy.sha256));

    const writes: string[] = [];
    const originalUpsertNode = deps.graph.upsertNode;
    const originalInsertNodeIfAbsent = deps.graph.insertNodeIfAbsent;
    const originalUpdateNodeIfRevision = deps.graph.updateNodeIfRevision;
    const originalUpsertEdge = deps.graph.upsertEdge;
    const originalPut = deps.registryCas.put;
    deps.graph.upsertNode = async (node) => {
      writes.push('graph.upsertNode');
      return await originalUpsertNode.call(deps.graph, node);
    };
    deps.graph.insertNodeIfAbsent = async (node) => {
      writes.push('graph.insertNodeIfAbsent');
      return await originalInsertNodeIfAbsent.call(deps.graph, node);
    };
    deps.graph.updateNodeIfRevision = async (node, expectedRevision) => {
      writes.push('graph.updateNodeIfRevision');
      return await originalUpdateNodeIfRevision.call(deps.graph, node, expectedRevision);
    };
    deps.graph.upsertEdge = async (edge) => {
      writes.push('graph.upsertEdge');
      return await originalUpsertEdge.call(deps.graph, edge);
    };
    deps.registryCas.put = async (input) => {
      writes.push('cas.put');
      return await originalPut.call(deps.registryCas, input);
    };

    try {
      const firstTurtleGet = await getPolicy(app, turtleVersion);
      const secondTurtleGet = await getPolicy(app, turtleVersion);
      const legacyGet = await getPolicy(app, legacyVersion);
      const firstList = await listPolicies(app);
      const secondList = await listPolicies(app);

      expect(firstTurtleGet.gates).toEqual(ALL_GATES_TRUE);
      expect(secondTurtleGet).toEqual(firstTurtleGet);
      expect(legacyGet.gates).toEqual({
        require_human_review: true,
        require_validation: true,
        require_signature: false,
        require_trusted_publisher: false,
        require_build_provenance: false,
        require_sbom: false,
        require_pqc_signature: false,
        required_ontology_version: 'gate-details-ontology/v1',
      });
      expect(findListedPolicy(firstList, turtleVersion).gates).toEqual(ALL_GATES_TRUE);
      expect(secondList).toEqual(firstList);
    } finally {
      deps.graph.upsertNode = originalUpsertNode;
      deps.graph.insertNodeIfAbsent = originalInsertNodeIfAbsent;
      deps.graph.updateNodeIfRevision = originalUpdateNodeIfRevision;
      deps.graph.upsertEdge = originalUpsertEdge;
      deps.registryCas.put = originalPut;
    }

    expect(writes).toEqual([]);
    expect(await deps.graph.listNodesByType('ARTIFACT')).toEqual(artifactNodesBefore);
    expect(await deps.graph.getNode(turtle.artifact_urn)).toEqual(turtleNodeBefore);
    expect(await deps.graph.getNode(legacy.artifact_urn)).toEqual(legacyNodeBefore);
    expect(await readFile(casObjectPath(objectsDir, turtle.sha256))).toEqual(turtleBytesBefore);
    expect(await readFile(casObjectPath(objectsDir, legacy.sha256))).toEqual(legacyBytesBefore);
  });
});
