import { afterEach, describe, expect, it } from 'vitest';
import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { createServer } from 'node:http';
import * as os from 'node:os';
import * as path from 'node:path';

import { buildAppDependencies } from '../../src/app/dependencies.js';
import { buildApp } from '../../src/app/server.js';
import { loadEnv } from '../../src/infrastructure/config/env.js';

const tempDirs: string[] = [];

afterEach(async () => {
  for (const dir of tempDirs.splice(0)) {
    await rm(dir, { recursive: true, force: true });
  }
});

async function buildTestApp(extraEnv: Record<string, string> = {}) {
  const objectsDir = await mkdtemp(path.join(os.tmpdir(), 'signet-ontology-version-policy-'));
  tempDirs.push(objectsDir);
  const env = loadEnv({
    NODE_ENV: 'test',
    LOG_LEVEL: 'silent',
    DATABASE_URL: ':memory:',
    REGISTRY_GRAPH_BACKEND: 'memory',
    REGISTRY_OBJECTS_DIR: objectsDir,
    ...extraEnv,
  });
  const deps = buildAppDependencies(env);
  await deps.ready();
  const { token } = await deps.apiKeys.create({ owner_label: 'Ontology Version Policy Writer' });
  return { app: buildApp(deps), deps, objectsDir, token };
}

type TestDeps = Awaited<ReturnType<typeof buildTestApp>>['deps'];
type JsonObject = Record<string, unknown>;

type TestAppLike = {
  request: (input: string, init?: RequestInit) => Response | Promise<Response>;
};

type VersionDetails = {
  skill_version?: { urn: string; properties: JsonObject };
  agent_version?: { urn: string; properties: JsonObject };
  governance_artifacts?: Array<{ role: string; artifact_urn: string; sha256?: string }>;
};

type OperationBody = {
  task: { task: { urn: string; properties: JsonObject } };
  result: VersionDetails;
};

type GateHintsBody = {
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

type OntologyPackageDetails = {
  artifact_urn: string;
  sha256: string;
  canonical_rdf_sha256: string;
  ontology_version: string;
  ontology_kind: 'skill_area' | 'registry_shape';
};

type CertificationEvidence = {
  sha256: string;
  bytes: Buffer;
  payload: JsonObject;
};

const REQUIRED_ONTOLOGY_VERSION = 'skill-area/required-v1';
const ALTERNATE_ONTOLOGY_VERSION = 'skill-area/alternate-v1';
const REGISTRY_SHAPE_VERSION = 'registry-shape/required-v1';
const AUTHOR = 'ontology-policy-author';

const SKILL_SHAPES = [{ id: 'policy/ontology-version-skill', target: { entity_type: 'SKILL_VERSION' } }];
const AGENT_TURTLE = `@prefix sh: <http://www.w3.org/ns/shacl#> .

<urn:policy:ontology-version-agent> a sh:NodeShape ;
    sh:targetClass <urn:sg:entity-type:AGENT_VERSION> ;
    sh:property [
        sh:path <urn:sg:property:description> ;
        sh:minCount 0 ;
        sh:message "placeholder_shape_never_fires" ;
    ] .
`;

const OWL_SKILL_AREA = `@prefix owl: <http://www.w3.org/2002/07/owl#> .
@prefix rdfs: <http://www.w3.org/2000/01/rdf-schema#> .

<urn:example:skill-area:ontology> a owl:Ontology .
<urn:example:skill-area:analysis> a owl:Class ; rdfs:label "Analysis" .
`;

function authHeaders(token: string) {
  return { 'content-type': 'application/json', Authorization: `Bearer ${token}` };
}

async function postJson(
  app: TestAppLike,
  token: string,
  input: string,
  body: JsonObject,
): Promise<Response> {
  return await app.request(input, {
    method: 'POST',
    headers: authHeaders(token),
    body: JSON.stringify(body),
  });
}

async function createLegacyPolicy(
  app: TestAppLike,
  token: string,
  policyVersion: string,
  requiredOntologyVersion?: string,
) {
  const res = await postJson(app, token, '/v1/policy-packages', {
    policy_version: policyVersion,
    author: AUTHOR,
    shapes: {
      shapes: SKILL_SHAPES,
      ...(requiredOntologyVersion ? { required_ontology_version: requiredOntologyVersion } : {}),
    },
  });
  expect(res.status).toBe(201);
  return (await res.json()) as { policy_package: JsonObject; created: boolean };
}

async function createTurtlePolicy(
  app: TestAppLike,
  token: string,
  policyVersion: string,
  requiredOntologyVersion = REQUIRED_ONTOLOGY_VERSION,
) {
  const res = await postJson(app, token, '/v1/policy-packages', {
    policy_version: policyVersion,
    author: AUTHOR,
    shapes_format: 'shacl-turtle',
    shapes: AGENT_TURTLE,
    required_ontology_version: requiredOntologyVersion,
  });
  expect(res.status).toBe(201);
  return (await res.json()) as { policy_package: JsonObject; created: boolean };
}

async function registerOntology(
  app: TestAppLike,
  token: string,
  ontologyVersion: string,
  kind: 'skill_area' | 'registry_shape' = 'skill_area',
): Promise<OntologyPackageDetails> {
  const res = await postJson(app, token, '/v1/ontology-packages', {
    ontology_version: ontologyVersion,
    author: AUTHOR,
    ontology: {
      kind,
      concepts: [{ id: 'analysis', label: 'Analysis' }],
      disjoint: [],
    },
  });
  expect(res.status).toBe(201);
  const body = (await res.json()) as { ontology_package: OntologyPackageDetails };
  expect(body.ontology_package).toMatchObject({ ontology_version: ontologyVersion, ontology_kind: kind });
  return body.ontology_package;
}

function skillPath(skillKey: string, version = 1) {
  return `/v1/skills/${encodeURIComponent(skillKey)}/versions/${version}`;
}

function agentPath(agentKey: string, version = 1) {
  return `/v1/agents/${encodeURIComponent(agentKey)}/versions/${version}`;
}

function casObjectPath(objectsDir: string, sha256: string) {
  return path.join(objectsDir, sha256.slice(0, 2), sha256);
}

async function draftSkill(
  app: TestAppLike,
  token: string,
  skillKey: string,
  governance: JsonObject = {},
  capabilityClaims?: string[],
) {
  const res = await postJson(app, token, `/v1/skills/${encodeURIComponent(skillKey)}/drafts`, {
    author: AUTHOR,
    artifact: {
      content: `# ${skillKey}`,
      original_path: `skills/${skillKey.replaceAll(':', '-')}.md`,
    },
    governance,
    ...(capabilityClaims ? { capability_claims: capabilityClaims } : {}),
  });
  expect(res.status).toBe(200);
  return (await res.json()) as OperationBody;
}

async function createAgent(app: TestAppLike, token: string, agentKey: string) {
  const res = await postJson(app, token, '/v1/agents', {
    agent_key: agentKey,
    source_path: `agents/${agentKey.replaceAll(':', '-')}.md`,
    artifact: {
      content: `# ${agentKey} v1`,
      original_path: `agents/${agentKey.replaceAll(':', '-')}.md`,
    },
  });
  expect(res.status).toBe(201);
}

async function draftAgent(
  app: TestAppLike,
  token: string,
  agentKey: string,
  version: number,
  governance: JsonObject,
) {
  const res = await postJson(app, token, `/v1/agents/${encodeURIComponent(agentKey)}/drafts`, {
    author: AUTHOR,
    artifact: {
      content: `# ${agentKey} v${version}`,
      original_path: `agents/${agentKey.replaceAll(':', '-')}.md`,
    },
    governance,
  });
  expect(res.status).toBe(200);
  const body = (await res.json()) as OperationBody;
  expect(body.result.agent_version?.properties['version']).toBe(version);
  return body;
}

async function versionAction(
  app: TestAppLike,
  token: string,
  basePath: string,
  action: string,
  governance?: JsonObject,
): Promise<Response> {
  return await postJson(app, token, `${basePath}/${action}`, {
    author: AUTHOR,
    ...(governance ? { governance } : {}),
  });
}

async function validateAndPublish(
  app: TestAppLike,
  token: string,
  basePath: string,
  expectedOntologyVersion?: string,
) {
  const validate = await versionAction(app, token, basePath, 'validate');
  expect(validate.status).toBe(200);
  const validated = (await validate.json()) as OperationBody;
  const validatedVersion = validated.result.skill_version ?? validated.result.agent_version;
  expect(validatedVersion?.properties['lifecycle_status']).toBe('validated');
  if (expectedOntologyVersion) {
    expect(validatedVersion?.properties['ontology_version']).toBe(expectedOntologyVersion);
  }

  const publish = await versionAction(app, token, basePath, 'publish');
  expect(publish.status).toBe(200);
  const published = (await publish.json()) as OperationBody;
  const publishedVersion = published.result.skill_version ?? published.result.agent_version;
  expect(publishedVersion?.properties['lifecycle_status']).toBe('published');
  return published;
}

async function getGateHints(app: TestAppLike, basePath: string): Promise<GateHintsBody> {
  const res = await app.request(`${basePath}/gate-hints`);
  expect(res.status).toBe(200);
  return (await res.json()) as GateHintsBody;
}

function gateHint(hints: GateHintsBody, gate = 'required_ontology_version', operation = 'certify') {
  const found = hints.gates.find((entry) => entry.gate === gate && entry.operation === operation);
  if (!found) throw new Error(`Expected gate hint ${gate}/${operation}`);
  return found;
}

async function readCertificationEvidence(
  deps: TestDeps,
  publicationUrn: string,
): Promise<CertificationEvidence[]> {
  const edges = await deps.graph.listEdgesFrom(publicationUrn, 'sg:certificationEvidence');
  expect(edges.length).toBeGreaterThan(0);
  const evidence: CertificationEvidence[] = [];
  for (const edge of edges) {
    const node = await deps.graph.getNode(edge.to_urn);
    expect(node).not.toBeNull();
    const sha256 = node?.properties['sha256'];
    expect(sha256).toEqual(expect.any(String));
    const stored = await deps.registryCas.getBySha256(sha256 as string);
    expect(stored).not.toBeNull();
    expect(stored?.digest_verified).toBe(true);
    expect(stored?.computed_sha256).toBe(sha256);
    const bytes = Buffer.from(stored?.bytes ?? []);
    const document = JSON.parse(bytes.toString('utf8')) as { payload: JsonObject };
    evidence.push({ sha256: sha256 as string, bytes, payload: document.payload });
  }
  return evidence;
}

async function expectPackageEvidence(
  deps: TestDeps,
  publicationUrn: string,
  ontologyPackage: OntologyPackageDetails,
  recertification = false,
) {
  const entries = await readCertificationEvidence(deps, publicationUrn);
  const evidence = entries.find((entry) => (entry.payload['recertification'] === true) === recertification);
  expect(evidence).toBeDefined();
  expect(evidence?.payload).toMatchObject({
    ontology_version: ontologyPackage.ontology_version,
    ontology_package_artifact_urn: ontologyPackage.artifact_urn,
    ontology_package_sha256: ontologyPackage.sha256,
    ontology_canonical_rdf_sha256: ontologyPackage.canonical_rdf_sha256,
  });
  expect(evidence?.sha256).toMatch(/^[0-9a-f]{64}$/);

  const packageBytes = await deps.registryCas.getBySha256(ontologyPackage.sha256);
  expect(packageBytes?.digest_verified).toBe(true);
  expect(packageBytes?.record.sha256).toBe(ontologyPackage.sha256);
  const canonicalBytes = await deps.registryCas.getBySha256(ontologyPackage.canonical_rdf_sha256);
  expect(canonicalBytes?.digest_verified).toBe(true);
  expect(canonicalBytes?.record.sha256).toBe(ontologyPackage.canonical_rdf_sha256);
  return evidence!;
}

async function expectTaskUsedPackage(deps: TestDeps, taskUrn: string, ontologyPackage: OntologyPackageDetails) {
  const edges = await deps.graph.listEdgesFrom(taskUrn, 'prov:used');
  expect(edges.map((edge) => edge.to_urn)).toContain(ontologyPackage.artifact_urn);
}

async function evidenceGraphSnapshot(deps: TestDeps, publicationUrn: string) {
  const [artifacts, deFactoTerms, tasks, validationEdges] = await Promise.all([
    deps.graph.listNodesByType('ARTIFACT'),
    deps.graph.listNodesByType('DEFACTO_TERM'),
    deps.graph.listNodesByType('TASK'),
    deps.graph.listEdgesFrom(publicationUrn, 'sg:validatedBy'),
  ]);
  return {
    artifacts: artifacts.map((node) => node.urn).sort(),
    deFactoTerms: deFactoTerms.map((node) => node.urn).sort(),
    tasks: tasks.map((node) => node.urn).sort(),
    validationEdges: validationEdges.map((edge) => edge.to_urn).sort(),
  };
}

async function expectPublishedWithoutCertification(
  app: TestAppLike,
  deps: TestDeps,
  basePath: string,
  publicationUrn: string,
) {
  let properties: JsonObject | undefined;
  const details = await app.request(basePath);
  if (details.status === 200) {
    const body = (await details.json()) as { skill_version?: { properties: JsonObject }; agent_version?: { properties: JsonObject } };
    properties = body.skill_version?.properties ?? body.agent_version?.properties;
  } else {
    const list = await app.request(basePath.replace(/\/versions\/\d+$/, '/versions'));
    expect(list.status).toBe(200);
    const body = (await list.json()) as {
      versions: Array<{ skill_version?: { urn: string; properties: JsonObject }; agent_version?: { urn: string; properties: JsonObject } }>;
    };
    const version = body.versions.find((entry) => (entry.skill_version?.urn ?? entry.agent_version?.urn) === publicationUrn);
    properties = version?.skill_version?.properties ?? version?.agent_version?.properties;
  }
  expect(properties).toMatchObject({ lifecycle_status: 'published' });
  expect(properties?.['certified']).not.toBe(true);
  expect(properties?.['certified_at']).toBeUndefined();
  expect(properties?.['certification_ontology_version']).toBeUndefined();
  expect(await deps.graph.listEdgesFrom(publicationUrn, 'sg:certificationEvidence')).toHaveLength(0);
}

describe('required ontology version certification policy', () => {
  it('certifies a matching legacy-policy skill, records immutable evidence, and rejects a recertify rebind', async () => {
    const { app, token, deps } = await buildTestApp();
    const ontologyPackage = await registerOntology(app, token, REQUIRED_ONTOLOGY_VERSION);
    await registerOntology(app, token, ALTERNATE_ONTOLOGY_VERSION);
    await createLegacyPolicy(app, token, 'ontology-required/skill-v1', REQUIRED_ONTOLOGY_VERSION);
    const skillKey = 'skill:ontology-required';
    const publicationUrn = 'urn:sg:skill-version:skill:ontology-required@v1';
    const basePath = skillPath(skillKey);
    await draftSkill(app, token, skillKey, {
      policy_version: 'ontology-required/skill-v1',
      ontology_version: REQUIRED_ONTOLOGY_VERSION,
    });
    const published = await validateAndPublish(app, token, basePath, REQUIRED_ONTOLOGY_VERSION);

    const publishedHints = await getGateHints(app, basePath);
    expect(publishedHints).toMatchObject({ would_publish: true, would_certify: true });
    expect(gateHint(publishedHints)).toMatchObject({ applicable: true, satisfied: true });
    expect(gateHint(publishedHints).reason).toContain(REQUIRED_ONTOLOGY_VERSION);

    const certify = await versionAction(app, token, basePath, 'certify');
    expect(certify.status).toBe(200);
    const certified = (await certify.json()) as OperationBody;
    const certifiedProperties = certified.result.skill_version!.properties;
    expect(certifiedProperties).toMatchObject({
      lifecycle_status: 'certified',
      certified: true,
      ontology_version: REQUIRED_ONTOLOGY_VERSION,
      certification_ontology_version: REQUIRED_ONTOLOGY_VERSION,
    });
    expect(typeof certifiedProperties['certified_at']).toBe('string');
    const certificationEvidence = await expectPackageEvidence(deps, publicationUrn, ontologyPackage);
    await expectTaskUsedPackage(deps, certified.task.task.urn, ontologyPackage);

    const renew = await versionAction(app, token, basePath, 'recertify');
    expect(renew.status).toBe(200);
    const renewed = (await renew.json()) as OperationBody;
    const renewedProperties = renewed.result.skill_version!.properties;
    const certifiedAtAfterRenewal = renewedProperties['certified_at'];
    expect(certifiedAtAfterRenewal).toEqual(expect.any(String));
    expect(renewedProperties).toMatchObject({
      lifecycle_status: 'certified',
      certified: true,
      ontology_version: REQUIRED_ONTOLOGY_VERSION,
      certification_ontology_version: REQUIRED_ONTOLOGY_VERSION,
    });
    const renewalEvidence = await expectPackageEvidence(deps, publicationUrn, ontologyPackage, true);
    await expectTaskUsedPackage(deps, renewed.task.task.urn, ontologyPackage);

    const blocked = await versionAction(app, token, basePath, 'recertify', {
      ontology_version: ALTERNATE_ONTOLOGY_VERSION,
    });
    expect(blocked.status).toBe(409);
    await expect(blocked.json()).resolves.toMatchObject({
      error: { code: 'SKILL_VERSION_ONTOLOGY_VERSION_REQUIRED' },
    });

    const details = await app.request(basePath);
    expect(details.status).toBe(200);
    const detailsBody = (await details.json()) as { skill_version: { properties: JsonObject } };
    expect(detailsBody.skill_version.properties).toMatchObject({
      lifecycle_status: 'certified',
      certified: true,
      ontology_version: REQUIRED_ONTOLOGY_VERSION,
      certification_ontology_version: REQUIRED_ONTOLOGY_VERSION,
      certified_at: certifiedAtAfterRenewal,
    });

    // The rejected renewal writes no evidence and does not alter either
    // previously committed certification-evidence object.
    const afterRejectedRenewal = await readCertificationEvidence(deps, publicationUrn);
    expect(afterRejectedRenewal).toHaveLength(2);
    expect(afterRejectedRenewal.find((entry) => entry.sha256 === certificationEvidence.sha256)?.bytes.equals(certificationEvidence.bytes)).toBe(true);
    expect(afterRejectedRenewal.find((entry) => entry.sha256 === renewalEvidence.sha256)?.bytes.equals(renewalEvidence.bytes)).toBe(true);
    expect(published.result.skill_version?.urn).toBe(publicationUrn);
  });

  it('keeps publish available but rejects certify for a wrong or absent validated ontology', async () => {
    const { app, token } = await buildTestApp();
    await registerOntology(app, token, REQUIRED_ONTOLOGY_VERSION);
    await registerOntology(app, token, ALTERNATE_ONTOLOGY_VERSION);
    await createLegacyPolicy(app, token, 'ontology-required/skill-negative-v1', REQUIRED_ONTOLOGY_VERSION);

    const cases = [
      {
        skillKey: 'skill:ontology-wrong-version',
        ontologyVersion: ALTERNATE_ONTOLOGY_VERSION,
        reason: `validated ontology ${ALTERNATE_ONTOLOGY_VERSION} does not satisfy required ontology ${REQUIRED_ONTOLOGY_VERSION}`,
      },
      {
        skillKey: 'skill:ontology-missing-binding',
        ontologyVersion: undefined,
        reason: 'no ontology_version is bound to the validated publication',
      },
    ];

    for (const testCase of cases) {
      const basePath = skillPath(testCase.skillKey);
      await draftSkill(app, token, testCase.skillKey, {
        policy_version: 'ontology-required/skill-negative-v1',
        ...(testCase.ontologyVersion ? { ontology_version: testCase.ontologyVersion } : {}),
      });

      const hintsBeforePublish = await getGateHints(app, basePath);
      expect(hintsBeforePublish).toMatchObject({ would_publish: true, would_certify: false });
      expect(gateHint(hintsBeforePublish)).toMatchObject({ applicable: true, satisfied: false });
      expect(gateHint(hintsBeforePublish).reason).toContain(testCase.reason);

      await validateAndPublish(app, token, basePath, testCase.ontologyVersion);
      const hintsAfterPublish = await getGateHints(app, basePath);
      expect(hintsAfterPublish).toMatchObject({ would_publish: true, would_certify: false });
      expect(gateHint(hintsAfterPublish)).toMatchObject({ applicable: true, satisfied: false });

      const certify = await versionAction(app, token, basePath, 'certify');
      expect(certify.status).toBe(409);
      await expect(certify.json()).resolves.toMatchObject({
        error: { code: 'SKILL_VERSION_ONTOLOGY_VERSION_REQUIRED' },
      });
    }
  });

  it('rejects a required registry_shape package with the skill gate conflict code', async () => {
    const { app, token } = await buildTestApp();
    await registerOntology(app, token, REGISTRY_SHAPE_VERSION, 'registry_shape');
    await createLegacyPolicy(app, token, 'ontology-required/registry-shape-v1', REGISTRY_SHAPE_VERSION);
    const skillKey = 'skill:ontology-wrong-kind';
    const basePath = skillPath(skillKey);
    await draftSkill(app, token, skillKey, {
      policy_version: 'ontology-required/registry-shape-v1',
      ontology_version: REGISTRY_SHAPE_VERSION,
    });
    await validateAndPublish(app, token, basePath, REGISTRY_SHAPE_VERSION);

    const hints = await getGateHints(app, basePath);
    expect(hints).toMatchObject({ would_publish: true, would_certify: false });
    expect(gateHint(hints).satisfied).toBe(false);
    expect(gateHint(hints).reason).toContain('not a skill-area ontology');

    const certify = await versionAction(app, token, basePath, 'certify');
    expect(certify.status).toBe(409);
    await expect(certify.json()).resolves.toMatchObject({
      error: { code: 'SKILL_VERSION_ONTOLOGY_VERSION_REQUIRED' },
    });
  });

  it('accepts a Turtle envelope gate and enforces it for matching and mismatched agent v2 drafts', async () => {
    const { app, token, deps } = await buildTestApp();
    const requiredPackage = await registerOntology(app, token, REQUIRED_ONTOLOGY_VERSION);
    await registerOntology(app, token, ALTERNATE_ONTOLOGY_VERSION);
    await createTurtlePolicy(app, token, 'ontology-required/agent-v1');

    const matchingKey = 'agent:ontology-required';
    const publicationUrn = 'urn:sg:agent-version:agent:ontology-required@v2';
    const basePath = agentPath(matchingKey, 2);
    await createAgent(app, token, matchingKey);
    await draftAgent(app, token, matchingKey, 2, {
      policy_version: 'ontology-required/agent-v1',
      ontology_version: REQUIRED_ONTOLOGY_VERSION,
    });
    await validateAndPublish(app, token, basePath, REQUIRED_ONTOLOGY_VERSION);

    const hints = await getGateHints(app, basePath);
    expect(hints).toMatchObject({ would_publish: true, would_certify: true });
    expect(gateHint(hints)).toMatchObject({ applicable: true, satisfied: true });
    const certify = await versionAction(app, token, basePath, 'certify');
    expect(certify.status).toBe(200);
    const certified = (await certify.json()) as OperationBody;
    expect(certified.result.agent_version?.properties).toMatchObject({
      version: 2,
      lifecycle_status: 'certified',
      ontology_version: REQUIRED_ONTOLOGY_VERSION,
      certification_ontology_version: REQUIRED_ONTOLOGY_VERSION,
    });
    await expectPackageEvidence(deps, publicationUrn, requiredPackage);
    await expectTaskUsedPackage(deps, certified.task.task.urn, requiredPackage);

    const mismatchedKey = 'agent:ontology-mismatch';
    const mismatchedPath = agentPath(mismatchedKey, 2);
    await createAgent(app, token, mismatchedKey);
    await draftAgent(app, token, mismatchedKey, 2, {
      policy_version: 'ontology-required/agent-v1',
      ontology_version: ALTERNATE_ONTOLOGY_VERSION,
    });
    await validateAndPublish(app, token, mismatchedPath, ALTERNATE_ONTOLOGY_VERSION);

    const mismatchedHints = await getGateHints(app, mismatchedPath);
    expect(mismatchedHints).toMatchObject({ would_publish: true, would_certify: false });
    expect(gateHint(mismatchedHints)).toMatchObject({ applicable: true, satisfied: false });
    const blocked = await versionAction(app, token, mismatchedPath, 'certify');
    expect(blocked.status).toBe(409);
    await expect(blocked.json()).resolves.toMatchObject({
      error: { code: 'AGENT_VERSION_ONTOLOGY_VERSION_REQUIRED' },
    });
  });

  it('rejects misplaced and malformed required_ontology_version fields at the policy API boundary', async () => {
    const { app, token } = await buildTestApp();
    const invalidPolicies = [
      {
        label: 'top-level field on a legacy policy',
        body: {
          policy_version: 'invalid-legacy-envelope-v1',
          shapes: { shapes: SKILL_SHAPES },
          required_ontology_version: REQUIRED_ONTOLOGY_VERSION,
        },
        code: 'VALIDATION_ERROR',
      },
      {
        label: 'non-string legacy field',
        body: {
          policy_version: 'invalid-legacy-type-v1',
          shapes: { shapes: SKILL_SHAPES, required_ontology_version: 42 },
        },
        code: 'POLICY_PACKAGE_INVALID',
      },
      {
        label: 'overlength legacy field',
        body: {
          policy_version: 'invalid-legacy-length-v1',
          shapes: { shapes: SKILL_SHAPES, required_ontology_version: 'x'.repeat(201) },
        },
        code: 'POLICY_PACKAGE_INVALID',
      },
      {
        label: 'non-string Turtle field',
        body: {
          policy_version: 'invalid-turtle-type-v1',
          shapes_format: 'shacl-turtle',
          shapes: AGENT_TURTLE,
          required_ontology_version: 42,
        },
        code: 'VALIDATION_ERROR',
      },
      {
        label: 'overlength Turtle field',
        body: {
          policy_version: 'invalid-turtle-length-v1',
          shapes_format: 'shacl-turtle',
          shapes: AGENT_TURTLE,
          required_ontology_version: 'x'.repeat(201),
        },
        code: 'VALIDATION_ERROR',
      },
    ];

    for (const testCase of invalidPolicies) {
      const res = await postJson(app, token, '/v1/policy-packages', {
        author: AUTHOR,
        ...testCase.body,
      });
      expect(res.status, testCase.label).toBe(400);
      await expect(res.json(), testCase.label).resolves.toMatchObject({ error: { code: testCase.code } });
    }

    const validPolicyVersion = 'valid-turtle-ontology-policy-v1';
    const valid = await createTurtlePolicy(app, token, validPolicyVersion);
    expect(valid).toMatchObject({ created: true });
    expect(valid.policy_package['shapes_format']).toBe('shacl-turtle');
    expect(valid.policy_package['shapes']).toBe(AGENT_TURTLE);
  });

  it('preserves default hint and recertify behavior when the policy omits the field', async () => {
    const { app, token } = await buildTestApp();
    await registerOntology(app, token, REQUIRED_ONTOLOGY_VERSION);
    await createLegacyPolicy(app, token, 'ontology-default/compatibility-v1');
    const skillKey = 'skill:ontology-default';
    const basePath = skillPath(skillKey);
    await draftSkill(app, token, skillKey, {
      policy_version: 'ontology-default/compatibility-v1',
      ontology_version: REQUIRED_ONTOLOGY_VERSION,
    });
    await validateAndPublish(app, token, basePath, REQUIRED_ONTOLOGY_VERSION);

    const hints = await getGateHints(app, basePath);
    expect(gateHint(hints)).toEqual({
      gate: 'required_ontology_version',
      operation: 'certify',
      applicable: false,
      satisfied: true,
      reason: 'policy does not configure this gate',
    });
    expect(hints).toMatchObject({ would_publish: true, would_certify: true });

    const certify = await versionAction(app, token, basePath, 'certify');
    expect(certify.status).toBe(200);
    const recertify = await versionAction(app, token, basePath, 'recertify', {
      ontology_version: REQUIRED_ONTOLOGY_VERSION,
    });
    expect(recertify.status).toBe(200);
    const renewed = (await recertify.json()) as OperationBody;
    expect(renewed.result.skill_version?.properties).toMatchObject({
      lifecycle_status: 'certified',
      certified: true,
      ontology_version: REQUIRED_ONTOLOGY_VERSION,
      certification_ontology_version: REQUIRED_ONTOLOGY_VERSION,
    });
    expect(renewed.task.task.properties['operation']).toBe('recertify');
    expect(renewed.task.task.properties['status']).toBe('completed');
  });

  it('rejects a gated certification when a late-registered ontology invalidates previously unresolved claims', async () => {
    const { app, token, deps } = await buildTestApp();
    const policyVersion = 'ontology-required/late-package-v1';
    const skillKey = 'skill:ontology-late-package';
    const publicationUrn = 'urn:sg:skill-version:skill:ontology-late-package@v1';
    const basePath = skillPath(skillKey);

    // Legacy validation fails soft while the required package is absent, so
    // this claim reaches publication without being checked against v1.
    await createLegacyPolicy(app, token, policyVersion, REQUIRED_ONTOLOGY_VERSION);
    await draftSkill(
      app,
      token,
      skillKey,
      {
        policy_version: policyVersion,
        ontology_version: REQUIRED_ONTOLOGY_VERSION,
      },
      ['not-bound'],
    );
    await validateAndPublish(app, token, basePath, REQUIRED_ONTOLOGY_VERSION);

    await registerOntology(app, token, REQUIRED_ONTOLOGY_VERSION);

    const beforeHints = await evidenceGraphSnapshot(deps, publicationUrn);
    const hints = await getGateHints(app, basePath);
    expect(hints).toMatchObject({ would_publish: true, would_certify: false });
    expect(gateHint(hints)).toMatchObject({ applicable: true, satisfied: false });
    expect(gateHint(hints).reason).toContain('not-bound');
    expect(await evidenceGraphSnapshot(deps, publicationUrn)).toEqual(beforeHints);

    const certify = await versionAction(app, token, basePath, 'certify');
    expect(certify.status).toBe(409);
    const failure = (await certify.json()) as { error: { code: string; message: string } };
    expect(failure.error.code).toBe('SKILL_VERSION_ONTOLOGY_VALIDATION_FAILED');
    expect(failure.error.message).toContain('not-bound');

    const details = await app.request(basePath);
    expect(details.status).toBe(200);
    const body = (await details.json()) as { skill_version: { properties: JsonObject } };
    expect(body.skill_version.properties).toMatchObject({
      lifecycle_status: 'published',
      ontology_version: REQUIRED_ONTOLOGY_VERSION,
    });
    expect(body.skill_version.properties['certified']).not.toBe(true);
    expect(body.skill_version.properties['certified_at']).toBeUndefined();
    expect(body.skill_version.properties['certification_ontology_version']).toBeUndefined();
    expect(await deps.graph.listEdgesFrom(publicationUrn, 'sg:certificationEvidence')).toHaveLength(0);
  });

  it('preserves ONTOLOGY_PACKAGE_NOT_FOUND for a missing explicitly required package', async () => {
    const { app, token } = await buildTestApp();
    const missingVersion = 'skill-area/explicitly-missing-v1';
    await createLegacyPolicy(app, token, 'ontology-required/missing-package-v1', missingVersion);
    const skillKey = 'skill:ontology-required-package-missing';
    const basePath = skillPath(skillKey);
    await draftSkill(app, token, skillKey, {
      policy_version: 'ontology-required/missing-package-v1',
      ontology_version: missingVersion,
    });
    await validateAndPublish(app, token, basePath, missingVersion);

    const hints = await getGateHints(app, basePath);
    expect(hints).toMatchObject({ would_publish: true, would_certify: false });
    expect(gateHint(hints).reason).toContain(missingVersion);

    const certify = await versionAction(app, token, basePath, 'certify');
    expect(certify.status).toBe(404);
    await expect(certify.json()).resolves.toMatchObject({
      error: { code: 'ONTOLOGY_PACKAGE_NOT_FOUND' },
    });
  });

  it('fails closed when the required ontology package CAS bytes are tampered with', async () => {
    const { app, token, deps, objectsDir } = await buildTestApp();
    const ontologyPackage = await registerOntology(app, token, REQUIRED_ONTOLOGY_VERSION);
    await createLegacyPolicy(app, token, 'ontology-required/cas-tamper-v1', REQUIRED_ONTOLOGY_VERSION);
    const skillKey = 'skill:ontology-package-tampered';
    const basePath = skillPath(skillKey);
    await draftSkill(app, token, skillKey, {
      policy_version: 'ontology-required/cas-tamper-v1',
      ontology_version: REQUIRED_ONTOLOGY_VERSION,
    });
    await validateAndPublish(app, token, basePath, REQUIRED_ONTOLOGY_VERSION);

    const intactHints = await getGateHints(app, basePath);
    expect(intactHints).toMatchObject({ would_publish: true, would_certify: true });
    expect(gateHint(intactHints).satisfied).toBe(true);

    await writeFile(
      path.join(objectsDir, ontologyPackage.sha256.slice(0, 2), ontologyPackage.sha256),
      'tampered ontology package bytes',
    );
    const tampered = await deps.registryCas.getBySha256(ontologyPackage.sha256);
    expect(tampered?.digest_verified).toBe(false);
    expect(tampered?.computed_sha256).not.toBe(ontologyPackage.sha256);

    const hints = await getGateHints(app, basePath);
    expect(hints).toMatchObject({ would_publish: true, would_certify: false });
    expect(gateHint(hints)).toMatchObject({ applicable: true, satisfied: false });
    expect(gateHint(hints).reason).toContain('unavailable or invalid CAS bytes');

    const certify = await versionAction(app, token, basePath, 'certify');
    expect(certify.status).toBe(409);
    await expect(certify.json()).resolves.toMatchObject({
      error: { code: 'SKILL_VERSION_ONTOLOGY_VERSION_REQUIRED' },
    });
  });

  it('fails closed when a bound gated policy CAS payload is replaced with an ungated document', async () => {
    const { app, token, deps, objectsDir } = await buildTestApp();
    const policyVersion = 'ontology-required/policy-cas-tamper-v1';
    const skillKey = 'skill:gated-policy-tampered';
    const publicationUrn = 'urn:sg:skill-version:skill:gated-policy-tampered@v1';
    const basePath = skillPath(skillKey);
    await registerOntology(app, token, REQUIRED_ONTOLOGY_VERSION);
    await createLegacyPolicy(app, token, policyVersion, REQUIRED_ONTOLOGY_VERSION);
    await draftSkill(app, token, skillKey, {
      policy_version: policyVersion,
      ontology_version: REQUIRED_ONTOLOGY_VERSION,
    });
    await validateAndPublish(app, token, basePath, REQUIRED_ONTOLOGY_VERSION);

    const policyNode = (await deps.graph.listNodesByType('ARTIFACT')).find(
      (node) => node.properties['governance_role'] === 'policy_package' && node.properties['policy_version'] === policyVersion,
    );
    expect(policyNode).toBeDefined();
    const policySha = policyNode?.properties['sha256'];
    expect(policySha).toEqual(expect.any(String));
    const policyObjectPath = casObjectPath(objectsDir, policySha as string);
    const originalPolicyBytes = await readFile(policyObjectPath);

    try {
      await writeFile(
        policyObjectPath,
        JSON.stringify({ policy_version: policyVersion, shapes: { shapes: SKILL_SHAPES } }),
      );
      const hints = await getGateHints(app, basePath);
      expect(hints.would_certify).toBe(false);
      expect(gateHint(hints)).toMatchObject({ applicable: true, satisfied: false });
      expect(gateHint(hints).reason).toContain('invalid CAS bytes');

      const certify = await versionAction(app, token, basePath, 'certify');
      expect(certify.status).toBe(409);
      await expect(certify.json()).resolves.toMatchObject({
        error: { code: 'POLICY_PACKAGE_UNREADABLE' },
      });

      const details = await app.request(basePath);
      const body = (await details.json()) as { skill_version: { properties: JsonObject } };
      expect(body.skill_version.properties['lifecycle_status']).toBe('published');
      expect(body.skill_version.properties['certified']).not.toBe(true);
      expect(await deps.graph.listEdgesFrom(publicationUrn, 'sg:certificationEvidence')).toHaveLength(0);
    } finally {
      await writeFile(policyObjectPath, originalPolicyBytes);
    }
  });

  it('rejects a certification policy override that would weaken the bound gate', async () => {
    const { app, token, deps } = await buildTestApp();
    const requiredPolicyVersion = 'ontology-required/policy-bound-v1';
    const freePolicyVersion = 'ontology-required/policy-free-v1';
    const skillKey = 'skill:gated-policy-override';
    const publicationUrn = 'urn:sg:skill-version:skill:gated-policy-override@v1';
    const basePath = skillPath(skillKey);
    await registerOntology(app, token, REQUIRED_ONTOLOGY_VERSION);
    await createLegacyPolicy(app, token, requiredPolicyVersion, REQUIRED_ONTOLOGY_VERSION);
    await createLegacyPolicy(app, token, freePolicyVersion);
    await draftSkill(app, token, skillKey, {
      policy_version: requiredPolicyVersion,
      ontology_version: REQUIRED_ONTOLOGY_VERSION,
    });
    await validateAndPublish(app, token, basePath, REQUIRED_ONTOLOGY_VERSION);

    const certify = await versionAction(app, token, basePath, 'certify', {
      policy_version: freePolicyVersion,
    });
    expect(certify.status).toBe(409);
    await expect(certify.json()).resolves.toMatchObject({
      error: { code: 'SKILL_VERSION_ONTOLOGY_POLICY_MISMATCH' },
    });

    const details = await app.request(basePath);
    const body = (await details.json()) as { skill_version: { properties: JsonObject } };
    expect(body.skill_version.properties).toMatchObject({
      lifecycle_status: 'published',
      policy_version: requiredPolicyVersion,
    });
    expect(body.skill_version.properties['certification_ontology_version']).toBeUndefined();
    expect(await deps.graph.listEdgesFrom(publicationUrn, 'sg:certificationEvidence')).toHaveLength(0);
  });

  it('reads the required ontology envelope once for resolution and once for post-validation consistency', async () => {
    const { app, token, deps } = await buildTestApp();
    const policyVersion = 'ontology-required/snapshot-reuse-v1';
    const skillKey = 'skill:ontology-snapshot-reuse';
    const publicationUrn = 'urn:sg:skill-version:skill:ontology-snapshot-reuse@v1';
    const basePath = skillPath(skillKey);
    const ontologyPackage = await registerOntology(app, token, REQUIRED_ONTOLOGY_VERSION);
    await createLegacyPolicy(app, token, policyVersion, REQUIRED_ONTOLOGY_VERSION);
    await draftSkill(app, token, skillKey, {
      policy_version: policyVersion,
      ontology_version: REQUIRED_ONTOLOGY_VERSION,
    });
    await validateAndPublish(app, token, basePath, REQUIRED_ONTOLOGY_VERSION);

    const originalGetBySha256 = deps.registryCas.getBySha256;
    let requiredPackageReads = 0;
    try {
      deps.registryCas.getBySha256 = async (sha256: string) => {
        if (sha256 === ontologyPackage.sha256) requiredPackageReads += 1;
        return await originalGetBySha256.call(deps.registryCas, sha256);
      };
      const certify = await versionAction(app, token, basePath, 'certify');
      expect(certify.status).toBe(200);
      expect(requiredPackageReads).toBe(2);
    } finally {
      deps.registryCas.getBySha256 = originalGetBySha256;
    }

    await expectPackageEvidence(deps, publicationUrn, ontologyPackage);
  });

  it('certifies against a required owl-turtle skill-area package', async () => {
    const { app, token, deps } = await buildTestApp();
    const policyVersion = 'ontology-required/owl-v1';
    const skillKey = 'skill:ontology-owl-required';
    const publicationUrn = 'urn:sg:skill-version:skill:ontology-owl-required@v1';
    const basePath = skillPath(skillKey);
    const register = await postJson(app, token, '/v1/ontology-packages', {
      ontology_version: REQUIRED_ONTOLOGY_VERSION,
      author: AUTHOR,
      ontology_format: 'owl-turtle',
      ontology_kind: 'skill_area',
      ontology: OWL_SKILL_AREA,
    });
    expect(register.status).toBe(201);
    const ontologyPackage = ((await register.json()) as { ontology_package: OntologyPackageDetails }).ontology_package;
    expect(ontologyPackage).toMatchObject({
      ontology_version: REQUIRED_ONTOLOGY_VERSION,
      ontology_kind: 'skill_area',
    });
    await createLegacyPolicy(app, token, policyVersion, REQUIRED_ONTOLOGY_VERSION);
    await draftSkill(
      app,
      token,
      skillKey,
      {
        policy_version: policyVersion,
        ontology_version: REQUIRED_ONTOLOGY_VERSION,
      },
      ['analysis'],
    );
    await validateAndPublish(app, token, basePath, REQUIRED_ONTOLOGY_VERSION);

    const certify = await versionAction(app, token, basePath, 'certify');
    expect(certify.status).toBe(200);
    await expectPackageEvidence(deps, publicationUrn, ontologyPackage);
  });

  it('fails closed when the required ontology canonical RDF CAS bytes are corrupted', async () => {
    const { app, token, objectsDir } = await buildTestApp();
    const ontologyPackage = await registerOntology(app, token, REQUIRED_ONTOLOGY_VERSION);
    await createLegacyPolicy(app, token, 'ontology-required/canonical-cas-tamper-v1', REQUIRED_ONTOLOGY_VERSION);
    const skillKey = 'skill:ontology-canonical-rdf-tampered';
    const basePath = skillPath(skillKey);
    await draftSkill(app, token, skillKey, {
      policy_version: 'ontology-required/canonical-cas-tamper-v1',
      ontology_version: REQUIRED_ONTOLOGY_VERSION,
    });
    await validateAndPublish(app, token, basePath, REQUIRED_ONTOLOGY_VERSION);

    await writeFile(casObjectPath(objectsDir, ontologyPackage.canonical_rdf_sha256), 'tampered canonical RDF');

    const hints = await getGateHints(app, basePath);
    expect(hints).toMatchObject({ would_publish: true, would_certify: false });
    expect(gateHint(hints)).toMatchObject({ applicable: true, satisfied: false });
    expect(gateHint(hints).reason).toContain('canonical RDF');

    const certify = await versionAction(app, token, basePath, 'certify');
    expect(certify.status).toBe(409);
    await expect(certify.json()).resolves.toMatchObject({
      error: { code: 'SKILL_VERSION_ONTOLOGY_VERSION_REQUIRED' },
    });
  });

  it('rejects introducing a gated certification policy over an ungated bound skill policy', async () => {
    const { app, token, deps } = await buildTestApp();
    const freePolicyVersion = 'ontology-required/free-skill-v1';
    const gatedPolicyVersion = 'ontology-required/supplied-gated-skill-v1';
    const skillKey = 'skill:supplied-gated-policy';
    const publicationUrn = 'urn:sg:skill-version:skill:supplied-gated-policy@v1';
    const basePath = skillPath(skillKey);
    await registerOntology(app, token, REQUIRED_ONTOLOGY_VERSION);
    await registerOntology(app, token, ALTERNATE_ONTOLOGY_VERSION);
    await createLegacyPolicy(app, token, freePolicyVersion);
    await createLegacyPolicy(app, token, gatedPolicyVersion, ALTERNATE_ONTOLOGY_VERSION);
    await draftSkill(app, token, skillKey, {
      policy_version: freePolicyVersion,
      ontology_version: REQUIRED_ONTOLOGY_VERSION,
    });
    await validateAndPublish(app, token, basePath, REQUIRED_ONTOLOGY_VERSION);

    const certify = await versionAction(app, token, basePath, 'certify', {
      policy_version: gatedPolicyVersion,
      ontology_version: ALTERNATE_ONTOLOGY_VERSION,
    });
    expect(certify.status).toBe(409);
    await expect(certify.json()).resolves.toMatchObject({
      error: { code: 'SKILL_VERSION_ONTOLOGY_POLICY_MISMATCH' },
    });
    await expectPublishedWithoutCertification(app, deps, basePath, publicationUrn);
  });

  it('rejects introducing a gated certification policy over an ungated bound agent policy', async () => {
    const { app, token, deps } = await buildTestApp();
    const freePolicyVersion = 'ontology-required/free-agent-v1';
    const gatedPolicyVersion = 'ontology-required/supplied-gated-agent-v1';
    const agentKey = 'agent:supplied-gated-policy';
    const publicationUrn = 'urn:sg:agent-version:agent:supplied-gated-policy@v2';
    const basePath = agentPath(agentKey, 2);
    await registerOntology(app, token, REQUIRED_ONTOLOGY_VERSION);
    await registerOntology(app, token, ALTERNATE_ONTOLOGY_VERSION);
    await createLegacyPolicy(app, token, freePolicyVersion);
    await createTurtlePolicy(app, token, gatedPolicyVersion, ALTERNATE_ONTOLOGY_VERSION);
    await createAgent(app, token, agentKey);
    await draftAgent(app, token, agentKey, 2, {
      policy_version: freePolicyVersion,
      ontology_version: REQUIRED_ONTOLOGY_VERSION,
    });
    await validateAndPublish(app, token, basePath, REQUIRED_ONTOLOGY_VERSION);

    const certify = await versionAction(app, token, basePath, 'certify', {
      policy_version: gatedPolicyVersion,
      ontology_version: ALTERNATE_ONTOLOGY_VERSION,
    });
    expect(certify.status).toBe(409);
    await expect(certify.json()).resolves.toMatchObject({
      error: { code: 'AGENT_VERSION_ONTOLOGY_POLICY_MISMATCH' },
    });
    await expectPublishedWithoutCertification(app, deps, basePath, publicationUrn);
  });

  it('validates with the pinned policy shapes instead of a transient fail-soft policy read', async () => {
    const { app, token, deps } = await buildTestApp();
    const policyVersion = 'ontology-required/pinned-shapes-v1';
    const skillKey = 'skill:pinned-policy-shapes';
    const publicationUrn = 'urn:sg:skill-version:skill:pinned-policy-shapes@v1';
    const basePath = skillPath(skillKey);
    const violationMessage = 'description_required_for_pinned_policy';
    await registerOntology(app, token, REQUIRED_ONTOLOGY_VERSION);
    const create = await postJson(app, token, '/v1/policy-packages', {
      policy_version: policyVersion,
      author: AUTHOR,
      shapes: {
        shapes: [{
          id: 'policy/pinned-description',
          target: { entity_type: 'SKILL_VERSION' },
          properties: [{ path: 'description', minCount: 1, datatype: 'string', message: violationMessage }],
        }],
        required_ontology_version: REQUIRED_ONTOLOGY_VERSION,
      },
    });
    expect(create.status).toBe(201);
    const policySha = ((await create.json()) as { policy_package: JsonObject }).policy_package['sha256'];
    expect(policySha).toEqual(expect.any(String));
    await draftSkill(app, token, skillKey, {
      policy_version: policyVersion,
      ontology_version: REQUIRED_ONTOLOGY_VERSION,
    });

    // No validate step: the policy constraints first execute during gated
    // certification. Both reads and postchecks outside the transient policy
    // execution use the real CAS bytes.
    const publish = await versionAction(app, token, basePath, 'publish');
    expect(publish.status).toBe(200);

    const originalGetBySha256 = deps.registryCas.getBySha256;
    try {
      deps.registryCas.getBySha256 = async (sha256: string) => {
        const stored = await originalGetBySha256.call(deps.registryCas, sha256);
        if (stored && sha256 === policySha && new Error().stack?.includes('executePolicyPackageForDataset')) {
          return {
            ...stored,
            bytes: Buffer.from(JSON.stringify({ policy_version: policyVersion, shapes: { shapes: [] } })),
            digest_verified: false,
            computed_sha256: 'corrupt',
          };
        }
        return stored;
      };
      const certify = await versionAction(app, token, basePath, 'certify');
      expect(certify.status).toBe(409);
      const failure = (await certify.json()) as { error: { code: string; message: string } };
      expect(failure.error.code).toBe('SKILL_VERSION_ONTOLOGY_VALIDATION_FAILED');
      expect(failure.error.message).toContain(violationMessage);
    } finally {
      deps.registryCas.getBySha256 = originalGetBySha256;
    }
    await expectPublishedWithoutCertification(app, deps, basePath, publicationUrn);
  });

  it('rejects a recorded canonical RDF digest that does not match the CAS content', async () => {
    const { app, token, deps } = await buildTestApp();
    const ontologyPackage = await registerOntology(app, token, REQUIRED_ONTOLOGY_VERSION);
    await createLegacyPolicy(app, token, 'ontology-required/canonical-digest-v1', REQUIRED_ONTOLOGY_VERSION);
    const skillKey = 'skill:canonical-digest-mismatch';
    const basePath = skillPath(skillKey);
    await draftSkill(app, token, skillKey, {
      policy_version: 'ontology-required/canonical-digest-v1',
      ontology_version: REQUIRED_ONTOLOGY_VERSION,
    });
    await validateAndPublish(app, token, basePath, REQUIRED_ONTOLOGY_VERSION);

    const node = await deps.graph.getNode(ontologyPackage.artifact_urn);
    expect(node).not.toBeNull();
    await deps.graph.upsertNode({
      ...node!,
      properties: { ...node!.properties, canonical_rdf_sha256: '0'.repeat(64) },
    });

    const hints = await getGateHints(app, basePath);
    expect(hints.would_certify).toBe(false);
    expect(gateHint(hints).satisfied).toBe(false);
    const certify = await versionAction(app, token, basePath, 'certify');
    expect(certify.status).toBe(409);
    await expect(certify.json()).resolves.toMatchObject({
      error: { code: 'SKILL_VERSION_ONTOLOGY_VERSION_REQUIRED' },
    });
  });

  it('repairs a missing gate mirror on an identical policy registration replay', async () => {
    const { app, token, deps } = await buildTestApp();
    const policyVersion = 'ontology-required/mirror-repair-v1';
    const createdPolicy = await createLegacyPolicy(app, token, policyVersion, REQUIRED_ONTOLOGY_VERSION);
    const node = await deps.graph.getNode(createdPolicy.policy_package['artifact_urn'] as string);
    expect(node).not.toBeNull();
    const { required_ontology_version: _dropped, ...brokenProperties } = node!.properties;
    await deps.graph.upsertNode({ ...node!, properties: brokenProperties });

    const replay = await postJson(app, token, '/v1/policy-packages', {
      policy_version: policyVersion,
      author: AUTHOR,
      shapes: { shapes: SKILL_SHAPES, required_ontology_version: REQUIRED_ONTOLOGY_VERSION },
    });
    expect(replay.status).toBe(200);
    await expect(replay.json()).resolves.toMatchObject({ created: false });
    const repaired = await deps.graph.getNode(node!.urn);
    expect(repaired?.properties['required_ontology_version']).toBe(REQUIRED_ONTOLOGY_VERSION);
  });

  it('does not call the advisory LLM validator during gate-hint dry runs', async () => {
    let llmCalls = 0;
    const server = createServer((request, response) => {
      llmCalls += 1;
      request.resume();
      response.writeHead(200, { 'content-type': 'application/json' });
      response.end('{}');
    });
    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
    try {
      const address = server.address();
      if (!address || typeof address === 'string') throw new Error('Expected an ephemeral HTTP port.');
      const { app, token } = await buildTestApp({
        LLM_VALIDATOR_PROVIDER: 'http',
        LLM_VALIDATOR_URL: `http://127.0.0.1:${address.port}/validate`,
      });
      await registerOntology(app, token, REQUIRED_ONTOLOGY_VERSION);
      await createLegacyPolicy(app, token, 'ontology-required/dry-run-llm-v1', REQUIRED_ONTOLOGY_VERSION);
      const skillKey = 'skill:dry-run-llm';
      const basePath = skillPath(skillKey);
      await draftSkill(app, token, skillKey, {
        policy_version: 'ontology-required/dry-run-llm-v1',
        ontology_version: REQUIRED_ONTOLOGY_VERSION,
      });
      await validateAndPublish(app, token, basePath, REQUIRED_ONTOLOGY_VERSION);
      expect(llmCalls).toBeGreaterThan(0);

      llmCalls = 0;
      const hints = await getGateHints(app, basePath);
      expect(hints.would_certify).toBe(true);
      expect(gateHint(hints).satisfied).toBe(true);
      expect(llmCalls).toBe(0);
    } finally {
      await new Promise<void>((resolve, reject) => server.close((error) => error ? reject(error) : resolve()));
    }
  });

  it('keeps the certification timestamp and evidence when agent recertify validation fails', async () => {
    const { app, token, deps } = await buildTestApp();
    const policyVersion = 'ontology-required/agent-recertify-failure-v1';
    const agentKey = 'agent:recertify-validation-failure';
    const publicationUrn = 'urn:sg:agent-version:agent:recertify-validation-failure@v2';
    const basePath = agentPath(agentKey, 2);
    await registerOntology(app, token, REQUIRED_ONTOLOGY_VERSION);
    await createTurtlePolicy(app, token, policyVersion);
    await createAgent(app, token, agentKey);
    await draftAgent(app, token, agentKey, 2, {
      policy_version: policyVersion,
      ontology_version: REQUIRED_ONTOLOGY_VERSION,
    });
    await validateAndPublish(app, token, basePath, REQUIRED_ONTOLOGY_VERSION);
    const certify = await versionAction(app, token, basePath, 'certify');
    expect(certify.status).toBe(200);
    const certified = (await certify.json()) as OperationBody;
    const certifiedAt = certified.result.agent_version!.properties['certified_at'];
    const evidenceBefore = await deps.graph.listEdgesFrom(publicationUrn, 'sg:certificationEvidence');
    expect(evidenceBefore).toHaveLength(1);

    const node = await deps.graph.getNode(publicationUrn);
    expect(node).not.toBeNull();
    const { source_path: _dropped, ...properties } = node!.properties;
    await deps.graph.upsertNode({ ...node!, properties });

    const recertify = await versionAction(app, token, basePath, 'recertify');
    expect(recertify.status).toBe(200);
    const renewed = (await recertify.json()) as OperationBody;
    expect(renewed.task.task.properties['validation_status']).toBe('failed');
    expect(renewed.result.agent_version?.properties).toMatchObject({
      lifecycle_status: 'certified',
      revalidation_status: 'failed',
      certified_at: certifiedAt,
    });
    expect(await deps.graph.listEdgesFrom(publicationUrn, 'sg:certificationEvidence')).toHaveLength(evidenceBefore.length);
  });
});
