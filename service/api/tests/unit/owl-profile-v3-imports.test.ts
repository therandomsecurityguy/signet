import { describe, expect, it } from 'vitest';

import { buildAppDependencies } from '../../src/app/dependencies.js';
import { buildApp } from '../../src/app/server.js';
import { loadEnv } from '../../src/infrastructure/config/env.js';
import {
  parseOwlOntologyTurtle,
  OwlOntologyError,
} from '../../../registry/application/services/owl-ontology.js';
import {
  formatOntologyImportRef,
  ontologyImportUrn,
} from '../../../registry/application/services/ontology-imports.js';
import type { RegistryOntologyPackageDetails } from '../../../registry/application/ports/registry-service.js';

async function buildTestApp() {
  const env = loadEnv({
    NODE_ENV: 'test',
    LOG_LEVEL: 'silent',
    DATABASE_URL: ':memory:',
    REGISTRY_GRAPH_BACKEND: 'memory',
  });
  const deps = buildAppDependencies(env);
  await deps.ready();
  const { token } = await deps.apiKeys.create({ owner_label: 'OWL Import Writer' });
  return { app: buildApp(deps), token };
}

function authHeaders(token: string) {
  return { 'content-type': 'application/json', Authorization: `Bearer ${token}` };
}

async function postPackage(
  app: ReturnType<typeof buildApp>,
  token: string,
  body: Record<string, unknown>,
) {
  return await app.request('/v1/ontology-packages', {
    method: 'POST',
    headers: authHeaders(token),
    body: JSON.stringify({ author: 'pablo', ...body }),
  });
}

const BASE_LEGACY_ONTOLOGY = {
  kind: 'skill_area' as const,
  reasoning_profile: 'signet-owl-profile-v2' as const,
  concepts: [
    { id: 'analysis', label: 'Analysis' },
    { id: 'transform' },
    { id: 'report', label: 'Report', parents: ['analysis'] },
  ],
  disjoint: [['analysis', 'transform']] as Array<[string, string]>,
  equivalences: [
    {
      class_id: 'report',
      expression: { type: 'class' as const, id: 'analysis' },
    },
  ],
  subclass_expressions: [],
};

async function createBase(app: ReturnType<typeof buildApp>, token: string, version = 'import-base/v1') {
  const response = await postPackage(app, token, {
    ontology_version: version,
    ontology: BASE_LEGACY_ONTOLOGY,
  });
  expect(response.status).toBe(201);
  const body = (await response.json()) as {
    ontology_package: RegistryOntologyPackageDetails;
  };
  return body.ontology_package;
}

function rootTurtle(ref: { ontology_version: string; sha256: string }) {
  return `@prefix owl: <http://www.w3.org/2002/07/owl#> .
@prefix rdfs: <http://www.w3.org/2000/01/rdf-schema#> .
@prefix ex: <urn:example:import-root:> .

ex:ontology a owl:Ontology ;
  owl:imports <${ontologyImportUrn(ref)}> .

ex:local a owl:Class ; rdfs:label "Local" .
`;
}

describe('OWL profile v3 local immutable imports', () => {
  it('merges exact digest-bound imports into validation, canonical projection, and read metadata', async () => {
    const { app, token } = await buildTestApp();
    const base = await createBase(app, token);
    const ref = { ontology_version: base.ontology_version, sha256: base.sha256 };
    const created = await postPackage(app, token, {
      ontology_version: 'import-root/v1',
      ontology_format: 'owl-turtle',
      ontology_kind: 'skill_area',
      reasoning_profile: 'signet-owl-profile-v3',
      ontology: rootTurtle(ref),
    });
    expect(created.status).toBe(201);
    const rootBody = (await created.json()) as {
      ontology_package: RegistryOntologyPackageDetails;
    };
    const root = rootBody.ontology_package;
    expect(root).toMatchObject({
      ontology_format: 'owl-turtle',
      reasoning_profile: 'signet-owl-profile-v3',
      imports: [formatOntologyImportRef(ref)],
      normalized_axiom_counts: {
        concepts: 4,
        equivalences: 1,
      },
    });
    expect(root.normalized_axiom_counts.disjoint_pairs).toBe(1);
    const canonical = await app.request(`/v1/artifacts/${root.canonical_rdf_sha256}`);
    expect(canonical.status).toBe(200);
    const nquads = await canonical.text();
    expect(nquads).toContain('urn:sg:property:import');
    expect(nquads).toContain(formatOntologyImportRef(ref));
    expect(nquads).toContain('urn:sg:concept:analysis');
    expect(nquads).toContain('urn:sg:concept:local');

    // Imported classes bind claims and carry imported disjoint/equivalence semantics.
    const goodDraft = await app.request('/v1/skills/import-good/drafts', {
      method: 'POST',
      headers: authHeaders(token),
      body: JSON.stringify({
        author: 'pablo',
        capability_claims: ['local', 'report'],
        artifact: { content: '# ok', original_path: 'skills/import-good.md' },
        governance: { ontology_version: 'import-root/v1' },
      }),
    });
    expect(goodDraft.status).toBe(200);
    const goodValidate = await app.request('/v1/skills/import-good/versions/1/validate', {
      method: 'POST',
      headers: authHeaders(token),
      body: JSON.stringify({ author: 'pablo' }),
    });
    await expect(goodValidate.json()).resolves.toMatchObject({
      result: { skill_version: { properties: { lifecycle_status: 'validated' } } },
    });

    const conflictingDraft = await app.request('/v1/skills/import-conflict/drafts', {
      method: 'POST',
      headers: authHeaders(token),
      body: JSON.stringify({
        author: 'pablo',
        capability_claims: ['report', 'transform'],
        artifact: { content: '# conflict', original_path: 'skills/import-conflict.md' },
        governance: { ontology_version: 'import-root/v1' },
      }),
    });
    expect(conflictingDraft.status).toBe(200);
    const conflictingValidate = await app.request('/v1/skills/import-conflict/versions/1/validate', {
      method: 'POST',
      headers: authHeaders(token),
      body: JSON.stringify({ author: 'pablo' }),
    });
    const conflictBody = (await conflictingValidate.json()) as {
      result: { skill_version: { properties: { lifecycle_status: string } } };
    };
    expect(conflictBody.result.skill_version.properties.lifecycle_status).toBe('rejected');

    // Profile v2 still refuses owl:imports explicitly.
    let caught: unknown;
    try {
      parseOwlOntologyTurtle(rootTurtle(ref), { reasoning_profile: 'signet-owl-profile-v2' });
    } catch (err) {
      caught = err;
    }
    expect(caught).toBeInstanceOf(OwlOntologyError);
    expect((caught as OwlOntologyError).code).toBe('OWL_IMPORTS_UNSUPPORTED');
  });

  it('gives legacy JSON v3 and authored OWL v3 the same canonical digest', async () => {
    const { app, token } = await buildTestApp();
    const base = await createBase(app, token);
    const ref = { ontology_version: base.ontology_version, sha256: base.sha256 };
    const owl = await postPackage(app, token, {
      ontology_version: 'import-parity/owl',
      ontology_format: 'owl-turtle',
      ontology_kind: 'skill_area',
      reasoning_profile: 'signet-owl-profile-v3',
      ontology: rootTurtle(ref),
    });
    expect(owl.status).toBe(201);
    const owlBody = (await owl.json()) as { ontology_package: RegistryOntologyPackageDetails };
    const legacy = await postPackage(app, token, {
      ontology_version: 'import-parity/legacy',
      ontology: {
        kind: 'skill_area',
        reasoning_profile: 'signet-owl-profile-v3',
        concepts: [{ id: 'local', label: 'Local' }],
        disjoint: [],
        equivalences: [],
        subclass_expressions: [],
        imports: [ref],
      },
    });
    expect(legacy.status).toBe(201);
    const legacyBody = (await legacy.json()) as { ontology_package: RegistryOntologyPackageDetails };
    expect(legacyBody.ontology_package.canonical_rdf_sha256).toBe(
      owlBody.ontology_package.canonical_rdf_sha256,
    );
  });

  it('fails closed on digest mismatches, missing imports, kind mismatches, label conflicts, self-imports, and lost merge semantics', async () => {
    const { app, token } = await buildTestApp();
    const base = await createBase(app, token);

    const wrongDigest = await postPackage(app, token, {
      ontology_version: 'import-bad/digest',
      ontology_format: 'owl-turtle',
      ontology_kind: 'skill_area',
      reasoning_profile: 'signet-owl-profile-v3',
      ontology: rootTurtle({ ontology_version: base.ontology_version, sha256: 'f'.repeat(64) }),
    });
    expect(wrongDigest.status).toBe(400);
    await expect(wrongDigest.json()).resolves.toMatchObject({
      error: { code: 'ONTOLOGY_PACKAGE_INVALID' },
    });

    const missing = await postPackage(app, token, {
      ontology_version: 'import-bad/missing',
      ontology_format: 'owl-turtle',
      ontology_kind: 'skill_area',
      reasoning_profile: 'signet-owl-profile-v3',
      ontology: rootTurtle({ ontology_version: 'missing-package/v1', sha256: 'a'.repeat(64) }),
    });
    expect(missing.status).toBe(404);
    await expect(missing.json()).resolves.toMatchObject({
      error: { code: 'ONTOLOGY_PACKAGE_NOT_FOUND' },
    });

    const shape = await postPackage(app, token, {
      ontology_version: 'import-shape/v1',
      ontology: {
        kind: 'registry_shape',
        reasoning_profile: 'signet-owl-profile-v2',
        concepts: [{ id: 'shape' }],
        disjoint: [],
        equivalences: [],
        subclass_expressions: [],
      },
    });
    expect(shape.status).toBe(201);
    const shapeBody = (await shape.json()) as { ontology_package: RegistryOntologyPackageDetails };
    const kindMismatch = await postPackage(app, token, {
      ontology_version: 'import-bad/kind',
      ontology_format: 'owl-turtle',
      ontology_kind: 'skill_area',
      reasoning_profile: 'signet-owl-profile-v3',
      ontology: rootTurtle({
        ontology_version: shapeBody.ontology_package.ontology_version,
        sha256: shapeBody.ontology_package.sha256,
      }),
    });
    expect(kindMismatch.status).toBe(400);

    const conflictBase = await createBase(app, token, 'import-conflict-base/v1');
    const labelConflict = await postPackage(app, token, {
      ontology_version: 'import-bad/label',
      ontology_format: 'owl-turtle',
      ontology_kind: 'skill_area',
      reasoning_profile: 'signet-owl-profile-v3',
      ontology: `@prefix owl: <http://www.w3.org/2002/07/owl#> .
@prefix rdfs: <http://www.w3.org/2000/01/rdf-schema#> .
@prefix ex: <urn:example:conflict:> .
ex:ontology a owl:Ontology ; owl:imports <${ontologyImportUrn({ ontology_version: conflictBase.ontology_version, sha256: conflictBase.sha256 })}> .
ex:analysis a owl:Class ; rdfs:label "Different Analysis" .
`,
    });
    expect(labelConflict.status).toBe(400);
    await expect(labelConflict.json()).resolves.toMatchObject({ error: { code: 'ONTOLOGY_PACKAGE_INVALID' } });

    const selfImport = await postPackage(app, token, {
      ontology_version: 'import-bad/self',
      ontology_format: 'owl-turtle',
      ontology_kind: 'skill_area',
      reasoning_profile: 'signet-owl-profile-v3',
      ontology: rootTurtle({ ontology_version: 'import-bad/self', sha256: 'b'.repeat(64) }),
    });
    expect(selfImport.status).toBe(400);

    // Merged axioms can make a class unsatisfiable even when each package is valid.
    const unsatBase = await postPackage(app, token, {
      ontology_version: 'import-unsat-base/v1',
      ontology_format: 'owl-turtle',
      ontology_kind: 'skill_area',
      reasoning_profile: 'signet-owl-profile-v2',
      ontology: `@prefix owl: <http://www.w3.org/2002/07/owl#> .
@prefix rdfs: <http://www.w3.org/2000/01/rdf-schema#> .
@prefix ex: <urn:example:unsat:> .
ex:ontology a owl:Ontology .
ex:a a owl:Class . ex:b a owl:Class . ex:c a owl:Class ; rdfs:subClassOf ex:a .
`,
    });
    expect(unsatBase.status).toBe(201);
    const unsatBaseBody = (await unsatBase.json()) as {
      ontology_package: RegistryOntologyPackageDetails;
    };
    const unionUnsat = await postPackage(app, token, {
      ontology_version: 'import-bad/unsat',
      ontology_format: 'owl-turtle',
      ontology_kind: 'skill_area',
      reasoning_profile: 'signet-owl-profile-v3',
      ontology: `@prefix owl: <http://www.w3.org/2002/07/owl#> .
@prefix rdfs: <http://www.w3.org/2000/01/rdf-schema#> .
@prefix ex: <urn:example:unsat:> .
ex:ontology a owl:Ontology ;
  owl:imports <${ontologyImportUrn({
    ontology_version: unsatBaseBody.ontology_package.ontology_version,
    sha256: unsatBaseBody.ontology_package.sha256,
  })}> .
ex:c a owl:Class ; rdfs:subClassOf ex:b .
[] a owl:AllDisjointClasses ; owl:members ( ex:a ex:b ) .
`,
    });
    expect(unionUnsat.status).toBe(400);
    await expect(unionUnsat.json()).resolves.toMatchObject({
      error: { code: 'ONTOLOGY_PACKAGE_INVALID' },
    });
  });

  it('supports transitive/diamond imports and preserves imports through de-facto promotion', async () => {
    const { app, token } = await buildTestApp();
    const base = await createBase(app, token, 'import-chain/a');
    const baseBody = base;
    const mid = await postPackage(app, token, {
      ontology_version: 'import-chain/b',
      ontology_format: 'owl-turtle',
      ontology_kind: 'skill_area',
      reasoning_profile: 'signet-owl-profile-v3',
      ontology: `@prefix owl: <http://www.w3.org/2002/07/owl#> .
@prefix rdfs: <http://www.w3.org/2000/01/rdf-schema#> .
@prefix ex: <urn:example:chain-b:> .
ex:ontology a owl:Ontology ; owl:imports <${ontologyImportUrn({
        ontology_version: baseBody.ontology_version,
        sha256: baseBody.sha256,
      })}> .
ex:b a owl:Class ; rdfs:label "B" .
`,
    });
    expect(mid.status).toBe(201);
    const midBody = (await mid.json()) as { ontology_package: RegistryOntologyPackageDetails };
    const diamond = await postPackage(app, token, {
      ontology_version: 'import-chain/c',
      ontology_format: 'owl-turtle',
      ontology_kind: 'skill_area',
      reasoning_profile: 'signet-owl-profile-v3',
      ontology: `@prefix owl: <http://www.w3.org/2002/07/owl#> .
@prefix rdfs: <http://www.w3.org/2000/01/rdf-schema#> .
@prefix ex: <urn:example:chain-c:> .
ex:ontology a owl:Ontology ;
  owl:imports <${ontologyImportUrn(baseBody)}> ;
  owl:imports <${ontologyImportUrn({
        ontology_version: midBody.ontology_package.ontology_version,
        sha256: midBody.ontology_package.sha256,
      })}> .
ex:c a owl:Class ; rdfs:label "C" .
`,
    });
    expect(diamond.status).toBe(201);
    const diamondBody = (await diamond.json()) as {
      ontology_package: RegistryOntologyPackageDetails;
    };
    expect(diamondBody.ontology_package.normalized_axiom_counts.concepts).toBe(5);

    // Promote a de-facto term into a new v3 version; imports remain bound.
    const draft = await app.request('/v1/skills/import-promote/drafts', {
      method: 'POST',
      headers: authHeaders(token),
      body: JSON.stringify({
        author: 'pablo',
        capability_claims: ['mystery'],
        artifact: { content: '# x', original_path: 'skills/import-promote.md' },
        governance: { ontology_version: 'import-chain/c' },
      }),
    });
    expect(draft.status).toBe(200);
    const validate = await app.request('/v1/skills/import-promote/versions/1/validate', {
      method: 'POST',
      headers: authHeaders(token),
      body: JSON.stringify({ author: 'pablo' }),
    });
    expect(validate.status).toBe(200);
    const promote = await app.request('/v1/de-facto-terms/mystery/review', {
      method: 'POST',
      headers: authHeaders(token),
      body: JSON.stringify({
        action: 'promote',
        author: 'pablo',
        source_ontology_version: 'import-chain/c',
        target_ontology_version: 'import-chain/c2',
      }),
    });
    expect(promote.status).toBe(200);
    const promoted = await app.request('/v1/ontology-packages/import-chain%2Fc2');
    expect(promoted.status).toBe(200);
    const promotedBody = (await promoted.json()) as RegistryOntologyPackageDetails;
    expect(promotedBody.reasoning_profile).toBe('signet-owl-profile-v3');
    expect(promotedBody.imports).toEqual(
      expect.arrayContaining([
        formatOntologyImportRef(baseBody),
        formatOntologyImportRef({
          ontology_version: midBody.ontology_package.ontology_version,
          sha256: midBody.ontology_package.sha256,
        }),
      ]),
    );
    expect(promotedBody.normalized_axiom_counts.concepts).toBe(6);
    expect(JSON.stringify(promotedBody.ontology)).toContain('owl:imports');
  });

  it('rejects imports on non-header subjects and external import IRIs in profile v3', () => {
    const ref = { ontology_version: 'base/v1', sha256: 'a'.repeat(64) };
    expect(() =>
      parseOwlOntologyTurtle(
        `@prefix owl: <http://www.w3.org/2002/07/owl#> .
@prefix rdfs: <http://www.w3.org/2000/01/rdf-schema#> .
@prefix ex: <urn:example:> .
ex:ontology a owl:Ontology .
ex:a a owl:Class ; owl:imports <${ontologyImportUrn(ref)}> .`,
        { reasoning_profile: 'signet-owl-profile-v3' },
      ),
    ).toThrow(/OWL_IMPORT_SUBJECT_UNSUPPORTED/);
    expect(() =>
      parseOwlOntologyTurtle(
        `@prefix owl: <http://www.w3.org/2002/07/owl#> .
@prefix ex: <urn:example:> .
ex:ontology a owl:Ontology ; owl:imports <https://example.com/ontology.ttl> .
ex:a a owl:Class .`,
        { reasoning_profile: 'signet-owl-profile-v3' },
      ),
    ).toThrow(/OWL_EXTERNAL_IMPORT_UNSUPPORTED/);
  });
});
