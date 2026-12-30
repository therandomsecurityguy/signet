import { describe, expect, it } from 'vitest';

import { buildApp } from '../src/server/app.js';
import type { Env } from '../src/server/config/env.js';
import {
  HttpRegistryApiClient,
  RegistryApiError,
  type OntologyPackageDetails,
  type PolicyPackageDetails,
  type RegistryApiClient,
} from '../src/server/clients/registry-api.js';
import type { SemanticTurkeyClient } from '../src/server/clients/semantic-turkey.js';
import { InMemoryOperatorSessionStore } from '../src/server/session-store.js';

const env: Env = {
  HOST: '0.0.0.0',
  PORT: 3200,
  LOG_LEVEL: 'silent',
  API_ORIGIN: 'http://api:3100',
  VOCBENCH_UI_URL: 'http://vocbench:1979/vocbench3',
  FUSEKI_URL: 'http://fuseki:3030',
  DATABASE_URL: 'file::memory:',
  AUTH_MODE: 'dual',
  OKTA_MODE: 'mock',
  OKTA_REDIRECT_URI: 'http://localhost:3200/session/callback',
  OKTA_SCOPES: 'openid profile email registry.write',
  OKTA_ADMIN_GROUPS: 'app_signet_admin',
  SESSION_COOKIE_NAME: 'knowledge_manager_session',
  SESSION_TTL_MINUTES: 60,
};

const policyFixture: PolicyPackageDetails = {
  artifact_urn: 'urn:sg:artifact:sha256:policy-v2',
  sha256: 'a'.repeat(64),
  policy_version: 'policy/v2',
  created_by: 'policy-author',
  created_at: '2026-02-01T00:00:00.000Z',
  description: 'Strict publication policy',
  shapes_format: 'shacl-turtle',
  shapes: '@prefix sh: <http://www.w3.org/ns/shacl#> .\nexample:Shape a sh:NodeShape .',
  gates: {
    require_human_review: true,
    require_validation: true,
    require_signature: true,
    require_trusted_publisher: true,
    require_build_provenance: false,
    require_sbom: true,
    require_pqc_signature: true,
    required_ontology_version: 'skill-area/v2',
  },
  reclamation_approval: {
    quorum: 2,
    require_signed_approvals: true,
    allowed_approver_key_refs: ['kms://gc/bob', 'kms://gc/carol'],
  },
  recertification_renewal: {
    auto_renew: true,
    max_certifications_per_run: 10,
    minimum_days_since_certified: 30,
    require_review: true,
    allowed_entities: ['agent', 'skill'],
    expiry_window_days: 14,
    allow_ontology_drift: false,
  },
};

const legacyPolicyFixture: PolicyPackageDetails = {
  artifact_urn: 'urn:sg:artifact:sha256:legacy-policy',
  sha256: 'b'.repeat(64),
  policy_version: 'policy/legacy',
  created_by: 'legacy-author',
  created_at: '2026-01-01T00:00:00.000Z',
  shapes_format: 'legacy-json-v1',
  shapes: { target: 'version', rules: [] },
  gates: null,
};

const ontologyFixture: OntologyPackageDetails = {
  artifact_urn: 'urn:sg:artifact:sha256:ontology-v2',
  sha256: 'c'.repeat(64),
  ontology_version: 'skill-area/v2',
  supersedes_ontology_version: 'skill-area/v1',
  superseded_by_ontology_versions: ['skill-area/v3'],
  ontology_kind: 'skill_area',
  ontology_format: 'owl-turtle',
  reasoning_profile: 'signet-owl-profile-v2',
  normalized_axiom_counts: {
    concepts: 3,
    subclass_relationships: 1,
    disjoint_pairs: 1,
    equivalences: 1,
    subclass_expressions: 0,
  },
  imports: [],
  canonical_rdf_sha256: 'd'.repeat(64),
  canonical_rdf_artifact_urn: 'urn:sg:artifact:sha256:ontology-rdf-v2',
  created_by: 'ontology-author',
  created_at: '2026-02-02T00:00:00.000Z',
  description: 'Skill area taxonomy',
  ontology: '@prefix owl: <http://www.w3.org/2002/07/owl#> .\n<urn:sg:ontology:skill-area> a owl:Ontology .',
};

const legacyOntologyFixture: OntologyPackageDetails = {
  artifact_urn: 'urn:sg:artifact:sha256:legacy-ontology',
  sha256: 'e'.repeat(64),
  ontology_version: 'registry-shape/v1',
  superseded_by_ontology_versions: [],
  ontology_kind: 'registry_shape',
  ontology_format: 'legacy-json-v1',
  reasoning_profile: 'signet-owl-profile-v1',
  normalized_axiom_counts: {
    concepts: 0,
    subclass_relationships: 0,
    disjoint_pairs: 0,
    equivalences: 0,
    subclass_expressions: 0,
  },
  imports: [],
  canonical_rdf_sha256: 'f'.repeat(64),
  canonical_rdf_artifact_urn: 'urn:sg:artifact:sha256:rdf-legacy',
  created_by: 'legacy-author',
  created_at: '2026-01-02T00:00:00.000Z',
  ontology: { kind: 'registry_shape', concepts: [] },
};

function makePackagesApp(
  options: {
    listPolicies?: () => Promise<{ policy_packages: PolicyPackageDetails[] }>;
    listOntologies?: () => Promise<{ ontology_packages: OntologyPackageDetails[] }>;
    getPolicy?: (policyVersion: string) => Promise<PolicyPackageDetails>;
    getOntology?: (ontologyVersion: string) => Promise<OntologyPackageDetails>;
  } = {},
) {
  const calls = {
    listPolicies: 0,
    listOntologies: 0,
    policies: [] as string[],
    ontologies: [] as string[],
  };
  const registryApi = {
    listPolicyPackages: async () => {
      calls.listPolicies += 1;
      if (options.listPolicies) return await options.listPolicies();
      return { policy_packages: [policyFixture, legacyPolicyFixture] };
    },
    listOntologyPackages: async () => {
      calls.listOntologies += 1;
      if (options.listOntologies) return await options.listOntologies();
      return { ontology_packages: [ontologyFixture, legacyOntologyFixture] };
    },
    getPolicyPackage: async (policyVersion: string) => {
      calls.policies.push(policyVersion);
      if (options.getPolicy) return await options.getPolicy(policyVersion);
      return policyFixture;
    },
    getOntologyPackage: async (ontologyVersion: string) => {
      calls.ontologies.push(ontologyVersion);
      if (options.getOntology) return await options.getOntology(ontologyVersion);
      return ontologyFixture;
    },
  } as unknown as RegistryApiClient;
  const app = buildApp({
    env,
    registryApi,
    semanticTurkey: {
      listProjects: async () => ({ status: 'not_configured', projects: [] }),
    } satisfies SemanticTurkeyClient,
    sessionStore: new InMemoryOperatorSessionStore({ ttlMinutes: env.SESSION_TTL_MINUTES }),
  });
  return { app, calls };
}

describe('HttpRegistryApiClient package detail reads', () => {
  const apiOrigin = 'https://api.example.test';

  it('GETs encoded policy and ontology package records with CF headers', async () => {
    const seen: Array<{ url: string; method: string; headers: Headers }> = [];
    const client = new HttpRegistryApiClient({
      apiOrigin,
      accessServiceHeaders: {
        'CF-Access-Client-Id': 'st-id.access',
        'CF-Access-Client-Secret': 'st-secret',
      },
      fetchFn: (async (input: URL | string, init?: RequestInit) => {
        const url = String(input);
        seen.push({
          url,
          method: init?.method ?? 'GET',
          headers: new Headers(init?.headers),
        });
        if (new URL(url).pathname.startsWith('/v1/policy-packages/')) {
          return new Response(JSON.stringify(policyFixture), { status: 200 });
        }
        return new Response(JSON.stringify(ontologyFixture), { status: 200 });
      }) as unknown as typeof fetch,
    });

    await expect(client.getPolicyPackage('policy/v2 beta')).resolves.toEqual(policyFixture);
    await expect(client.getOntologyPackage('skill area/v2+beta')).resolves.toEqual(
      ontologyFixture,
    );

    expect(seen.map((entry) => entry.url)).toEqual([
      `${apiOrigin}/v1/policy-packages/policy%2Fv2%20beta`,
      `${apiOrigin}/v1/ontology-packages/skill%20area%2Fv2%2Bbeta`,
    ]);
    for (const entry of seen) {
      expect(entry.method).toBe('GET');
      expect(entry.headers.get('accept')).toBe('application/json');
      expect(entry.headers.get('authorization')).toBeNull();
      expect(entry.headers.get('cf-access-client-id')).toBe('st-id.access');
      expect(entry.headers.get('cf-access-client-secret')).toBe('st-secret');
    }
  });

  it('maps missing-package errors to RegistryApiError', async () => {
    const responses = [
      { code: 'POLICY_PACKAGE_NOT_FOUND', message: 'Policy package not found.' },
      { code: 'ONTOLOGY_PACKAGE_NOT_FOUND', message: 'Ontology package not found.' },
    ];
    let index = 0;
    const client = new HttpRegistryApiClient({
      apiOrigin,
      fetchFn: (async () => {
        const body = responses[index] ?? responses[0]!;
        index += 1;
        return new Response(JSON.stringify({ error: body }), {
          status: 404,
          headers: { 'content-type': 'application/json' },
        });
      }) as unknown as typeof fetch,
    });

    const policyPromise = client.getPolicyPackage('missing');
    await expect(policyPromise).rejects.toBeInstanceOf(RegistryApiError);
    await expect(policyPromise).rejects.toMatchObject({
      status: 404,
      code: 'POLICY_PACKAGE_NOT_FOUND',
      message: 'Policy package not found.',
    });

    const ontologyPromise = client.getOntologyPackage('missing');
    await expect(ontologyPromise).rejects.toBeInstanceOf(RegistryApiError);
    await expect(ontologyPromise).rejects.toMatchObject({
      status: 404,
      code: 'ONTOLOGY_PACKAGE_NOT_FOUND',
      message: 'Ontology package not found.',
    });
  });
});

describe('GET /packages', () => {
  it('lists policy and ontology packages with a GET-only form and no write controls', async () => {
    const { app, calls } = makePackagesApp();

    const res = await app.request('/packages');
    expect(res.status).toBe(200);
    const html = await res.text();

    expect(calls).toEqual({
      listPolicies: 1,
      listOntologies: 1,
      policies: [],
      ontologies: [],
    });
    expect(html).toContain(
      '<a class="nav-link" href="/packages" aria-current="page">Packages</a>',
    );
    expect(html).toContain('<form method="get" action="/packages">');
    expect(html).toContain('name="policy_version"');
    expect(html).toContain('name="ontology_version"');
    expect(html).toContain('type="text" maxlength="200"');
    expect(html).toContain(
      'Nothing on this page registers, mutates, or executes packages',
    );
    expect(html).toContain('id="policy-packages-table"');
    expect(html).toContain('id="ontology-packages-table"');
    expect(html).toContain('/packages?policy_version=policy%2Fv2');
    expect(html).toContain('/packages?policy_version=policy%2Flegacy');
    expect(html.indexOf('/packages?policy_version=policy%2Flegacy')).toBeLessThan(
      html.indexOf('/packages?policy_version=policy%2Fv2'),
    );
    expect(html).toContain('policy/v2');
    expect(html).toContain('policy/legacy');
    expect(html).toContain('<code>shacl-turtle</code>');
    expect(html).toContain('<code>legacy-json-v1</code>');
    expect(html).toContain('<code>require_human_review</code>');
    expect(html).toContain('<code>require_pqc_signature</code>');
    expect(html).toContain('ontology <code>skill-area/v2</code>');
    expect(html).toContain('>unavailable</span>');
    expect(html).toContain('/packages?ontology_version=skill-area%2Fv2');
    expect(html).toContain('/packages?ontology_version=registry-shape%2Fv1');
    expect(html).toContain('/packages?ontology_version=skill-area%2Fv1');
    expect(html.indexOf('/packages?ontology_version=registry-shape%2Fv1')).toBeLessThan(
      html.indexOf('/packages?ontology_version=skill-area%2Fv2'),
    );
    expect(html).toContain('<code>skill_area</code>');
    expect(html).toContain('<code>owl-turtle</code>');
    expect(html).not.toContain('Selected policy package');
    expect(html).not.toContain('Selected ontology package');

    const formTags = [...html.matchAll(/<form\b[^>]*>/g)].map((match) => match[0]);
    expect(formTags).toEqual(['<form method="get" action="/packages">']);
    expect(html).not.toContain('action="/v1/policy-packages"');
    expect(html).not.toContain('action="/v1/ontology-packages"');
    expect(html).not.toContain('method="post"');
    expect(html).not.toContain('>Register<');
    expect(html).not.toContain('>Delete<');
    expect(html).not.toContain('>Mutate<');

    const post = await app.request('/packages', { method: 'POST' });
    expect(post.status).toBe(404);
    expect(calls.listPolicies).toBe(1);
    expect(calls.listOntologies).toBe(1);
  });

  it('renders a selected policy package with gates and shapes document', async () => {
    const { app, calls } = makePackagesApp();

    const res = await app.request('/packages?policy_version=policy%2Fv2');
    expect(res.status).toBe(200);
    const html = await res.text();

    expect(calls.listPolicies).toBe(1);
    expect(calls.listOntologies).toBe(1);
    expect(calls.policies).toEqual(['policy/v2']);
    expect(calls.ontologies).toEqual([]);

    expect(html).toContain('Selected policy package <code>policy/v2</code>');
    expect(html).toContain('urn:sg:artifact:sha256:policy-v2');
    expect(html).toContain('aaaaaaaaaaaa…');
    expect(html).toContain('<code>shacl-turtle</code>');
    expect(html).toContain('2026-02-01T00:00:00.000Z · policy-author');
    expect(html).toContain('Strict publication policy');
    for (const gate of [
      'require_human_review',
      'require_validation',
      'require_signature',
      'require_trusted_publisher',
      'require_build_provenance',
      'require_sbom',
      'require_pqc_signature',
      'required_ontology_version',
    ]) {
      expect(html).toContain(gate);
    }
    expect(html).toContain('<code>skill-area/v2</code>');
    expect(html).toContain('<pre class="code-block">@prefix sh: &lt;http://www.w3.org/ns/shacl#&gt; .');
    expect(html).toContain('example:Shape a sh:NodeShape .</pre>');
    expect(html).toContain('GC reclamation approval rule');
    expect(html).toContain('Signed approvals required');
    expect(html).toContain('kms://gc/bob');
    expect(html).toContain('kms://gc/carol');
    expect(html).toContain('Automatic recertification renewal rule');
    expect(html).toContain('auto_renew');
    expect(html).toContain('max_certifications_per_run');
    expect(html).toContain('minimum_days_since_certified');
    expect(html).toContain('require_review');
    expect(html).toContain('allowed_entities');
    expect(html).toContain('expiry_window_days');
    expect(html).toContain('allow_ontology_drift');
    expect(html).toContain('<code>agent</code>, <code>skill</code>');
    expect(html).toContain('<code>14</code>');
    expect(html).toContain(
      '<a role="button" class="secondary" href="/packages">Clear selection</a>',
    );
    expect(html).toContain('value="policy/v2"');
    expect(html).not.toContain('Selected ontology package');
  });

  it('renders a selected ontology package with lineage, digests, and ontology document', async () => {
    const { app, calls } = makePackagesApp();

    const res = await app.request('/packages?ontology_version=skill-area%2Fv2');
    expect(res.status).toBe(200);
    const html = await res.text();

    expect(calls.listPolicies).toBe(1);
    expect(calls.listOntologies).toBe(1);
    expect(calls.policies).toEqual([]);
    expect(calls.ontologies).toEqual(['skill-area/v2']);

    expect(html).toContain('Selected ontology package <code>skill-area/v2</code>');
    expect(html).toContain('<code>skill_area</code>');
    expect(html).toContain('<code>owl-turtle</code>');
    expect(html).toContain('urn:sg:artifact:sha256:ontology-v2');
    expect(html).toContain('cccccccccccc…');
    expect(html).toContain('dddddddddddd…');
    expect(html).toContain('urn:sg:artifact:sha256:ontology-rdf-v2');
    expect(html).toContain('/packages?ontology_version=skill-area%2Fv1');
    expect(html).toContain('/packages?ontology_version=skill-area%2Fv3');
    expect(html).toContain('2026-02-02T00:00:00.000Z · ontology-author');
    expect(html).toContain('Skill area taxonomy');
    expect(html).toContain(
      '<pre class="code-block">@prefix owl: &lt;http://www.w3.org/2002/07/owl#&gt; .',
    );
    expect(html).toContain('&lt;urn:sg:ontology:skill-area&gt; a owl:Ontology .</pre>');
    expect(html).toContain('value="skill-area/v2"');
    expect(html).not.toContain('Selected policy package');
  });

  it('trims inputs, accepts 200-char boundaries, selects both packages, and treats blanks as absent', async () => {
    const { app, calls } = makePackagesApp({
      getPolicy: async (policyVersion) => ({ ...policyFixture, policy_version: policyVersion }),
      getOntology: async (ontologyVersion) => ({
        ...ontologyFixture,
        ontology_version: ontologyVersion,
      }),
    });

    const trimmed = await app.request(
      '/packages?policy_version=%20policy%2Fv2%20&ontology_version=%20skill-area%2Fv2%20',
    );
    expect(trimmed.status).toBe(200);
    const trimmedHtml = await trimmed.text();
    expect(trimmedHtml).toContain('value="policy/v2"');
    expect(trimmedHtml).toContain('value="skill-area/v2"');
    expect(trimmedHtml).toContain('Selected policy package <code>policy/v2</code>');
    expect(trimmedHtml).toContain('Selected ontology package <code>skill-area/v2</code>');
    expect(trimmedHtml).toContain(
      '<a role="button" class="secondary" href="/packages?ontology_version=skill-area%2Fv2">Clear selection</a>',
    );
    expect(trimmedHtml).toContain(
      '<a role="button" class="secondary" href="/packages?policy_version=policy%2Fv2">Clear selection</a>',
    );

    const longPolicy = 'p'.repeat(200);
    const longOntology = 'o'.repeat(200);
    const boundary = await app.request(
      `/packages?policy_version=${longPolicy}&ontology_version=${longOntology}`,
    );
    expect(boundary.status).toBe(200);
    const boundaryHtml = await boundary.text();
    expect(boundaryHtml).toContain(`Selected policy package <code>${longPolicy}</code>`);
    expect(boundaryHtml).toContain(`Selected ontology package <code>${longOntology}</code>`);

    const blank = await app.request('/packages?policy_version=%20%20&ontology_version=%20');
    expect(blank.status).toBe(200);
    expect(calls.policies).toEqual(['policy/v2', longPolicy]);
    expect(calls.ontologies).toEqual(['skill-area/v2', longOntology]);
  });

  it('renders empty lists, unreadable gates, legacy JSON documents, and empty document states', async () => {
    const empty = makePackagesApp({
      listPolicies: async () => ({ policy_packages: [] }),
      listOntologies: async () => ({ ontology_packages: [] }),
    });
    const emptyRes = await empty.app.request('/packages');
    expect(emptyRes.status).toBe(200);
    const emptyHtml = await emptyRes.text();
    expect(emptyHtml).toContain('No policy packages are registered.');
    expect(emptyHtml).toContain('No ontology packages are registered.');
    expect(emptyHtml).not.toContain('id="policy-packages-table"');
    expect(emptyHtml).not.toContain('id="ontology-packages-table"');

    const legacy = makePackagesApp({
      getPolicy: async () => legacyPolicyFixture,
      getOntology: async () => legacyOntologyFixture,
    });
    const legacyRes = await legacy.app.request(
      '/packages?policy_version=policy%2Flegacy&ontology_version=registry-shape%2Fv1',
    );
    expect(legacyRes.status).toBe(200);
    const legacyHtml = await legacyRes.text();
    expect(legacyHtml).toContain(
      'Lifecycle gates could not be normalized from this package.',
    );
    expect(legacyHtml).toContain('&quot;target&quot;: &quot;version&quot;');
    expect(legacyHtml).toContain('&quot;rules&quot;: []');
    expect(legacyHtml).toContain('&quot;kind&quot;: &quot;registry_shape&quot;');

    const minimal = makePackagesApp({
      getPolicy: async () => ({
        artifact_urn: 'urn:sg:artifact:sha256:minimal-policy',
        sha256: 'a'.repeat(64),
        policy_version: 'policy/minimal',
        created_by: 'minimal-author',
        created_at: '2026-01-03T00:00:00.000Z',
        shapes_format: 'legacy-json-v1',
        shapes: '',
        gates: null,
      }),
      getOntology: async () => ({
        artifact_urn: 'urn:sg:artifact:sha256:minimal-ontology',
        sha256: 'c'.repeat(64),
        ontology_version: 'ontology/minimal',
        superseded_by_ontology_versions: [],
        ontology_kind: 'registry_shape',
        ontology_format: 'legacy-json-v1',
        reasoning_profile: 'signet-owl-profile-v1',
        normalized_axiom_counts: {
          concepts: 0,
          subclass_relationships: 0,
          disjoint_pairs: 0,
          equivalences: 0,
          subclass_expressions: 0,
        },
        imports: [],
        canonical_rdf_sha256: 'd'.repeat(64),
        canonical_rdf_artifact_urn: 'urn:sg:artifact:sha256:minimal-rdf',
        created_by: 'minimal-author',
        created_at: '2026-01-03T00:00:00.000Z',
        ontology: null,
      }),
    });
    const minimalRes = await minimal.app.request(
      '/packages?policy_version=policy%2Fminimal&ontology_version=ontology%2Fminimal',
    );
    expect(minimalRes.status).toBe(200);
    const minimalHtml = await minimalRes.text();
    expect(minimalHtml).toContain('No shapes document recorded.');
    expect(minimalHtml).toContain('No ontology document recorded.');
    expect(minimalHtml).not.toContain('<pre class="code-block">');
  });

  it('shows the record version in the selected heading while retaining the requested input', async () => {
    const { app } = makePackagesApp({
      getPolicy: async () => policyFixture,
    });

    const res = await app.request('/packages?policy_version=alias%2Fv9');
    expect(res.status).toBe(200);
    const html = await res.text();
    expect(html).toContain('Selected policy package <code>policy/v2</code>');
    expect(html).not.toContain('Selected policy package <code>alias/v9</code>');
    expect(html).toContain('value="alias/v9"');
  });

  it('escapes hostile package summaries, records, documents, and links', async () => {
    const hostilePolicy: PolicyPackageDetails = {
      artifact_urn: '<script>alert(2)</script>',
      sha256: '<script>alert(3)</script>',
      policy_version: '"><script>alert(1)</script>',
      created_by: '<script>alert(4)</script>',
      created_at: '<script>alert(5)</script>',
      description: '<script>alert(6)</script>',
      shapes_format: 'shacl-turtle',
      shapes: '<script>alert(7)</script>',
      gates: {
        require_human_review: false,
        require_validation: false,
        require_signature: false,
        require_trusted_publisher: false,
        require_build_provenance: false,
        require_sbom: false,
        require_pqc_signature: false,
        required_ontology_version: '<script>alert(8)</script>',
      },
    };
    const hostileOntology: OntologyPackageDetails = {
      artifact_urn: '<script>alert(10)</script>',
      sha256: '<script>alert(11)</script>',
      ontology_version: '<script>alert(9)</script>',
      supersedes_ontology_version: '<script>alert(14)</script>',
      superseded_by_ontology_versions: ['<script>alert(15)</script>'],
      ontology_kind: 'skill_area',
      ontology_format: 'owl-turtle',
      reasoning_profile: 'signet-owl-profile-v2',
      normalized_axiom_counts: {
        concepts: 1,
        subclass_relationships: 0,
        disjoint_pairs: 0,
        equivalences: 0,
        subclass_expressions: 0,
      },
      imports: [],
      canonical_rdf_sha256: '<script>alert(12)</script>',
      canonical_rdf_artifact_urn: '<script>alert(13)</script>',
      created_by: '<script>alert(16)</script>',
      created_at: '<script>alert(17)</script>',
      description: '<script>alert(18)</script>',
      ontology: '<script>alert(19)</script>',
    };
    const { app } = makePackagesApp({
      listPolicies: async () => ({ policy_packages: [hostilePolicy] }),
      listOntologies: async () => ({ ontology_packages: [hostileOntology] }),
      getPolicy: async () => hostilePolicy,
      getOntology: async () => hostileOntology,
    });

    const res = await app.request(
      '/packages?policy_version=hostile-policy&ontology_version=hostile-ontology',
    );
    expect(res.status).toBe(200);
    const html = await res.text();

    expect(html).not.toContain('<script>alert(');
    for (let marker = 1; marker <= 19; marker += 1) {
      expect(html).toContain(`&lt;script&gt;alert(${marker})&lt;/script&gt;`);
    }
    expect(html).toContain('data-copy="&lt;script&gt;alert(10)&lt;/script&gt;"');
    expect(html).toContain(
      `/packages?ontology_version=${encodeURIComponent('<script>alert(14)</script>')}`,
    );
  });

  it('tolerates lone surrogates in package version and lineage links', async () => {
    const { app } = makePackagesApp({
      listPolicies: async () => ({
        policy_packages: [{ ...policyFixture, policy_version: 'policy/\uD800' }],
      }),
      listOntologies: async () => ({
        ontology_packages: [{ ...ontologyFixture, ontology_version: 'skill/\uDC00' }],
      }),
      getOntology: async () => ({
        ...ontologyFixture,
        ontology_version: 'skill/\uD800',
        supersedes_ontology_version: 'old/\uD800',
        superseded_by_ontology_versions: ['new/\uDC00'],
      }),
    });

    const res = await app.request('/packages');
    expect(res.status).toBe(200);
    const html = await res.text();
    expect(html).toContain('/packages?policy_version=policy%2F%EF%BF%BD');
    expect(html).toContain('/packages?ontology_version=skill%2F%EF%BF%BD');

    const detail = await app.request('/packages?ontology_version=skill-area%2Fv2');
    expect(detail.status).toBe(200);
    const detailHtml = await detail.text();
    expect(detailHtml).toContain('/packages?ontology_version=old%2F%EF%BF%BD');
    expect(detailHtml).toContain('/packages?ontology_version=new%2F%EF%BF%BD');
  });

  it('rejects overlong versions and joined hostile errors locally with no API calls', async () => {
    const { app, calls } = makePackagesApp();

    const longPolicy = 'p'.repeat(201);
    const policyRes = await app.request(`/packages?policy_version=${longPolicy}`);
    expect(policyRes.status).toBe(400);
    const policyHtml = await policyRes.text();
    expect(policyHtml).toContain('Policy version must be at most 200 characters.');
    expect(policyHtml).toContain(`value="${longPolicy}"`);
    expect(policyHtml).not.toContain('id="policy-packages-table"');

    const longOntology = 'o'.repeat(201);
    const ontologyRes = await app.request(`/packages?ontology_version=${longOntology}`);
    expect(ontologyRes.status).toBe(400);
    const ontologyHtml = await ontologyRes.text();
    expect(ontologyHtml).toContain('Ontology version must be at most 200 characters.');
    expect(ontologyHtml).toContain(`value="${longOntology}"`);

    const hostilePolicy = `"><script>alert(1)</script>${'p'.repeat(200)}`;
    const hostileOntology = `"><script>alert(2)</script>${'o'.repeat(200)}`;
    const joined = await app.request(
      `/packages?policy_version=${encodeURIComponent(hostilePolicy)}&ontology_version=${encodeURIComponent(hostileOntology)}`,
    );
    expect(joined.status).toBe(400);
    const joinedHtml = await joined.text();
    expect(joinedHtml).toContain('Policy version must be at most 200 characters.');
    expect(joinedHtml).toContain('Ontology version must be at most 200 characters.');
    expect(joinedHtml).toContain('&lt;script&gt;alert(1)&lt;/script&gt;');
    expect(joinedHtml).toContain('&lt;script&gt;alert(2)&lt;/script&gt;');
    expect(joinedHtml).not.toContain('<script>alert(');

    expect(calls).toEqual({
      listPolicies: 0,
      listOntologies: 0,
      policies: [],
      ontologies: [],
    });
  });

  it('maps list failures with no partial tables and no selected-detail calls', async () => {
    const policyFailure = makePackagesApp({
      listPolicies: async () => {
        throw new RegistryApiError(
          'Policy package store unavailable.',
          503,
          'POLICY_PACKAGE_STORE_UNAVAILABLE',
        );
      },
    });
    const policyRes = await policyFailure.app.request('/packages?policy_version=policy%2Fv2');
    expect(policyRes.status).toBe(503);
    const policyHtml = await policyRes.text();
    expect(policyHtml).toContain('Policy package store unavailable.');
    expect(policyHtml).toContain('value="policy/v2"');
    expect(policyHtml).not.toContain('id="policy-packages-table"');
    expect(policyHtml).not.toContain('id="ontology-packages-table"');
    expect(policyHtml).not.toContain('Selected policy package');
    expect(policyFailure.calls.policies).toEqual([]);

    const ontologyFailure = makePackagesApp({
      listOntologies: async () => {
        throw new RegistryApiError(
          'Ontology package store unavailable.',
          500,
          'ONTOLOGY_PACKAGE_STORE_UNAVAILABLE',
        );
      },
    });
    const ontologyRes = await ontologyFailure.app.request('/packages');
    expect(ontologyRes.status).toBe(500);
    const ontologyHtml = await ontologyRes.text();
    expect(ontologyHtml).toContain('Ontology package store unavailable.');
    expect(ontologyHtml).not.toContain('id="policy-packages-table"');
    expect(ontologyHtml).not.toContain('id="ontology-packages-table"');
  });

  it('maps missing selected packages while retaining lists and any successful selection', async () => {
    const missingPolicy = makePackagesApp({
      getPolicy: async () => {
        throw new RegistryApiError(
          'Policy package not found.',
          404,
          'POLICY_PACKAGE_NOT_FOUND',
        );
      },
    });
    const missPolicyRes = await missingPolicy.app.request(
      '/packages?policy_version=missing-policy',
    );
    expect(missPolicyRes.status).toBe(404);
    const missPolicyHtml = await missPolicyRes.text();
    expect(missPolicyHtml).toContain('Policy package not found.');
    expect(missPolicyHtml).toContain('id="policy-packages-table"');
    expect(missPolicyHtml).toContain('id="ontology-packages-table"');
    expect(missPolicyHtml).not.toContain('Selected policy package');
    expect(missPolicyHtml).toContain('value="missing-policy"');

    const missingOntology = makePackagesApp({
      getOntology: async () => {
        throw new RegistryApiError(
          'Ontology package not found.',
          404,
          'ONTOLOGY_PACKAGE_NOT_FOUND',
        );
      },
    });
    const missOntologyRes = await missingOntology.app.request(
      '/packages?ontology_version=missing-ontology',
    );
    expect(missOntologyRes.status).toBe(404);
    const missOntologyHtml = await missOntologyRes.text();
    expect(missOntologyHtml).toContain('Ontology package not found.');
    expect(missOntologyHtml).toContain('id="policy-packages-table"');
    expect(missOntologyHtml).toContain('id="ontology-packages-table"');
    expect(missOntologyHtml).not.toContain('Selected ontology package');

    const mixed = makePackagesApp({
      getPolicy: async () => {
        throw new RegistryApiError(
          'Policy package not found.',
          404,
          'POLICY_PACKAGE_NOT_FOUND',
        );
      },
    });
    const mixedRes = await mixed.app.request(
      '/packages?policy_version=missing-policy&ontology_version=skill-area%2Fv2',
    );
    expect(mixedRes.status).toBe(404);
    const mixedHtml = await mixedRes.text();
    expect(mixedHtml).toContain('Policy package not found.');
    expect(mixedHtml).toContain('id="policy-packages-table"');
    expect(mixedHtml).toContain('id="ontology-packages-table"');
    expect(mixedHtml).not.toContain('Selected policy package');
    expect(mixedHtml).toContain('Selected ontology package <code>skill-area/v2</code>');

    const mixedOntologyFailure = makePackagesApp({
      getOntology: async () => {
        throw new RegistryApiError(
          'Ontology package not found.',
          404,
          'ONTOLOGY_PACKAGE_NOT_FOUND',
        );
      },
    });
    const mixedOntologyRes = await mixedOntologyFailure.app.request(
      '/packages?policy_version=policy%2Fv2&ontology_version=missing-ontology',
    );
    expect(mixedOntologyRes.status).toBe(404);
    const mixedOntologyHtml = await mixedOntologyRes.text();
    expect(mixedOntologyHtml).toContain('Ontology package not found.');
    expect(mixedOntologyHtml).toContain('id="policy-packages-table"');
    expect(mixedOntologyHtml).toContain('id="ontology-packages-table"');
    expect(mixedOntologyHtml).toContain('Selected policy package <code>policy/v2</code>');
    expect(mixedOntologyHtml).not.toContain('Selected ontology package');

    const bothMissing = makePackagesApp({
      getPolicy: async () => {
        throw new RegistryApiError(
          'Policy package not found.',
          404,
          'POLICY_PACKAGE_NOT_FOUND',
        );
      },
      getOntology: async () => {
        throw new RegistryApiError(
          'Ontology package store unavailable.',
          503,
          'ONTOLOGY_PACKAGE_STORE_UNAVAILABLE',
        );
      },
    });
    const bothRes = await bothMissing.app.request(
      '/packages?policy_version=missing-policy&ontology_version=missing-ontology',
    );
    expect(bothRes.status).toBe(503);
    const bothHtml = await bothRes.text();
    expect(bothHtml).toContain('Policy package not found. Ontology package store unavailable.');
    expect(bothHtml).toContain('id="policy-packages-table"');
    expect(bothHtml).toContain('id="ontology-packages-table"');
    expect(bothHtml).not.toContain('Selected policy package');
    expect(bothHtml).not.toContain('Selected ontology package');

    const detailUnavailable = makePackagesApp({
      getOntology: async () => {
        throw new RegistryApiError(
          'Ontology detail store unavailable.',
          503,
          'ONTOLOGY_PACKAGE_STORE_UNAVAILABLE',
        );
      },
    });
    const unavailableRes = await detailUnavailable.app.request(
      '/packages?ontology_version=skill-area%2Fv2',
    );
    expect(unavailableRes.status).toBe(503);
    const unavailableHtml = await unavailableRes.text();
    expect(unavailableHtml).toContain('Ontology detail store unavailable.');
    expect(unavailableHtml).toContain('id="policy-packages-table"');
    expect(unavailableHtml).toContain('id="ontology-packages-table"');
    expect(unavailableHtml).not.toContain('Selected ontology package');
  });
});
