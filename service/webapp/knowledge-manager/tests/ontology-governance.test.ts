import { describe, expect, it } from 'vitest';

import { buildApp } from '../src/server/app.js';
import type { Env } from '../src/server/config/env.js';
import {
  HttpRegistryApiClient,
  RegistryApiError,
  type OntologyCurrent,
  type OntologyDriftReport,
  type OntologyRecertificationImpact,
  type PublishedOntologyImpact,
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

const skillAreaTarget = {
  artifact_urn: `urn:sg:artifact:sha256:${'2'.repeat(64)}`,
  sha256: '2'.repeat(64),
  ontology_version: 'skill-area/v2',
  ontology_kind: 'skill_area' as const,
  ontology_format: 'owl-turtle' as const,
  canonical_rdf_sha256: '8'.repeat(64),
};

const skillAreaBase = {
  artifact_urn: `urn:sg:artifact:sha256:${'1'.repeat(64)}`,
  sha256: '1'.repeat(64),
  ontology_version: 'skill-area/v1',
  ontology_kind: 'skill_area' as const,
  ontology_format: 'legacy-json-v1' as const,
  canonical_rdf_sha256: '7'.repeat(64),
};

const registryShapeTarget = {
  artifact_urn: `urn:sg:artifact:sha256:${'c'.repeat(64)}`,
  sha256: 'c'.repeat(64),
  ontology_version: 'registry-shape/v2',
  ontology_kind: 'registry_shape' as const,
  ontology_format: 'owl-turtle' as const,
  canonical_rdf_sha256: 'd'.repeat(64),
};

const currentFixture: OntologyCurrent = {
  ontology_current: [
    {
      ontology_kind: 'registry_shape',
      status: 'declared',
      current_declaration: {
        declaration_id: 'decl-registry-2',
        declaration_urn: 'urn:sg:ontology-current:registry_shape:2',
        declaration_sha256: 'a'.repeat(64),
        generation: 2,
        ontology_kind: 'registry_shape',
        action: 'declare',
        declared_by: 'operator@example.com',
        declared_by_type: 'access_user',
        declared_at: '2026-12-16T10:00:00.000Z',
        rationale: 'Approved baseline shape ontology',
        previous_declaration_sha256: 'b'.repeat(64),
        ontology_package: registryShapeTarget,
      },
      current_ontology: registryShapeTarget,
      history: [
        {
          declaration_id: 'decl-registry-1',
          declaration_urn: 'urn:sg:ontology-current:registry_shape:1',
          declaration_sha256: 'b'.repeat(64),
          generation: 1,
          ontology_kind: 'registry_shape',
          action: 'clear',
          declared_by: 'operator@example.com',
          declared_by_type: 'access_user',
          declared_at: '2026-12-15T10:00:00.000Z',
          rationale: 'Reset before re-declaring',
          previous_declaration_sha256: null,
          ontology_package: null,
        },
        {
          declaration_id: 'decl-registry-2',
          declaration_urn: 'urn:sg:ontology-current:registry_shape:2',
          declaration_sha256: 'a'.repeat(64),
          generation: 2,
          ontology_kind: 'registry_shape',
          action: 'declare',
          declared_by: 'operator@example.com',
          declared_by_type: 'access_user',
          declared_at: '2026-12-16T10:00:00.000Z',
          rationale: 'Approved baseline shape ontology',
          previous_declaration_sha256: 'b'.repeat(64),
          ontology_package: registryShapeTarget,
        },
      ],
    },
    {
      ontology_kind: 'skill_area',
      status: 'cleared',
      current_declaration: {
        declaration_id: 'decl-skill-area-3',
        declaration_urn: 'urn:sg:ontology-current:skill_area:3',
        declaration_sha256: 'f'.repeat(64),
        generation: 3,
        ontology_kind: 'skill_area',
        action: 'clear',
        declared_by: 'operator@example.com',
        declared_by_type: 'access_user',
        declared_at: '2026-12-16T11:00:00.000Z',
        rationale: 'Pending review before re-declaring',
        previous_declaration_sha256: null,
        ontology_package: null,
      },
      current_ontology: null,
      history: [],
      reason: 'explicit_clear',
    },
  ],
};

const driftFixture: OntologyDriftReport = {
  advisory: true,
  read_only: true,
  ontology_kind: 'skill_area',
  status: 'compared',
  base_ontology: skillAreaBase,
  target_ontology: skillAreaTarget,
  target_source: 'current',
  current_declaration_sha256: 'e'.repeat(64),
  authoring_format_changed: true,
  semantic_digest_changed: true,
  drift_detected: true,
  changes: {
    added_concepts: ['zeta', '<script>alert(1)</script>', 'alpha'],
    removed_concepts: ['beta'],
    label_changes: [{ concept_id: 'c1', base_label: '<b>Old</b>', target_label: 'New & improved' }],
    added_parent_relationships: [{ concept_id: 'c2', parent_id: 'c1' }],
    removed_parent_relationships: [{ concept_id: 'c3', parent_id: 'c1' }],
    added_disjoint_pairs: [['b', 'a']],
    removed_disjoint_pairs: [['d', 'c']],
  },
  changes_truncated: false,
  change_counts: {
    added_concepts: 3,
    removed_concepts: 1,
    label_changes: 1,
    added_parent_relationships: 1,
    removed_parent_relationships: 1,
    added_disjoint_pairs: 1,
    removed_disjoint_pairs: 1,
  },
  changes_sha256: '9'.repeat(64),
};

const impactFixture: OntologyRecertificationImpact = {
  advisory: true,
  read_only: true,
  automatic_recertification: false,
  evaluated: true,
  ontology_kind: 'skill_area',
  lifecycle: 'all',
  base_ontology_version: 'skill-area/v1',
  current: {
    ontology_kind: 'skill_area',
    status: 'declared',
    declaration_sha256: 'e'.repeat(64),
    ontology_package: skillAreaTarget,
  },
  counts: {
    scanned_count: 10,
    skipped_count: 2,
    unbound_count: 1,
    evidence_invalid_count: 1,
    evidence_mismatch_count: 0,
    aligned_count: 3,
    impacted_count: 3,
    unreadable_count: 0,
  },
  items: [
    {
      publication_urn: 'urn:sg:skill-version:skill:demo@v2',
      entity_type: 'SKILL_VERSION',
      logical_key: 'skill:demo',
      version: 2,
      lifecycle_status: 'certified',
      certified_at: '2026-12-01T00:00:00.000Z',
      certification_expires_at: null,
      version_ontology_version: 'skill-area/v1',
      certification_ontology_version: 'skill-area/v1',
      bound_ontology_version: 'skill-area/v1',
      certification_policy_version: 'policy/v1',
      certification_evidence_artifact_urn: `urn:sg:artifact:sha256:${'f'.repeat(64)}`,
      certification_evidence_sha256: 'f'.repeat(64),
      binding_source: 'exact_certification_snapshot',
      assessment: 'drift_detected',
      reasons: ['ontology_differs'],
      drift_ref: { bound_ontology_version: 'skill-area/v1', changes_sha256: '9'.repeat(64) },
    },
    {
      publication_urn: 'urn:sg:agent-version:agent:helper@v1',
      entity_type: 'AGENT_VERSION',
      logical_key: 'agent:helper',
      version: 1,
      lifecycle_status: 'deprecated',
      certified_at: null,
      certification_expires_at: null,
      version_ontology_version: null,
      certification_ontology_version: 'skill-area/v1',
      bound_ontology_version: 'skill-area/v1',
      certification_policy_version: null,
      certification_evidence_artifact_urn: `urn:sg:artifact:sha256:${'0'.repeat(64)}`,
      certification_evidence_sha256: '0'.repeat(64),
      binding_source: 'exact_certification_snapshot',
      assessment: 'ontology_unreadable',
      reasons: ['package_missing'],
      drift_ref: null,
      reason: 'bound package missing',
    },
  ],
  drift_reports: [{ bound_ontology_version: 'skill-area/v1', report: driftFixture }],
  total: 2,
  limit: 25,
  offset: 0,
};

const publicationUrn = 'urn:sg:skill-version:skill:demo@v2';
const validationArtifactUrn = `urn:sg:artifact:sha256:${'4'.repeat(64)}`;

const publishedFixture: PublishedOntologyImpact = {
  advisory: true,
  read_only: true,
  automatic_recertification: false,
  automatic_certification: false,
  assessment_scope: 'published_validation_report',
  evidence_kind: 'validation_report',
  evaluated: true,
  ontology_kind: 'skill_area',
  target_source: 'explicit',
  target_ontology: skillAreaTarget,
  current: {
    ontology_kind: 'skill_area',
    status: 'declared',
    declaration_sha256: 'e'.repeat(64),
    ontology_package: skillAreaTarget,
  },
  item: {
    publication_urn: publicationUrn,
    entity_type: 'SKILL_VERSION',
    logical_key: 'skill:demo',
    version: 2,
    lifecycle_status: 'published',
    published_at: '2026-12-05T11:00:00.000Z',
    version_ontology_version: 'skill-area/v1',
    version_policy_version: 'policy/v1',
    validation_policy_version: 'policy/v2',
    validation_policy_package_artifact_urn: `urn:sg:artifact:sha256:${'3'.repeat(64)}`,
    validation_policy_package_sha256: '3'.repeat(64),
    bound_ontology_version: 'skill-area/v1',
    validated_at: '2026-12-05T12:00:00.000Z',
    validation_evidence_artifact_urn: validationArtifactUrn,
    validation_evidence_sha256: '4'.repeat(64),
    binding_source: 'exact_validation_report_snapshot',
    assessment: 'drift_detected',
    reasons: ['explicit_target_ontology_differs'],
    drift_ref: { bound_ontology_version: 'skill-area/v1', changes_sha256: '6'.repeat(64) },
  },
  drift_reports: [{ bound_ontology_version: 'skill-area/v1', report: driftFixture }],
};

type GovernanceCalls = Array<{ method: string; args: unknown[] }>;

function makeGovernanceApp(
  options: {
    getOntologyCurrent?: () => Promise<OntologyCurrent>;
    getOntologyDrift?: (
      baseOntologyVersion: string,
      opts?: { targetOntologyVersion?: string },
    ) => Promise<OntologyDriftReport>;
    getOntologyImpact?: (opts?: {
      ontologyKind?: 'registry_shape' | 'skill_area';
      lifecycle?: 'certified' | 'deprecated' | 'all';
      entityType?: 'skill' | 'agent' | 'all';
      baseOntologyVersion?: string;
      limit?: number;
      offset?: number;
    }) => Promise<OntologyRecertificationImpact>;
    getPublishedOntologyImpact?: (input: {
      ontologyKind?: 'registry_shape' | 'skill_area';
      publicationUrn: string;
      validationReportArtifactUrn: string;
      targetOntologyVersion?: string;
    }) => Promise<PublishedOntologyImpact>;
  } = {},
) {
  const calls: GovernanceCalls = [];
  const registryApi = {
    getOntologyCurrent: async () => {
      calls.push({ method: 'getOntologyCurrent', args: [] });
      if (options.getOntologyCurrent) return await options.getOntologyCurrent();
      return currentFixture;
    },
    getOntologyDrift: async (
      baseOntologyVersion: string,
      opts?: { targetOntologyVersion?: string },
    ) => {
      calls.push({ method: 'getOntologyDrift', args: [baseOntologyVersion, opts] });
      if (options.getOntologyDrift) return await options.getOntologyDrift(baseOntologyVersion, opts);
      return driftFixture;
    },
    getOntologyImpact: async (opts?: {
      ontologyKind?: 'registry_shape' | 'skill_area';
      lifecycle?: 'certified' | 'deprecated' | 'all';
      entityType?: 'skill' | 'agent' | 'all';
      baseOntologyVersion?: string;
      limit?: number;
      offset?: number;
    }) => {
      calls.push({ method: 'getOntologyImpact', args: [opts] });
      if (options.getOntologyImpact) return await options.getOntologyImpact(opts);
      return impactFixture;
    },
    getPublishedOntologyImpact: async (input: {
      ontologyKind?: 'registry_shape' | 'skill_area';
      publicationUrn: string;
      validationReportArtifactUrn: string;
      targetOntologyVersion?: string;
    }) => {
      calls.push({ method: 'getPublishedOntologyImpact', args: [input] });
      if (options.getPublishedOntologyImpact) {
        return await options.getPublishedOntologyImpact(input);
      }
      return publishedFixture;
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

describe('HttpRegistryApiClient ontology governance reads', () => {
  const apiOrigin = 'https://api.example.test';

  function makeClient() {
    const seen: Array<{ url: string; method: string; headers: Headers }> = [];
    const client = new HttpRegistryApiClient({
      apiOrigin,
      accessServiceHeaders: {
        'CF-Access-Client-Id': 'st-id.access',
        'CF-Access-Client-Secret': 'st-secret',
      },
      fetchFn: (async (url: URL | string, init?: RequestInit) => {
        seen.push({
          url: String(url),
          method: init?.method ?? 'GET',
          headers: new Headers(init?.headers),
        });
        return new Response(JSON.stringify({}), { status: 200 });
      }) as unknown as typeof fetch,
    });
    return { client, seen };
  }

  it('calls all four anonymous GET endpoints with exact URLs, queries, and Access headers', async () => {
    const { client, seen } = makeClient();
    const digest = 'a'.repeat(64);

    await client.getOntologyCurrent();
    await client.getOntologyDrift('skill:area/v1');
    await client.getOntologyDrift('skill:area/v1', { targetOntologyVersion: 'skill-area/v2' });
    await client.getOntologyImpact();
    await client.getOntologyImpact({
      ontologyKind: 'registry_shape',
      lifecycle: 'all',
      entityType: 'agent',
      baseOntologyVersion: 'skill-area/v1',
      limit: 50,
      offset: 10,
    });
    await client.getPublishedOntologyImpact({
      publicationUrn: 'urn:sg:skill-version:skill:demo@v2',
      validationReportArtifactUrn: `urn:sg:artifact:sha256:${digest}`,
    });
    await client.getPublishedOntologyImpact({
      publicationUrn: 'urn:sg:skill-version:skill:demo@v2',
      validationReportArtifactUrn: `urn:sg:artifact:sha256:${digest}`,
      targetOntologyVersion: 'skill-area/v2',
    });
    await client.getPublishedOntologyImpact({
      ontologyKind: 'registry_shape',
      publicationUrn: 'urn:sg:skill-version:skill:demo@v2',
      validationReportArtifactUrn: `urn:sg:artifact:sha256:${digest}`,
      targetOntologyVersion: 'shape/v2',
    });

    expect(seen.map((entry) => entry.url)).toEqual([
      `${apiOrigin}/v1/ontology-current`,
      `${apiOrigin}/v1/ontology-drift/skill%3Aarea%2Fv1`,
      `${apiOrigin}/v1/ontology-drift/skill%3Aarea%2Fv1?target_ontology_version=skill-area%2Fv2`,
      `${apiOrigin}/v1/recertification/ontology-impact?ontology_kind=skill_area`,
      `${apiOrigin}/v1/recertification/ontology-impact?ontology_kind=registry_shape&lifecycle=all&entity_type=agent&base_ontology_version=skill-area%2Fv1&limit=50&offset=10`,
      `${apiOrigin}/v1/recertification/published-ontology-impact?ontology_kind=skill_area&publication_urn=urn%3Asg%3Askill-version%3Askill%3Ademo%40v2&validation_report_artifact_urn=urn%3Asg%3Aartifact%3Asha256%3A${digest}`,
      `${apiOrigin}/v1/recertification/published-ontology-impact?ontology_kind=skill_area&publication_urn=urn%3Asg%3Askill-version%3Askill%3Ademo%40v2&validation_report_artifact_urn=urn%3Asg%3Aartifact%3Asha256%3A${digest}&target_ontology_version=skill-area%2Fv2`,
      `${apiOrigin}/v1/recertification/published-ontology-impact?ontology_kind=registry_shape&publication_urn=urn%3Asg%3Askill-version%3Askill%3Ademo%40v2&validation_report_artifact_urn=urn%3Asg%3Aartifact%3Asha256%3A${digest}&target_ontology_version=shape%2Fv2`,
    ]);

    for (const entry of seen) {
      expect(entry.method).toBe('GET');
      expect(entry.headers.get('authorization')).toBeNull();
      expect(entry.headers.get('cf-access-client-id')).toBe('st-id.access');
      expect(entry.headers.get('cf-access-client-secret')).toBe('st-secret');
    }
  });
});

describe('GET /ontology-governance', () => {
  it('renders declarations, GET-only forms, Ontology link, and active nav without read queries', async () => {
    const { app, calls } = makeGovernanceApp();

    const res = await app.request('/ontology-governance');
    expect(res.status).toBe(200);
    const html = await res.text();

    expect(calls.map((call) => call.method)).toEqual(['getOntologyCurrent']);
    expect(html).toContain('Read-only ontology governance view');
    expect(html).toContain('never falls back to the latest package');
    expect(html).toContain('Operator-current declarations');
    expect(html).toContain('registry_shape');
    expect(html).toContain('skill_area');
    expect(html).toContain('registry-shape/v2');
    expect(html).toContain('declared');
    expect(html).toContain('cleared');
    expect(html).toContain('Approved baseline shape ontology');
    expect(html).toContain('explicit_clear');
    expect(html).toContain('Declaration history (2)');
    expect(html).toContain('href="/ontology-projects"');
    expect(html).toContain(
      '<a class="nav-link" href="/ontology-projects" aria-current="page">Ontology</a>',
    );
    expect(html).toContain('name="drift_run" value="1"');
    expect(html).toContain('name="impact_run" value="1"');
    expect(html).toContain('name="report_run" value="1"');
    expect(html).toContain('<option value="certified" selected>certified</option>');
    expect(html).toContain('<option value="all" selected>all</option>');

    const formTags = [...html.matchAll(/<form\b[^>]*>/g)].map((match) => match[0]);
    expect(formTags.length).toBeGreaterThanOrEqual(3);
    expect(
      formTags.every(
        (tag) => tag.includes('method="get"') && tag.includes('action="/ontology-governance"'),
      ),
    ).toBe(true);
    expect(html).not.toContain('method="post"');

    const post = await app.request('/ontology-governance', { method: 'POST' });
    expect(post.status).toBe(404);
    expect(calls.map((call) => call.method)).toEqual(['getOntologyCurrent']);
  });

  it('still renders advisory query forms when operator-current loading fails', async () => {
    const { app, calls } = makeGovernanceApp({
      getOntologyCurrent: async () => {
        throw new Error('current head unreadable');
      },
    });

    const res = await app.request('/ontology-governance');
    expect(res.status).toBe(200);
    const html = await res.text();

    expect(calls.map((call) => call.method)).toEqual(['getOntologyCurrent']);
    expect(html).toContain('Operator-current declarations unavailable');
    expect(html).toContain('current head unreadable');
    expect(html).toContain('name="drift_run" value="1"');
    expect(html).toContain('name="impact_run" value="1"');
    expect(html).toContain('name="report_run" value="1"');
  });

  it('runs drift with exact args and renders escaped counts and changes', async () => {
    const { app, calls } = makeGovernanceApp();

    const res = await app.request(
      '/ontology-governance?drift_run=1&drift_base=skill-area%2Fv1&drift_target=skill-area%2Fv2',
    );
    expect(res.status).toBe(200);
    const html = await res.text();

    expect(calls).toHaveLength(2);
    expect(calls[0]).toEqual({ method: 'getOntologyCurrent', args: [] });
    expect(calls[1]).toEqual({
      method: 'getOntologyDrift',
      args: ['skill-area/v1', { targetOntologyVersion: 'skill-area/v2' }],
    });
    expect(html).toContain('Drift report result');
    expect(html).toContain('status: compared');
    expect(html).toContain('semantic_digest_changed');
    expect(html).toContain('authoring_format_changed');
    expect(html).toContain('skill-area/v1');
    expect(html).toContain('skill-area/v2');
    expect(html).toContain('111111111111…');
    expect(html).toContain('222222222222…');
    expect(html).toContain('legacy-json-v1');
    expect(html).toContain('owl-turtle');
    expect(html).toContain('added_disjoint_pairs');
    expect(html).toContain('Added concepts (3)');
    expect(html).toContain('Label changes (1)');
    expect(html).toContain('&lt;script&gt;alert(1)&lt;/script&gt;');
    expect(html).not.toContain('<script>alert(1)</script>');
    expect(html).toContain('&lt;b&gt;Old&lt;/b&gt;');
    expect(html).toContain('New &amp; improved');
    expect(html.indexOf('alpha') < html.indexOf('zeta')).toBe(true);
    expect(html).toContain('value="skill-area/v1"');
    expect(html).toContain('value="skill-area/v2"');

    const noTarget = await app.request('/ontology-governance?drift_run=1&drift_base=skill-area%2Fv1');
    expect(noTarget.status).toBe(200);
    expect(calls.at(-1)).toEqual({
      method: 'getOntologyDrift',
      args: ['skill-area/v1', {}],
    });
  });

  it('rejects a missing drift base locally without calling the API', async () => {
    const { app, calls } = makeGovernanceApp();

    const res = await app.request('/ontology-governance?drift_run=1&drift_base=%20%20');
    expect(res.status).toBe(200);
    const html = await res.text();

    expect(calls.map((call) => call.method)).toEqual(['getOntologyCurrent']);
    expect(html).toContain('Base ontology version is required.');
  });

  it('renders fail-closed undeclared drift status without change lists', async () => {
    const undeclaredDrift: OntologyDriftReport = {
      ...driftFixture,
      status: 'undeclared',
      target_ontology: null,
      target_source: null,
      current_declaration_sha256: null,
      authoring_format_changed: null,
      semantic_digest_changed: null,
      drift_detected: null,
      changes: null,
      change_counts: null,
      changes_sha256: null,
      reason: 'current_ontology_undeclared',
    };
    const { app } = makeGovernanceApp({ getOntologyDrift: async () => undeclaredDrift });

    const res = await app.request('/ontology-governance?drift_run=1&drift_base=skill-area%2Fv1');
    expect(res.status).toBe(200);
    const html = await res.text();

    expect(html).toContain('status: undeclared');
    expect(html).toContain('current_ontology_undeclared');
    expect(html).toContain('No comparison details were returned');
    expect(html).not.toContain('Added concepts (');
  });

  it('runs the impact queue with exact typed args and renders counts, links, and drift reports', async () => {
    const { app, calls } = makeGovernanceApp();

    const res = await app.request(
      '/ontology-governance?impact_run=1&impact_ontology_kind=registry_shape&impact_lifecycle=all&impact_entity_type=skill&impact_base=skill-area%2Fv1&impact_limit=50&impact_offset=10',
    );
    expect(res.status).toBe(200);
    const html = await res.text();

    expect(calls).toHaveLength(2);
    expect(calls[1]).toEqual({
      method: 'getOntologyImpact',
      args: [
        {
          ontologyKind: 'registry_shape',
          lifecycle: 'all',
          entityType: 'skill',
          baseOntologyVersion: 'skill-area/v1',
          limit: 50,
          offset: 10,
        },
      ],
    });
    expect(html).toContain('Impact queue result');
    expect(html).toContain('advisory');
    expect(html).toContain('read-only');
    expect(html).toContain('automatic_recertification: false');
    for (const label of [
      'scanned_count',
      'skipped_count',
      'unbound_count',
      'evidence_invalid_count',
      'evidence_mismatch_count',
      'aligned_count',
      'impacted_count',
      'unreadable_count',
    ]) {
      expect(html).toContain(label);
    }
    expect(html).toContain('<span class="kv-key">total</span><div class="kv-value">2</div>');
    expect(html).toContain('<span class="kv-key">limit</span><div class="kv-value">25</div>');
    expect(html).toContain('<span class="kv-key">offset</span><div class="kv-value">0</div>');
    expect(html).toContain('href="/skills/skill%3Ademo"');
    expect(html).toContain('href="/agents/agent%3Ahelper"');
    expect(html).toContain('drift_detected');
    expect(html).toContain('ontology_unreadable');
    expect(html).toContain('ontology_differs');
    expect(html).toContain('bound package missing');
    expect(html).toContain('999999999999…');
    expect(html).toContain('Drift report for skill-area/v1');
    expect(html).toContain('drift_detected true');
    expect(html).toContain('Added concepts (3)');
    expect(html).toContain('value="skill-area/v1"');
    expect(html).toContain('value="50"');
    expect(html).toContain('value="10"');
    expect(html).toMatch(/<option value="registry_shape" selected>registry_shape<\/option>/);
    expect(html).toMatch(/<option value="all" selected>all<\/option>/);
    expect(html).toMatch(/<option value="skill" selected>skill<\/option>/);
  });

  it('omits blank impact options and passes an empty options object', async () => {
    const { app, calls } = makeGovernanceApp();

    const res = await app.request('/ontology-governance?impact_run=1');
    expect(res.status).toBe(200);
    const html = await res.text();

    expect(calls).toHaveLength(2);
    expect(calls[1]).toEqual({ method: 'getOntologyImpact', args: [{}] });
    expect(html).toContain('<option value="skill_area" selected>skill_area</option>');
    expect(html).toContain('<option value="certified" selected>certified</option>');
    expect(html).toContain('<option value="all" selected>all</option>');
  });

  it('rejects invalid impact enums and integer bounds locally without an API call', async () => {
    const invalidCases: Array<[string, string]> = [
      ['impact_ontology_kind=domain', 'Ontology kind must be registry_shape or skill_area.'],
      ['impact_lifecycle=bogus', 'Lifecycle must be certified, deprecated, or all.'],
      ['impact_entity_type=bogus', 'Entity type must be skill, agent, or all.'],
      ['impact_limit=0', 'Limit must be an integer between 1 and 200.'],
      ['impact_limit=201', 'Limit must be an integer between 1 and 200.'],
      ['impact_limit=abc', 'Limit must be an integer between 1 and 200.'],
      ['impact_offset=-1', 'Offset must be an integer of 0 or greater.'],
      ['impact_offset=1.5', 'Offset must be an integer of 0 or greater.'],
    ];

    for (const [query, expectedError] of invalidCases) {
      const { app, calls } = makeGovernanceApp();
      const res = await app.request(`/ontology-governance?impact_run=1&${query}`);
      expect(res.status).toBe(200);
      const html = await res.text();
      expect(calls.map((call) => call.method)).toEqual(['getOntologyCurrent']);
      expect(html).toContain(expectedError);
    }
  });

  it('renders registry_shape impact labels and fail-closed copy dynamically', async () => {
    const registryShapeImpact: OntologyRecertificationImpact = {
      ...impactFixture,
      ontology_kind: 'registry_shape',
      current: {
        ontology_kind: 'registry_shape',
        status: 'undeclared',
        declaration_sha256: null,
        ontology_package: null,
      },
      evaluated: false,
      items: [],
      drift_reports: [],
      total: 0,
    };
    const { app } = makeGovernanceApp({
      getOntologyImpact: async () => registryShapeImpact,
    });
    const res = await app.request('/ontology-governance?impact_run=1&impact_ontology_kind=registry_shape');
    expect(res.status).toBe(200);
    const html = await res.text();
    expect(html).toContain('Current registry-shape ontology');
    expect(html).toContain(
      'Not evaluated: operator-current registry-shape ontology is undeclared.',
    );
    expect(html).toMatch(/<option value="registry_shape" selected>registry_shape<\/option>/);
  });

  it('renders evaluated=false impact fail-closed explanation with no rows', async () => {
    const notEvaluatedImpact: OntologyRecertificationImpact = {
      ...impactFixture,
      evaluated: false,
      items: [],
      drift_reports: [],
      counts: {
        scanned_count: 0,
        skipped_count: 0,
        unbound_count: 0,
        evidence_invalid_count: 0,
        evidence_mismatch_count: 0,
        aligned_count: 0,
        impacted_count: 0,
        unreadable_count: 0,
      },
      current: {
        ontology_kind: 'skill_area',
        status: 'cleared',
        declaration_sha256: 'f'.repeat(64),
        ontology_package: null,
        reason: 'explicit_clear',
      },
      total: 0,
    };
    const { app } = makeGovernanceApp({
      getOntologyImpact: async () => notEvaluatedImpact,
    });

    const res = await app.request('/ontology-governance?impact_run=1');
    expect(res.status).toBe(200);
    const html = await res.text();

    expect(html).toContain(
      'Not evaluated: operator-current skill-area ontology is cleared (explicit_clear).',
    );
    expect(html).toContain('No impact rows were evaluated');
    expect(html).not.toContain('href="/skills/');
  });

  it('runs published-report impact for registry_shape and forwards the local kind', async () => {
    const { app, calls } = makeGovernanceApp();

    const res = await app.request(
      `/ontology-governance?report_run=1&report_ontology_kind=registry_shape&report_publication_urn=${encodeURIComponent(
        publicationUrn,
      )}&report_artifact_urn=${encodeURIComponent(validationArtifactUrn)}`,
    );
    expect(res.status).toBe(200);
    const html = await res.text();

    expect(calls).toHaveLength(2);
    expect(calls[1]).toEqual({
      method: 'getPublishedOntologyImpact',
      args: [
        {
          ontologyKind: 'registry_shape',
          publicationUrn,
          validationReportArtifactUrn: validationArtifactUrn,
        },
      ],
    });
    expect(html).toMatch(/<option value="registry_shape" selected>registry_shape<\/option>/);
  });

  it('rejects an invalid published-report ontology kind locally without an API call', async () => {
    const { app, calls } = makeGovernanceApp();

    const res = await app.request(
      `/ontology-governance?report_run=1&report_ontology_kind=domain&report_publication_urn=${encodeURIComponent(
        publicationUrn,
      )}&report_artifact_urn=${encodeURIComponent(validationArtifactUrn)}`,
    );
    expect(res.status).toBe(200);
    const html = await res.text();
    expect(calls.map((call) => call.method)).toEqual(['getOntologyCurrent']);
    expect(html).toContain('Ontology kind must be registry_shape or skill_area.');
  });

  it('renders registry_shape published-report fail-closed copy dynamically', async () => {
    const notEvaluated: PublishedOntologyImpact = {
      ...publishedFixture,
      ontology_kind: 'registry_shape',
      evaluated: false,
      target_source: 'current',
      target_ontology: null,
      item: null,
      drift_reports: [],
      current: {
        ontology_kind: 'registry_shape',
        status: 'undeclared',
        declaration_sha256: null,
        ontology_package: null,
      },
    };
    const { app } = makeGovernanceApp({
      getPublishedOntologyImpact: async () => notEvaluated,
    });

    const res = await app.request(
      `/ontology-governance?report_run=1&report_ontology_kind=registry_shape&report_publication_urn=${encodeURIComponent(
        publicationUrn,
      )}&report_artifact_urn=${encodeURIComponent(validationArtifactUrn)}`,
    );
    expect(res.status).toBe(200);
    const html = await res.text();
    expect(html).toContain('registry_shape');
    expect(html).toContain('Operator-current registry-shape ontology is undeclared.');
  });

  it('runs published-report impact with exact args and renders item evidence', async () => {
    const { app, calls } = makeGovernanceApp();

    const res = await app.request(
      `/ontology-governance?report_run=1&report_publication_urn=${encodeURIComponent(
        publicationUrn,
      )}&report_artifact_urn=${encodeURIComponent(
        validationArtifactUrn,
      )}&report_target=skill-area%2Fv2`,
    );
    expect(res.status).toBe(200);
    const html = await res.text();

    expect(calls).toHaveLength(2);
    expect(calls[1]).toEqual({
      method: 'getPublishedOntologyImpact',
      args: [
        {
          publicationUrn,
          validationReportArtifactUrn: validationArtifactUrn,
          targetOntologyVersion: 'skill-area/v2',
        },
      ],
    });
    expect(html).toContain('Published-report impact result');
    expect(html).toContain('advisory');
    expect(html).toContain('read-only');
    expect(html).toContain('published_validation_report');
    expect(html).toContain('validation_report');
    expect(html).toContain('explicit');
    expect(html).toContain('skill-area/v2');
    expect(html).toContain('222222222222…');
    expect(html).toContain('Item evidence');
    expect(html).toContain('href="/skills/skill%3Ademo"');
    expect(html).toContain('skill:demo@v2');
    expect(html).toContain(publicationUrn);
    expect(html).toContain('SKILL_VERSION');
    expect(html).toContain('published');
    expect(html).toContain('skill-area/v1');
    expect(html).toContain('policy/v1');
    expect(html).toContain('policy/v2');
    expect(html).toContain('333333333333…');
    expect(html).toContain('2026-12-05T12:00:00.000Z');
    expect(html).toContain(validationArtifactUrn);
    expect(html).toContain('444444444444…');
    expect(html).toContain('drift_detected');
    expect(html).toContain('explicit_target_ontology_differs');
    expect(html).toContain('666666666666…');
    expect(html).toContain('Drift report for skill-area/v1');
    expect(html).toContain('value="skill-area/v2"');
  });

  it('renders lifecycle-deprecated item evidence from a published-report impact result', async () => {
    const deprecated: PublishedOntologyImpact = {
      ...publishedFixture,
      item: publishedFixture.item
        ? { ...publishedFixture.item, lifecycle_status: 'deprecated' }
        : null,
    };
    const { app } = makeGovernanceApp({
      getPublishedOntologyImpact: async () => deprecated,
    });

    const res = await app.request(
      `/ontology-governance?report_run=1&report_publication_urn=${encodeURIComponent(
        publicationUrn,
      )}&report_artifact_urn=${encodeURIComponent(validationArtifactUrn)}`,
    );
    expect(res.status).toBe(200);
    const html = await res.text();

    expect(html).toContain(
      '<span class="kv-key">lifecycle_status</span><div class="kv-value">deprecated</div>',
    );
    expect(html).toContain('Published-report impact result');
  });

  it('omits the optional published-report target and renders aligned item:null', async () => {
    const aligned: PublishedOntologyImpact = {
      ...publishedFixture,
      target_source: 'current',
      item: null,
      drift_reports: [],
    };
    const { app, calls } = makeGovernanceApp({
      getPublishedOntologyImpact: async () => aligned,
    });

    const res = await app.request(
      `/ontology-governance?report_run=1&report_publication_urn=${encodeURIComponent(
        publicationUrn,
      )}&report_artifact_urn=${encodeURIComponent(validationArtifactUrn)}`,
    );
    expect(res.status).toBe(200);
    const html = await res.text();

    expect(calls[1]).toEqual({
      method: 'getPublishedOntologyImpact',
      args: [
        {
          publicationUrn,
          validationReportArtifactUrn: validationArtifactUrn,
        },
      ],
    });
    expect(html).toContain('Aligned — no drift against target');
    expect(html).toContain('No drift reports returned.');
    expect(html).not.toContain('Item evidence');
  });

  it('renders evaluated=false published-report fail-closed explanation', async () => {
    const notEvaluated: PublishedOntologyImpact = {
      ...publishedFixture,
      evaluated: false,
      target_source: 'current',
      target_ontology: null,
      item: null,
      drift_reports: [],
      current: {
        ontology_kind: 'skill_area',
        status: 'undeclared',
        declaration_sha256: null,
        ontology_package: null,
        reason: 'no_operator_current',
      },
    };
    const { app } = makeGovernanceApp({
      getPublishedOntologyImpact: async () => notEvaluated,
    });

    const res = await app.request(
      `/ontology-governance?report_run=1&report_publication_urn=${encodeURIComponent(
        publicationUrn,
      )}&report_artifact_urn=${encodeURIComponent(validationArtifactUrn)}`,
    );
    expect(res.status).toBe(200);
    const html = await res.text();

    expect(html).toContain('Not evaluated (fail-closed)');
    expect(html).toContain('undeclared');
    expect(html).toContain('no_operator_current');
    expect(html).toContain('No drift reports returned.');
  });

  it('rejects missing published-report fields locally without an API call', async () => {
    const { app, calls } = makeGovernanceApp();

    const res = await app.request(
      '/ontology-governance?report_run=1&report_publication_urn=%20%20&report_artifact_urn=',
    );
    expect(res.status).toBe(200);
    const html = await res.text();
    expect(calls.map((call) => call.method)).toEqual(['getOntologyCurrent']);
    expect(html).toContain('Publication URN is required.');
    expect(html).toContain('Validation report artifact URN is required.');

    const partial = await app.request(
      `/ontology-governance?report_run=1&report_publication_urn=${encodeURIComponent(publicationUrn)}`,
    );
    expect(partial.status).toBe(200);
    const partialHtml = await partial.text();
    expect(calls.map((call) => call.method)).toEqual(['getOntologyCurrent', 'getOntologyCurrent']);
    expect(partialHtml).toContain('Validation report artifact URN is required.');
    expect(partialHtml).toContain('value="urn:sg:skill-version:skill:demo@v2"');
  });

  it('renders API errors in the published-report result panel and retains form values', async () => {
    const { app, calls } = makeGovernanceApp({
      getPublishedOntologyImpact: async () => {
        throw new RegistryApiError(
          'Published validation evidence failed strict checks.',
          422,
          'PUBLISHED_VALIDATION_EVIDENCE_INVALID',
        );
      },
    });

    const res = await app.request(
      `/ontology-governance?report_run=1&report_publication_urn=${encodeURIComponent(
        publicationUrn,
      )}&report_artifact_urn=${encodeURIComponent(validationArtifactUrn)}`,
    );
    expect(res.status).toBe(200);
    const html = await res.text();

    expect(calls).toHaveLength(2);
    expect(html).toContain('<h2>Published validation-report impact</h2>');
    expect(html).toContain('Published validation evidence failed strict checks.');
    expect(html).toContain('value="urn:sg:skill-version:skill:demo@v2"');
    expect(html).toContain(`value="${validationArtifactUrn}"`);
    expect(html).not.toContain('Published-report impact result');
  });
});
