import { createHash } from 'node:crypto';

import { describe, expect, it } from 'vitest';

import { RegistryClient } from '../src/index.js';

function jsonResponse(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'content-type': 'application/json' },
  });
}

function mockFetch(routes: Record<string, { body: unknown; status?: number }>) {
  return async (input: Request | string) => {
    const url = typeof input === 'string' ? input : input.url;
    const route = routes[url];
    if (!route) {
      return jsonResponse({ error: { code: 'NOT_FOUND', message: 'no mock route' } }, 404);
    }
    return jsonResponse(route.body, route.status ?? 200);
  };
}

describe('RegistryClient', () => {
  it('sends the bearer token and parses a list-skills response', async () => {
    let seenAuth: string | null = null;
    const fetchFn = async (input: Request | string) => {
      const req = input as Request;
      seenAuth = req.headers.get('authorization');
      return jsonResponse({ skills: [{ skill_urn: 'urn:sg:skill:demo', skill_key: 'skill:demo' }] });
    };

    const client = new RegistryClient({ baseUrl: 'http://registry.test', apiToken: 'tok-123', fetch: fetchFn });
    const result = await client.listSkills();
    expect(seenAuth).toBe('Bearer tok-123');
    expect(result.skills).toHaveLength(1);
    expect(result.skills[0].skill_key).toBe('skill:demo');
  });

  it('forwards public namespace filters and returns namespace metadata unchanged', async () => {
    const seen: URL[] = [];
    const fetchFn = async (input: Request | string) => {
      const req = input as Request;
      const url = new URL(req.url);
      seen.push(url);
      if (url.pathname === '/v1/search') return jsonResponse({ query: 'probe', mode: 'keyword', skills: [], agents: [] });
      if (url.pathname === '/v1/agents') {
        return jsonResponse({ agents: [{ agent_urn: 'urn:sg:agent:probe', agent_key: 'agent:probe', namespace_id: 'platform' }] });
      }
      return jsonResponse({ skills: [{ skill_urn: 'urn:sg:skill:probe', skill_key: 'skill:probe', namespace_id: 'platform' }] });
    };
    const client = new RegistryClient({ baseUrl: 'http://registry.test', fetch: fetchFn });

    const skills = await client.listSkills({ namespace_id: 'platform', limit: 1, sort: 'default', tag: 'reviewed' });
    const agents = await client.listAgents({ namespace_id: 'platform', limit: 1 });
    await client.search({ query: 'probe', namespace_id: 'platform', limit: 1 });

    expect(skills.skills[0]?.namespace_id).toBe('platform');
    expect(agents.agents[0]?.namespace_id).toBe('platform');
    expect(seen.map((url) => url.searchParams.get('namespace_id'))).toEqual(['platform', 'platform', 'platform']);
    expect(seen[0]?.searchParams.get('limit')).toBe('1');
    expect(seen[0]?.searchParams.get('sort')).toBe('default');
    expect(seen[0]?.searchParams.get('tag')).toBe('reviewed');
  });

  it('sends configured extra headers (Cloudflare Access service token)', async () => {
    let seen: Headers | undefined;
    const fetchFn = async (input: Request | string) => {
      const req = input as Request;
      seen = req.headers;
      return jsonResponse({ skills: [] });
    };

    const client = new RegistryClient({
      baseUrl: 'https://signet-api.example.com',
      apiToken: 'agk_x',
      headers: {
        'CF-Access-Client-Id': 'cf-id',
        'CF-Access-Client-Secret': 'cf-secret',
      },
      fetch: fetchFn,
    });
    await client.listSkills();
    expect(seen?.get('cf-access-client-id')).toBe('cf-id');
    expect(seen?.get('cf-access-client-secret')).toBe('cf-secret');
    expect(seen?.get('authorization')).toBe('Bearer agk_x');
  });

  it('interpolates path params for getSkill', async () => {
    const fetchFn = mockFetch({
      'http://registry.test/v1/skills/skill%3Ademo': {
        body: { skill: { urn: 'urn:sg:skill:demo', properties: {} } },
      },
    });
    const client = new RegistryClient({ baseUrl: 'http://registry.test', fetch: fetchFn });
    const result = await client.getSkill('skill:demo');
    expect(result.skill.urn).toBe('urn:sg:skill:demo');
  });

  it('reads artifact retention by sha256 or artifact_urn', async () => {
    const sha256 = 'a'.repeat(64);
    const payload = {
      sha256,
      present: true,
      object_lock: {
        mode: 'COMPLIANCE',
        retain_until: '2030-01-01T00:00:00.000Z',
        legal_hold: true,
      },
      immutability_enforced: true,
    };
    const fetchFn = mockFetch({
      [`http://registry.test/v1/artifacts/${sha256}/retention`]: { body: payload },
    });
    const client = new RegistryClient({ baseUrl: 'http://registry.test', fetch: fetchFn });

    await expect(client.getArtifactRetention({ sha256 })).resolves.toEqual(payload);
    await expect(
      client.getArtifactRetention({ artifact_urn: `urn:sg:artifact:sha256:${sha256}` }),
    ).resolves.toEqual(payload);
    await expect(client.getArtifactRetention({})).rejects.toMatchObject({
      name: 'RegistryClientError',
      status: 400,
    });
    await expect(
      client.getArtifactRetention({ artifact_urn: 'urn:sg:artifact:sha256:zzz' }),
    ).rejects.toMatchObject({ name: 'RegistryClientError', status: 400 });
    await expect(client.getArtifactRetention({ sha256: 'short' })).rejects.toMatchObject({
      name: 'RegistryClientError',
      status: 400,
    });

    const missingSha = 'b'.repeat(64);
    const missingClient = new RegistryClient({
      baseUrl: 'http://registry.test',
      fetch: mockFetch({
        [`http://registry.test/v1/artifacts/${missingSha}/retention`]: {
          body: { error: { code: 'ARTIFACT_NOT_FOUND', message: 'Artifact not found.' } },
          status: 404,
        },
      }),
    });
    await expect(missingClient.getArtifactRetention({ sha256: missingSha })).rejects.toMatchObject({
      name: 'RegistryClientError',
      status: 404,
      code: 'ARTIFACT_NOT_FOUND',
    });
  });

  it('reads webhook subscriptions and deliveries with authenticated GET requests', async () => {
    const seen: Array<{ url: URL; method: string; auth: string | null; cfId: string | null }> = [];
    const payload = {
      subscriptions: [
        {
          subscription_id: 'revocations',
          subscription_urn: 'urn:sg:webhook-subscription:revocations',
          endpoint_url: 'https://hooks.example.test/signet',
          event_types: ['revoke'],
          publication_urns: [],
          logical_keys: [],
          enabled: true,
          cursor_position: 3,
          created_at: '2026-12-20T00:00:00.000Z',
          updated_at: '2026-12-20T00:00:00.000Z',
          created_by: 'operator',
        },
      ],
    };
    const fetchFn = async (input: Request | string) => {
      const req = input as Request;
      seen.push({
        url: new URL(req.url),
        method: req.method,
        auth: req.headers.get('authorization'),
        cfId: req.headers.get('cf-access-client-id'),
      });
      return jsonResponse(payload);
    };
    const client = new RegistryClient({
      baseUrl: 'http://registry.test',
      apiToken: 'agk_test',
      headers: { 'CF-Access-Client-Id': 'cf-id' },
      fetch: fetchFn,
    });

    await expect(client.listWebhookSubscriptions()).resolves.toEqual(payload);
    await expect(
      client.listWebhookSubscriptions({ limit: 10, offset: 2 }),
    ).resolves.toEqual(payload);
    await expect(client.getWebhookSubscription('team/revocations')).resolves.toEqual(payload);
    await expect(client.listWebhookDeliveries('team/revocations')).resolves.toEqual(payload);
    await expect(
      client.listWebhookDeliveries('team/revocations', { limit: 5, offset: 0 }),
    ).resolves.toEqual(payload);

    expect(seen.map((item) => `${item.url.pathname}${item.url.search}`)).toEqual([
      '/v1/webhook-subscriptions',
      '/v1/webhook-subscriptions?limit=10&offset=2',
      '/v1/webhook-subscriptions/team%2Frevocations',
      '/v1/webhook-subscriptions/team%2Frevocations/deliveries',
      '/v1/webhook-subscriptions/team%2Frevocations/deliveries?limit=5&offset=0',
    ]);
    expect(seen.every((item) => item.method === 'GET')).toBe(true);
    expect(seen.every((item) => item.auth === 'Bearer agk_test')).toBe(true);
    expect(seen.every((item) => item.cfId === 'cf-id')).toBe(true);

    const missing = new RegistryClient({
      baseUrl: 'http://registry.test',
      apiToken: 'agk_test',
      fetch: async () =>
        jsonResponse(
          {
            error: {
              code: 'WEBHOOK_SUBSCRIPTION_NOT_FOUND',
              message: 'Webhook subscription not found.',
            },
          },
          404,
        ),
    });
    for (const call of [
      () => missing.getWebhookSubscription('missing'),
      () => missing.listWebhookDeliveries('missing'),
    ]) {
      await expect(call()).rejects.toMatchObject({
        status: 404,
        code: 'WEBHOOK_SUBSCRIPTION_NOT_FOUND',
      });
    }
  });

  it('throws RegistryClientError on an error response', async () => {
    const fetchFn = mockFetch({
      'http://registry.test/v1/skills/skill%3Amissing': {
        body: { error: { code: 'SKILL_NOT_FOUND', message: 'Skill not found.' } },
        status: 404,
      },
    });
    const client = new RegistryClient({ baseUrl: 'http://registry.test', fetch: fetchFn });
    await expect(client.getSkill('skill:missing')).rejects.toMatchObject({
      name: 'RegistryClientError',
      status: 404,
      code: 'SKILL_NOT_FOUND',
    });
  });

  it('exposes typed read methods for agents and transparency', async () => {
    const fetchFn = mockFetch({
      'http://registry.test/v1/agents': { body: { agents: [] } },
      'http://registry.test/v1/transparency-logs': { body: { logs: [] } },
      'http://registry.test/v1/public-keys': { body: { keys: [] } },
      'http://registry.test/v1/public-keys?limit=10&offset=2': { body: { keys: [] } },
    });
    const client = new RegistryClient({ baseUrl: 'http://registry.test', fetch: fetchFn });
    await expect(client.listAgents()).resolves.toEqual({ agents: [] });
    await expect(client.listTransparencyLogs()).resolves.toEqual({ logs: [] });
    await expect(client.listPublicKeys()).resolves.toEqual({ keys: [] });
    await expect(client.listPublicKeys({ limit: 10, offset: 2 })).resolves.toEqual({
      keys: [],
    });
  });

  it('runs semantic search and preserves ontology-expansion evidence', async () => {
    const inbox = {
      query: 'dataprocessing',
      mode: 'semantic',
      skills: [
        {
          skill_urn: 'urn:sg:skill:skill:pii',
          skill_key: 'skill:pii',
          match: {
            mode: 'semantic',
            score: 3,
            base_score: 0,
            expansion_score: 3,
            matched_claims: [],
            matched_terms: [],
            phrase_match: false,
            ontology_expansion: { applied: true, matches: [], truncated: false },
          },
        },
      ],
      agents: [],
    };
    let seenUrl = '';
    const fetchFn = async (input: Request | string) => {
      seenUrl = typeof input === 'string' ? input : input.url;
      return jsonResponse(inbox);
    };
    const client = new RegistryClient({ baseUrl: 'http://registry.test', fetch: fetchFn });
    const out = await client.search({ query: 'data-processing', type: 'skill', mode: 'semantic' });
    expect(out.skills[0]?.match.ontology_expansion?.applied).toBe(true);
    expect(out.skills[0]?.match.expansion_score).toBe(3);
    expect(seenUrl).toContain('/v1/search?');
    expect(seenUrl).toContain('query=data-processing');
    expect(seenUrl).toContain('mode=semantic');
  });

  it('reads advisory usage feedback without actor identities', async () => {
    const feedback = {
      publication_urn: 'urn:sg:skill-version:skill:pii@v1',
      evaluated_at: '2026-12-15T00:00:00.000Z',
      window_days: 30,
      advisory: true,
      affects_trust_ranking: false,
      report_count: 3,
      distinct_reporters: 3,
      invocations: 6,
      outcomes: { success: 0, partial: 0, failure: 3, blocked: 0 },
      adverse_report_count: 3,
      distinct_adverse_reporters: 3,
      last_reported_at: '2026-12-14T23:00:00.000Z',
      last_adverse_at: '2026-12-14T23:00:00.000Z',
      environments: [],
      recertification: { posture: 'review_recommended', reasons: ['multiple_independent_failure_reports'] },
    };
    let seenUrl = '';
    const fetchFn = async (input: Request | string) => {
      seenUrl = typeof input === 'string' ? input : input.url;
      return jsonResponse(feedback);
    };
    const client = new RegistryClient({ baseUrl: 'http://registry.test', fetch: fetchFn });
    await expect(client.getUsageFeedback({ publication_urn: feedback.publication_urn })).resolves.toMatchObject(feedback);
    expect(seenUrl).toContain('/v1/usage-feedback?');
    expect(seenUrl).toContain('publication_urn=urn%3Asg%3Askill-version%3Askill%3Apii%40v1');
  });

  it('reads aggregate usage signals for a publication or artifact and unwraps null', async () => {
    const usage = {
      kind: 'version',
      publication_urn: 'urn:sg:skill-version:skill:pii@v1',
      load_count: 2,
      artifact_fetch_count: 0,
      verify_count: 1,
      verify_failure_count: 0,
      last_loaded_at: '2026-12-15T00:00:00.000Z',
      last_fetched_at: null,
      last_verified_at: '2026-12-15T00:00:00.000Z',
      last_verify_failed_at: null,
      updated_at: '2026-12-15T00:00:00.000Z',
    };
    const seenUrls: string[] = [];
    const fetchFn = async (input: Request | string) => {
      const url = typeof input === 'string' ? input : input.url;
      seenUrls.push(url);
      return jsonResponse({ usage: url.includes('artifact_sha256=') ? null : usage });
    };
    const client = new RegistryClient({ baseUrl: 'http://registry.test', fetch: fetchFn });
    await expect(
      client.getUsageSignal({ publication_urn: usage.publication_urn }),
    ).resolves.toEqual(usage);
    await expect(
      client.getUsageSignal({ artifact_sha256: 'a'.repeat(64) }),
    ).resolves.toBeNull();
    expect(seenUrls).toEqual([
      'http://registry.test/v1/usage-signals?publication_urn=urn%3Asg%3Askill-version%3Askill%3Apii%40v1',
      `http://registry.test/v1/usage-signals?artifact_sha256=${'a'.repeat(64)}`,
    ]);
  });

  it('reads the pending human-review queue', async () => {
    const pending = {
      publication_urn: 'urn:sg:skill-version:skill:demo@v1',
      entity_type: 'SKILL_VERSION',
      logical_key: 'skill:demo',
      lifecycle_status: 'published',
      review_status: 'pending',
      policy_version: 'policy/v1',
    };
    let seenUrl = '';
    const fetchFn = async (input: Request | string) => {
      seenUrl = typeof input === 'string' ? input : input.url;
      return jsonResponse({ pending: [pending] });
    };
    const client = new RegistryClient({ baseUrl: 'http://registry.test', fetch: fetchFn });
    await expect(client.listPendingReviews()).resolves.toEqual({ pending: [pending] });
    expect(seenUrl).toBe('http://registry.test/v1/reviews/pending');
  });

  it('reads trust-root rotation posture with an optional expiry window', async () => {
    const seenUrls: string[] = [];
    const posture = {
      evaluated_at: '2026-12-20T00:00:00.000Z',
      expiring_within_days: 30,
      keys: [],
      attention: [],
    };
    const fetchFn = async (input: Request | string) => {
      seenUrls.push(typeof input === 'string' ? input : input.url);
      return jsonResponse(posture);
    };
    const client = new RegistryClient({ baseUrl: 'http://registry.test', fetch: fetchFn });

    await expect(client.getTrustRootPosture()).resolves.toEqual(posture);
    await expect(client.getTrustRootPosture({ expiring_within_days: 7 })).resolves.toEqual(posture);
    expect(seenUrls).toEqual([
      'http://registry.test/v1/public-keys/trust-root-posture',
      'http://registry.test/v1/public-keys/trust-root-posture?expiring_within_days=7',
    ]);
  });

  it('reads recorded threat-intel advisories and maps missing advisory 404', async () => {
    const seenUrls: string[] = [];
    const advisory = {
      advisory_urn: `urn:sg:artifact:sha256:${'c'.repeat(64)}`,
      advisory_sha256: 'c'.repeat(64),
      advisory_id: 'GHSA-test-0001',
      source: 'ghsa',
      severity: 'high',
      summary: 'fixture',
      references: [],
      signer: 'security-team',
      key_ref: 'adv://keys/team-1',
      algorithm: 'ed25519',
      signature: 'sig',
      signature_valid: true,
      mode: 'report',
      ingested_at: '2026-12-20T00:00:00.000Z',
      matches: [],
    };
    const fetchFn = async (input: Request | string) => {
      const url = typeof input === 'string' ? input : input.url;
      seenUrls.push(url);
      if (url.endsWith('/v1/advisories/GHSA-test-0001')) return jsonResponse({ advisory });
      return jsonResponse({ advisories: [advisory] });
    };
    const client = new RegistryClient({ baseUrl: 'http://registry.test', fetch: fetchFn });
    await expect(client.listAdvisories()).resolves.toEqual({ advisories: [advisory] });
    await expect(client.listAdvisories({ limit: 10, offset: 2 })).resolves.toEqual({
      advisories: [advisory],
    });
    await expect(client.getAdvisory('GHSA-test-0001')).resolves.toEqual({ advisory });
    expect(seenUrls).toEqual([
      'http://registry.test/v1/advisories',
      'http://registry.test/v1/advisories?limit=10&offset=2',
      'http://registry.test/v1/advisories/GHSA-test-0001',
    ]);

    const missingClient = new RegistryClient({
      baseUrl: 'http://registry.test',
      fetch: async () =>
        jsonResponse(
          { error: { code: 'ADVISORY_NOT_FOUND', message: 'Advisory not found.' } },
          404,
        ),
    });
    await expect(missingClient.getAdvisory('GHSA-missing')).rejects.toMatchObject({
      status: 404,
      code: 'ADVISORY_NOT_FOUND',
    });
  });

  it('reads policy and ontology packages and maps missing package 404s', async () => {
    const policy = {
      artifact_urn: `urn:sg:artifact:sha256:${'a'.repeat(64)}`,
      sha256: 'a'.repeat(64),
      policy_version: 'policy/v2',
      created_by: 'alice',
      created_at: '2026-12-20T00:00:00.000Z',
      shapes_format: 'legacy-json-v1',
      shapes: { shapes: [] },
      gates: {
        require_human_review: true,
        require_validation: false,
        require_signature: false,
        require_trusted_publisher: false,
        require_build_provenance: false,
        require_sbom: false,
        require_pqc_signature: false,
        required_ontology_version: null,
      },
    };
    const ontology = {
      artifact_urn: `urn:sg:artifact:sha256:${'b'.repeat(64)}`,
      sha256: 'b'.repeat(64),
      ontology_version: 'skill-area/v1',
      superseded_by_ontology_versions: [],
      ontology_kind: 'skill_area',
      ontology_format: 'legacy-json-v1',
      canonical_rdf_sha256: 'c'.repeat(64),
      canonical_rdf_artifact_urn: `urn:sg:artifact:sha256:${'c'.repeat(64)}`,
      created_by: 'alice',
      created_at: '2026-12-20T00:00:00.000Z',
      ontology: { kind: 'skill_area', concepts: [], disjoint: [] },
    };
    const fetchFn = mockFetch({
      'http://registry.test/v1/policy-packages': { body: { policy_packages: [policy] } },
      'http://registry.test/v1/policy-packages/policy%2Fv2': { body: policy },
      'http://registry.test/v1/ontology-packages': {
        body: { ontology_packages: [ontology] },
      },
      'http://registry.test/v1/ontology-packages/skill-area%2Fv1': { body: ontology },
    });
    const client = new RegistryClient({ baseUrl: 'http://registry.test', fetch: fetchFn });
    await expect(client.listPolicyPackages()).resolves.toEqual({ policy_packages: [policy] });
    await expect(client.getPolicyPackage('policy/v2')).resolves.toEqual(policy);
    await expect(client.listOntologyPackages()).resolves.toEqual({
      ontology_packages: [ontology],
    });
    await expect(client.getOntologyPackage('skill-area/v1')).resolves.toEqual(ontology);

    const missingFetch = async (input: Request | string) => {
      const url = typeof input === 'string' ? input : input.url;
      if (url.includes('/policy-packages/')) {
        return jsonResponse(
          { error: { code: 'POLICY_PACKAGE_NOT_FOUND', message: 'Policy package not found.' } },
          404,
        );
      }
      return jsonResponse(
        { error: { code: 'ONTOLOGY_PACKAGE_NOT_FOUND', message: 'Ontology package not found.' } },
        404,
      );
    };
    const missingClient = new RegistryClient({
      baseUrl: 'http://registry.test',
      fetch: missingFetch,
    });
    await expect(missingClient.getPolicyPackage('missing')).rejects.toMatchObject({
      status: 404,
      code: 'POLICY_PACKAGE_NOT_FOUND',
    });
    await expect(missingClient.getOntologyPackage('missing')).rejects.toMatchObject({
      status: 404,
      code: 'ONTOLOGY_PACKAGE_NOT_FOUND',
    });
  });

  it('dry-runs policy simulation with the exact POST body and encoded version path', async () => {
    const simulation = {
      policy_version: 'policy/v2',
      policy_package_sha256: 'a'.repeat(64),
      conforms: false,
      targets: [
        {
          publication_urn: 'urn:sg:skill-version:skill:demo@v1',
          found: true,
          conforms: false,
          failures: ['description_required'],
          violations: [],
        },
      ],
    };
    let seen: { url: string; method: string; body: unknown; contentType: string | null } | undefined;
    const fetchFn = async (input: Request | string) => {
      const req = input as Request;
      seen = {
        url: req.url,
        method: req.method,
        body: await req.json(),
        contentType: req.headers.get('content-type'),
      };
      return jsonResponse(simulation);
    };
    const client = new RegistryClient({
      baseUrl: 'http://registry.test',
      apiToken: 'tok-1',
      fetch: fetchFn,
    });
    await expect(
      client.simulatePolicyPackage('policy/v2', {
        publication_urns: ['urn:sg:skill-version:skill:demo@v1'],
      }),
    ).resolves.toEqual(simulation);
    expect(seen).toEqual({
      url: 'http://registry.test/v1/policy-packages/policy%2Fv2/simulate',
      method: 'POST',
      body: { publication_urns: ['urn:sg:skill-version:skill:demo@v1'] },
      contentType: 'application/json',
    });

    const missing = new RegistryClient({
      baseUrl: 'http://registry.test',
      fetch: async () =>
        jsonResponse(
          { error: { code: 'POLICY_PACKAGE_NOT_FOUND', message: 'Policy package not found.' } },
          404,
        ),
    });
    await expect(
      missing.simulatePolicyPackage('policy/missing', { publication_urns: ['urn:one'] }),
    ).rejects.toMatchObject({ status: 404, code: 'POLICY_PACKAGE_NOT_FOUND' });
  });

  it('reads de facto vocabulary terms and corpus analysis with filters', async () => {
    const term = {
      urn: 'urn:sg:defacto-term:teleportation',
      term: 'teleportation',
      status: 'promoted',
      first_seen_at: '2026-12-19T00:00:00.000Z',
      last_seen_at: '2026-12-20T00:00:00.000Z',
      seen_count: 2,
      example_publication_urns: ['urn:sg:skill-version:skill:demo@v1'],
      reviewed_by: 'dana',
      reviewed_at: '2026-12-20T01:00:00.000Z',
      promoted_into_ontology_version: 'skill-area/v2',
    };
    const analysis = {
      totals: {
        versions_analyzed: 2,
        versions_with_claims: 2,
        versions_without_ontology: 0,
        claims_total: 3,
        distinct_claims: 2,
        bound_claims: 1,
        unbound_claims: 2,
      },
      candidates: [
        {
          term: 'teleportation',
          occurrences: 2,
          bound_in: [],
          unbound_in: ['skill-area/v1'],
          example_version_urns: ['urn:sg:skill-version:skill:demo@v1'],
        },
      ],
      ontology_versions: [
        {
          ontology_version: 'skill-area/v1',
          versions_analyzed: 2,
          claims_total: 3,
          distinct_claims: 2,
          unbound_claims: 2,
          unbound_terms: ['teleportation'],
        },
      ],
    };
    const fetchFn = mockFetch({
      'http://registry.test/v1/de-facto-terms': { body: { terms: [term] } },
      'http://registry.test/v1/de-facto-terms?status=promoted': {
        body: { terms: [term] },
      },
      'http://registry.test/v1/de-facto-terms/analysis': { body: analysis },
      'http://registry.test/v1/de-facto-terms/analysis?ontology_version=skill-area%2Fv1': {
        body: analysis,
      },
      'http://registry.test/v1/de-facto-terms/analysis?origin=runtime_observation&window_days=30': {
        body: analysis,
      },
    });
    const client = new RegistryClient({ baseUrl: 'http://registry.test', fetch: fetchFn });
    await expect(client.listDeFactoTerms()).resolves.toEqual({ terms: [term] });
    await expect(client.listDeFactoTerms({ status: 'promoted' })).resolves.toEqual({
      terms: [term],
    });
    await expect(client.getDeFactoTermsAnalysis()).resolves.toEqual(analysis);
    await expect(
      client.getDeFactoTermsAnalysis({ ontology_version: 'skill-area/v1' }),
    ).resolves.toEqual(analysis);
    await expect(
      client.getDeFactoTermsAnalysis({
        origin: 'runtime_observation',
        window_days: 30,
      }),
    ).resolves.toEqual(analysis);
  });

  it('reads governance events with filters and defaults', async () => {
    const seenUrls: string[] = [];
    const event = {
      position: 1,
      event_artifact_urn: `urn:sg:artifact:sha256:${'b'.repeat(64)}`,
      event_sha256: 'b'.repeat(64),
      event_type: 'publish',
      occurred_at: '2026-12-20T00:00:00.000Z',
      actor: 'alice',
      logical_urn: 'urn:sg:skill:skill:demo',
      entity_type: 'SKILL_VERSION',
      publication_urn: 'urn:sg:skill-version:skill:demo@v1',
      task_urn: 'urn:sg:task:task-1',
      policy_version: 'policy/v1',
    };
    const page = { events: [event], latest_position: 1 };
    const fetchFn = async (input: Request | string) => {
      const url = typeof input === 'string' ? input : input.url;
      seenUrls.push(url);
      return jsonResponse(page);
    };
    const client = new RegistryClient({ baseUrl: 'http://registry.test', fetch: fetchFn });
    await expect(client.listEvents()).resolves.toEqual(page);
    await expect(
      client.listEvents({
        event_type: 'publish',
        publication_urn: 'urn:test',
        logical_key: 'skill:demo',
        since: '2026-01-01',
        until: '2026-12-31',
        after_position: 0,
        limit: 10,
      }),
    ).resolves.toEqual(page);
    expect(seenUrls).toEqual([
      'http://registry.test/v1/events',
      'http://registry.test/v1/events?event_type=publish&publication_urn=urn%3Atest&logical_key=skill%3Ademo&since=2026-01-01&until=2026-12-31&after_position=0&limit=10',
    ]);
  });

  it('reads governance log state, inclusion proofs, and replay checks', async () => {
    const seenUrls: string[] = [];
    const state = { log_id: 'registry-governance', tree_size: 1, root_hash: null, leaves: [] };
    const proof = {
      log_id: 'registry-governance',
      leaf_index: 0,
      tree_size: 1,
      leaf_hash: 'hex:aa',
      proof_hashes: [],
      root_hash: 'hex:aa',
    };
    const replay = {
      log_id: 'registry-governance',
      tree_size: 1,
      recorded_root_hash: null,
      recomputed_root_hash: null,
      consistent: true,
    };
    const fetchFn = async (input: Request | string) => {
      const url = typeof input === 'string' ? input : input.url;
      seenUrls.push(url);
      if (url.endsWith('/proofs/0')) return jsonResponse(proof);
      if (url.endsWith('/replay')) return jsonResponse(replay);
      return jsonResponse(state);
    };
    const client = new RegistryClient({ baseUrl: 'http://registry.test', fetch: fetchFn });

    await expect(client.getGovernanceLog()).resolves.toEqual(state);
    await expect(client.getGovernanceLogProof(0)).resolves.toEqual(proof);
    await expect(client.replayGovernanceLog()).resolves.toEqual(replay);
    expect(seenUrls).toEqual([
      'http://registry.test/v1/governance-log',
      'http://registry.test/v1/governance-log/proofs/0',
      'http://registry.test/v1/governance-log/replay',
    ]);

    const missingClient = new RegistryClient({
      baseUrl: 'http://registry.test',
      fetch: async () =>
        jsonResponse(
          { error: { code: 'GOVERNANCE_LOG_LEAF_NOT_FOUND', message: 'Governance log leaf not found.' } },
          404,
        ),
    });
    await expect(missingClient.getGovernanceLogProof(99)).rejects.toMatchObject({
      status: 404,
      code: 'GOVERNANCE_LOG_LEAF_NOT_FOUND',
    });
  });

  it('reads the recertification queue and revalidation job records', async () => {
    const seenUrls: string[] = [];
    const queue = { items: [], total: 0, due_count: 0, approaching_count: 0 };
    const fetchFn = async (input: Request | string) => {
      const url = typeof input === 'string' ? input : input.url;
      seenUrls.push(url);
      if (url.includes('/revalidation-jobs')) {
        return jsonResponse(
          url.endsWith('/job-1') ? { revalidation_job: { urn: 'urn', properties: {} } } : { jobs: [] },
        );
      }
      return jsonResponse(queue);
    };
    const client = new RegistryClient({ baseUrl: 'http://registry.test', fetch: fetchFn });

    await expect(client.getRecertificationQueue()).resolves.toEqual(queue);
    await expect(
      client.getRecertificationQueue({
        state: 'due',
        entity_type: 'agent',
        limit: 10,
        offset: 5,
      }),
    ).resolves.toEqual(queue);
    await expect(client.listRevalidationJobs()).resolves.toEqual({ jobs: [] });
    await expect(client.getRevalidationJob('job-1')).resolves.toEqual({
      revalidation_job: { urn: 'urn', properties: {} },
    });
    expect(seenUrls).toEqual([
      'http://registry.test/v1/recertification/queue',
      'http://registry.test/v1/recertification/queue?state=due&entity_type=agent&limit=10&offset=5',
      'http://registry.test/v1/revalidation-jobs',
      'http://registry.test/v1/revalidation-jobs/job-1',
    ]);
  });

  it('reads cross-log witness coverage with optional advisory scoring', async () => {
    const seenUrls: string[] = [];
    const coverage = {
      totals: { logs: 2, witnesses: 2, cross_log_witnesses: 1 },
      witnesses: [],
    };
    const fetchFn = async (input: Request | string) => {
      seenUrls.push(typeof input === 'string' ? input : input.url);
      return jsonResponse(coverage);
    };
    const client = new RegistryClient({ baseUrl: 'http://registry.test', fetch: fetchFn });

    await expect(client.getWitnessCoverage()).resolves.toEqual(coverage);
    await expect(client.getWitnessCoverage({ include_scoring: true })).resolves.toEqual(coverage);
    await expect(client.getWitnessCoverage({ include_scoring: false })).resolves.toEqual(coverage);
    expect(seenUrls).toEqual([
      'http://registry.test/v1/transparency-logs/witness/coverage',
      'http://registry.test/v1/transparency-logs/witness/coverage?include_scoring=true',
      'http://registry.test/v1/transparency-logs/witness/coverage?include_scoring=false',
    ]);
  });

  it('reads the governance transparency comparison and surfaces 409 configuration errors', async () => {
    const comparison = {
      log_id: 'signet-governance',
      internal_tree_size: 1,
      companion_tree_size: 1,
      internal_events_anchored: 1,
      missing_anchors: [],
      missing_anchor_count: 0,
      companion_records_verified: 1,
      companion_record_mismatches: [],
      status: 'consistent',
      compared_at: '2026-12-20T00:00:00.000Z',
    };
    let seenUrl = '';
    const fetchFn = async (input: Request | string) => {
      seenUrl = typeof input === 'string' ? input : input.url;
      return jsonResponse(comparison);
    };
    const client = new RegistryClient({ baseUrl: 'http://registry.test', fetch: fetchFn });
    await expect(client.getGovernanceTransparencyComparison()).resolves.toEqual(comparison);
    expect(seenUrl).toBe('http://registry.test/v1/governance-log/transparency-comparison');

    const errorFn = async () =>
      jsonResponse(
        {
          error: {
            code: 'TRANSPARENCY_RECONCILIATION_NOT_CONFIGURED',
            message: 'comparison requires a companion log',
          },
        },
        409,
      );
    const errorClient = new RegistryClient({ baseUrl: 'http://registry.test', fetch: errorFn });
    await expect(errorClient.getGovernanceTransparencyComparison()).rejects.toMatchObject({
      status: 409,
      code: 'TRANSPARENCY_RECONCILIATION_NOT_CONFIGURED',
    });
  });

  it('reads the attention inbox with query filters', async () => {
    let seenUrl = '';
    const inbox = {
      evaluated_at: '2026-12-15T00:00:00.000Z',
      items: [],
      categories: [],
      totals: { critical: 0, warning: 0, info: 0, total: 0, unavailable_categories: 0 },
    };
    const fetchFn = async (input: Request | string) => {
      seenUrl = typeof input === 'string' ? input : input.url;
      return jsonResponse(inbox);
    };
    const client = new RegistryClient({ baseUrl: 'http://registry.test', fetch: fetchFn });
    await expect(client.getAttention({ category: 'trust_roots', severity: 'critical' })).resolves.toEqual(inbox);
    expect(seenUrl).toContain('/v1/attention?');
    expect(seenUrl).toContain('category=trust_roots');
    expect(seenUrl).toContain('severity=critical');
  });

  it('exposes typed gate-hints methods for skills and agents', async () => {
    const hints = {
      publication_urn: 'urn:sg:skill-version:skill:demo@v1',
      policy_version: 'policy/demo/v1',
      gates: [
        {
          gate: 'require_human_review',
          operation: 'publish',
          applicable: true,
          satisfied: false,
          reason: 'review_status is unset',
        },
      ],
      would_publish: false,
      would_certify: true,
    };
    const fetchFn = mockFetch({
      'http://registry.test/v1/skills/skill%3Ademo/versions/1/gate-hints': { body: hints },
      'http://registry.test/v1/agents/agent%3Ademo/versions/2/gate-hints': {
        body: { ...hints, publication_urn: 'urn:sg:agent-version:agent:demo@v2' },
      },
    });
    const client = new RegistryClient({ baseUrl: 'http://registry.test', fetch: fetchFn });
    const skillHints = await client.getSkillGateHints('skill:demo', 1);
    expect(skillHints.would_publish).toBe(false);
    expect(skillHints.gates[0]?.gate).toBe('require_human_review');
    const agentHints = await client.getAgentGateHints('agent:demo', 2);
    expect(agentHints.publication_urn).toBe('urn:sg:agent-version:agent:demo@v2');
  });

  it('exposes typed activity methods for tasks', async () => {
    const task = {
      urn: 'urn:sg:task:demo-1',
      operation: 'publish',
      status: 'completed',
      author: 'pablo',
      agents: [],
      used: [],
    };
    const fetchFn = mockFetch({
      'http://registry.test/v1/tasks': { body: { tasks: [task], total: 1 } },
      'http://registry.test/v1/tasks/urn%3Asg%3Atask%3Ademo-1': { body: task },
    });
    const client = new RegistryClient({ baseUrl: 'http://registry.test', fetch: fetchFn });
    const listed = await client.listTasks();
    expect(listed.total).toBe(1);
    expect(listed.tasks[0]?.operation).toBe('publish');
    const detail = await client.getTask('urn:sg:task:demo-1');
    expect(detail.urn).toBe('urn:sg:task:demo-1');
  });

  it('exposes typed ontology governance reads with exact paths, query params, and headers', async () => {
    const requests: Request[] = [];
    const bodies: string[] = [];
    const results: unknown[] = [];
    const fetchFn = async (input: Request | string) => {
      const req = input as Request;
      requests.push(req);
      bodies.push(await req.clone().text());
      return jsonResponse({ marker: 'ontology' });
    };
    const client = new RegistryClient({
      baseUrl: 'http://registry.test',
      headers: {
        'CF-Access-Client-Id': 'cf-id',
        'CF-Access-Client-Secret': 'cf-secret',
      },
      fetch: fetchFn,
    });
    const sha = 'a'.repeat(64);
    const publicationUrn = 'urn:sg:skill-version:skill:demo@v1';
    const reportUrn = `urn:sg:artifact:sha256:${sha}`;

    results.push(await client.getOntologyCurrent());
    results.push(await client.getOntologyDrift('skill:area/v1'));
    results.push(await client.getOntologyDrift('skill:area/v1', { target_ontology_version: 'skill:area/v2' }));
    results.push(await client.getOntologyImpact());
    results.push(
      await client.getOntologyImpact({
        ontology_kind: 'registry_shape',
        lifecycle: 'deprecated',
        entity_type: 'agent',
        base_ontology_version: 'skill:area/v1',
        limit: 25,
        offset: 50,
      }),
    );
    results.push(
      await client.getPublishedOntologyImpact({
        publication_urn: publicationUrn,
        validation_report_artifact_urn: reportUrn,
      }),
    );
    results.push(
      await client.getPublishedOntologyImpact({
        publication_urn: publicationUrn,
        validation_report_artifact_urn: reportUrn,
        target_ontology_version: 'skill:area/v2',
      }),
    );
    results.push(
      await client.getPublishedOntologyImpact({
        ontology_kind: 'registry_shape',
        publication_urn: publicationUrn,
        validation_report_artifact_urn: reportUrn,
        target_ontology_version: 'shape/v2',
      }),
    );
    results.push(await client.getLatestPublishedOntologyImpact());
    results.push(
      await client.getLatestPublishedOntologyImpact({
        ontology_kind: 'registry_shape',
        target_ontology_version: 'shape/v2',
        entity_type: 'agent',
        limit: 25,
        offset: 10,
      }),
    );

    const encodedPublication = 'urn%3Asg%3Askill-version%3Askill%3Ademo%40v1';
    const encodedReport = `urn%3Asg%3Aartifact%3Asha256%3A${sha}`;
    expect(requests.map((req) => req.url)).toEqual([
      'http://registry.test/v1/ontology-current',
      'http://registry.test/v1/ontology-drift/skill%3Aarea%2Fv1',
      'http://registry.test/v1/ontology-drift/skill%3Aarea%2Fv1?target_ontology_version=skill%3Aarea%2Fv2',
      'http://registry.test/v1/recertification/ontology-impact?ontology_kind=skill_area',
      'http://registry.test/v1/recertification/ontology-impact?ontology_kind=registry_shape&lifecycle=deprecated&entity_type=agent&base_ontology_version=skill%3Aarea%2Fv1&limit=25&offset=50',
      `http://registry.test/v1/recertification/published-ontology-impact?ontology_kind=skill_area&publication_urn=${encodedPublication}&validation_report_artifact_urn=${encodedReport}`,
      `http://registry.test/v1/recertification/published-ontology-impact?ontology_kind=skill_area&publication_urn=${encodedPublication}&validation_report_artifact_urn=${encodedReport}&target_ontology_version=skill%3Aarea%2Fv2`,
      `http://registry.test/v1/recertification/published-ontology-impact?ontology_kind=registry_shape&publication_urn=${encodedPublication}&validation_report_artifact_urn=${encodedReport}&target_ontology_version=shape%2Fv2`,
      'http://registry.test/v1/recertification/published-ontology-impact/latest',
      'http://registry.test/v1/recertification/published-ontology-impact/latest?ontology_kind=registry_shape&target_ontology_version=shape%2Fv2&entity_type=agent&limit=25&offset=10',
    ]);
    for (const req of requests) {
      expect(req.method).toBe('GET');
      expect(req.headers.get('authorization')).toBeNull();
      expect(req.headers.get('cf-access-client-id')).toBe('cf-id');
      expect(req.headers.get('cf-access-client-secret')).toBe('cf-secret');
    }
    expect(bodies).toEqual(Array(requests.length).fill(''));
    expect(results).toEqual(Array(requests.length).fill({ marker: 'ontology' }));
  });

  it('maps ontology governance error responses to RegistryClientError', async () => {
    const fetchFn = mockFetch({
      'http://registry.test/v1/ontology-current': {
        body: {
          error: {
            code: 'ONTOLOGY_CURRENT_CONFLICT',
            message: 'Current ontology declaration conflicted.',
          },
        },
        status: 409,
      },
    });
    const client = new RegistryClient({ baseUrl: 'http://registry.test', fetch: fetchFn });
    await expect(client.getOntologyCurrent()).rejects.toMatchObject({
      name: 'RegistryClientError',
      status: 409,
      code: 'ONTOLOGY_CURRENT_CONFLICT',
      message: 'Current ontology declaration conflicted.',
    });
  });

  it('exposes read-only TUF inspection reads with exact paths, headers, and raw digests', async () => {
    const rootText = JSON.stringify(
      {
        signed: { _type: 'root', version: 1 },
        signatures: [{ keyid: 'a'.repeat(64), sig: '00'.repeat(64) }],
      },
      null,
      2,
    );
    const targetsText = JSON.stringify({ signed: { _type: 'targets', version: 2 }, signatures: [] }, null, 2);
    const delegatedText = JSON.stringify({ signed: { _type: 'targets', version: 3, role_name: 'skill-targets' }, signatures: [] }, null, 2);
    const snapshotText = JSON.stringify({ signed: { _type: 'snapshot', version: 3 }, signatures: [] }, null, 2);
    const timestampText = JSON.stringify({ signed: { _type: 'timestamp', version: 4 }, signatures: [] }, null, 2);
    const mirrorsText = JSON.stringify({ signed: { _type: 'mirrors', version: 5, mirrors: [] }, signatures: [] }, null, 2);
    const targetText = JSON.stringify({ publication_urn: 'urn:sg:skill-version:skill:demo@v1' });
    const digestHeader = (text: string) =>
      `sha-256=:${createHash('sha256').update(text, 'utf8').digest('base64')}:`;
    const statusPayload = {
      repository_id: 'signet',
      profile: 'signet-root-targets-v1',
      root_valid: true,
      targets_valid: true,
      snapshot_valid: true,
      timestamp_valid: true,
      mirrors_valid: true,
    };
    const verdictPayload = {
      repository_id: 'signet',
      target_path: 'skill-demo-v1.json',
      valid: true,
      reason: 'verified',
    };
    const requests: Request[] = [];
    const fetchFn = async (input: Request | string) => {
      const req = input as Request;
      requests.push(req);
      const url = new URL(req.url);
      if (url.pathname === '/v1/tuf/repositories/signet/status') return jsonResponse(statusPayload);
      if (url.pathname === '/v1/tuf/repositories/signet/root') {
        return new Response(rootText, {
          status: 200,
          headers: { 'content-type': 'application/json', 'content-digest': digestHeader(rootText) },
        });
      }
      if (url.pathname === '/v1/tuf/repositories/signet/targets/2') {
        return new Response(targetsText, {
          status: 200,
          headers: { 'content-type': 'application/json', 'content-digest': digestHeader(targetsText) },
        });
      }
      if (url.pathname === '/v1/tuf/repositories/signet/delegated/skill-targets/3') {
        return new Response(delegatedText, {
          status: 200,
          headers: { 'content-type': 'application/json', 'content-digest': digestHeader(delegatedText) },
        });
      }
      if (url.pathname === '/v1/tuf/repositories/signet/snapshot/3') {
        return new Response(snapshotText, {
          status: 200,
          headers: { 'content-type': 'application/json', 'content-digest': digestHeader(snapshotText) },
        });
      }
      if (url.pathname === '/v1/tuf/repositories/signet/timestamp') {
        return new Response(timestampText, {
          status: 200,
          headers: { 'content-type': 'application/json', 'content-digest': digestHeader(timestampText) },
        });
      }
      if (url.pathname === '/v1/tuf/repositories/signet/mirrors/5') {
        return new Response(mirrorsText, {
          status: 200,
          headers: { 'content-type': 'application/json', 'content-digest': digestHeader(mirrorsText) },
        });
      }
      if (url.pathname === '/v1/tuf/repositories/signet/target-content/skill-demo-v1.json') {
        return new Response(targetText, {
          status: 200,
          headers: { 'content-type': 'application/json', 'content-digest': digestHeader(targetText) },
        });
      }
      if (url.pathname === '/v1/tuf/repositories/signet/verify/skill-demo-v1.json') {
        return jsonResponse(verdictPayload);
      }
      return jsonResponse({ error: { code: 'NOT_FOUND', message: 'no mock route' } }, 404);
    };
    const client = new RegistryClient({
      baseUrl: 'http://registry.test',
      headers: { 'CF-Access-Client-Id': 'cf-id' },
      fetch: fetchFn,
    });

    await expect(client.getTufStatus('signet')).resolves.toEqual(statusPayload);

    const root = await client.fetchTufMetadata('signet', { role: 'root' });
    expect(root.repository_id).toBe('signet');
    expect(root.role).toBe('root');
    expect(root.document).toEqual(JSON.parse(rootText));
    expect(Buffer.from(root.bytes).toString('utf8')).toBe(rootText);
    expect(root.sha256).toBe(createHash('sha256').update(rootText, 'utf8').digest('hex'));
    expect(root.content_digest).toBe(digestHeader(rootText));
    expect(root.digest_verified).toBe(true);

    const targets = await client.getTufMetadata('signet', { role: 'targets', version: 2 });
    expect(targets).toEqual(JSON.parse(targetsText));
    const delegated = await client.getTufMetadata('signet', {
      role: 'targets',
      roleName: 'skill-targets',
      version: 3,
    });
    expect(delegated).toEqual(JSON.parse(delegatedText));
    await expect(
      client.getTufMetadata('signet', { role: 'root', roleName: 'skill-targets' }),
    ).rejects.toMatchObject({ status: 400 });
    await expect(
      client.getTufMetadata('signet', { role: 'targets', roleName: 'Bad' }),
    ).rejects.toMatchObject({ status: 400 });
    await expect(
      client.getTufMetadata('signet', { role: 'targets', roleName: 'mirrors' }),
    ).rejects.toMatchObject({ status: 400 });

    const snapshot = await client.getTufMetadata('signet', { role: 'snapshot', version: 3 });
    expect(snapshot).toEqual(JSON.parse(snapshotText));
    const timestamp = await client.getTufMetadata('signet', { role: 'timestamp' });
    expect(timestamp).toEqual(JSON.parse(timestampText));
    const mirrors = await client.getTufMetadata('signet', { role: 'mirrors', version: 5 });
    expect(mirrors).toEqual(JSON.parse(mirrorsText));

    const targetContent = await client.fetchTufTargetContent('signet', 'skill-demo-v1.json');
    expect(Buffer.from(targetContent.bytes).toString('utf8')).toBe(targetText);
    expect(targetContent.target_path).toBe('skill-demo-v1.json');
    expect(targetContent.sha256).toBe(createHash('sha256').update(targetText, 'utf8').digest('hex'));
    expect(targetContent.digest_verified).toBe(true);

    await expect(client.verifyTufTarget('signet', 'skill-demo-v1.json')).resolves.toEqual(verdictPayload);
    expect(requests.map((req) => `${req.method} ${new URL(req.url).pathname}`)).toEqual([
      'GET /v1/tuf/repositories/signet/status',
      'GET /v1/tuf/repositories/signet/root',
      'GET /v1/tuf/repositories/signet/targets/2',
      'GET /v1/tuf/repositories/signet/delegated/skill-targets/3',
      'GET /v1/tuf/repositories/signet/snapshot/3',
      'GET /v1/tuf/repositories/signet/timestamp',
      'GET /v1/tuf/repositories/signet/mirrors/5',
      'GET /v1/tuf/repositories/signet/target-content/skill-demo-v1.json',
      'GET /v1/tuf/repositories/signet/verify/skill-demo-v1.json',
    ]);
    for (const req of requests) {
      expect(req.headers.get('authorization')).toBeNull();
      expect(req.headers.get('cf-access-client-id')).toBe('cf-id');
    }
  });

  it('fails closed when TUF metadata or target content digest headers do not match', async () => {
    const metadataText = '{"signed":{"_type":"root","version":1},"signatures":[]}';
    const wrongDigest = `sha-256=:${createHash('sha256').update('other').digest('base64')}:`;
    const fetchFn = async (input: Request | string) => {
      const url = new URL((input as Request).url);
      if (url.pathname.endsWith('/status')) {
        return jsonResponse({ error: { code: 'TUF_DISABLED', message: 'TUF metadata is not enabled.' } }, 503);
      }
      if (url.pathname.includes('/target-content/')) {
        return new Response('{"publication_urn":"urn:sg:skill-version:skill:demo@v1"}', {
          status: 200,
          headers: { 'content-type': 'application/json', 'content-digest': wrongDigest },
        });
      }
      if (url.pathname.endsWith('/root')) {
        return new Response(metadataText, {
          status: 200,
          headers: { 'content-type': 'application/json', 'content-digest': wrongDigest },
        });
      }
      if (url.pathname.endsWith('/targets')) {
        return new Response(metadataText, {
          status: 200,
          headers: { 'content-type': 'application/json' },
        });
      }
      if (url.pathname.endsWith('/verify/skill-demo-v1.json')) {
        return jsonResponse({ error: { code: 'TUF_TARGET_NOT_FOUND', message: 'TUF target was not found.' } }, 404);
      }
      return jsonResponse({ error: { code: 'TUF_METADATA_NOT_FOUND', message: 'TUF metadata version was not found.' } }, 404);
    };
    const client = new RegistryClient({ baseUrl: 'http://registry.test', fetch: fetchFn });
    await expect(client.getTufStatus('signet')).rejects.toMatchObject({
      status: 503,
      code: 'TUF_DISABLED',
    });

    const root = await client.fetchTufMetadata('signet', { role: 'root' });
    expect(root.digest_verified).toBe(false);
    await expect(client.getTufMetadata('signet', { role: 'root' })).rejects.toMatchObject({
      status: 502,
      message: 'TUF metadata response failed Content-Digest verification.',
    });

    const targets = await client.fetchTufMetadata('signet', { role: 'targets' });
    expect(targets.digest_verified).toBe(false);
    await expect(client.getTufMetadata('signet', { role: 'targets' })).rejects.toMatchObject({
      status: 502,
    });

    const content = await client.fetchTufTargetContent('signet', 'skill-demo-v1.json');
    expect(content.digest_verified).toBe(false);
    await expect(client.fetchTufMetadata('signet', { role: 'targets', version: 9 })).rejects.toMatchObject({
      status: 404,
      code: 'TUF_METADATA_NOT_FOUND',
    });
    await expect(client.verifyTufTarget('signet', 'skill-demo-v1.json')).rejects.toMatchObject({
      status: 404,
      code: 'TUF_TARGET_NOT_FOUND',
    });
  });

  it('stores, reads, and clears authenticated TUF client-state custody', async () => {
    const calls: Array<{ method: string; url: string; auth: string | null; body?: unknown }> = [];
    const state = {
      state_version: 1,
      repository_id: 'signet-demo',
      root_sha256: 'b'.repeat(64),
      root_version: 1,
      consistent_snapshot: true,
      targets: {},
    };
    const record = {
      repository_id: 'signet-demo',
      revision: 2,
      state_sha256: 'c'.repeat(64),
      length: 123,
      state,
      created_at: '2026-01-01T00:00:00.000Z',
      updated_at: '2026-01-01T00:01:00.000Z',
    };
    const fetchFn = async (input: Request | string) => {
      const req = input as Request;
      const text = req.method === 'PUT' ? await req.text() : undefined;
      calls.push({
        method: req.method,
        url: req.url,
        auth: req.headers.get('authorization'),
        ...(text !== undefined ? { body: JSON.parse(text) } : {}),
      });
      if (req.method === 'PUT') return jsonResponse({ ...record, created: true }, 201);
      if (req.method === 'DELETE') {
        return jsonResponse({
          repository_id: 'signet-demo',
          cleared: true,
          revision: 3,
          cleared_at: '2026-01-01T00:02:00.000Z',
        });
      }
      return jsonResponse(record);
    };
    const client = new RegistryClient({
      baseUrl: 'http://registry.test',
      apiToken: 'agk_custody',
      fetch: fetchFn,
    });

    await expect(client.getTufClientState('signet-demo')).resolves.toEqual(record);
    await expect(
      client.putTufClientState('signet-demo', { state, expectedRevision: 2 }),
    ).resolves.toEqual({ ...record, created: true });
    await expect(
      client.deleteTufClientState('signet-demo', { expectedRevision: 3 }),
    ).resolves.toEqual({
      repository_id: 'signet-demo',
      cleared: true,
      revision: 3,
      cleared_at: '2026-01-01T00:02:00.000Z',
    });
    expect(calls).toEqual([
      {
        method: 'GET',
        url: 'http://registry.test/v1/tuf-client-state/signet-demo',
        auth: 'Bearer agk_custody',
      },
      {
        method: 'PUT',
        url: 'http://registry.test/v1/tuf-client-state/signet-demo',
        auth: 'Bearer agk_custody',
        body: { state, expected_revision: 2 },
      },
      {
        method: 'DELETE',
        url: 'http://registry.test/v1/tuf-client-state/signet-demo?expected_revision=3',
        auth: 'Bearer agk_custody',
      },
    ]);

    await expect(
      client.putTufClientState('signet-demo', { state, expectedRevision: 0 }),
    ).rejects.toMatchObject({ status: 400, message: 'expectedRevision must be a positive 32-bit integer.' });
    await expect(
      client.deleteTufClientState('signet-demo', { expectedRevision: 0 }),
    ).rejects.toMatchObject({ status: 400, message: 'expectedRevision must be a positive 32-bit integer.' });
    await expect(
      client.putTufClientState('signet-demo', { state, expectedRevision: 2_147_483_648 }),
    ).rejects.toMatchObject({ status: 400, message: 'expectedRevision must be a positive 32-bit integer.' });
    await expect(
      client.deleteTufClientState('signet-demo', { expectedRevision: 2_147_483_648 }),
    ).rejects.toMatchObject({ status: 400, message: 'expectedRevision must be a positive 32-bit integer.' });
    expect(calls).toHaveLength(3);

    const conflict = new RegistryClient({
      baseUrl: 'http://registry.test',
      apiToken: 'agk_custody',
      fetch: async () =>
        jsonResponse(
          { error: { code: 'TUF_CLIENT_STATE_CONFLICT', message: 'Revision conflict.' } },
          409,
        ),
    });
    await expect(
      conflict.putTufClientState('signet-demo', { state, expectedRevision: 1 }),
    ).rejects.toMatchObject({ status: 409, code: 'TUF_CLIENT_STATE_CONFLICT' });
  });

  it('rejects invalid TUF role or version values before issuing a request', async () => {
    let requests = 0;
    const client = new RegistryClient({
      baseUrl: 'http://registry.test',
      fetch: async () => {
        requests += 1;
        return jsonResponse({});
      },
    });
    await expect(
      client.fetchTufMetadata('signet', { role: 'mirror' as never }),
    ).rejects.toMatchObject({
      status: 400,
      message: "TUF role must be 'root', 'targets', 'snapshot', 'timestamp', or 'mirrors'.",
    });
    await expect(client.getTufMetadata('signet', { role: 'bogus' as never })).rejects.toMatchObject({
      status: 400,
    });
    for (const version of [0, -1, 1.5, 2_147_483_648, Number.NaN]) {
      await expect(
        client.fetchTufMetadata('signet', { role: 'root', version }),
      ).rejects.toMatchObject({
        status: 400,
        message: 'TUF metadata version must be a positive 32-bit integer.',
      });
    }
    expect(requests).toBe(0);
  });

  it('rejects non-object or malformed TUF metadata raw responses', async () => {
    for (const [body, message] of [
      ['not json', 'TUF metadata response is not a valid JSON object.'],
      ['[]', 'TUF metadata response is not a valid JSON object.'],
    ] as const) {
      const client = new RegistryClient({
        baseUrl: 'http://registry.test',
        fetch: async () =>
          new Response(body, {
            status: 200,
            headers: {
              'content-type': 'application/json',
              'content-digest': `sha-256=:${createHash('sha256').update(body, 'utf8').digest('base64')}:`,
            },
          }),
      });
      await expect(client.fetchTufMetadata('signet', { role: 'root' })).rejects.toMatchObject({
        status: 502,
        message,
      });
    }
  });

  it('exposes read-only time-aware navigation, projection, and GC plan reads', async () => {
    const seen: Array<{ method: string; pathname: string; params: URLSearchParams }> = [];
    const fetchFn = async (input: Request | string) => {
      const req = input as Request;
      const url = new URL(req.url);
      seen.push({ method: req.method, pathname: url.pathname, params: url.searchParams });
      return jsonResponse({ path: url.pathname, query: url.search });
    };
    const client = new RegistryClient({ baseUrl: 'http://registry.test', fetch: fetchFn });

    await client.listCommits();
    await client.listCommits({
      valid_at: '2026-03-03T00:00:00Z',
      transaction_as_of: '2026-03-10T00:00:00Z',
    });
    await client.getCommit('c/1', { transaction_as_of: '2026-03-10T00:00:00Z' });
    await client.listRefs({ commit_urn: 'urn:sg:commit:c1' });
    await client.getRef('main', { valid_at: '2026-03-03T00:00:00Z' });
    await client.getRefHistory('refs/main', { transaction_as_of: '2026-03-10T00:00:00Z' });
    await client.listTags({ valid_at: '2026-03-03T00:00:00Z' });
    await client.getTag('release-1', { transaction_as_of: '2026-03-10T00:00:00Z' });
    await client.listWorkspaces({ base_commit_urn: 'urn:sg:commit:c1' });
    await client.getWorkspace('team-alpha', { valid_at: '2026-03-03T00:00:00Z' });
    await client.getWorkspaceHistory('ws/1', { transaction_as_of: '2026-03-10T00:00:00Z' });
    await client.listArtifactManifests();
    await client.getArtifactManifest('manifest/1');
    await client.listRetentionRoots();
    await client.analyzeRetentionRoot('root-1', { valid_at: '2026-03-03T00:00:00Z' });
    await client.previewGcPlan('root-1', { transaction_as_of: '2026-03-10T00:00:00Z' });
    await client.listGcJobs();
    await client.getGcJob('job/1');
    await client.listGcJobExecutions('job/1');
    await client.getGcJobReclamationPreview('job/1');
    await client.listGcJobReclamations('job/1');
    await client.listGcJobReclamationApprovals('job/1');
    await client.getCommitAncestry('c/1', {
      max_depth: 3,
      max_nodes: 50,
      valid_at: '2026-03-03T00:00:00Z',
      transaction_as_of: '2026-03-10T00:00:00Z',
    });
    await client.getCommitDescendants('c/0', {
      max_depth: 3,
      max_nodes: 50,
      valid_at: '2026-03-03T00:00:00Z',
      transaction_as_of: '2026-03-10T00:00:00Z',
    });
    await client.getCommitMergeBase('c/1', 'c/0', {
      max_depth: 3,
      max_nodes: 50,
      valid_at: '2026-03-03T00:00:00Z',
      transaction_as_of: '2026-03-10T00:00:00Z',
    });
    await client.getCommitRange('c/1', 'c/0', {
      max_depth: 3,
      max_nodes: 50,
      valid_at: '2026-03-03T00:00:00Z',
      transaction_as_of: '2026-03-10T00:00:00Z',
    });
    await client.getPointerTimeline({
      pointer_kind: 'ref',
      pointer_name: 'main',
      author: 'alice',
      since: '2026-03-01T00:00:00Z',
      until: '2026-03-10T00:00:00Z',
      limit: 10,
      offset: 2,
      valid_at: '2026-03-03T00:00:00Z',
      transaction_as_of: '2026-03-10T00:00:00Z',
    });

    expect(seen.map((item) => item.pathname)).toEqual([
      '/v1/time-aware/commits',
      '/v1/time-aware/commits',
      '/v1/time-aware/commits/c%2F1',
      '/v1/time-aware/refs',
      '/v1/time-aware/refs/main',
      '/v1/time-aware/refs/refs%2Fmain/history',
      '/v1/time-aware/tags',
      '/v1/time-aware/tags/release-1',
      '/v1/time-aware/workspaces',
      '/v1/time-aware/workspaces/team-alpha',
      '/v1/time-aware/workspaces/ws%2F1/history',
      '/v1/time-aware/manifests',
      '/v1/time-aware/manifests/manifest%2F1',
      '/v1/time-aware/retention-roots',
      '/v1/time-aware/retention-roots/root-1/analysis',
      '/v1/time-aware/retention-roots/root-1/gc-plan',
      '/v1/time-aware/gc-jobs',
      '/v1/time-aware/gc-jobs/job%2F1',
      '/v1/time-aware/gc-jobs/job%2F1/executions',
      '/v1/time-aware/gc-jobs/job%2F1/reclamation-preview',
      '/v1/time-aware/gc-jobs/job%2F1/reclamations',
      '/v1/time-aware/gc-jobs/job%2F1/reclamation-approvals',
      '/v1/time-aware/commits/c%2F1/ancestry',
      '/v1/time-aware/commits/c%2F0/descendants',
      '/v1/time-aware/commits/c%2F1/merge-base',
      '/v1/time-aware/commits/c%2F1/range',
      '/v1/time-aware/timeline',
    ]);
    expect(seen.every((item) => item.method === 'GET')).toBe(true);
    expect(seen[0]?.params.toString()).toBe('');
    expect(seen[1]?.params.get('valid_at')).toBe('2026-03-03T00:00:00Z');
    expect(seen[1]?.params.get('transaction_as_of')).toBe('2026-03-10T00:00:00Z');
    expect(seen[2]?.params.get('transaction_as_of')).toBe('2026-03-10T00:00:00Z');
    expect(seen[3]?.params.get('commit_urn')).toBe('urn:sg:commit:c1');
    expect(seen[4]?.params.get('valid_at')).toBe('2026-03-03T00:00:00Z');
    expect(seen[5]?.params.get('transaction_as_of')).toBe('2026-03-10T00:00:00Z');
    expect(seen[6]?.params.get('valid_at')).toBe('2026-03-03T00:00:00Z');
    expect(seen[7]?.params.get('transaction_as_of')).toBe('2026-03-10T00:00:00Z');
    expect(seen[8]?.params.get('base_commit_urn')).toBe('urn:sg:commit:c1');
    expect(seen[9]?.params.get('valid_at')).toBe('2026-03-03T00:00:00Z');
    expect(seen[10]?.params.get('transaction_as_of')).toBe('2026-03-10T00:00:00Z');
    expect(seen[14]?.params.get('valid_at')).toBe('2026-03-03T00:00:00Z');
    expect(seen[15]?.params.get('transaction_as_of')).toBe('2026-03-10T00:00:00Z');
    const ancestry = seen[22];
    expect(ancestry?.method).toBe('GET');
    expect(ancestry?.params.get('max_depth')).toBe('3');
    expect(ancestry?.params.get('max_nodes')).toBe('50');
    expect(ancestry?.params.get('valid_at')).toBe('2026-03-03T00:00:00Z');
    expect(ancestry?.params.get('transaction_as_of')).toBe('2026-03-10T00:00:00Z');
    const descendants = seen[23];
    expect(descendants?.method).toBe('GET');
    expect(descendants?.params.get('max_depth')).toBe('3');
    expect(descendants?.params.get('max_nodes')).toBe('50');
    expect(descendants?.params.get('valid_at')).toBe('2026-03-03T00:00:00Z');
    expect(descendants?.params.get('transaction_as_of')).toBe('2026-03-10T00:00:00Z');
    const mergeBase = seen[24];
    expect(mergeBase?.method).toBe('GET');
    expect(mergeBase?.params.get('other_commit_id')).toBe('c/0');
    expect(mergeBase?.params.get('max_depth')).toBe('3');
    expect(mergeBase?.params.get('max_nodes')).toBe('50');
    expect(mergeBase?.params.get('valid_at')).toBe('2026-03-03T00:00:00Z');
    expect(mergeBase?.params.get('transaction_as_of')).toBe('2026-03-10T00:00:00Z');
    const range = seen[25];
    expect(range?.method).toBe('GET');
    expect(range?.params.get('base_commit_id')).toBe('c/0');
    expect(range?.params.get('max_depth')).toBe('3');
    expect(range?.params.get('max_nodes')).toBe('50');
    expect(range?.params.get('valid_at')).toBe('2026-03-03T00:00:00Z');
    expect(range?.params.get('transaction_as_of')).toBe('2026-03-10T00:00:00Z');
    const timeline = seen[26];
    expect(timeline?.method).toBe('GET');
    expect(timeline?.params.get('pointer_kind')).toBe('ref');
    expect(timeline?.params.get('pointer_name')).toBe('main');
    expect(timeline?.params.get('author')).toBe('alice');
    expect(timeline?.params.get('since')).toBe('2026-03-01T00:00:00Z');
    expect(timeline?.params.get('until')).toBe('2026-03-10T00:00:00Z');
    expect(timeline?.params.get('limit')).toBe('10');
    expect(timeline?.params.get('offset')).toBe('2');
    expect(timeline?.params.get('valid_at')).toBe('2026-03-03T00:00:00Z');
    expect(timeline?.params.get('transaction_as_of')).toBe('2026-03-10T00:00:00Z');
  });

  it('exposes manifest-first diff reads and opt-in time-aware write commands', async () => {
    const seen: Array<{
      method: string;
      pathname: string;
      auth: string | null;
      body: unknown;
    }> = [];
    const fetchFn = async (input: Request | string) => {
      const req = input as Request;
      const url = new URL(req.url);
      const text = req.method === 'GET' ? null : await req.text();
      seen.push({
        method: req.method,
        pathname: url.pathname,
        auth: req.headers.get('authorization'),
        body: text === null || text === '' ? undefined : JSON.parse(text),
      });
      return jsonResponse({ path: url.pathname });
    };
    const client = new RegistryClient({
      baseUrl: 'http://registry.test',
      apiToken: 'agk_write',
      fetch: fetchFn,
    });

    await client.getCommitDiff('c/1', { base_commit_id: 'c0' });
    await client.getArtifactManifestDiff('m/2', { base_manifest_id: 'm/1' });
    await client.createArtifactManifest({
      manifest_id: 'm-1',
      author: 'alice',
      artifact_blobs: [{ content: 'hello', encoding: 'utf8', original_path: 'a.txt' }],
    });
    await client.createCommit({
      commit_id: 'c1',
      author: 'alice',
      message: 'seed',
      manifest_urns: ['urn:sg:artifact-manifest:m-1'],
    });
    await client.createRetentionRoot({ root_id: 'root-1', root_kind: 'release' });
    await client.createRef({
      ref_name: 'main',
      commit_urn: 'urn:sg:commit:c1',
      author: 'alice',
    });
    await client.moveRef('refs/main', {
      commit_urn: 'urn:sg:commit:c2',
      author: 'bob',
      expected_version: 1,
    });
    await client.createTag({
      tag_name: 'v1',
      commit_urn: 'urn:sg:commit:c1',
      author: 'alice',
    });
    await client.createWorkspace({
      workspace_id: 'ws-1',
      base_commit_urn: 'urn:sg:commit:c1',
      owner: 'alice',
    });
    await client.createDraftWorkspaceFromRef('main', 'ws/2', { owner: 'alice' });
    await client.transitionWorkspace('ws/2', {
      status: 'promoted',
      author: 'bob',
      expected_version: 1,
    });
    await client.expireDueWorkspaces({ author: 'sweeper', limit: 10 });
    await client.createGcJob({
      job_id: 'job-1',
      author: 'ops',
      retention_root_ids: ['root-1'],
    });
    await client.executeGcJob('job/1', { author: 'ops' });
    await client.replanGcJob('job/1', { author: 'ops', expected_version: 0 });
    await client.submitGcJobReclamationApproval('job/1', {
      author: 'approver',
      decision: 'approved',
      expected_execution_version: 1,
      expected_plan_digest: 'a'.repeat(64),
      signature: {
        keyless_bundle: {
          mediaType: 'application/vnd.dev.sigstore.bundle.v0.3+json',
        },
      },
    });
    await client.reclaimGcJob('job/1', {
      author: 'reclaimer',
      expected_execution_version: 1,
      expected_plan_digest: 'a'.repeat(64),
      confirm_job_id: 'job/1',
    });

    expect(seen.map((item) => `${item.method} ${item.pathname}`)).toEqual([
      'GET /v1/time-aware/commits/c%2F1/diff',
      'GET /v1/time-aware/manifests/m%2F2/diff',
      'POST /v1/time-aware/manifests',
      'POST /v1/time-aware/commits',
      'POST /v1/time-aware/retention-roots',
      'POST /v1/time-aware/refs',
      'POST /v1/time-aware/refs/refs%2Fmain/move',
      'POST /v1/time-aware/tags',
      'POST /v1/time-aware/workspaces',
      'POST /v1/time-aware/refs/main/workspaces/ws%2F2/draft',
      'POST /v1/time-aware/workspaces/ws%2F2/transition',
      'POST /v1/time-aware/workspaces/expire-due',
      'POST /v1/time-aware/gc-jobs',
      'POST /v1/time-aware/gc-jobs/job%2F1/execute',
      'POST /v1/time-aware/gc-jobs/job%2F1/replan',
      'POST /v1/time-aware/gc-jobs/job%2F1/reclamation-approvals',
      'POST /v1/time-aware/gc-jobs/job%2F1/reclaim',
    ]);
    expect(seen.every((item) => item.auth === 'Bearer agk_write')).toBe(true);
    expect(seen[0]?.body).toBeUndefined();
    expect(seen[2]?.body).toEqual({
      manifest_id: 'm-1',
      author: 'alice',
      artifact_blobs: [{ content: 'hello', encoding: 'utf8', original_path: 'a.txt' }],
    });
    expect(seen[4]?.body).toEqual({ root_id: 'root-1', root_kind: 'release' });
    expect(seen[6]?.body).toEqual({
      commit_urn: 'urn:sg:commit:c2',
      author: 'bob',
      expected_version: 1,
    });
    expect(seen[11]?.body).toEqual({ author: 'sweeper', limit: 10 });
    expect(seen[15]?.body).toMatchObject({
      author: 'approver',
      decision: 'approved',
      expected_plan_digest: 'a'.repeat(64),
      signature: {
        keyless_bundle: {
          mediaType: 'application/vnd.dev.sigstore.bundle.v0.3+json',
        },
      },
    });
    expect(seen[16]?.body).toEqual({
      author: 'reclaimer',
      expected_execution_version: 1,
      expected_plan_digest: 'a'.repeat(64),
      confirm_job_id: 'job/1',
    });
  });
});

describe('RegistryClient TUF timestamp renewal', () => {
  it('posts bounded renewal input and returns the accepted summary', async () => {
    const seen: Array<{ method: string; url: string; body: unknown; auth: string | null }> = [];
    const client = new RegistryClient({
      baseUrl: 'http://registry.test',
      apiToken: 'agk_renew',
      fetch: async (input) => {
        const request = input as Request;
        seen.push({
          method: request.method,
          url: request.url,
          body: await request.clone().json(),
          auth: request.headers.get('authorization'),
        });
        return jsonResponse(
          {
            repository_id: 'signet-demo',
            renewed: true,
            skipped: false,
            created: true,
            reason: 'renewed',
            details: { repository_id: 'signet-demo', role: 'timestamp', version: 2 },
            previous_version: 1,
            version: 2,
            expires: '2030-01-01T01:00:00Z',
            root_version: 1,
            root_sha256: 'a'.repeat(64),
            snapshot_version: 1,
            snapshot_sha256: 'b'.repeat(64),
            lifetime_seconds: 3600,
            max_lifetime_seconds: 7200,
            clamped_by_root: false,
            clamped_by_snapshot: false,
          },
          201,
        );
      },
    });
    await expect(
      client.renewTufTimestamp('signet-demo', {
        min_remaining_seconds: 1800,
        lifetime_seconds: 3600,
      }),
    ).resolves.toMatchObject({
      repository_id: 'signet-demo',
      renewed: true,
      version: 2,
    });
    expect(seen).toEqual([
      {
        method: 'POST',
        url: 'http://registry.test/v1/tuf/repositories/signet-demo/timestamp/renew',
        body: { min_remaining_seconds: 1800, lifetime_seconds: 3600 },
        auth: 'Bearer agk_renew',
      },
    ]);
    await expect(
      client.renewTufTimestamp('signet-demo', { min_remaining_seconds: 0 }),
    ).resolves.toMatchObject({ repository_id: 'signet-demo' });
    expect(seen[1]?.body).toEqual({ min_remaining_seconds: 0 });
  });

  it('validates renewal input locally and maps API conflicts', async () => {
    let requests = 0;
    const client = new RegistryClient({
      baseUrl: 'http://registry.test',
      fetch: async () => {
        requests += 1;
        return jsonResponse(
          { error: { code: 'TUF_VERSION_CONFLICT', message: 'Timestamp conflict.' } },
          409,
        );
      },
    });
    for (const [repositoryId, input] of [
      ['Bad', {}],
      ['signet-demo', { min_remaining_seconds: -1 }],
      ['signet-demo', { min_remaining_seconds: 31_536_001 }],
      ['signet-demo', { lifetime_seconds: 0 }],
      ['signet-demo', { lifetime_seconds: 31_536_001 }],
      ['signet-demo', { extra: true }],
    ] as const) {
      await expect(
        client.renewTufTimestamp(repositoryId, input as never),
      ).rejects.toMatchObject({ status: 400 });
    }
    expect(requests).toBe(0);
    await expect(client.renewTufTimestamp('signet-demo')).rejects.toMatchObject({
      status: 409,
      code: 'TUF_VERSION_CONFLICT',
    });
    expect(requests).toBe(1);
  });
});
