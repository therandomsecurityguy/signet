import { describe, expect, it } from 'vitest';

import { buildAppDependencies } from '../../src/app/dependencies.js';
import { buildApp } from '../../src/app/server.js';
import { loadEnv } from '../../src/infrastructure/config/env.js';
import {
  DEFACTO_OBSERVATION_STATE_URN,
  deFactoObservationTermUrn,
} from '../../../registry/domain/signet/db/graph/freeform/registry/urn.js';

async function buildTestApp(overrides: NodeJS.ProcessEnv = {}) {
  const env = loadEnv({
    NODE_ENV: 'test',
    LOG_LEVEL: 'silent',
    DATABASE_URL: ':memory:',
    REGISTRY_GRAPH_BACKEND: 'memory',
    SCOPE_ENFORCEMENT: 'enforce',
    ...overrides,
  });
  const deps = buildAppDependencies(env);
  await deps.ready();
  const writer = await deps.apiKeys.create({
    owner_label: 'Observation Writer',
    scopes: ['de-facto:write'],
  });
  const reader = await deps.apiKeys.create({ owner_label: 'Read Only', scopes: ['read'] });
  const ontologyWriter = await deps.apiKeys.create({
    owner_label: 'Ontology Writer',
    scopes: ['ontologies:write'],
  });
  const operator = await deps.apiKeys.create({
    owner_label: 'Full Operator',
    scopes: ['de-facto:write', 'ontologies:write', 'skills:write'],
  });
  return {
    app: buildApp(deps),
    deps,
    env,
    writerToken: writer.token,
    readerToken: reader.token,
    ontologyWriterToken: ontologyWriter.token,
    operatorToken: operator.token,
  };
}

function authHeaders(token: string) {
  return { 'content-type': 'application/json', Authorization: `Bearer ${token}` };
}

async function recordObservations(
  app: Awaited<ReturnType<typeof buildTestApp>>['app'],
  token: string,
  body: unknown,
) {
  return await app.request('/v1/de-facto-terms/observations', {
    method: 'POST',
    headers: authHeaders(token),
    body: JSON.stringify(body),
  });
}

async function registerOntology(
  app: Awaited<ReturnType<typeof buildTestApp>>['app'],
  token: string,
) {
  const res = await app.request('/v1/ontology-packages', {
    method: 'POST',
    headers: authHeaders(token),
    body: JSON.stringify({
      ontology_version: 'skill-area/v1',
      author: 'pablo',
      ontology: {
        kind: 'skill_area',
        concepts: [{ id: 'data-processing' }, { id: 'reporting' }],
        disjoint: [],
      },
    }),
  });
  expect(res.status).toBe(201);
}

type AnalysisBody = {
  totals: Record<string, number>;
  candidates: Array<{
    term: string;
    occurrences: number;
    bound_in: string[];
    unbound_in: string[];
    example_version_urns: string[];
    origin: 'draft_validation' | 'runtime_observation' | 'mixed';
    runtime_observations: number;
    runtime_sources: Record<string, number>;
    runtime_first_observed_at: string | null;
    runtime_last_observed_at: string | null;
    runtime_distinct_principals: string;
  }>;
  ontology_versions: Array<Record<string, unknown>>;
  runtime_observations: {
    window_days: number | null;
    since: string | null;
    until: string | null;
    total_observations: number;
    distinct_terms: number;
    sources: Record<string, number>;
    first_observed_at: string | null;
    last_observed_at: string | null;
    distinct_principals: string;
    ontology_versions: Array<Record<string, unknown>>;
  };
  filters: {
    origin: string;
    since: string | null;
    until: string | null;
    window_days: number | null;
  };
};

async function analysis(
  app: Awaited<ReturnType<typeof buildTestApp>>['app'],
  query = '',
): Promise<AnalysisBody> {
  const res = await app.request(`/v1/de-facto-terms/analysis${query ? `?${query}` : ''}`);
  expect(res.status).toBe(200);
  return (await res.json()) as AnalysisBody;
}

describe('runtime de facto observation feeds', () => {
  it('requires de-facto:write, rejects spoofing/unknown fields, and audits metadata only', async () => {
    const { app, deps, writerToken, readerToken, ontologyWriterToken } = await buildTestApp();
    const validBody = {
      observations: [{ term: 'Data Processing', source: 'mcp_search' }],
    };

    expect(
      (
        await app.request('/v1/de-facto-terms/observations', {
          method: 'POST',
          headers: { 'content-type': 'application/json' },
          body: JSON.stringify(validBody),
        })
      ).status,
    ).toBe(401);
    expect((await recordObservations(app, readerToken, validBody)).status).toBe(403);
    expect((await recordObservations(app, ontologyWriterToken, validBody)).status).toBe(403);
    await expect((await recordObservations(app, readerToken, validBody)).json()).resolves.toMatchObject({
      error: { code: 'INSUFFICIENT_SCOPE' },
    });

    for (const badBody of [
      { observations: [{ term: 'ok', source: 'mcp_search', query: 'raw prompt text' }] },
      { observations: [{ term: 'ok', source: 'mcp_search', description: 'secret body' }] },
      { observations: [{ term: 'ok', source: 'mcp_search', actor_id: 'spoof' }] },
      { observations: [{ term: 'ok', source: 'mcp_search' }], token: 'secret-token' },
    ]) {
      const res = await recordObservations(app, writerToken, badBody);
      expect(res.status).toBe(400);
    }

    const recorded = await recordObservations(app, writerToken, {
      ...validBody,
      request_id: 'secret-request-id',
    });
    expect(recorded.status).toBe(201);
    const body = (await recorded.json()) as Record<string, unknown>;
    expect(body).toMatchObject({
      accepted: 1,
      dropped: 0,
      terms_recorded: 1,
      created: true,
      advisory: true,
      affects_ontology: false,
    });

    const observationNode = await deps.graph.getNode(deFactoObservationTermUrn('data-processing'));
    expect(observationNode).not.toBeNull();
    const stateNode = await deps.graph.getNode(DEFACTO_OBSERVATION_STATE_URN);
    expect(stateNode).not.toBeNull();
    const candidateNode = await deps.graph.getNode('urn:sg:defacto-term:data-processing');
    expect(candidateNode?.properties).toMatchObject({
      term: 'data-processing',
      status: 'candidate',
      origin: 'runtime_observation',
    });

    const graphText = JSON.stringify([
      ...(await deps.graph.listNodesByType('DEFACTO_OBSERVATION_TERM')),
      ...(await deps.graph.listNodesByType('DEFACTO_OBSERVATION_STATE')),
      ...(await deps.graph.listNodesByType('DEFACTO_TERM')),
    ]);
    expect(graphText).not.toContain(writerToken);
    expect(graphText).not.toContain('Observation Writer');
    expect(graphText).not.toContain('secret-request-id');
    expect(graphText).not.toContain('raw prompt text');
    expect(graphText).not.toContain('Data Processing');
    expect(graphText).toMatch(/[0-9a-f]{64}/);

    const db = await deps.db.getDb();
    const audits = (await db.all(
      `SELECT path, policy_effect, policy_reason, input_preview_redacted FROM audit_events WHERE path = ? ORDER BY occurred_at ASC`,
      '/v1/de-facto-terms/observations',
    )) as Array<{
      path: string;
      policy_effect: string;
      policy_reason: string;
      input_preview_redacted: string | null;
    }>;
    expect(audits.some((row) => row.policy_effect === 'allow')).toBe(true);
    expect(audits.some((row) => row.policy_effect === 'deny')).toBe(true);
    const previews = audits.map((row) => row.input_preview_redacted ?? '').join('\n');
    expect(previews).not.toContain(writerToken);
    expect(previews).not.toContain('Observation Writer');
    expect(previews).not.toContain('raw prompt text');
    expect(previews).not.toContain('secret-request-id');
    expect(previews).not.toContain('data-processing');
    expect(previews).toContain('observation_count');
  });

  it('rejects malformed batches, unsafe terms, oversize bodies, and body spoof fields', async () => {
    const { app, writerToken } = await buildTestApp();
    const future = new Date(Date.now() + 10 * 60 * 1000).toISOString();
    const invalidBodies: unknown[] = [
      {},
      { observations: [] },
      { observations: Array.from({ length: 51 }, () => ({ term: 'ok', source: 'custom' })) },
      { observations: [{ term: '', source: 'custom' }] },
      { observations: [{ term: '   ', source: 'custom' }] },
      { observations: [{ term: 'a'.repeat(201), source: 'custom' }] },
      { observations: [{ term: 'bad\u0000term', source: 'custom' }] },
      { observations: [{ term: 'bad/term', source: 'custom' }] },
      { observations: [{ term: 'ok', source: 'unknown' }] },
      { observations: [{ term: 'ok', source: 'custom', ontology_version: 'x'.repeat(201) }] },
      { observations: [{ term: 'ok', source: 'custom', ontology_version: 'bad\u0001' }] },
      { observations: [{ term: 'ok', source: 'custom', ontology_kind: 'other' }] },
      { observations: [{ term: 'ok', source: 'custom', observed_at: 'not-a-date' }] },
      { observations: [{ term: 'ok', source: 'custom', observed_at: future }] },
      { request_id: 'bad id!', observations: [{ term: 'ok', source: 'custom' }] },
    ];
    for (const badBody of invalidBodies) {
      const res = await recordObservations(app, writerToken, badBody);
      expect(res.status).toBe(400);
    }

    const oversized = JSON.stringify({
      observations: [{ term: 'a'.repeat(140 * 1024), source: 'custom' }],
    });
    const tooLarge = await app.request('/v1/de-facto-terms/observations', {
      method: 'POST',
      headers: authHeaders(writerToken),
      body: oversized,
    });
    expect(tooLarge.status).toBe(413);
    await expect(tooLarge.json()).resolves.toMatchObject({
      error: { code: 'DEFACTO_OBSERVATION_TOO_LARGE' },
    });

    const normalized = await recordObservations(app, writerToken, {
      observations: [{ term: '  Data   Processing  ', source: 'mcp_search' }],
    });
    expect(normalized.status).toBe(201);
    const listed = await app.request('/v1/de-facto-terms?status=candidate');
    const listedBody = (await listed.json()) as {
      terms: Array<{ term: string; origin?: string; runtime_observation_count?: number }>;
    };
    expect(listedBody.terms.find((term) => term.term === 'data-processing')).toMatchObject({
      origin: 'runtime_observation',
      runtime_observation_count: 1,
    });
  });

  it('aggregates deterministically, is idempotent per actor/request_id, and merges into analysis with filters', async () => {
    const { app, deps, writerToken, operatorToken } = await buildTestApp();
    await registerOntology(app, operatorToken);
    const actorB = (await deps.apiKeys.create({ owner_label: 'Actor B', scopes: ['de-facto:write'] })).token;
    const actorC = (await deps.apiKeys.create({ owner_label: 'Actor C', scopes: ['de-facto:write'] })).token;
    const old = new Date(Date.now() - 45 * 24 * 60 * 60 * 1000).toISOString();

    const firstBody = {
      request_id: 'batch-1',
      observations: [
        {
          term: 'data-processing',
          source: 'mcp_search',
          ontology_version: 'skill-area/v1',
          observed_at: new Date().toISOString(),
        },
        {
          term: 'teleportation',
          source: 'api_search',
          ontology_version: 'skill-area/v1',
          ontology_kind: 'skill_area',
        },
        { term: 'holodeck', source: 'custom' },
      ],
    };
    const first = await recordObservations(app, writerToken, firstBody);
    expect(first.status).toBe(201);
    const firstReceipt = (await first.json()) as Record<string, unknown>;
    expect(firstReceipt).toMatchObject({
      accepted: 3,
      dropped: 0,
      terms_recorded: 3,
      request_id: 'batch-1',
      created: true,
    });

    const replay = await recordObservations(app, writerToken, firstBody);
    expect(replay.status).toBe(200);
    await expect(replay.json()).resolves.toMatchObject({
      accepted: 3,
      dropped: 0,
      request_id: 'batch-1',
      created: false,
    });

    const conflict = await recordObservations(app, writerToken, {
      request_id: 'batch-1',
      observations: [{ term: 'different', source: 'custom' }],
    });
    expect(conflict.status).toBe(409);
    await expect(conflict.json()).resolves.toMatchObject({
      error: { code: 'DEFACTO_OBSERVATION_CONFLICT' },
    });

    // Same request_id for a different actor is independent.
    expect(
      (
        await recordObservations(app, actorB, {
          request_id: 'batch-1',
          observations: [{ term: 'teleportation', source: 'mcp_load', ontology_version: 'skill-area/v1' }],
        })
      ).status,
    ).toBe(201);
    expect(
      (
        await recordObservations(app, actorC, {
          observations: [
            { term: 'teleportation', source: 'mcp_search', ontology_version: 'skill-area/v1' },
            { term: 'muted-term', source: 'custom', observed_at: old },
          ],
        })
      ).status,
    ).toBe(201);

    const merged = await analysis(app);
    expect(merged.filters).toEqual({
      origin: 'all',
      since: null,
      until: null,
      window_days: null,
    });
    expect(merged.totals).toMatchObject({
      versions_analyzed: 0,
      claims_total: 0,
      unbound_claims: 0,
    });
    expect(merged.candidates.map((candidate) => candidate.term)).toEqual([
      'teleportation',
      'data-processing',
      'holodeck',
      'muted-term',
    ]);
    expect(merged.candidates[0]).toMatchObject({
      term: 'teleportation',
      occurrences: 0,
      origin: 'runtime_observation',
      runtime_observations: 3,
      runtime_distinct_principals: '3-5',
      bound_in: [],
      unbound_in: ['skill-area/v1'],
      runtime_sources: { mcp_search: 1, api_search: 1, mcp_load: 1, custom: 0 },
    });
    expect(merged.candidates[1]).toMatchObject({
      term: 'data-processing',
      runtime_observations: 1,
      runtime_distinct_principals: '1',
      bound_in: ['skill-area/v1'],
      unbound_in: [],
    });
    expect(merged.runtime_observations).toMatchObject({
      window_days: null,
      total_observations: 6,
      distinct_terms: 4,
      distinct_principals: '3-5',
      sources: { mcp_search: 2, api_search: 1, mcp_load: 1, custom: 2 },
    });
    expect(merged.runtime_observations.ontology_versions).toEqual([
      {
        ontology_version: 'skill-area/v1',
        observations: 4,
        bound_observations: 1,
        unbound_observations: 3,
        unclassified_observations: 0,
        distinct_terms: 2,
      },
    ]);
    expect(JSON.stringify(merged)).not.toMatch(/actor_ref|agk_|Observation Writer/);

    const runtimeOnly = await analysis(app, 'origin=runtime_observation');
    expect(runtimeOnly.candidates.every((candidate) => candidate.origin === 'runtime_observation')).toBe(true);
    expect(runtimeOnly.runtime_observations.total_observations).toBe(6);

    const validationOnly = await analysis(app, 'origin=draft_validation');
    expect(validationOnly.candidates).toEqual([]);
    expect(validationOnly.runtime_observations.total_observations).toBe(0);
    expect(validationOnly.runtime_observations.distinct_principals).toBe('0');

    const ontologyFiltered = await analysis(app, 'origin=all&ontology_version=skill-area%2Fv1');
    expect(ontologyFiltered.runtime_observations.total_observations).toBe(4);
    expect(ontologyFiltered.candidates.map((candidate) => candidate.term)).toEqual([
      'teleportation',
      'data-processing',
    ]);
    expect(ontologyFiltered.runtime_observations.ontology_versions[0]).toMatchObject({
      observations: 4,
      bound_observations: 1,
      unbound_observations: 3,
    });

    const recent = await analysis(app, 'origin=runtime_observation&window_days=30');
    expect(recent.runtime_observations.total_observations).toBe(5);
    expect(recent.candidates.some((candidate) => candidate.term === 'muted-term')).toBe(false);
    expect(recent.filters.window_days).toBe(30);

    const sinceFilter = new Date(Date.now() - 2 * 24 * 60 * 60 * 1000).toISOString();
    const untilFilter = new Date(Date.now() + 60 * 1000).toISOString();
    const windowed = await analysis(
      app,
      `origin=runtime_observation&since=${encodeURIComponent(sinceFilter)}&until=${encodeURIComponent(untilFilter)}`,
    );
    expect(windowed.runtime_observations.total_observations).toBe(5);
    expect(windowed.filters.since).toBe(sinceFilter);

    for (const bad of [
      'origin=bogus',
      'window_days=0',
      'window_days=366',
      'window_days=abc',
      'since=not-a-date',
      'until=not-a-date',
      'since=2026-12-31T00%3A00%3A00Z&until=2026-01-01T00%3A00%3A00Z',
    ]) {
      const res = await app.request(`/v1/de-facto-terms/analysis?${bad}`);
      expect(res.status).toBe(400);
    }

    // Runtime terms are reviewable candidates; promotion stays human-only and
    // appends to a new ontology version without mutating the source.
    const promote = await app.request('/v1/de-facto-terms/teleportation/review', {
      method: 'POST',
      headers: authHeaders(operatorToken),
      body: JSON.stringify({
        action: 'promote',
        author: 'dana',
        source_ontology_version: 'skill-area/v1',
        target_ontology_version: 'skill-area/v2',
      }),
    });
    expect(promote.status).toBe(200);
    await expect(promote.json()).resolves.toMatchObject({
      term: 'teleportation',
      status: 'promoted',
      promoted_into_ontology_version: 'skill-area/v2',
    });
    const v1 = await app.request('/v1/ontology-packages/skill-area%2Fv1');
    const v1Body = (await v1.json()) as { ontology: { concepts: Array<{ id: string }> } };
    expect(v1Body.ontology.concepts.map((concept) => concept.id)).toEqual([
      'data-processing',
      'reporting',
    ]);

    const subgraph = await app.request(
      `/v1/graph/subgraph?root_urn=${encodeURIComponent(deFactoObservationTermUrn('teleportation'))}`,
    );
    expect(subgraph.status).toBe(404);
    const stateGraph = await app.request(
      `/v1/graph/subgraph?root_urn=${encodeURIComponent(DEFACTO_OBSERVATION_STATE_URN)}`,
    );
    expect(stateGraph.status).toBe(404);
  });

  it('merges validation-origin and runtime-origin evidence on the same normalized term', async () => {
    const { app, writerToken, operatorToken } = await buildTestApp();
    await registerOntology(app, operatorToken);
    const draft = await app.request('/v1/skills/skill%3Amixed/drafts', {
      method: 'POST',
      headers: authHeaders(operatorToken),
      body: JSON.stringify({
        author: 'pablo',
        capability_claims: ['mixed-term'],
        artifact: { content: '# mixed', original_path: 'skills/mixed.md' },
        governance: { ontology_version: 'skill-area/v1' },
      }),
    });
    expect(draft.status).toBe(200);
    const validate = await app.request('/v1/skills/skill%3Amixed/versions/1/validate', {
      method: 'POST',
      headers: authHeaders(operatorToken),
      body: JSON.stringify({ author: 'pablo' }),
    });
    expect(validate.status).toBe(200);

    expect(
      (
        await recordObservations(app, writerToken, {
          observations: [
            { term: 'Mixed Term', source: 'mcp_load', ontology_version: 'skill-area/v1' },
          ],
        })
      ).status,
    ).toBe(201);

    const listed = await app.request('/v1/de-facto-terms?status=candidate');
    const listedBody = (await listed.json()) as {
      terms: Array<{ term: string; origin?: string; runtime_observation_count?: number }>;
    };
    expect(listedBody.terms.find((term) => term.term === 'mixed-term')).toMatchObject({
      origin: 'mixed',
      runtime_observation_count: 1,
    });

    const merged = await analysis(app);
    const candidate = merged.candidates.find((entry) => entry.term === 'mixed-term');
    expect(candidate).toMatchObject({
      term: 'mixed-term',
      occurrences: 1,
      origin: 'mixed',
      runtime_observations: 1,
      runtime_distinct_principals: '1',
      bound_in: [],
      unbound_in: ['skill-area/v1'],
    });
    expect(merged.totals).toMatchObject({
      versions_analyzed: 1,
      claims_total: 1,
      unbound_claims: 1,
    });
    expect(merged.runtime_observations.total_observations).toBe(1);
  });

  it('enforces bounded term cardinality, principal daily quota, retention window, and rate limits', async () => {
    const termCap = await buildTestApp({ DE_FACTO_OBSERVATION_MAX_TERMS: '1' });
    const firstTerm = await recordObservations(termCap.app, termCap.writerToken, {
      observations: [
        { term: 'allowed-term', source: 'custom' },
        { term: 'dropped-term', source: 'custom' },
      ],
    });
    expect(firstTerm.status).toBe(201);
    await expect(firstTerm.json()).resolves.toMatchObject({
      accepted: 1,
      dropped: 1,
      terms_recorded: 1,
      dropped_reasons: { term_limit: 1, principal_daily_limit: 0 },
    });
    const secondTerm = await recordObservations(termCap.app, termCap.writerToken, {
      observations: [{ term: 'another-term', source: 'custom' }],
    });
    expect(secondTerm.status).toBe(201);
    await expect(secondTerm.json()).resolves.toMatchObject({
      accepted: 0,
      dropped: 1,
      dropped_reasons: { term_limit: 1, principal_daily_limit: 0 },
    });
    const termCapAnalysis = await analysis(termCap.app, 'origin=runtime_observation');
    expect(termCapAnalysis.runtime_observations.total_observations).toBe(1);

    const quota = await buildTestApp({ DE_FACTO_OBSERVATION_PRINCIPAL_DAILY_LIMIT: '2' });
    const quotaFirst = await recordObservations(quota.app, quota.writerToken, {
      observations: [
        { term: 'one', source: 'custom' },
        { term: 'two', source: 'custom' },
        { term: 'three', source: 'custom' },
      ],
    });
    expect(quotaFirst.status).toBe(201);
    await expect(quotaFirst.json()).resolves.toMatchObject({
      accepted: 2,
      dropped: 1,
      terms_recorded: 2,
      dropped_reasons: { term_limit: 0, principal_daily_limit: 1 },
    });
    const quotaSecond = await recordObservations(quota.app, quota.writerToken, {
      observations: [{ term: 'four', source: 'custom' }],
    });
    expect(quotaSecond.status).toBe(201);
    await expect(quotaSecond.json()).resolves.toMatchObject({
      accepted: 0,
      dropped: 1,
      dropped_reasons: { term_limit: 0, principal_daily_limit: 1 },
    });

    const retention = await buildTestApp({ DE_FACTO_OBSERVATION_RETENTION_DAYS: '2' });
    const old = new Date(Date.now() - 5 * 24 * 60 * 60 * 1000).toISOString();
    expect(
      (
        await recordObservations(retention.app, retention.writerToken, {
          observations: [{ term: 'clamped-term', source: 'custom', observed_at: old }],
        })
      ).status,
    ).toBe(201);
    const retained = await analysis(retention.app, 'origin=runtime_observation&window_days=1');
    expect(retained.runtime_observations.total_observations).toBe(0);
    const retainedWide = await analysis(retention.app, 'origin=runtime_observation&window_days=2');
    expect(retainedWide.runtime_observations.total_observations).toBe(1);

    const concurrent = await buildTestApp({ DE_FACTO_OBSERVATION_PRINCIPAL_DAILY_LIMIT: '2' });
    const raceResponses = await Promise.all(
      [0, 1, 2].map((index) =>
        recordObservations(concurrent.app, concurrent.writerToken, {
          observations: [
            { term: `race-${index}-a`, source: 'custom' },
            { term: `race-${index}-b`, source: 'custom' },
          ],
        }),
      ),
    );
    const raceReceipts = await Promise.all(
      raceResponses.map(async (response) => {
        expect(response.status).toBe(201);
        return (await response.json()) as {
          accepted: number;
          dropped: number;
          dropped_reasons: { term_limit: number; principal_daily_limit: number };
        };
      }),
    );
    expect(raceReceipts.reduce((sum, receipt) => sum + receipt.accepted, 0)).toBe(2);
    expect(raceReceipts.reduce((sum, receipt) => sum + receipt.dropped, 0)).toBe(4);
    expect(raceReceipts.reduce((sum, receipt) => sum + receipt.dropped_reasons.principal_daily_limit, 0)).toBe(4);
    const raceAnalysis = await analysis(concurrent.app, 'origin=runtime_observation');
    expect(raceAnalysis.runtime_observations.total_observations).toBe(2);

    const limited = await buildTestApp({ DE_FACTO_OBSERVATION_RATE_LIMIT_REQUESTS: '2' });
    for (let index = 0; index < 2; index += 1) {
      expect(
        (
          await recordObservations(limited.app, limited.writerToken, {
            observations: [{ term: `rate-${index}`, source: 'custom' }],
          })
        ).status,
      ).toBe(201);
    }
    const throttled = await recordObservations(limited.app, limited.writerToken, {
      observations: [{ term: 'rate-over', source: 'custom' }],
    });
    expect(throttled.status).toBe(429);
    await expect(throttled.json()).resolves.toMatchObject({
      error: { code: 'RATE_LIMIT_EXCEEDED' },
    });
  });
});
