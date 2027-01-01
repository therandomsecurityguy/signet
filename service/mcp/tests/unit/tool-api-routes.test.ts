import { generateKeyPairSync } from 'node:crypto';

import { describe, expect, it, vi } from 'vitest';

import { buildAppDependencies } from '../../src/app/dependencies.js';
import { buildApp } from '../../src/app/server.js';
import { loadEnv } from '../../src/infrastructure/config/env.js';
import {
  agentUrn,
  skillUrn,
} from '../../../registry/domain/signet/db/graph/freeform/registry/urn.js';

describe('Tool API routes', () => {
  it('GET /v1/tools lists canonical tools', async () => {
    const env = loadEnv({
      NODE_ENV: 'test',
      LOG_LEVEL: 'silent',
      DATABASE_URL: ':memory:',
    });
    const deps = buildAppDependencies(env);
    await deps.ready();
    const { token } = await deps.apiKeys.create({ owner_label: 'Test User' });
    const app = buildApp(deps);

    const res = await app.request('/v1/tools', {
      headers: { authorization: `Bearer ${token}` },
    });
    expect(res.status).toBe(200);
    const body = (await res.json()) as { tools: Array<{ name: string }> };
    expect(body.tools.map((t) => t.name)).toEqual([
      'data.query',
      'data.list_tables',
      'data.describe_table',
      'data.peek',
      'registry.list_agents',
      'registry.get_agent',
      'registry.get_agent_gate_hints',
      'registry.list_agent_versions',
      'registry.get_active_agent_version',
      'registry.list_skills',
      'registry.get_skill',
      'registry.get_skill_gate_hints',
      'registry.list_skill_versions',
      'registry.get_skill_version',
      'registry.get_active_skill_version',
      'registry.get_artifact',
      'registry.get_artifact_retention',
      'registry.get_provenance',
      'registry.get_graph_subgraph',
      'registry.list_commits',
      'registry.get_commit',
      'registry.get_commit_diff',
      'registry.get_commit_ancestry',
      'registry.get_commit_descendants',
      'registry.get_commit_merge_base',
      'registry.get_commit_range',
      'registry.get_pointer_timeline',
      'registry.list_refs',
      'registry.get_ref',
      'registry.list_ref_history',
      'registry.list_tags',
      'registry.get_tag',
      'registry.list_workspaces',
      'registry.get_workspace',
      'registry.list_workspace_history',
      'registry.list_artifact_manifests',
      'registry.get_artifact_manifest',
      'registry.get_artifact_manifest_diff',
      'registry.list_retention_roots',
      'registry.analyze_retention_root',
      'registry.preview_gc_plan',
      'registry.list_gc_jobs',
      'registry.get_gc_job',
      'registry.list_gc_job_executions',
      'registry.get_gc_job_reclamation_preview',
      'registry.list_gc_job_reclamations',
      'registry.list_gc_job_reclamation_approvals',
      'registry.list_tasks',
      'registry.get_task',
      'registry.verify_publication',
      'registry.get_attestations',
      'registry.list_advisories',
      'registry.get_advisory',
      'registry.list_policy_packages',
      'registry.get_policy_package',
      'registry.simulate_policy_package',
      'registry.list_ontology_packages',
      'registry.get_ontology_package',
      'registry.list_de_facto_terms',
      'registry.get_de_facto_terms_analysis',
      'registry.get_usage_signal',
      'registry.get_usage_feedback',
      'registry.get_ontology_current',
      'registry.get_ontology_drift',
      'registry.get_ontology_impact',
      'registry.get_published_ontology_impact',
      'registry.get_latest_published_ontology_impact',
      'registry.list_pending_reviews',
      'registry.get_attention',
      'registry.list_public_keys',
      'registry.get_public_key',
      'registry.get_trust_root_posture',
      'registry.get_witness_coverage',
      'registry.get_governance_transparency_comparison',
      'registry.get_governance_log',
      'registry.get_governance_log_proof',
      'registry.get_governance_log_replay',
      'registry.list_events',
      'registry.list_transparency_logs',
      'registry.get_transparency_log',
      'registry.get_transparency_log_verification',
      'registry.get_transparency_log_timeline',
      'registry.get_recertification_queue',
      'registry.list_revalidation_jobs',
      'registry.get_revalidation_job',
      'registry.get_tuf_status',
      'registry.get_tuf_metadata',
      'registry.get_tuf_target_content',
      'registry.verify_tuf_target',
      'registry.search',
    ]);
  });

  it('POST /v1/tools/data.query:execute returns stubbed result envelope', async () => {
    const env = loadEnv({
      NODE_ENV: 'test',
      LOG_LEVEL: 'silent',
      DATABASE_URL: ':memory:',
    });
    const deps = buildAppDependencies(env);
    await deps.ready();
    const { token } = await deps.apiKeys.create({ owner_label: 'Test User' });
    const app = buildApp(deps);

    const res = await app.request('/v1/tools/data.query:execute', {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        'x-agent-client': 'test',
        authorization: `Bearer ${token}`,
      },
      body: JSON.stringify({ data_source: 'snowflake', sql: 'select 1' }),
    });

    expect(res.status).toBe(200);
    const body = (await res.json()) as Record<string, unknown>;
    expect(body['error']).toBeNull();
    expect(body['result']).toMatchObject({ row_count_returned: 1, truncated: false });
    expect(typeof body['audit_id']).toBe('string');
  });

  it('POST /v1/tools/registry.list_agents:execute returns an empty list when registry is not ingested', async () => {
    const env = loadEnv({
      NODE_ENV: 'test',
      LOG_LEVEL: 'silent',
      DATABASE_URL: ':memory:',
    });
    const deps = buildAppDependencies(env);
    await deps.ready();
    const { token } = await deps.apiKeys.create({ owner_label: 'Test User' });
    const app = buildApp(deps);

    const res = await app.request('/v1/tools/registry.list_agents:execute', {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        'x-agent-client': 'test',
        authorization: `Bearer ${token}`,
      },
      body: JSON.stringify({}),
    });

    expect(res.status).toBe(200);
    const body = (await res.json()) as Record<string, unknown>;
    expect(body['error']).toBeNull();
    expect(body['result']).toMatchObject({ agents: [] });
  });

  it('POST /v1/tools/registry.get_agent:execute returns explicit not-found for missing agents', async () => {
    const env = loadEnv({
      NODE_ENV: 'test',
      LOG_LEVEL: 'silent',
      DATABASE_URL: ':memory:',
    });
    const deps = buildAppDependencies(env);
    await deps.ready();
    const { token } = await deps.apiKeys.create({ owner_label: 'Test User' });
    const app = buildApp(deps);

    const res = await app.request('/v1/tools/registry.get_agent:execute', {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        'x-agent-client': 'test',
        authorization: `Bearer ${token}`,
      },
      body: JSON.stringify({ agent_urn: 'urn:sg:agent:missing' }),
    });

    expect(res.status).toBe(200);
    const body = (await res.json()) as Record<string, unknown>;
    expect(body['result']).toBeNull();
    expect(body['error']).toMatchObject({ code: 'REGISTRY_ENTITY_NOT_FOUND' });
  });

  it('POST /v1/tools/registry.get_ontology_current:execute returns both kinds undeclared on an empty registry', async () => {
    const env = loadEnv({
      NODE_ENV: 'test',
      LOG_LEVEL: 'silent',
      DATABASE_URL: ':memory:',
    });
    const deps = buildAppDependencies(env);
    await deps.ready();
    const { token } = await deps.apiKeys.create({ owner_label: 'Test User' });
    const app = buildApp(deps);

    const res = await app.request('/v1/tools/registry.get_ontology_current:execute', {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        'x-agent-client': 'test',
        authorization: `Bearer ${token}`,
      },
      body: JSON.stringify({}),
    });

    expect(res.status).toBe(200);
    const body = (await res.json()) as Record<string, unknown>;
    expect(body['error']).toBeNull();
    expect(body['result']).toEqual({
      ontology_current: [
        expect.objectContaining({ ontology_kind: 'registry_shape', status: 'undeclared' }),
        expect.objectContaining({ ontology_kind: 'skill_area', status: 'undeclared' }),
      ],
    });
  });

  it('POST /v1/tools/registry.get_ontology_drift:execute surfaces ONTOLOGY_PACKAGE_NOT_FOUND for a missing package', async () => {
    const env = loadEnv({
      NODE_ENV: 'test',
      LOG_LEVEL: 'silent',
      DATABASE_URL: ':memory:',
    });
    const deps = buildAppDependencies(env);
    await deps.ready();
    const { token } = await deps.apiKeys.create({ owner_label: 'Test User' });
    const app = buildApp(deps);

    const res = await app.request('/v1/tools/registry.get_ontology_drift:execute', {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        'x-agent-client': 'test',
        authorization: `Bearer ${token}`,
      },
      body: JSON.stringify({ base_ontology_version: 'missing/v1' }),
    });

    expect(res.status).toBe(200);
    const body = (await res.json()) as Record<string, unknown>;
    expect(body['result']).toBeNull();
    expect(body['error']).toMatchObject({
      code: 'ONTOLOGY_PACKAGE_NOT_FOUND',
      message: 'Ontology package not found.',
    });
  });

  it('POST /v1/tools/registry.get_published_ontology_impact:execute rejects a malformed publication URN with VALIDATION_ERROR', async () => {
    const env = loadEnv({
      NODE_ENV: 'test',
      LOG_LEVEL: 'silent',
      DATABASE_URL: ':memory:',
    });
    const deps = buildAppDependencies(env);
    await deps.ready();
    const { token } = await deps.apiKeys.create({ owner_label: 'Test User' });
    const app = buildApp(deps);

    const res = await app.request('/v1/tools/registry.get_published_ontology_impact:execute', {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        'x-agent-client': 'test',
        authorization: `Bearer ${token}`,
      },
      body: JSON.stringify({
        publication_urn: 'not-a-publication-urn',
        validation_report_artifact_urn: `urn:sg:artifact:sha256:${'a'.repeat(64)}`,
      }),
    });

    expect(res.status).toBe(400);
    const body = (await res.json()) as Record<string, unknown>;
    expect(body['result']).toBeNull();
    expect(body['error']).toMatchObject({ code: 'VALIDATION_ERROR' });
  });

  it('POST /v1/tools/registry.get_attention:execute returns the shared fail-soft inbox on a fresh registry', async () => {
    const env = loadEnv({
      NODE_ENV: 'test',
      LOG_LEVEL: 'silent',
      DATABASE_URL: ':memory:',
    });
    const deps = buildAppDependencies(env);
    await deps.ready();
    const { token } = await deps.apiKeys.create({ owner_label: 'Test User' });
    const app = buildApp(deps);

    const res = await app.request('/v1/tools/registry.get_attention:execute', {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        'x-agent-client': 'test',
        authorization: `Bearer ${token}`,
      },
      body: JSON.stringify({}),
    });

    expect(res.status).toBe(200);
    const body = (await res.json()) as Record<string, unknown>;
    expect(body['error']).toBeNull();
    expect(typeof body['audit_id']).toBe('string');
    expect(body['result']).toMatchObject({
      evaluated_at: expect.any(String),
      categories: [
        { category: 'trust_roots', status: 'ok' },
        { category: 'recertification', status: 'ok' },
        { category: 'ontology', status: 'ok', critical: 0, warning: 1, info: 0, total: 1 },
        { category: 'reviews', status: 'ok' },
        { category: 'advisories', status: 'ok' },
        { category: 'transparency', status: 'ok' },
      ],
      items: [
        {
          item_id: 'ontology:current_undeclared:skill_area',
          category: 'ontology',
          severity: 'warning',
          reason: 'ontology_current_undeclared',
          subject: 'skill_area',
          href: '/v1/ontology-current',
        },
      ],
      totals: { critical: 0, warning: 1, info: 0, total: 1, unavailable_categories: 0 },
    });
  });

  it('POST /v1/tools/registry.get_attention:execute applies category/severity/expiry filters and validates input', async () => {
    const env = loadEnv({
      NODE_ENV: 'test',
      LOG_LEVEL: 'silent',
      DATABASE_URL: ':memory:',
    });
    const deps = buildAppDependencies(env);
    await deps.ready();
    const { token } = await deps.apiKeys.create({ owner_label: 'Test User' });
    const app = buildApp(deps);
    const execute = (raw_input: Record<string, unknown>) =>
      app.request('/v1/tools/registry.get_attention:execute', {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          'x-agent-client': 'test',
          authorization: `Bearer ${token}`,
        },
        body: JSON.stringify(raw_input),
      });

    const ontologyFilter = await execute({ category: 'ontology', severity: 'warning' });
    expect(ontologyFilter.status).toBe(200);
    const ontologyBody = (await ontologyFilter.json()) as Record<string, unknown>;
    expect(ontologyBody['error']).toBeNull();
    expect(ontologyBody['result']).toEqual({
      evaluated_at: expect.any(String),
      categories: [
        { category: 'ontology', status: 'ok', critical: 0, warning: 1, info: 0, total: 1 },
      ],
      items: [
        expect.objectContaining({
          item_id: 'ontology:current_undeclared:skill_area',
          category: 'ontology',
          severity: 'warning',
        }),
      ],
      totals: { critical: 0, warning: 1, info: 0, total: 1, unavailable_categories: 0 },
    });

    const trustFilter = await execute({ category: 'trust_roots', expiring_within_days: 7 });
    expect(trustFilter.status).toBe(200);
    const trustBody = (await trustFilter.json()) as Record<string, unknown>;
    expect(trustBody['error']).toBeNull();
    expect(trustBody['result']).toEqual({
      evaluated_at: expect.any(String),
      categories: [
        { category: 'trust_roots', status: 'ok', critical: 0, warning: 0, info: 0, total: 0 },
      ],
      items: [],
      totals: { critical: 0, warning: 0, info: 0, total: 0, unavailable_categories: 0 },
    });

    for (const raw_input of [
      { expiring_within_days: 0 },
      { expiring_within_days: 366 },
      { expiring_within_days: 1.5 },
      { category: 'bogus' },
    ]) {
      const invalid = await execute(raw_input);
      expect(invalid.status, JSON.stringify(raw_input)).toBe(400);
      const invalidBody = (await invalid.json()) as Record<string, unknown>;
      expect(invalidBody['result']).toBeNull();
      expect(invalidBody['error']).toMatchObject({ code: 'VALIDATION_ERROR' });
    }
  });

  it('POST /v1/tools/registry.get_attention:execute degrades failing sources to unavailable', async () => {
    const env = loadEnv({
      NODE_ENV: 'test',
      LOG_LEVEL: 'silent',
      DATABASE_URL: ':memory:',
    });
    const deps = buildAppDependencies(env);
    await deps.ready();
    const { token } = await deps.apiKeys.create({ owner_label: 'Test User' });
    const app = buildApp(deps);
    const original = deps.registryCore.listPendingReviews.bind(deps.registryCore);
    deps.registryCore.listPendingReviews = async () => {
      throw new Error('review store offline');
    };
    try {
      const res = await app.request('/v1/tools/registry.get_attention:execute', {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          'x-agent-client': 'test',
          authorization: `Bearer ${token}`,
        },
        body: JSON.stringify({ category: 'reviews' }),
      });
      expect(res.status).toBe(200);
      const body = (await res.json()) as Record<string, unknown>;
      expect(body['error']).toBeNull();
      expect(body['result']).toMatchObject({
        items: [],
        categories: [
          {
            category: 'reviews',
            status: 'unavailable',
            critical: 0,
            warning: 0,
            info: 0,
            total: 0,
            error: 'review store offline',
          },
        ],
        totals: { critical: 0, warning: 0, info: 0, total: 0, unavailable_categories: 1 },
      });
    } finally {
      deps.registryCore.listPendingReviews = original;
    }
  });

  it('POST /v1/tools/registry.get_trust_root_posture:execute returns posture and validates the window', async () => {
    const env = loadEnv({
      NODE_ENV: 'test',
      LOG_LEVEL: 'silent',
      DATABASE_URL: ':memory:',
    });
    const deps = buildAppDependencies(env);
    await deps.ready();
    const { token } = await deps.apiKeys.create({ owner_label: 'Test User' });
    const app = buildApp(deps);
    const execute = (raw_input: Record<string, unknown>) =>
      app.request('/v1/tools/registry.get_trust_root_posture:execute', {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          'x-agent-client': 'test',
          authorization: `Bearer ${token}`,
        },
        body: JSON.stringify(raw_input),
      });

    const defaultRes = await execute({});
    expect(defaultRes.status).toBe(200);
    const defaultBody = (await defaultRes.json()) as Record<string, unknown>;
    expect(defaultBody['error']).toBeNull();
    expect(typeof defaultBody['audit_id']).toBe('string');
    expect(defaultBody['result']).toMatchObject({
      evaluated_at: expect.any(String),
      expiring_within_days: 30,
      keys: [],
      attention: [],
    });

    const filteredRes = await execute({ expiring_within_days: 14 });
    expect(filteredRes.status).toBe(200);
    const filteredBody = (await filteredRes.json()) as Record<string, unknown>;
    expect(filteredBody['error']).toBeNull();
    expect(filteredBody['result']).toMatchObject({ expiring_within_days: 14 });

    for (const raw_input of [
      { expiring_within_days: 0 },
      { expiring_within_days: 366 },
      { expiring_within_days: 1.5 },
      { expiring_within_days: '30' },
    ]) {
      const invalidRes = await execute(raw_input);
      expect(invalidRes.status).toBe(400);
      const invalidBody = (await invalidRes.json()) as Record<string, unknown>;
      expect(invalidBody['result']).toBeNull();
      expect(invalidBody['error']).toMatchObject({ code: 'VALIDATION_ERROR' });
    }
  });

  it('POST /v1/tools/registry.get_witness_coverage:execute returns coverage and validates include_scoring', async () => {
    const env = loadEnv({
      NODE_ENV: 'test',
      LOG_LEVEL: 'silent',
      DATABASE_URL: ':memory:',
    });
    const deps = buildAppDependencies(env);
    await deps.ready();
    const { token } = await deps.apiKeys.create({ owner_label: 'Test User' });
    const app = buildApp(deps);
    const execute = (raw_input: Record<string, unknown>) =>
      app.request('/v1/tools/registry.get_witness_coverage:execute', {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          'x-agent-client': 'test',
          authorization: `Bearer ${token}`,
        },
        body: JSON.stringify(raw_input),
      });

    for (const raw_input of [{}, { include_scoring: true }, { include_scoring: false }]) {
      const res = await execute(raw_input);
      expect(res.status).toBe(200);
      const body = (await res.json()) as Record<string, unknown>;
      expect(body['error']).toBeNull();
      expect(typeof body['audit_id']).toBe('string');
      expect(body['result']).toEqual({
        totals: { logs: 0, witnesses: 0, cross_log_witnesses: 0 },
        witnesses: [],
      });
    }

    for (const raw_input of [
      { include_scoring: 'true' },
      { include_scoring: 1 },
      { include_scoring: null },
    ]) {
      const invalidRes = await execute(raw_input);
      expect(invalidRes.status).toBe(400);
      const invalidBody = (await invalidRes.json()) as Record<string, unknown>;
      expect(invalidBody['result']).toBeNull();
      expect(invalidBody['error']).toMatchObject({ code: 'VALIDATION_ERROR' });
    }
  });

  it('POST /v1/tools/registry.get_governance_transparency_comparison:execute requires a companion log', async () => {
    const env = loadEnv({
      NODE_ENV: 'test',
      LOG_LEVEL: 'silent',
      DATABASE_URL: ':memory:',
    });
    const deps = buildAppDependencies(env);
    await deps.ready();
    const { token } = await deps.apiKeys.create({ owner_label: 'Test User' });
    const app = buildApp(deps);

    const res = await app.request(
      '/v1/tools/registry.get_governance_transparency_comparison:execute',
      {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          'x-agent-client': 'test',
          authorization: `Bearer ${token}`,
        },
        body: JSON.stringify({}),
      },
    );

    expect(res.status).toBe(200);
    const body = (await res.json()) as Record<string, unknown>;
    expect(body['result']).toBeNull();
    expect(body['error']).toEqual({
      code: 'TRANSPARENCY_RECONCILIATION_NOT_CONFIGURED',
      message: 'Governance transparency comparison is not configured.',
    });
  });

  it('POST /v1/tools/transparency log tools:execute lists logs and maps missing logs', async () => {
    const env = loadEnv({
      NODE_ENV: 'test',
      LOG_LEVEL: 'silent',
      DATABASE_URL: ':memory:',
    });
    const deps = buildAppDependencies(env);
    await deps.ready();
    const { token } = await deps.apiKeys.create({ owner_label: 'Test User' });
    const app = buildApp(deps);
    const execute = (tool: string, raw_input: Record<string, unknown>) =>
      app.request(`/v1/tools/${tool}:execute`, {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          'x-agent-client': 'test',
          authorization: `Bearer ${token}`,
        },
        body: JSON.stringify(raw_input),
      });

    const listRes = await execute('registry.list_transparency_logs', {});
    expect(listRes.status).toBe(200);
    const listBody = (await listRes.json()) as Record<string, unknown>;
    expect(listBody['error']).toBeNull();
    expect(listBody['result']).toEqual({ transparency_logs: [] });

    for (const tool of [
      'registry.get_transparency_log',
      'registry.get_transparency_log_verification',
      'registry.get_transparency_log_timeline',
    ]) {
      const res = await execute(tool, { log_id: 'missing-log' });
      expect(res.status).toBe(200);
      const body = (await res.json()) as Record<string, unknown>;
      expect(body['result']).toBeNull();
      expect(body['error']).toEqual({
        code: 'TRANSPARENCY_LOG_NOT_FOUND',
        message: 'Transparency log not found.',
      });
    }

    const invalidRes = await execute('registry.get_transparency_log', { log_id: '' });
    expect(invalidRes.status).toBe(400);
    await expect(invalidRes.json()).resolves.toMatchObject({
      result: null,
      error: { code: 'VALIDATION_ERROR' },
    });
  });

  it('POST /v1/tools/revalidation tools:execute reads queue/jobs and maps missing jobs', async () => {
    const env = loadEnv({
      NODE_ENV: 'test',
      LOG_LEVEL: 'silent',
      DATABASE_URL: ':memory:',
    });
    const deps = buildAppDependencies(env);
    await deps.ready();
    const { token } = await deps.apiKeys.create({ owner_label: 'Test User' });
    const app = buildApp(deps);
    const execute = (tool: string, raw_input: Record<string, unknown>) =>
      app.request(`/v1/tools/${tool}:execute`, {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          'x-agent-client': 'test',
          authorization: `Bearer ${token}`,
        },
        body: JSON.stringify(raw_input),
      });

    const queueRes = await execute('registry.get_recertification_queue', {});
    expect(queueRes.status).toBe(200);
    const queueBody = (await queueRes.json()) as Record<string, unknown>;
    expect(queueBody['error']).toBeNull();
    expect(queueBody['result']).toEqual({
      items: [],
      total: 0,
      due_count: 0,
      approaching_count: 0,
    });

    const jobsRes = await execute('registry.list_revalidation_jobs', {});
    expect(jobsRes.status).toBe(200);
    const jobsBody = (await jobsRes.json()) as Record<string, unknown>;
    expect(jobsBody['error']).toBeNull();
    expect(jobsBody['result']).toEqual({ jobs: [] });

    const missingRes = await execute('registry.get_revalidation_job', { job_id: 'missing' });
    expect(missingRes.status).toBe(200);
    const missingBody = (await missingRes.json()) as Record<string, unknown>;
    expect(missingBody['result']).toBeNull();
    expect(missingBody['error']).toEqual({
      code: 'REVALIDATION_JOB_NOT_FOUND',
      message: 'Revalidation job not found.',
    });

    for (const [tool, raw_input] of [
      ['registry.get_recertification_queue', { limit: 0 }],
      ['registry.get_recertification_queue', { state: 'bogus' }],
      ['registry.get_revalidation_job', { job_id: '' }],
    ] as const) {
      const invalidRes = await execute(tool, raw_input);
      expect(invalidRes.status).toBe(400);
      await expect(invalidRes.json()).resolves.toMatchObject({
        result: null,
        error: { code: 'VALIDATION_ERROR' },
      });
    }
  });

  it('POST /v1/tools/governance log tools:execute reads state/replay and maps missing leaves', async () => {
    const env = loadEnv({
      NODE_ENV: 'test',
      LOG_LEVEL: 'silent',
      DATABASE_URL: ':memory:',
    });
    const deps = buildAppDependencies(env);
    await deps.ready();
    const { token } = await deps.apiKeys.create({ owner_label: 'Test User' });
    const app = buildApp(deps);
    const execute = (tool: string, raw_input: Record<string, unknown>) =>
      app.request(`/v1/tools/${tool}:execute`, {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          'x-agent-client': 'test',
          authorization: `Bearer ${token}`,
        },
        body: JSON.stringify(raw_input),
      });

    const stateRes = await execute('registry.get_governance_log', {});
    expect(stateRes.status).toBe(200);
    const stateBody = (await stateRes.json()) as Record<string, unknown>;
    expect(stateBody['error']).toBeNull();
    expect(stateBody['result']).toEqual({
      log_id: 'registry-governance',
      tree_size: 0,
      root_hash: null,
      leaves: [],
    });

    const replayRes = await execute('registry.get_governance_log_replay', {});
    expect(replayRes.status).toBe(200);
    const replayBody = (await replayRes.json()) as Record<string, unknown>;
    expect(replayBody['error']).toBeNull();
    expect(replayBody['result']).toEqual({
      log_id: 'registry-governance',
      tree_size: 0,
      recorded_root_hash: null,
      recomputed_root_hash: null,
      consistent: true,
    });

    const missingRes = await execute('registry.get_governance_log_proof', { leaf_index: 0 });
    expect(missingRes.status).toBe(200);
    const missingBody = (await missingRes.json()) as Record<string, unknown>;
    expect(missingBody['result']).toBeNull();
    expect(missingBody['error']).toEqual({
      code: 'GOVERNANCE_LOG_LEAF_NOT_FOUND',
      message: 'Governance log leaf not found.',
    });

    for (const raw_input of [{}, { leaf_index: -1 }, { leaf_index: 1.5 }, { leaf_index: '0' }]) {
      const invalidRes = await execute('registry.get_governance_log_proof', raw_input);
      expect(invalidRes.status).toBe(400);
      await expect(invalidRes.json()).resolves.toMatchObject({
        result: null,
        error: { code: 'VALIDATION_ERROR' },
      });
    }
  });

  it('POST /v1/tools/registry.list_events:execute lists the empty event feed and rejects invalid filters', async () => {
    const env = loadEnv({
      NODE_ENV: 'test',
      LOG_LEVEL: 'silent',
      DATABASE_URL: ':memory:',
    });
    const deps = buildAppDependencies(env);
    await deps.ready();
    const { token } = await deps.apiKeys.create({ owner_label: 'Test User' });
    const app = buildApp(deps);
    const execute = (raw_input: Record<string, unknown>) =>
      app.request('/v1/tools/registry.list_events:execute', {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          'x-agent-client': 'test',
          authorization: `Bearer ${token}`,
        },
        body: JSON.stringify(raw_input),
      });

    const listRes = await execute({});
    expect(listRes.status).toBe(200);
    const listBody = (await listRes.json()) as Record<string, unknown>;
    expect(listBody['error']).toBeNull();
    expect(listBody['result']).toEqual({ events: [], latest_position: null });

    const filteredRes = await execute({ event_type: 'publish', after_position: 0, limit: 10 });
    expect(filteredRes.status).toBe(200);
    await expect(filteredRes.json()).resolves.toMatchObject({
      error: null,
      result: { events: [], latest_position: null },
    });

    for (const raw_input of [
      { limit: 0 },
      { limit: 201 },
      { after_position: -1 },
      { after_position: '0' },
      { event_type: '' },
      { publication_urn: 'x'.repeat(501) },
    ]) {
      const invalidRes = await execute(raw_input);
      expect(invalidRes.status).toBe(400);
      await expect(invalidRes.json()).resolves.toMatchObject({
        result: null,
        error: { code: 'VALIDATION_ERROR' },
      });
    }
  });

  it('POST /v1/tools/registry.get_graph_subgraph:execute reads bounded subgraphs and maps missing roots', async () => {
    const env = loadEnv({
      NODE_ENV: 'test',
      LOG_LEVEL: 'silent',
      DATABASE_URL: ':memory:',
    });
    const deps = buildAppDependencies(env);
    await deps.ready();
    const { token } = await deps.apiKeys.create({ owner_label: 'Test User' });
    const agent = agentUrn('cursor:graph-tool');
    const skill = skillUrn('skill:graph-tool');
    const webhook = 'urn:sg:webhook-subscription:graph-tool';
    await deps.registryGraph.upsertNode({
      urn: agent,
      entity_type: 'AGENT',
      properties: { agent_key: 'cursor:graph-tool', display_name: 'Graph Tool Agent' },
    });
    await deps.registryGraph.upsertNode({
      urn: skill,
      entity_type: 'SKILL',
      properties: { skill_key: 'skill:graph-tool', display_name: 'Graph Tool Skill' },
    });
    await deps.registryGraph.upsertNode({
      urn: webhook,
      entity_type: 'WEBHOOK_SUBSCRIPTION',
      properties: {},
    });
    await deps.registryGraph.upsertEdge({
      from_urn: agent,
      to_urn: skill,
      predicate: 'sg:usesSkill',
      properties: {},
    });
    await deps.registryGraph.upsertEdge({
      from_urn: agent,
      to_urn: webhook,
      predicate: 'sg:hasWebhookSubscription',
      properties: {},
    });
    const app = buildApp(deps);
    const execute = (raw_input: Record<string, unknown>) =>
      app.request('/v1/tools/registry.get_graph_subgraph:execute', {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          'x-agent-client': 'test',
          authorization: `Bearer ${token}`,
        },
        body: JSON.stringify(raw_input),
      });

    const res = await execute({ root_urn: agent });
    expect(res.status).toBe(200);
    const body = (await res.json()) as Record<string, unknown>;
    expect(body['error']).toBeNull();
    expect(body['result']).toMatchObject({
      root_urn: agent,
      depth: 3,
      nodes: expect.arrayContaining([
        expect.objectContaining({ urn: agent, label: 'Graph Tool Agent' }),
        expect.objectContaining({ urn: skill, label: 'Graph Tool Skill' }),
      ]),
      edges: [
        expect.objectContaining({
          from_urn: agent,
          to_urn: skill,
          predicate: 'sg:usesSkill',
        }),
      ],
    });
    expect(
      (body['result'] as { nodes: Array<{ urn: string }> }).nodes.some(
        (node) => node.urn === webhook,
      ),
    ).toBe(false);

    const bounded = await execute({ root_urn: agent, depth: 1 });
    await expect(bounded.json()).resolves.toMatchObject({
      error: null,
      result: { root_urn: agent, depth: 1 },
    });

    const missing = await execute({ root_urn: 'urn:sg:missing-graph-root' });
    const missingBody = (await missing.json()) as Record<string, unknown>;
    expect(missingBody['result']).toBeNull();
    expect(missingBody['error']).toEqual({
      code: 'GRAPH_ROOT_NOT_FOUND',
      message: 'Graph root not found.',
    });

    const operatorOnly = await execute({ root_urn: webhook });
    await expect(operatorOnly.json()).resolves.toMatchObject({
      result: null,
      error: { code: 'GRAPH_ROOT_NOT_FOUND' },
    });

    for (const raw_input of [
      {},
      { root_urn: '' },
      { root_urn: agent, depth: 0 },
      { root_urn: agent, depth: 6 },
      { root_urn: agent, depth: '3' },
    ]) {
      const invalidRes = await execute(raw_input);
      expect(invalidRes.status).toBe(400);
      await expect(invalidRes.json()).resolves.toMatchObject({
        result: null,
        error: { code: 'VALIDATION_ERROR' },
      });
    }
  });

  it('POST /v1/tools/registry.get_artifact_retention:execute reports artifact retention and maps missing artifacts', async () => {
    const env = loadEnv({
      NODE_ENV: 'test',
      LOG_LEVEL: 'silent',
      DATABASE_URL: ':memory:',
    });
    const sha256 = 'a'.repeat(64);
    const artifactCas = {
      put: vi.fn(),
      getBySha256: vi.fn(async (candidate: string) =>
        candidate === sha256
          ? {
              record: { sha256: candidate, size_bytes: 3, original_path: 'x' },
              bytes: new TextEncoder().encode('abc'),
              computed_sha256: candidate,
              digest_verified: true,
            }
          : null,
      ),
      getRetention: vi.fn(async () => ({
        mode: 'COMPLIANCE' as const,
        retain_until: '2030-01-01T00:00:00.000Z',
        legal_hold: true,
      })),
    };
    const deps = buildAppDependencies(env, { artifact_store: artifactCas });
    await deps.ready();
    const { token } = await deps.apiKeys.create({ owner_label: 'Test User' });
    const app = buildApp(deps);
    const execute = (raw_input: Record<string, unknown>) =>
      app.request('/v1/tools/registry.get_artifact_retention:execute', {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          'x-agent-client': 'test',
          authorization: `Bearer ${token}`,
        },
        body: JSON.stringify(raw_input),
      });

    const expected = {
      sha256,
      present: true,
      object_lock: {
        mode: 'COMPLIANCE',
        retain_until: '2030-01-01T00:00:00.000Z',
        legal_hold: true,
      },
      immutability_enforced: true,
    };
    for (const input of [
      { sha256 },
      { artifact_urn: `urn:sg:artifact:sha256:${sha256}` },
    ]) {
      const res = await execute(input);
      expect(res.status).toBe(200);
      await expect(res.json()).resolves.toMatchObject({
        error: null,
        result: expected,
      });
    }

    const missing = await execute({ sha256: 'b'.repeat(64) });
    const missingBody = (await missing.json()) as Record<string, unknown>;
    expect(missingBody['result']).toBeNull();
    expect(missingBody['error']).toEqual({
      code: 'REGISTRY_ARTIFACT_NOT_FOUND',
      message: 'Registry artifact not found.',
    });

    for (const raw_input of [{}, { sha256: 'short' }, { artifact_urn: 'bad' }]) {
      const invalid = await execute(raw_input);
      expect(invalid.status).toBe(400);
      await expect(invalid.json()).resolves.toMatchObject({
        result: null,
        error: { code: 'VALIDATION_ERROR' },
      });
    }
  });

  it('POST /v1/tools/task tools:execute lists tasks and maps missing tasks', async () => {
    const env = loadEnv({
      NODE_ENV: 'test',
      LOG_LEVEL: 'silent',
      DATABASE_URL: ':memory:',
    });
    const deps = buildAppDependencies(env);
    await deps.ready();
    const { token } = await deps.apiKeys.create({ owner_label: 'Test User' });
    const app = buildApp(deps);
    const execute = (tool: string, raw_input: Record<string, unknown>) =>
      app.request(`/v1/tools/${tool}:execute`, {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          'x-agent-client': 'test',
          authorization: `Bearer ${token}`,
        },
        body: JSON.stringify(raw_input),
      });

    const listRes = await execute('registry.list_tasks', {});
    expect(listRes.status).toBe(200);
    const listBody = (await listRes.json()) as Record<string, unknown>;
    expect(listBody['error']).toBeNull();
    expect(listBody['result']).toEqual({ tasks: [], total: 0 });

    const missingRes = await execute('registry.get_task', { task_urn: 'urn:sg:task:missing' });
    expect(missingRes.status).toBe(200);
    const missingBody = (await missingRes.json()) as Record<string, unknown>;
    expect(missingBody['result']).toBeNull();
    expect(missingBody['error']).toEqual({
      code: 'TASK_NOT_FOUND',
      message: 'Task not found.',
    });

    for (const [tool, raw_input] of [
      ['registry.list_tasks', { limit: 0 }],
      ['registry.list_tasks', { operation: '' }],
      ['registry.get_task', { task_urn: '' }],
    ] as const) {
      const invalidRes = await execute(tool, raw_input);
      expect(invalidRes.status).toBe(400);
      await expect(invalidRes.json()).resolves.toMatchObject({
        result: null,
        error: { code: 'VALIDATION_ERROR' },
      });
    }
  });

  it('POST /v1/tools/advisory tools:execute lists advisories and maps missing advisories', async () => {
    const env = loadEnv({
      NODE_ENV: 'test',
      LOG_LEVEL: 'silent',
      DATABASE_URL: ':memory:',
    });
    const deps = buildAppDependencies(env);
    await deps.ready();
    const { token } = await deps.apiKeys.create({ owner_label: 'Test User' });
    const app = buildApp(deps);
    const execute = (tool: string, raw_input: Record<string, unknown>) =>
      app.request(`/v1/tools/${tool}:execute`, {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          'x-agent-client': 'test',
          authorization: `Bearer ${token}`,
        },
        body: JSON.stringify(raw_input),
      });

    const listRes = await execute('registry.list_advisories', {});
    expect(listRes.status).toBe(200);
    const listBody = (await listRes.json()) as Record<string, unknown>;
    expect(listBody['error']).toBeNull();
    expect(listBody['result']).toEqual({ advisories: [] });

    const missingRes = await execute('registry.get_advisory', { advisory_id: 'GHSA-missing' });
    expect(missingRes.status).toBe(200);
    const missingBody = (await missingRes.json()) as Record<string, unknown>;
    expect(missingBody['result']).toBeNull();
    expect(missingBody['error']).toEqual({
      code: 'ADVISORY_NOT_FOUND',
      message: 'Advisory not found.',
    });

    for (const [tool, raw_input] of [
      ['registry.list_advisories', { limit: 0 }],
      ['registry.list_advisories', { offset: -1 }],
      ['registry.get_advisory', { advisory_id: '' }],
    ] as const) {
      const invalidRes = await execute(tool, raw_input);
      expect(invalidRes.status).toBe(400);
      await expect(invalidRes.json()).resolves.toMatchObject({
        result: null,
        error: { code: 'VALIDATION_ERROR' },
      });
    }
  });

  it('POST /v1/tools/package tools:execute lists packages and maps missing packages', async () => {
    const env = loadEnv({
      NODE_ENV: 'test',
      LOG_LEVEL: 'silent',
      DATABASE_URL: ':memory:',
    });
    const deps = buildAppDependencies(env);
    await deps.ready();
    const { token } = await deps.apiKeys.create({ owner_label: 'Test User' });
    const app = buildApp(deps);
    const execute = (tool: string, raw_input: Record<string, unknown>) =>
      app.request(`/v1/tools/${tool}:execute`, {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          'x-agent-client': 'test',
          authorization: `Bearer ${token}`,
        },
        body: JSON.stringify(raw_input),
      });

    for (const [tool, expected] of [
      ['registry.list_policy_packages', { policy_packages: [] }],
      ['registry.list_ontology_packages', { ontology_packages: [] }],
    ] as const) {
      const listRes = await execute(tool, {});
      expect(listRes.status).toBe(200);
      const listBody = (await listRes.json()) as Record<string, unknown>;
      expect(listBody['error']).toBeNull();
      expect(listBody['result']).toEqual(expected);
    }

    for (const [tool, raw_input, code, message] of [
      [
        'registry.get_policy_package',
        { policy_version: 'policy/missing' },
        'POLICY_PACKAGE_NOT_FOUND',
        'Policy package not found.',
      ],
      [
        'registry.simulate_policy_package',
        {
          policy_version: 'policy/missing',
          publication_urns: ['urn:sg:skill-version:skill:demo@v1'],
        },
        'POLICY_PACKAGE_NOT_FOUND',
        'Policy package not found.',
      ],
      [
        'registry.get_ontology_package',
        { ontology_version: 'ontology/missing' },
        'ONTOLOGY_PACKAGE_NOT_FOUND',
        'Ontology package not found.',
      ],
    ] as const) {
      const missingRes = await execute(tool, raw_input);
      expect(missingRes.status).toBe(200);
      const missingBody = (await missingRes.json()) as Record<string, unknown>;
      expect(missingBody['result']).toBeNull();
      expect(missingBody['error']).toEqual({ code, message });
    }

    for (const [tool, raw_input] of [
      ['registry.get_policy_package', {}],
      ['registry.get_policy_package', { policy_version: '' }],
      ['registry.simulate_policy_package', {}],
      ['registry.simulate_policy_package', { policy_version: 'policy/v1', publication_urns: [] }],
      ['registry.simulate_policy_package', { policy_version: 'policy/v1', publication_urns: [''] }],
      [
        'registry.simulate_policy_package',
        {
          policy_version: 'policy/v1',
          publication_urns: Array.from({ length: 26 }, (_v, index) => `urn:${index}`),
        },
      ],
      ['registry.get_ontology_package', {}],
      ['registry.get_ontology_package', { ontology_version: 'x'.repeat(201) }],
    ] as const) {
      const invalidRes = await execute(tool, raw_input);
      expect(invalidRes.status).toBe(400);
      await expect(invalidRes.json()).resolves.toMatchObject({
        result: null,
        error: { code: 'VALIDATION_ERROR' },
      });
    }
  });

  it('POST /v1/tools/de facto vocabulary tools:execute lists terms and corpus analysis', async () => {
    const env = loadEnv({
      NODE_ENV: 'test',
      LOG_LEVEL: 'silent',
      DATABASE_URL: ':memory:',
    });
    const deps = buildAppDependencies(env);
    await deps.ready();
    const { token } = await deps.apiKeys.create({ owner_label: 'Test User' });
    const app = buildApp(deps);
    const execute = (tool: string, raw_input: Record<string, unknown>) =>
      app.request(`/v1/tools/${tool}:execute`, {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          'x-agent-client': 'test',
          authorization: `Bearer ${token}`,
        },
        body: JSON.stringify(raw_input),
      });

    const termsRes = await execute('registry.list_de_facto_terms', {});
    expect(termsRes.status).toBe(200);
    const termsBody = (await termsRes.json()) as Record<string, unknown>;
    expect(termsBody['error']).toBeNull();
    expect(termsBody['result']).toEqual({ terms: [] });

    const filteredRes = await execute('registry.list_de_facto_terms', {
      status: 'candidate',
    });
    expect(filteredRes.status).toBe(200);
    await expect(filteredRes.json()).resolves.toMatchObject({
      error: null,
      result: { terms: [] },
    });

    const analysisRes = await execute('registry.get_de_facto_terms_analysis', {});
    expect(analysisRes.status).toBe(200);
    const analysisBody = (await analysisRes.json()) as Record<string, unknown>;
    expect(analysisBody['error']).toBeNull();
    expect(analysisBody['result']).toEqual({
      totals: {
        versions_analyzed: 0,
        versions_with_claims: 0,
        versions_without_ontology: 0,
        claims_total: 0,
        distinct_claims: 0,
        bound_claims: 0,
        unbound_claims: 0,
      },
      candidates: [],
      ontology_versions: [],
      filters: {
        origin: 'all',
        since: null,
        until: null,
        window_days: null,
      },
      runtime_observations: {
        window_days: null,
        since: null,
        until: null,
        total_observations: 0,
        distinct_terms: 0,
        sources: { mcp_search: 0, api_search: 0, mcp_load: 0, custom: 0 },
        first_observed_at: null,
        last_observed_at: null,
        distinct_principals: '0',
        ontology_versions: [],
      },
    });

    for (const [tool, raw_input] of [
      ['registry.list_de_facto_terms', { status: 'bogus' }],
      ['registry.list_de_facto_terms', { status: '' }],
      ['registry.get_de_facto_terms_analysis', { ontology_version: '' }],
      ['registry.get_de_facto_terms_analysis', { ontology_version: 'x'.repeat(201) }],
    ] as const) {
      const invalidRes = await execute(tool, raw_input);
      expect(invalidRes.status).toBe(400);
      await expect(invalidRes.json()).resolves.toMatchObject({
        result: null,
        error: { code: 'VALIDATION_ERROR' },
      });
    }
  });

  it('POST /v1/tools/usage tools:execute reads usage signals and maps missing feedback targets', async () => {
    const env = loadEnv({
      NODE_ENV: 'test',
      LOG_LEVEL: 'silent',
      DATABASE_URL: ':memory:',
    });
    const deps = buildAppDependencies(env);
    await deps.ready();
    const { token } = await deps.apiKeys.create({ owner_label: 'Test User' });
    const app = buildApp(deps);
    const execute = (tool: string, raw_input: Record<string, unknown>) =>
      app.request(`/v1/tools/${tool}:execute`, {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          'x-agent-client': 'test',
          authorization: `Bearer ${token}`,
        },
        body: JSON.stringify(raw_input),
      });

    const publicationUrn = 'urn:sg:skill-version:skill:usage@v1';
    for (const raw_input of [
      { publication_urn: publicationUrn },
      { artifact_sha256: 'a'.repeat(64) },
    ]) {
      const signalRes = await execute('registry.get_usage_signal', raw_input);
      expect(signalRes.status).toBe(200);
      const signalBody = (await signalRes.json()) as Record<string, unknown>;
      expect(signalBody['error']).toBeNull();
      expect(signalBody['result']).toEqual({ usage: null });
    }

    const missingRes = await execute('registry.get_usage_feedback', {
      publication_urn: publicationUrn,
    });
    expect(missingRes.status).toBe(200);
    const missingBody = (await missingRes.json()) as Record<string, unknown>;
    expect(missingBody['result']).toBeNull();
    expect(missingBody['error']).toEqual({
      code: 'USAGE_FEEDBACK_PUBLICATION_NOT_FOUND',
      message: 'Exact publication version not found.',
    });

    for (const [tool, raw_input] of [
      ['registry.get_usage_signal', {}],
      [
        'registry.get_usage_signal',
        { publication_urn: publicationUrn, artifact_sha256: 'a'.repeat(64) },
      ],
      ['registry.get_usage_signal', { artifact_sha256: 'short' }],
      ['registry.get_usage_feedback', {}],
      ['registry.get_usage_feedback', { publication_urn: publicationUrn, window_days: 60 }],
    ] as const) {
      const invalidRes = await execute(tool, raw_input);
      expect(invalidRes.status).toBe(400);
      await expect(invalidRes.json()).resolves.toMatchObject({
        result: null,
        error: { code: 'VALIDATION_ERROR' },
      });
    }
  });

  it('POST /v1/tools/registry.list_pending_reviews:execute returns the empty pending queue and rejects non-object inputs', async () => {
    const env = loadEnv({
      NODE_ENV: 'test',
      LOG_LEVEL: 'silent',
      DATABASE_URL: ':memory:',
    });
    const deps = buildAppDependencies(env);
    await deps.ready();
    const { token } = await deps.apiKeys.create({ owner_label: 'Test User' });
    const app = buildApp(deps);
    const execute = (raw_input: unknown) =>
      app.request('/v1/tools/registry.list_pending_reviews:execute', {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          'x-agent-client': 'test',
          authorization: `Bearer ${token}`,
        },
        body: JSON.stringify(raw_input),
      });

    const listRes = await execute({});
    expect(listRes.status).toBe(200);
    const listBody = (await listRes.json()) as Record<string, unknown>;
    expect(listBody['error']).toBeNull();
    expect(listBody['result']).toEqual({ pending: [] });

    for (const raw_input of [[], null, 'x']) {
      const invalidRes = await execute(raw_input);
      expect(invalidRes.status).toBe(400);
      await expect(invalidRes.json()).resolves.toMatchObject({
        result: null,
        error: { code: 'VALIDATION_ERROR' },
      });
    }
  });

  it('POST /v1/tools/gate-hints tools:execute maps missing versions and rejects invalid inputs', async () => {
    const env = loadEnv({
      NODE_ENV: 'test',
      LOG_LEVEL: 'silent',
      DATABASE_URL: ':memory:',
    });
    const deps = buildAppDependencies(env);
    await deps.ready();
    const { token } = await deps.apiKeys.create({ owner_label: 'Test User' });
    const app = buildApp(deps);
    const execute = (tool: string, raw_input: Record<string, unknown>) =>
      app.request(`/v1/tools/${tool}:execute`, {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          'x-agent-client': 'test',
          authorization: `Bearer ${token}`,
        },
        body: JSON.stringify(raw_input),
      });

    for (const [tool, raw_input, code, message] of [
      [
        'registry.get_skill_gate_hints',
        { skill_key: 'skill:missing', version: 1 },
        'SKILL_VERSION_NOT_FOUND',
        'Skill version not found.',
      ],
      [
        'registry.get_agent_gate_hints',
        { agent_key: 'agent:missing', version: 1 },
        'AGENT_VERSION_NOT_FOUND',
        'Agent version not found.',
      ],
    ] as const) {
      const missingRes = await execute(tool, raw_input);
      expect(missingRes.status).toBe(200);
      const missingBody = (await missingRes.json()) as Record<string, unknown>;
      expect(missingBody['result']).toBeNull();
      expect(missingBody['error']).toEqual({ code, message });
    }

    for (const [tool, raw_input] of [
      ['registry.get_skill_gate_hints', {}],
      ['registry.get_skill_gate_hints', { skill_key: 'skill:demo', version: 0 }],
      ['registry.get_skill_gate_hints', { skill_key: 'bad key', version: 1 }],
      ['registry.get_agent_gate_hints', {}],
      ['registry.get_agent_gate_hints', { agent_key: 'agent:demo', version: '1' }],
    ] as const) {
      const invalidRes = await execute(tool, raw_input);
      expect(invalidRes.status).toBe(400);
      await expect(invalidRes.json()).resolves.toMatchObject({
        result: null,
        error: { code: 'VALIDATION_ERROR' },
      });
    }
  });

  it('POST /v1/tools/version tools:execute lists versions and maps missing versions', async () => {
    const env = loadEnv({
      NODE_ENV: 'test',
      LOG_LEVEL: 'silent',
      DATABASE_URL: ':memory:',
    });
    const deps = buildAppDependencies(env);
    await deps.ready();
    const { token } = await deps.apiKeys.create({ owner_label: 'Test User' });
    const app = buildApp(deps);
    const execute = (tool: string, raw_input: Record<string, unknown>) =>
      app.request(`/v1/tools/${tool}:execute`, {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          'x-agent-client': 'test',
          authorization: `Bearer ${token}`,
        },
        body: JSON.stringify(raw_input),
      });

    for (const tool of ['registry.list_skill_versions', 'registry.list_agent_versions']) {
      const res = await execute(tool, {
        ...(tool.includes('skill') ? { skill_key: 'skill:demo' } : { agent_key: 'agent:demo' }),
      });
      expect(res.status).toBe(200);
      await expect(res.json()).resolves.toMatchObject({
        error: null,
        result: { versions: [] },
      });
    }

    for (const [tool, raw_input, code, message] of [
      [
        'registry.get_skill_version',
        { skill_key: 'skill:demo', version: 1 },
        'SKILL_VERSION_NOT_FOUND',
        'Skill version not found.',
      ],
      [
        'registry.get_active_skill_version',
        { skill_key: 'skill:demo' },
        'SKILL_ACTIVE_VERSION_NOT_FOUND',
        'Active skill version not found.',
      ],
      [
        'registry.get_active_agent_version',
        { agent_key: 'agent:demo' },
        'AGENT_ACTIVE_VERSION_NOT_FOUND',
        'Active agent version not found.',
      ],
    ] as const) {
      const res = await execute(tool, raw_input);
      const body = (await res.json()) as Record<string, unknown>;
      expect(body['result'], tool).toBeNull();
      expect(body['error'], tool).toEqual({ code, message });
    }

    for (const [tool, raw_input] of [
      ['registry.list_skill_versions', {}],
      ['registry.list_skill_versions', { skill_key: 'bad key' }],
      ['registry.get_skill_version', { skill_key: 'skill:demo', version: 0 }],
      ['registry.get_skill_version', { skill_key: 'skill:demo', version: '1' }],
      ['registry.get_active_skill_version', { skill_key: '' }],
      ['registry.list_agent_versions', {}],
      ['registry.get_active_agent_version', { agent_key: 'bad key' }],
    ] as const) {
      const res = await execute(tool, raw_input);
      expect(res.status, `${tool} ${JSON.stringify(raw_input)}`).toBe(400);
      await expect(res.json()).resolves.toMatchObject({
        result: null,
        error: { code: 'VALIDATION_ERROR' },
      });
    }
  });

  it('POST /v1/tools/registry.list_ref_history:execute serves ref pointer history and maps missing refs', async () => {
    const env = loadEnv({
      NODE_ENV: 'test',
      LOG_LEVEL: 'silent',
      DATABASE_URL: ':memory:',
      TIME_AWARE_GRAPH_BACKEND: 'memory',
    });
    const deps = buildAppDependencies(env);
    await deps.ready();
    const { token } = await deps.apiKeys.create({ owner_label: 'Test User' });
    const parent = await deps.timeAwareCore.createCommit({
      commit_id: 'c0',
      author: 'alice',
      message: 'parent commit',
      transaction_time: '2026-03-01T00:00:00Z',
      valid_from: '2026-03-01T00:00:00Z',
    });
    const child = await deps.timeAwareCore.createCommit({
      commit_id: 'c1',
      author: 'alice',
      message: 'child commit',
      parent_commit_urns: [parent.value.urn],
      transaction_time: '2026-03-05T00:00:00Z',
      valid_from: '2026-03-05T00:00:00Z',
    });
    await deps.timeAwareCore.createRef({
      ref_name: 'main',
      commit_urn: parent.value.urn,
      author: 'alice',
      transaction_time: '2026-03-02T00:00:00Z',
      valid_from: '2026-03-02T00:00:00Z',
    });
    await deps.timeAwareCore.moveRef({
      ref_name: 'main',
      commit_urn: child.value.urn,
      author: 'bob',
      expected_version: 1,
      transaction_time: '2026-03-06T00:00:00Z',
      valid_from: '2026-03-06T00:00:00Z',
    });
    const app = buildApp(deps);
    const execute = (raw_input: unknown) =>
      app.request('/v1/tools/registry.list_ref_history:execute', {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          'x-agent-client': 'test',
          authorization: `Bearer ${token}`,
        },
        body: JSON.stringify(raw_input),
      });

    const history = await execute({ ref_name: 'main' });
    expect(history.status).toBe(200);
    await expect(history.json()).resolves.toMatchObject({
      error: null,
      result: {
        ref: { urn: 'urn:sg:ref:main', properties: { pointer_version: 2 } },
        pointer_version: 2,
        history: [
          {
            urn: 'urn:sg:pointer-history:ref:main:v1',
            properties: { pointer_version: 1, target_commit_urn: parent.value.urn },
          },
          {
            urn: 'urn:sg:pointer-history:ref:main:v2',
            properties: {
              pointer_version: 2,
              previous_target_urn: parent.value.urn,
              target_commit_urn: child.value.urn,
            },
          },
        ],
      },
    });
    const filtered = await execute({
      ref_name: 'main',
      valid_at: '2026-03-03T00:00:00Z',
      transaction_as_of: '2026-03-10T00:00:00Z',
    });
    await expect(filtered.json()).resolves.toMatchObject({
      error: null,
      result: {
        pointer_version: 2,
        history: [
          {
            properties: {
              pointer_version: 1,
              target_commit_urn: parent.value.urn,
              transaction_time: '2026-03-02T00:00:00Z',
            },
          },
        ],
      },
    });
    const missing = await execute({ ref_name: 'missing' });
    await expect(missing.json()).resolves.toMatchObject({
      error: { code: 'REF_NOT_FOUND', message: 'Ref not found.' },
      result: null,
    });
    const invalid = await execute({ ref_name: '' });
    expect(invalid.status).toBe(400);
  });

  it('POST /v1/tools/time-aware tools:execute serves temporal reads and maps missing entities', async () => {
    const env = loadEnv({
      NODE_ENV: 'test',
      LOG_LEVEL: 'silent',
      DATABASE_URL: ':memory:',
      TIME_AWARE_GRAPH_BACKEND: 'memory',
    });
    const deps = buildAppDependencies(env);
    await deps.ready();
    const { token } = await deps.apiKeys.create({ owner_label: 'Test User' });
    const parent = await deps.timeAwareCore.createCommit({
      commit_id: 'c0',
      author: 'alice',
      message: 'parent commit',
      transaction_time: '2026-03-01T00:00:00Z',
      valid_from: '2026-03-01T00:00:00Z',
      valid_to: '2026-03-05T00:00:00Z',
    });
    const child = await deps.timeAwareCore.createCommit({
      commit_id: 'c1',
      author: 'alice',
      message: 'child commit',
      parent_commit_urns: [parent.value.urn],
      transaction_time: '2026-03-05T00:00:00Z',
      valid_from: '2026-03-05T00:00:00Z',
    });
    await deps.timeAwareCore.createRef({
      ref_name: 'main',
      commit_urn: child.value.urn,
      author: 'alice',
      transaction_time: '2026-03-05T00:00:00Z',
      valid_from: '2026-03-05T00:00:00Z',
    });
    await deps.timeAwareCore.createTag({
      tag_name: 'release-1',
      commit_urn: child.value.urn,
      author: 'alice',
      transaction_time: '2026-03-06T00:00:00Z',
      valid_from: '2026-03-06T00:00:00Z',
      valid_to: '2026-03-08T00:00:00Z',
    });
    await deps.timeAwareCore.createWorkspace({
      workspace_id: 'team-alpha',
      base_commit_urn: child.value.urn,
      owner: 'alpha',
      transaction_time: '2026-03-06T00:00:00Z',
      valid_from: '2026-03-06T00:00:00Z',
      valid_to: '2026-03-08T00:00:00Z',
    });
    const root = await deps.timeAwareCore.createRetentionRoot({
      root_id: 'root-1',
      root_kind: 'release',
      commit_urns: [child.value.urn],
    });
    await deps.timeAwareCore.createGcJob({
      job_id: 'job-1',
      author: 'alice',
      retention_root_urns: [root.value.urn],
    });
    await deps.timeAwareCore.executeGcJob({ job_id: 'job-1', author: 'alice' });
    const manifest = await deps.timeAwareCore.createArtifactManifest({
      manifest_id: 'manifest-1',
      author: 'alice',
      artifact_blobs: [{ content: 'hello', encoding: 'utf8' }],
    });
    const app = buildApp(deps);
    const execute = (tool: string, raw_input: unknown) =>
      app.request(`/v1/tools/${tool}:execute`, {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          'x-agent-client': 'test',
          authorization: `Bearer ${token}`,
        },
        body: JSON.stringify(raw_input),
      });

    const commits = await execute('registry.list_commits', {});
    expect(commits.status).toBe(200);
    await expect(commits.json()).resolves.toMatchObject({
      error: null,
      result: { commits: [{ urn: parent.value.urn }, { urn: child.value.urn }] },
    });
    const temporal = await execute('registry.list_commits', {
      valid_at: '2026-03-03T00:00:00Z',
      transaction_as_of: '2026-03-10T00:00:00Z',
    });
    await expect(temporal.json()).resolves.toMatchObject({
      error: null,
      result: { commits: [{ urn: parent.value.urn }] },
    });
    const details = await execute('registry.get_commit', { commit_id: 'c1' });
    await expect(details.json()).resolves.toMatchObject({
      error: null,
      result: {
        commit: { urn: child.value.urn },
        parent_commits: [{ urn: parent.value.urn }],
        refs: [{ urn: 'urn:sg:ref:main' }],
        tags: [{ urn: 'urn:sg:tag:release-1' }],
        workspaces: [{ urn: 'urn:sg:workspace:team-alpha' }],
      },
    });
    await expect(
      (await execute('registry.get_ref', { ref_name: 'main' })).json(),
    ).resolves.toMatchObject({
      error: null,
      result: { ref: { urn: 'urn:sg:ref:main' }, target_commit: { urn: child.value.urn } },
    });
    await expect(
      (
        await execute('registry.get_ref', {
          ref_name: 'main',
          valid_at: '2026-03-06T00:00:00Z',
          transaction_as_of: '2026-03-10T00:00:00Z',
        })
      ).json(),
    ).resolves.toMatchObject({
      error: null,
      result: {
        ref: {
          urn: 'urn:sg:ref:main',
          properties: { valid_from: '2026-03-05T00:00:00Z' },
        },
        target_commit: { urn: child.value.urn },
      },
    });
    await expect(
      (
        await execute('registry.get_ref', {
          ref_name: 'main',
          valid_at: '2026-03-03T00:00:00Z',
        })
      ).json(),
    ).resolves.toMatchObject({
      error: { code: 'REF_NOT_FOUND', message: 'Ref not found.' },
      result: null,
    });
    await expect(
      (
        await execute('registry.list_refs', {
          valid_at: '2026-03-06T00:00:00Z',
          transaction_as_of: '2026-03-10T00:00:00Z',
        })
      ).json(),
    ).resolves.toMatchObject({
      error: null,
      result: { refs: [{ urn: 'urn:sg:ref:main' }] },
    });
    await expect(
      (
        await execute('registry.list_refs', {
          valid_at: '2026-03-03T00:00:00Z',
        })
      ).json(),
    ).resolves.toMatchObject({ error: null, result: { refs: [] } });
    await expect(
      (await execute('registry.get_tag', { tag_name: 'release-1' })).json(),
    ).resolves.toMatchObject({
      error: null,
      result: { tag: { urn: 'urn:sg:tag:release-1' }, target_commit: { urn: child.value.urn } },
    });
    await expect(
      (
        await execute('registry.get_tag', {
          tag_name: 'release-1',
          valid_at: '2026-03-07T00:00:00Z',
          transaction_as_of: '2026-03-10T00:00:00Z',
        })
      ).json(),
    ).resolves.toMatchObject({
      error: null,
      result: { tag: { urn: 'urn:sg:tag:release-1' }, target_commit: { urn: child.value.urn } },
    });
    await expect(
      (
        await execute('registry.get_tag', {
          tag_name: 'release-1',
          valid_at: '2026-03-05T00:00:00Z',
        })
      ).json(),
    ).resolves.toMatchObject({
      error: { code: 'TAG_NOT_FOUND', message: 'Tag not found.' },
      result: null,
    });
    await expect(
      (await execute('registry.get_workspace', { workspace_id: 'team-alpha' })).json(),
    ).resolves.toMatchObject({
      error: null,
      result: {
        workspace: { urn: 'urn:sg:workspace:team-alpha' },
        base_commit: { urn: child.value.urn },
      },
    });
    await expect(
      (
        await execute('registry.get_workspace', {
          workspace_id: 'team-alpha',
          valid_at: '2026-03-07T00:00:00Z',
          transaction_as_of: '2026-03-10T00:00:00Z',
        })
      ).json(),
    ).resolves.toMatchObject({
      error: null,
      result: {
        workspace: { urn: 'urn:sg:workspace:team-alpha' },
        base_commit: { urn: child.value.urn },
      },
    });
    await expect(
      (
        await execute('registry.get_workspace', {
          workspace_id: 'team-alpha',
          transaction_as_of: '2026-03-01T00:00:00Z',
        })
      ).json(),
    ).resolves.toMatchObject({
      error: { code: 'WORKSPACE_NOT_FOUND', message: 'Workspace not found.' },
      result: null,
    });
    await expect(
      (await execute('registry.list_workspace_history', { workspace_id: 'team-alpha' })).json(),
    ).resolves.toMatchObject({
      error: null,
      result: {
        workspace: { urn: 'urn:sg:workspace:team-alpha' },
        pointer_version: 1,
        history: [
          {
            urn: 'urn:sg:pointer-history:workspace:team-alpha:v1',
            properties: {
              pointer_kind: 'WORKSPACE',
              pointer_version: 1,
              operation: 'create',
              status: 'active',
            },
          },
        ],
      },
    });
    await expect(
      (
        await execute('registry.list_workspace_history', {
          workspace_id: 'team-alpha',
          transaction_as_of: '2026-03-01T00:00:00Z',
        })
      ).json(),
    ).resolves.toMatchObject({
      error: null,
      result: { pointer_version: 1, history: [] },
    });
    await expect(
      (await execute('registry.list_artifact_manifests', {})).json(),
    ).resolves.toMatchObject({
      error: null,
      result: { manifests: [{ urn: manifest.value.urn }] },
    });
    await expect(
      (await execute('registry.get_artifact_manifest', { manifest_id: 'manifest-1' })).json(),
    ).resolves.toMatchObject({
      error: null,
      result: {
        manifest: { urn: manifest.value.urn },
        blobs: [
          {
            urn: `urn:sg:artifact-blob:sha256:${'2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824'}`,
          },
        ],
        included_by_commits: [],
      },
    });
    await expect(
      (await execute('registry.list_refs', { commit_urn: child.value.urn })).json(),
    ).resolves.toMatchObject({
      error: null,
      result: { refs: [{ urn: 'urn:sg:ref:main' }] },
    });
    await expect(
      (await execute('registry.list_tags', {})).json(),
    ).resolves.toMatchObject({
      error: null,
      result: { tags: [{ urn: 'urn:sg:tag:release-1' }] },
    });
    await expect(
      (await execute('registry.list_workspaces', { base_commit_urn: child.value.urn })).json(),
    ).resolves.toMatchObject({
      error: null,
      result: { workspaces: [{ urn: 'urn:sg:workspace:team-alpha' }] },
    });
    await expect(
      (await execute('registry.list_retention_roots', {})).json(),
    ).resolves.toMatchObject({
      error: null,
      result: { retention_roots: [{ urn: root.value.urn }] },
    });
    await expect(
      (await execute('registry.analyze_retention_root', { root_id: 'root-1' })).json(),
    ).resolves.toMatchObject({
      error: null,
      result: {
        retention_root: { urn: root.value.urn },
        direct_commits: [{ urn: child.value.urn }],
        reachable_commits: [{ urn: parent.value.urn }, { urn: child.value.urn }],
        refs: [{ urn: 'urn:sg:ref:main' }],
      },
    });
    await expect(
      (await execute('registry.preview_gc_plan', { root_id: 'root-1' })).json(),
    ).resolves.toMatchObject({
      error: null,
      result: {
        retention_root: { urn: root.value.urn },
        protected_commits: [
          { object: { urn: parent.value.urn } },
          { object: { urn: child.value.urn } },
        ],
      },
    });
    await expect(
      (await execute('registry.list_gc_jobs', {})).json(),
    ).resolves.toMatchObject({
      error: null,
      result: { gc_jobs: [{ urn: 'urn:sg:gc-job:job-1' }] },
    });
    await expect(
      (await execute('registry.get_gc_job', { job_id: 'job-1' })).json(),
    ).resolves.toMatchObject({
      error: null,
      result: {
        gc_job: { urn: 'urn:sg:gc-job:job-1' },
        retention_roots: [{ urn: root.value.urn }],
      },
    });
    await expect(
      (await execute('registry.list_gc_job_executions', { job_id: 'job-1' })).json(),
    ).resolves.toMatchObject({
      error: null,
      result: {
        gc_job: { urn: 'urn:sg:gc-job:job-1' },
        execution_version: 1,
        executions: [
          {
            urn: 'urn:sg:gc-job-execution:job-1:v1',
            properties: {
              operation: 'execute',
              execution_version: 1,
              execution_mode: 'plan_only',
            },
          },
        ],
      },
    });
    const reclaimPreviewRes = await execute('registry.get_gc_job_reclamation_preview', {
      job_id: 'job-1',
    });
    expect(reclaimPreviewRes.status).toBe(200);
    const reclaimPreviewBody = (await reclaimPreviewRes.json()) as {
      result: {
        plan_digest: string;
        execution_version: number;
        reclaimable: boolean;
        guard_blockers: Array<{ code: string }>;
      };
    };
    expect(reclaimPreviewBody.result).toMatchObject({
      gc_job: { urn: 'urn:sg:gc-job:job-1' },
      execution_version: 1,
      reclamation_version: 0,
      reclaimable: false,
      approval_required: false,
      approval_mode: 'none',
      approval_quorum: 0,
      approval_approvers: [],
      approval_policy_id: null,
      approval_policy_version: null,
      approval_policy_sha256: null,
      approval_require_signatures: false,
      approval_allowed_key_refs: [],
      approval_satisfied: true,
      approval: null,
      guard_blockers: expect.arrayContaining([expect.objectContaining({ code: 'REFERENCED' })]),
    });
    expect(reclaimPreviewBody.result.plan_digest).toMatch(/^[0-9a-f]{64}$/);
    await expect(
      (await execute('registry.list_gc_job_reclamations', { job_id: 'job-1' })).json(),
    ).resolves.toMatchObject({
      error: null,
      result: {
        gc_job: { urn: 'urn:sg:gc-job:job-1' },
        reclamation_version: 0,
        reclamations: [],
      },
    });
    await expect(
      (
        await execute('registry.list_gc_job_reclamation_approvals', { job_id: 'job-1' })
      ).json(),
    ).resolves.toMatchObject({
      error: null,
      result: {
        gc_job: { urn: 'urn:sg:gc-job:job-1' },
        approval_version: 0,
        approvals: [],
      },
    });

    for (const [tool, raw_input, code, message] of [
      ['registry.get_commit', { commit_id: 'missing' }, 'COMMIT_NOT_FOUND', 'Commit not found.'],
      ['registry.get_ref', { ref_name: 'missing' }, 'REF_NOT_FOUND', 'Ref not found.'],
      ['registry.get_tag', { tag_name: 'missing' }, 'TAG_NOT_FOUND', 'Tag not found.'],
      [
        'registry.get_workspace',
        { workspace_id: 'missing' },
        'WORKSPACE_NOT_FOUND',
        'Workspace not found.',
      ],
      [
        'registry.list_workspace_history',
        { workspace_id: 'missing' },
        'WORKSPACE_NOT_FOUND',
        'Workspace not found.',
      ],
      [
        'registry.analyze_retention_root',
        { root_id: 'missing' },
        'RETENTION_ROOT_NOT_FOUND',
        'Retention root not found.',
      ],
      [
        'registry.preview_gc_plan',
        { root_id: 'missing' },
        'RETENTION_ROOT_NOT_FOUND',
        'Retention root not found.',
      ],
      [
        'registry.get_artifact_manifest',
        { manifest_id: 'missing' },
        'ARTIFACT_MANIFEST_NOT_FOUND',
        'Artifact manifest not found.',
      ],
      [
        'registry.get_gc_job',
        { job_id: 'missing' },
        'GC_JOB_NOT_FOUND',
        'GC job not found.',
      ],
      [
        'registry.list_gc_job_executions',
        { job_id: 'missing' },
        'GC_JOB_NOT_FOUND',
        'GC job not found.',
      ],
      [
        'registry.get_gc_job_reclamation_preview',
        { job_id: 'missing' },
        'GC_JOB_NOT_FOUND',
        'GC job not found.',
      ],
      [
        'registry.list_gc_job_reclamations',
        { job_id: 'missing' },
        'GC_JOB_NOT_FOUND',
        'GC job not found.',
      ],
      [
        'registry.list_gc_job_reclamation_approvals',
        { job_id: 'missing' },
        'GC_JOB_NOT_FOUND',
        'GC job not found.',
      ],
    ] as const) {
      const res = await execute(tool, raw_input);
      const body = (await res.json()) as Record<string, unknown>;
      expect(body['result'], tool).toBeNull();
      expect(body['error'], tool).toEqual({ code, message });
    }

    for (const [tool, raw_input] of [
      ['registry.list_commits', { valid_at: 'not-a-date' }],
      ['registry.get_commit', {}],
      ['registry.get_commit', { commit_id: '' }],
      ['registry.list_refs', { commit_urn: '' }],
      ['registry.get_ref', {}],
      ['registry.get_ref', { ref_name: 'main', valid_at: 'not-a-date' }],
      ['registry.list_tags', { transaction_as_of: 'not-a-date' }],
      ['registry.get_tag', { tag_name: '' }],
      ['registry.get_tag', { tag_name: 'release-1', valid_at: 'not-a-date' }],
      ['registry.list_workspaces', { base_commit_urn: '' }],
      ['registry.get_workspace', {}],
      ['registry.get_workspace', { workspace_id: 'team-alpha', transaction_as_of: 'not-a-date' }],
      ['registry.list_workspace_history', {}],
      [
        'registry.list_workspace_history',
        { workspace_id: 'team-alpha', transaction_as_of: 'not-a-date' },
      ],
      ['registry.list_artifact_manifests', null],
      ['registry.get_artifact_manifest', {}],
      ['registry.get_artifact_manifest', { manifest_id: '' }],
      ['registry.get_artifact_manifest', { manifest_id: 'x'.repeat(501) }],
      ['registry.list_retention_roots', []],
      ['registry.analyze_retention_root', {}],
      ['registry.preview_gc_plan', { root_id: 'root-1', valid_at: 'not-a-date' }],
      ['registry.list_gc_jobs', null],
      ['registry.get_gc_job', {}],
      ['registry.get_gc_job', { job_id: '' }],
      ['registry.get_gc_job', { job_id: 'x'.repeat(501) }],
      ['registry.list_gc_job_executions', {}],
      ['registry.list_gc_job_executions', { job_id: '' }],
      ['registry.list_gc_job_executions', { job_id: 'x'.repeat(501) }],
      ['registry.get_gc_job_reclamation_preview', {}],
      ['registry.get_gc_job_reclamation_preview', { job_id: '' }],
      ['registry.get_gc_job_reclamation_preview', { job_id: 'x'.repeat(501) }],
      ['registry.list_gc_job_reclamations', {}],
      ['registry.list_gc_job_reclamations', { job_id: '' }],
      ['registry.list_gc_job_reclamations', { job_id: 'x'.repeat(501) }],
      ['registry.list_gc_job_reclamation_approvals', {}],
      ['registry.list_gc_job_reclamation_approvals', { job_id: '' }],
      ['registry.list_gc_job_reclamation_approvals', { job_id: 'x'.repeat(501) }],
    ] as const) {
      const res = await execute(tool, raw_input);
      expect(res.status, `${tool} ${JSON.stringify(raw_input)}`).toBe(400);
      await expect(res.json()).resolves.toMatchObject({
        result: null,
        error: { code: 'VALIDATION_ERROR' },
      });
    }
  });

  it('POST /v1/tools/public-key tools:execute lists keys and maps missing key lookups', async () => {
    const env = loadEnv({
      NODE_ENV: 'test',
      LOG_LEVEL: 'silent',
      DATABASE_URL: ':memory:',
    });
    const deps = buildAppDependencies(env);
    await deps.ready();
    const { token } = await deps.apiKeys.create({ owner_label: 'Test User' });
    const { publicKey } = generateKeyPairSync('ed25519');
    await deps.registryCore.createTrustedPublicKey({
      key_ref: 'kms://keys/route-test',
      algorithm: 'ed25519',
      public_key_pem: publicKey.export({ type: 'spki', format: 'pem' }).toString(),
      owner: 'security-team',
    });
    const app = buildApp(deps);
    const execute = (tool: string, raw_input: Record<string, unknown>) =>
      app.request(`/v1/tools/${tool}:execute`, {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          'x-agent-client': 'test',
          authorization: `Bearer ${token}`,
        },
        body: JSON.stringify(raw_input),
      });

    const listRes = await execute('registry.list_public_keys', {});
    expect(listRes.status).toBe(200);
    const listBody = (await listRes.json()) as Record<string, unknown>;
    expect(listBody['error']).toBeNull();
    expect(listBody['result']).toMatchObject({
      public_keys: [
        {
          key_ref: 'kms://keys/route-test',
          algorithm: 'ed25519',
          trust_status: 'trusted',
          owner: 'security-team',
        },
      ],
    });

    const pagedRes = await execute('registry.list_public_keys', { limit: 10, offset: 0 });
    expect(pagedRes.status).toBe(200);
    await expect(pagedRes.json()).resolves.toMatchObject({
      error: null,
      result: {
        public_keys: [
          {
            key_ref: 'kms://keys/route-test',
            algorithm: 'ed25519',
          },
        ],
      },
    });

    const offsetRes = await execute('registry.list_public_keys', { limit: 1, offset: 1 });
    expect(offsetRes.status).toBe(200);
    await expect(offsetRes.json()).resolves.toMatchObject({
      error: null,
      result: { public_keys: [] },
    });

    const detailRes = await execute('registry.get_public_key', {
      key_ref: 'kms://keys/route-test',
    });
    expect(detailRes.status).toBe(200);
    const detailBody = (await detailRes.json()) as Record<string, unknown>;
    expect(detailBody['error']).toBeNull();
    expect(detailBody['result']).toMatchObject({
      public_key: {
        urn: expect.stringContaining('kms://keys/route-test'),
        properties: {
          key_ref: 'kms://keys/route-test',
          algorithm: 'ed25519',
          trust_status: 'trusted',
          owner: 'security-team',
        },
      },
      artifacts: [
        {
          artifact_urn: expect.stringMatching(/^urn:sg:artifact:sha256:/),
          sha256: expect.stringMatching(/^[0-9a-f]{64}$/),
        },
      ],
    });

    const missingRes = await execute('registry.get_public_key', { key_ref: 'missing' });
    expect(missingRes.status).toBe(200);
    const missingBody = (await missingRes.json()) as Record<string, unknown>;
    expect(missingBody['result']).toBeNull();
    expect(missingBody['error']).toEqual({
      code: 'PUBLIC_KEY_NOT_FOUND',
      message: 'Trusted public key not found.',
    });

    for (const [tool, raw_input] of [
      ['registry.list_public_keys', { limit: 0 }],
      ['registry.list_public_keys', { limit: 501 }],
      ['registry.list_public_keys', { offset: -1 }],
      ['registry.get_public_key', {}],
      ['registry.get_public_key', { key_ref: '' }],
      ['registry.get_public_key', { key_ref: 'x'.repeat(501) }],
    ] as const) {
      const invalidRes = await execute(tool, raw_input);
      expect(invalidRes.status).toBe(400);
      await expect(invalidRes.json()).resolves.toMatchObject({
        result: null,
        error: { code: 'VALIDATION_ERROR' },
      });
    }
  });

  it('POST /v1/tools/registry.get_tuf_status:execute returns TUF_DISABLED when TUF is disabled', async () => {
    const env = loadEnv({
      NODE_ENV: 'test',
      LOG_LEVEL: 'silent',
      DATABASE_URL: ':memory:',
    });
    const deps = buildAppDependencies(env);
    await deps.ready();
    const { token } = await deps.apiKeys.create({ owner_label: 'Test User' });
    const app = buildApp(deps);

    const res = await app.request('/v1/tools/registry.get_tuf_status:execute', {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        'x-agent-client': 'test',
        authorization: `Bearer ${token}`,
      },
      body: JSON.stringify({ repository_id: 'signet' }),
    });

    expect(res.status).toBe(200);
    const body = (await res.json()) as Record<string, unknown>;
    expect(body['result']).toBeNull();
    expect(body['error']).toEqual({
      code: 'TUF_DISABLED',
      message: 'TUF metadata is not enabled.',
    });
  });

  it('POST /v1/tools/registry.get_tuf_*:execute inspects unbootstrapped TUF repositories when enabled', async () => {
    const env = loadEnv({
      NODE_ENV: 'test',
      LOG_LEVEL: 'silent',
      DATABASE_URL: ':memory:',
      TUF_ENABLED: 'true',
      TUF_ROOT_BOOTSTRAP: JSON.stringify({ signet: 'a'.repeat(64) }),
    });
    const deps = buildAppDependencies(env);
    await deps.ready();
    const { token } = await deps.apiKeys.create({ owner_label: 'Test User' });
    const app = buildApp(deps);
    const execute = (tool: string, raw_input: Record<string, unknown>) =>
      app.request(`/v1/tools/${tool}:execute`, {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          'x-agent-client': 'test',
          authorization: `Bearer ${token}`,
        },
        body: JSON.stringify(raw_input),
      });

    const statusRes = await execute('registry.get_tuf_status', { repository_id: 'signet' });
    expect(statusRes.status).toBe(200);
    const statusBody = (await statusRes.json()) as Record<string, unknown>;
    expect(statusBody['error']).toBeNull();
    expect(statusBody['result']).toEqual({
      repository_id: 'signet',
      profile: 'signet-root-targets-v1',
      consistent_snapshot: false,
      root_valid: false,
      targets_valid: false,
      snapshot_valid: false,
      timestamp_valid: false,
      mirrors_valid: false,
      external_updater: {
        compatible: false,
        blockers: ['root_invalid'],
        metadata_base_path: '/v1/tuf/repositories/signet/repository/metadata/',
        target_base_path: '/v1/tuf/repositories/signet/repository/targets/',
        target_filename_style: 'logical_path',
      },
    });

    const metadataRes = await execute('registry.get_tuf_metadata', {
      repository_id: 'signet',
      role: 'root',
    });
    expect(metadataRes.status).toBe(200);
    const metadataBody = (await metadataRes.json()) as Record<string, unknown>;
    expect(metadataBody['result']).toBeNull();
    expect(metadataBody['error']).toEqual({
      code: 'TUF_METADATA_NOT_FOUND',
      message: 'TUF metadata version was not found.',
    });

    const mirrorsRes = await execute('registry.get_tuf_metadata', {
      repository_id: 'signet',
      role: 'mirrors',
    });
    expect(mirrorsRes.status).toBe(200);
    const mirrorsBody = (await mirrorsRes.json()) as Record<string, unknown>;
    expect(mirrorsBody['result']).toBeNull();
    expect(mirrorsBody['error']).toEqual({
      code: 'TUF_METADATA_NOT_FOUND',
      message: 'TUF metadata version was not found.',
    });

    const targetContentRes = await execute('registry.get_tuf_target_content', {
      repository_id: 'signet',
      target_path: 'skill.md',
    });
    expect(targetContentRes.status).toBe(200);
    const targetContentBody = (await targetContentRes.json()) as Record<string, unknown>;
    expect(targetContentBody['result']).toBeNull();
    expect(targetContentBody['error']).toEqual({
      code: 'TUF_REPOSITORY_NOT_BOOTSTRAPPED',
      message: 'TUF repository has not been bootstrapped.',
    });

    const verifyRes = await execute('registry.verify_tuf_target', {
      repository_id: 'signet',
      target_path: 'skill.md',
    });
    expect(verifyRes.status).toBe(200);
    const verifyBody = (await verifyRes.json()) as Record<string, unknown>;
    expect(verifyBody['error']).toBeNull();
    expect(verifyBody['result']).toEqual({
      repository_id: 'signet',
      target_path: 'skill.md',
      valid: false,
      reason: 'TUF_REPOSITORY_NOT_BOOTSTRAPPED',
    });

    const invalidRes = await execute('registry.get_tuf_metadata', {
      repository_id: 'signet',
      role: 'mirror',
    });
    expect(invalidRes.status).toBe(400);
    const invalidBody = (await invalidRes.json()) as Record<string, unknown>;
    expect(invalidBody['result']).toBeNull();
    expect(invalidBody['error']).toMatchObject({ code: 'VALIDATION_ERROR' });

    const invalidTargetContentRes = await execute('registry.get_tuf_target_content', {
      repository_id: 'signet',
      target_path: '../escape',
    });
    expect(invalidTargetContentRes.status).toBe(400);
    const invalidTargetContentBody = (await invalidTargetContentRes.json()) as Record<
      string,
      unknown
    >;
    expect(invalidTargetContentBody['result']).toBeNull();
    expect(invalidTargetContentBody['error']).toMatchObject({ code: 'VALIDATION_ERROR' });

    const invalidTargetRes = await execute('registry.verify_tuf_target', {
      repository_id: 'signet',
      target_path: '../escape',
    });
    expect(invalidTargetRes.status).toBe(400);
    const invalidTargetBody = (await invalidTargetRes.json()) as Record<string, unknown>;
    expect(invalidTargetBody['result']).toBeNull();
    expect(invalidTargetBody['error']).toMatchObject({ code: 'VALIDATION_ERROR' });
  });

  it('denies non-readonly SQL (audited) before connector execution', async () => {
    const env = loadEnv({
      NODE_ENV: 'test',
      LOG_LEVEL: 'silent',
      DATABASE_URL: ':memory:',
    });
    const deps = buildAppDependencies(env);
    await deps.ready();
    const { token } = await deps.apiKeys.create({ owner_label: 'Test User' });
    const app = buildApp(deps);

    const res = await app.request('/v1/tools/data.query:execute', {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        authorization: `Bearer ${token}`,
        'x-agent-client': 'test',
      },
      body: JSON.stringify({ data_source: 'snowflake', sql: 'drop table t' }),
    });
    expect(res.status).toBe(200);
    const body = (await res.json()) as Record<string, unknown>;
    expect(body['result']).toBeNull();
    expect(body['error']).toMatchObject({ code: 'SQL_NOT_READ_ONLY' });
  });
});

