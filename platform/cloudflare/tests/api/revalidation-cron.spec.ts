import { env, exports } from 'cloudflare:workers';
import { expect, it } from 'vitest';

import { SqliteApiKeyStore } from '../../../../service/api/src/infrastructure/auth/sqlite-api-key-store.js';
import { openD1Db } from '../../../../service/api/src/infrastructure/persistence/d1-db.js';
import { D1GraphStore } from '../../../../service/registry/domain/signet/db/graph/freeform/registry/d1-graph-store.js';
import {
  runScheduledRevalidation,
  runScheduledWebhookDelivery,
  runScheduledWorkspaceExpiry,
} from '../../api/index.js';
import { createD1BindingClient } from '../../adapters/d1-binding.js';

const api = (path: string, init?: RequestInit) =>
  exports.default.fetch(`http://api-poc.local${path}`, init);

async function seedApiToken(
  scopes: string[] = ['ontologies:write', 'revalidation:write'],
): Promise<string> {
  const db = openD1Db(createD1BindingClient(env.DB));
  const store = new SqliteApiKeyStore(
    { getDb: async () => db },
    { pepper: String(env.API_KEY_PEPPER) },
  );
  const { token } = await store.create({
    owner_label: 'cf-revalidation-drain',
    scopes,
  });
  return token;
}

async function resetGraph(): Promise<D1GraphStore> {
  const graph = new D1GraphStore(createD1BindingClient(env.DB));
  // Ensure migrations have run, then isolate this test's graph fixtures.
  await graph.listNodesByType('REVALIDATION_JOB');
  await env.DB.prepare('DELETE FROM graph_nodes').run();
  await env.DB.prepare('DELETE FROM graph_edges').run();
  return graph;
}

async function currentSkillAreaDeclarationSha(): Promise<string | null> {
  const response = await api('/v1/ontology-current');
  expect(response.status).toBe(200);
  const body = (await response.json()) as {
    ontology_current: Array<{
      ontology_kind: string;
      current_declaration: { declaration_sha256: string } | null;
    }>;
  };
  return (
    body.ontology_current.find((entry) => entry.ontology_kind === 'skill_area')
      ?.current_declaration?.declaration_sha256 ?? null
  );
}

async function declareCurrentOntology(
  token: string,
  ontologyVersion: string,
  concepts: string[],
): Promise<{
  declaration_sha256: string;
  auto_job_id: string;
}> {
  const expectedSha = await currentSkillAreaDeclarationSha();
  const headers = {
    authorization: `Bearer ${token}`,
    'content-type': 'application/json',
  };
  const pkg = await api('/v1/ontology-packages', {
    method: 'POST',
    headers,
    body: JSON.stringify({
      ontology_version: ontologyVersion,
      author: 'cf-drain',
      ontology: {
        kind: 'skill_area',
        concepts: concepts.map((id) => ({ id })),
        disjoint: [],
      },
    }),
  });
  expect(pkg.status, await pkg.clone().text()).toBe(201);
  const declared = await api('/v1/ontology-current', {
    method: 'POST',
    headers,
    body: JSON.stringify({
      declaration_id: `cf-${ontologyVersion.replace(/[^a-z0-9]+/gi, '-')}`,
      ontology_kind: 'skill_area',
      expected_current_declaration_sha256: expectedSha,
      rationale: 'Cloudflare scheduled drain fixture.',
      action: 'declare',
      ontology_version: ontologyVersion,
    }),
  });
  expect(declared.status, await declared.clone().text()).toBe(201);
  const body = (await declared.json()) as {
    declaration: { declaration_sha256: string };
    auto_revalidation_job: { revalidation_job: { urn: string } };
  };
  return {
    declaration_sha256: body.declaration.declaration_sha256,
    auto_job_id: `ontology-impact-skill_area-${body.declaration.declaration_sha256}`,
  };
}

// The cron close-out drives the same create → execute flow the k8s CronJob
// runs over HTTP, but in-process: the scheduled handler calls the api's
// RevalidationUseCase directly over the D1-backed graph. This test invokes
// the handler's runner against the real bindings (migrations run on first
// use) and checks the recorded evidence.
it('runs the scheduled revalidation in-process over D1', async () => {
  const result = await runScheduledRevalidation(env as never);

  expect(result.job_id).toMatch(/^revalidate-cron-/);
  expect(result.created).toBe(true);
  // Empty recertification queue on a fresh instance: the run completes
  // without candidates — the point is that the recorded run exists.
  expect(result.status).toBe('completed');

  const graph = new D1GraphStore(createD1BindingClient(env.DB));
  const jobs = await graph.listNodesByType('REVALIDATION_JOB');
  const job = jobs.find((node) => node.properties['job_id'] === result.job_id);
  expect(job).toBeDefined();
  expect(job?.properties).toMatchObject({
    author: 'revalidation-cron',
    created_by: 'revalidation-cron',
    mode: 'revalidate',
    execution_mode: 'revalidate',
    scope: 'due',
    entity_type: 'all',
    limit: 25,
    status: 'completed',
  });
  expect(result).not.toHaveProperty('ontology_impact_drain');
});

it('drains stale/eligible planned automatic ontology-impact jobs only when explicitly enabled', async () => {
  const graph = await resetGraph();
  await graph.upsertNode({
    urn: 'urn:sg:revalidation-job:ontology-impact-skill_area-stale',
    entity_type: 'REVALIDATION_JOB',
    properties: {
      job_id: 'ontology-impact-skill_area-stale',
      author: 'declaration-actor',
      created_by: 'declaration-actor',
      status: 'planned',
      mode: 'revalidate',
      scope: 'ontology_impact',
      ontology_kind: 'skill_area',
      entity_type: 'all',
      limit: 25,
      origin: 'ontology_current_declaration',
      source_declaration_id: 'stale-declaration',
      source_declaration_urn: 'urn:sg:ontology-current-declaration:skill_area:stale-declaration',
      source_declaration_sha256: 'a'.repeat(64),
      revision: 1,
      created_at: '2026-01-01T00:00:00.000Z',
    },
  });
  const result = await runScheduledRevalidation({
    ...env,
    REVALIDATION_EXECUTE_PLANNED_ONTOLOGY_IMPACT: 'true',
  } as never);
  expect(result.ontology_impact_drain).toMatchObject({
    max_jobs: 25,
    planned_auto_count: 1,
    eligible_count: 0,
    stale_skipped_count: 1,
    attempted_count: 0,
    completed_count: 0,
    failed_count: 0,
    skipped_count: 0,
    deferred_count: 0,
    results: [],
  });
  const stale = await graph.getNode('urn:sg:revalidation-job:ontology-impact-skill_area-stale');
  expect(stale?.properties).toMatchObject({ status: 'planned' });
});

it('drains an eligible current-head automatic job in-process when enabled', async () => {
  const graph = await resetGraph();
  const token = await seedApiToken();
  const declared = await declareCurrentOntology(token, 'cf-drain/v1', ['alpha']);
  const before = await graph.getNode(`urn:sg:revalidation-job:${declared.auto_job_id}`);
  expect(before?.properties).toMatchObject({ status: 'planned', revision: 1 });

  const result = await runScheduledRevalidation({
    ...env,
    REVALIDATION_EXECUTE_PLANNED_ONTOLOGY_IMPACT: 'true',
  } as never);
  expect(result.ontology_impact_drain).toMatchObject({
    planned_auto_count: 1,
    eligible_count: 1,
    stale_skipped_count: 0,
    attempted_count: 1,
    completed_count: 1,
    failed_count: 0,
    skipped_count: 0,
    deferred_count: 0,
    results: [
      {
        job_id: declared.auto_job_id,
        source_declaration_sha256: declared.declaration_sha256,
        outcome: 'completed',
      },
    ],
  });
  const after = await graph.getNode(`urn:sg:revalidation-job:${declared.auto_job_id}`);
  expect(after?.properties).toMatchObject({
    status: 'completed',
    executed_by: 'revalidation-cron',
    execution_mode: 'revalidate',
    current_ontology_declaration_sha256: declared.declaration_sha256,
  });
});

it('rejects the scheduled invocation when a drained job fails and leaves it planned', async () => {
  const graph = await resetGraph();
  const token = await seedApiToken();
  const declared = await declareCurrentOntology(token, 'cf-drain/fail', ['alpha']);
  // Trigger the bounded impact scope guard so candidate selection fails.
  for (let index = 0; index < 101; index += 1) {
    await graph.upsertNode({
      urn: `urn:sg:skill-version:cf-flood-${index}@v1`,
      entity_type: 'SKILL_VERSION',
      properties: {
        skill_key: `cf-flood-${index}`,
        version: 1,
        lifecycle_status: 'certified',
        certification_ontology_version: `cf-bound-${index}`,
      },
    });
  }
  await expect(
    runScheduledRevalidation({
      ...env,
      REVALIDATION_EXECUTE_PLANNED_ONTOLOGY_IMPACT: 'true',
    } as never),
  ).rejects.toThrow('scheduled ontology-impact drain failed for 1 job(s)');
  const job = await graph.getNode(`urn:sg:revalidation-job:${declared.auto_job_id}`);
  expect(job?.properties).toMatchObject({ status: 'planned', revision: 3 });
});

it('fails closed on an invalid scheduled ontology-impact drain flag before creating a job', async () => {
  const graph = await resetGraph();
  const before = await graph.listNodesByType('REVALIDATION_JOB');
  await expect(
    runScheduledRevalidation({
      ...env,
      REVALIDATION_EXECUTE_PLANNED_ONTOLOGY_IMPACT: 'yes',
    } as never),
  ).rejects.toThrow('invalid REVALIDATION_EXECUTE_PLANNED_ONTOLOGY_IMPACT: yes');
  const after = await graph.listNodesByType('REVALIDATION_JOB');
  expect(after).toHaveLength(before.length);
});

it('supports the opt-in scheduled recertify mode over D1', async () => {
  const recertifyEnv = { ...env, REVALIDATION_MODE: 'recertify' };
  const result = await runScheduledRevalidation(recertifyEnv as never);

  expect(result.job_id).toMatch(/^recertify-cron-/);
  expect(result.status).toBe('completed');

  const graph = new D1GraphStore(createD1BindingClient(env.DB));
  const jobs = await graph.listNodesByType('REVALIDATION_JOB');
  const job = jobs.find((node) => node.properties['job_id'] === result.job_id);
  expect(job?.properties).toMatchObject({
    mode: 'recertify',
    execution_mode: 'recertify',
    status: 'completed',
  });
});

it('fails closed on an invalid scheduled revalidation mode', async () => {
  await expect(
    runScheduledRevalidation({ ...env, REVALIDATION_MODE: 'bad' } as never),
  ).rejects.toThrow('invalid REVALIDATION_MODE: bad');
});

it('fails closed on an invalid or conflicting auto-recertify flag before creating a job', async () => {
  const graph = await resetGraph();
  const before = await graph.listNodesByType('REVALIDATION_JOB');
  await expect(
    runScheduledRevalidation({ ...env, REVALIDATION_AUTO_RECERTIFY: 'yes' } as never),
  ).rejects.toThrow('invalid REVALIDATION_AUTO_RECERTIFY: yes');
  await expect(
    runScheduledRevalidation({
      ...env,
      REVALIDATION_MODE: 'recertify',
      REVALIDATION_AUTO_RECERTIFY: 'true',
    } as never),
  ).rejects.toThrow('REVALIDATION_AUTO_RECERTIFY cannot be combined with REVALIDATION_MODE=recertify');
  const after = await graph.listNodesByType('REVALIDATION_JOB');
  expect(after).toHaveLength(before.length);
});

it('runs policy-controlled automatic recertification in-process over D1 when enabled', async () => {
  const graph = await resetGraph();
  const token = await seedApiToken([
    'policies:write',
    'skills:write',
    'agents:write',
    'revalidation:write',
  ]);
  const headers = {
    authorization: `Bearer ${token}`,
    'content-type': 'application/json',
  };
  const policy = await api('/v1/policy-packages', {
    method: 'POST',
    headers,
    body: JSON.stringify({
      policy_version: 'cf-auto-recertify/v1',
      author: 'cf-cron',
      shapes: {
        shapes: [
          {
            id: 'cf-auto-recertify/skill',
            target: { entity_type: 'SKILL_VERSION' },
          },
        ],
      },
      recertification_renewal: {
        auto_renew: true,
        expiry_window_days: 30,
        minimum_days_since_certified: 0,
        require_review: false,
        allowed_entities: ['skill'],
      },
    }),
  });
  expect(policy.status, await policy.clone().text()).toBe(201);
  const draft = await api('/v1/skills/skill%3Acf-auto-recertify/drafts', {
    method: 'POST',
    headers,
    body: JSON.stringify({
      author: 'author',
      artifact: {
        content: '# cf auto recertify\n',
        original_path: 'skills/cf-auto-recertify.md',
      },
      governance: { policy_version: 'cf-auto-recertify/v1' },
    }),
  });
  expect(draft.status, await draft.clone().text()).toBe(200);
  for (const action of ['validate', 'publish']) {
    const step = await api(`/v1/skills/skill%3Acf-auto-recertify/versions/1/${action}`, {
      method: 'POST',
      headers,
      body: JSON.stringify({ author: 'author' }),
    });
    expect(step.status, await step.clone().text()).toBe(200);
  }
  const expiresAt = new Date(Date.now() + 10 * 24 * 60 * 60 * 1000).toISOString();
  const certify = await api('/v1/skills/skill%3Acf-auto-recertify/versions/1/certify', {
    method: 'POST',
    headers,
    body: JSON.stringify({
      author: 'author',
      governance: { certification_expires_at: expiresAt },
    }),
  });
  expect(certify.status, await certify.clone().text()).toBe(200);
  const before = await graph.getNode('urn:sg:skill-version:skill:cf-auto-recertify@v1');
  expect(before?.properties['certification_expires_at']).toBe(expiresAt);

  const result = await runScheduledRevalidation({
    ...env,
    REVALIDATION_AUTO_RECERTIFY: 'true',
  } as never);
  expect(result.auto_recertify_job_id).toBe(
    `auto-recertify-${new Date().toISOString().slice(0, 10)}`,
  );
  expect(result.auto_recertify_drain).toMatchObject({
    planned_auto_count: 1,
    eligible_count: 1,
    attempted_count: 1,
    completed_count: 1,
    failed_count: 0,
    skipped_count: 0,
    results: [
      {
        job_id: result.auto_recertify_job_id,
        outcome: 'completed',
        candidate_count: 1,
        passed_count: 1,
      },
    ],
  });
  const job = await graph.getNode(`urn:sg:revalidation-job:${result.auto_recertify_job_id}`);
  expect(job?.properties).toMatchObject({
    origin: 'auto_recertify',
    scope: 'auto_recertify',
    mode: 'recertify',
    execution_mode: 'recertify',
    status: 'completed',
    passed_count: 1,
  });
  const after = await graph.getNode('urn:sg:skill-version:skill:cf-auto-recertify@v1');
  expect(after?.properties['lifecycle_status']).toBe('certified');
  expect(after?.properties['certification_expires_at']).toBeUndefined();
  expect(after?.properties['certified_at']).not.toBe(before?.properties['certified_at']);
});

it('runs the scheduled webhook drain in-process over D1 (disabled by default)', async () => {
  const result = await runScheduledWebhookDelivery(env as never);
  expect(result).toMatchObject({
    status: 'disabled',
    subscriptions_scanned: 0,
    deliveries_attempted: 0,
  });
});

it('keeps the scheduled workspace expiry sweep disabled by default and fails closed on invalid config', async () => {
  await expect(runScheduledWorkspaceExpiry(env as never)).resolves.toEqual({
    status: 'disabled',
  });
  await expect(
    runScheduledWorkspaceExpiry({
      ...env,
      WORKSPACE_EXPIRY_ENABLED: 'yes',
    } as never),
  ).rejects.toThrow('invalid WORKSPACE_EXPIRY_ENABLED: yes');
  await expect(
    runScheduledWorkspaceExpiry({
      ...env,
      WORKSPACE_EXPIRY_ENABLED: 'true',
      WORKSPACE_EXPIRY_LIMIT: '0',
    } as never),
  ).rejects.toThrow('invalid WORKSPACE_EXPIRY_LIMIT: 0');
  await expect(
    runScheduledWorkspaceExpiry({
      ...env,
      WORKSPACE_EXPIRY_ENABLED: 'true',
      WORKSPACE_EXPIRY_LIMIT: '201',
    } as never),
  ).rejects.toThrow('invalid WORKSPACE_EXPIRY_LIMIT: 201');
});
