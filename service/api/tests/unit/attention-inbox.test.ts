import { describe, expect, it } from 'vitest';
import { createHash, generateKeyPairSync, sign as signBytes, type KeyObject } from 'node:crypto';

import { buildAppDependencies } from '../../src/app/dependencies.js';
import { buildApp } from '../../src/app/server.js';
import { loadEnv } from '../../src/infrastructure/config/env.js';
import { canonicalJsonString } from '../../../registry/application/services/canonical-json.js';
import { skillVersionUrn } from '../../../registry/domain/signet/db/graph/freeform/registry/urn.js';

async function buildTestApp() {
  const env = loadEnv({
    NODE_ENV: 'test',
    LOG_LEVEL: 'silent',
    DATABASE_URL: ':memory:',
    REGISTRY_GRAPH_BACKEND: 'memory',
  });
  const deps = buildAppDependencies(env);
  await deps.ready();
  const { token } = await deps.apiKeys.create({ owner_label: 'Attention Reader' });
  return { app: buildApp(deps), token, deps };
}

type TestApp = ReturnType<typeof buildApp>;

function authHeaders(token: string) {
  return { 'content-type': 'application/json', Authorization: `Bearer ${token}` };
}

const DAY_MS = 24 * 60 * 60 * 1000;
const daysAgoIso = (days: number) => new Date(Date.now() - days * DAY_MS).toISOString();
const daysAheadIso = (days: number) => new Date(Date.now() + days * DAY_MS).toISOString();

async function registerKey(
  app: TestApp,
  token: string,
  keyRef: string,
  extra: Record<string, unknown> = {},
): Promise<KeyObject> {
  const { publicKey, privateKey } = generateKeyPairSync('ed25519');
  const create = await app.request('/v1/public-keys', {
    method: 'POST',
    headers: authHeaders(token),
    body: JSON.stringify({
      key_ref: keyRef,
      algorithm: 'ed25519',
      public_key_pem: publicKey.export({ type: 'spki', format: 'pem' }).toString(),
      owner: 'security-team',
      ...extra,
    }),
  });
  expect(create.status).toBe(201);
  return privateKey;
}

async function publishSkill(app: TestApp, token: string, skillKey: string): Promise<string> {
  const content = `# ${skillKey}\nAttention inbox fixture.\n`;
  const draft = await app.request(`/v1/skills/${encodeURIComponent(skillKey)}/drafts`, {
    method: 'POST',
    headers: authHeaders(token),
    body: JSON.stringify({
      author: 'governance-team',
      artifact: { content, original_path: `skills/${skillKey}.md` },
    }),
  });
  expect([200, 201]).toContain(draft.status);
  for (const action of ['validate', 'publish']) {
    const step = await app.request(`/v1/skills/${encodeURIComponent(skillKey)}/versions/1/${action}`, {
      method: 'POST',
      headers: authHeaders(token),
      body: JSON.stringify({ author: 'governance-team' }),
    });
    expect(step.status).toBe(200);
  }
  return createHash('sha256').update(Buffer.from(content, 'utf8')).digest('hex');
}

type AttentionBody = {
  evaluated_at: string;
  items: Array<{
    item_id: string;
    category: string;
    severity: string;
    reason: string;
    subject: string;
    title: string;
    detail: string;
    href: string;
    occurred_at?: string;
  }>;
  categories: Array<{ category: string; status: string; critical: number; warning: number; info: number; total: number; error?: string }>;
  totals: { critical: number; warning: number; info: number; total: number; unavailable_categories: number };
};

async function attentionOf(app: TestApp, query = ''): Promise<AttentionBody> {
  const res = await app.request(`/v1/attention${query}`);
  expect(res.status).toBe(200);
  return (await res.json()) as AttentionBody;
}

describe('operator attention inbox', () => {
  it('returns an empty, fully-ok inbox on a fresh registry (reads stay public)', async () => {
    const { app } = await buildTestApp();
    const body = await attentionOf(app);
    expect(body.items).toEqual([]);
    expect(body.totals).toMatchObject({ total: 0, critical: 0, warning: 0, info: 0, unavailable_categories: 0 });
    expect(body.categories.map((entry) => entry.category)).toEqual([
      'trust_roots',
      'recertification',
      'reviews',
      'advisories',
      'transparency',
    ]);
    expect(body.categories.every((entry) => entry.status === 'ok')).toBe(true);
  });

  it('aggregates trust roots, pending reviews, recertification, advisories, and transparency disagreements', async () => {
    const { app, token, deps } = await buildTestApp();

    // Trust roots: one expiring soon, one revoked.
    await registerKey(app, token, 'kms://attention/expiring', { valid_to: daysAheadIso(5) });
    const revokedKey = await registerKey(app, token, 'kms://attention/revoked');
    const revoke = await app.request('/v1/public-keys/kms%3A%2F%2Fattention%2Frevoked/revoke', {
      method: 'POST',
      headers: authHeaders(token),
      body: JSON.stringify({ author: 'security-team', reason: 'compromised' }),
    });
    expect(revoke.status).toBe(200);
    void revokedKey;

    // A published skill awaiting human review.
    await publishSkill(app, token, 'skill:attention-review');

    // A certified skill aged into the recertification queue.
    await publishSkill(app, token, 'skill:attention-stale');
    const certify = await app.request('/v1/skills/skill%3Aattention-stale/versions/1/certify', {
      method: 'POST',
      headers: authHeaders(token),
      body: JSON.stringify({ author: 'governance-team' }),
    });
    expect(certify.status).toBe(200);
    const staleUrn = skillVersionUrn('skill:attention-stale', 1);
    const node = await deps.graph.getNode(staleUrn);
    expect(node).toBeTruthy();
    const aged = { ...node!.properties };
    for (const key of ['certified_at', 'revalidated_at', 'published_at', 'validated_at']) {
      if (typeof aged[key] === 'string') aged[key] = daysAgoIso(400);
    }
    await deps.graph.upsertNode({ urn: staleUrn, entity_type: node!.entity_type, properties: aged });

    // A report-mode advisory with a live match (needs a human decision).
    const artifactSha = await publishSkill(app, token, 'skill:attention-advisory');
    const advisoryKey = await registerKey(app, token, 'adv://attention/keys/team');
    const advisory = {
      advisory_id: 'GHSA-attention-0001',
      source: 'ghsa',
      severity: 'critical',
      summary: 'fixture advisory needing a revocation decision',
      affected: { artifact_sha256: [artifactSha] },
    };
    const signature = `base64:${signBytes(null, Buffer.from(canonicalJsonString(advisory), 'utf8'), advisoryKey).toString('base64')}`;
    const ingest = await app.request('/v1/advisories', {
      method: 'POST',
      headers: authHeaders(token),
      body: JSON.stringify({ advisory, signer: 'security-team', key_ref: 'adv://attention/keys/team', algorithm: 'ed25519', signature }),
    });
    expect(ingest.status).toBe(200);

    // A transparency log with a conflicting observation (disagreement).
    const checkpointKey = await registerKey(app, token, 'kms://attention/checkpoint');
    const createLog = await app.request('/v1/transparency-logs', {
      method: 'POST',
      headers: authHeaders(token),
      body: JSON.stringify({
        log_id: 'attention-log',
        origin: 'attention-log',
        checkpoint_key_ref: 'kms://attention/checkpoint',
        log_type: 'tessera',
        witness_quorum: 0,
      }),
    });
    expect(createLog.status).toBe(201);
    const leaf = createHash('sha256').update(Buffer.concat([Buffer.from([0x00]), Buffer.from('entry-1', 'utf8')])).digest();
    const root = `base64:${leaf.toString('base64')}`;
    const bodyOne = `attention-log\n1\n${root}\n`;
    const sigOne = `base64:${signBytes(null, Buffer.from(bodyOne, 'utf8'), checkpointKey).toString('base64')}`;
    const checkpoint = await app.request('/v1/transparency-logs/attention-log/checkpoints', {
      method: 'POST',
      headers: authHeaders(token),
      body: JSON.stringify({ checkpoint_body: bodyOne, checkpoint_signature: sigOne }),
    });
    expect(checkpoint.status).toBe(200);
    const altLeaf = createHash('sha256').update(Buffer.concat([Buffer.from([0x00]), Buffer.from('entry-1-alt', 'utf8')])).digest();
    const altRoot = `base64:${altLeaf.toString('base64')}`;
    const bodyAlt = `attention-log\n1\n${altRoot}\n`;
    const sigAlt = `base64:${signBytes(null, Buffer.from(bodyAlt, 'utf8'), checkpointKey).toString('base64')}`;
    const observation = await app.request('/v1/transparency-logs/attention-log/observations', {
      method: 'POST',
      headers: authHeaders(token),
      body: JSON.stringify({
        checkpoint_body: bodyAlt,
        checkpoint_signature: sigAlt,
        observed_from_type: 'peer',
        observed_from_id: 'observer-x',
      }),
    });
    expect(observation.status).toBe(200);

    const body = await attentionOf(app);
    const byReason = new Map(body.items.map((item) => [`${item.category}:${item.reason}`, item]));

    expect(byReason.get('trust_roots:expiring_soon')).toMatchObject({
      severity: 'warning',
      subject: 'kms://attention/expiring',
      href: '/v1/public-keys/trust-root-posture',
    });
    expect(byReason.get('trust_roots:revoked')).toMatchObject({
      severity: 'critical',
      subject: 'kms://attention/revoked',
    });
    expect(byReason.get('reviews:review_pending')).toMatchObject({
      severity: 'warning',
      subject: skillVersionUrn('skill:attention-review', 1),
      href: '/v1/reviews/pending',
    });
    const recert = body.items.find((item) => item.category === 'recertification' && item.subject === staleUrn);
    expect(recert).toMatchObject({ severity: 'warning', reason: 'recertification_due', href: '/v1/recertification/queue' });
    expect(byReason.get('advisories:advisory_action_required')).toMatchObject({
      severity: 'critical',
      subject: 'GHSA-attention-0001',
      href: '/v1/advisories/GHSA-attention-0001',
    });
    const disagreement = body.items.find((item) => item.category === 'transparency' && item.reason.startsWith('disagreement_'));
    expect(disagreement).toMatchObject({ severity: 'critical', subject: 'attention-log' });

    // Severity-first ordering: every critical precedes every warning/info.
    const severities = body.items.map((item) => item.severity);
    const rank = { critical: 0, warning: 1, info: 2 } as Record<string, number>;
    for (let i = 1; i < severities.length; i += 1) {
      expect(rank[severities[i]!]!).toBeGreaterThanOrEqual(rank[severities[i - 1]!]!);
    }
    // Totals agree with the item list; no category is unavailable.
    expect(body.totals.total).toBe(body.items.length);
    expect(body.totals.critical).toBe(severities.filter((s) => s === 'critical').length);
    expect(body.totals.unavailable_categories).toBe(0);
    // Deterministic ids.
    expect(new Set(body.items.map((item) => item.item_id)).size).toBe(body.items.length);
  });

  it('filters by category and severity and forwards the expiry window', async () => {
    const { app, token } = await buildTestApp();
    await registerKey(app, token, 'kms://attention/window', { valid_to: daysAheadIso(10) });
    await publishSkill(app, token, 'skill:attention-filter');

    // Default 30-day window sees the key; a 3-day window does not.
    const wide = await attentionOf(app, '?category=trust_roots');
    expect(wide.items.some((item) => item.subject === 'kms://attention/window')).toBe(true);
    const narrow = await attentionOf(app, '?category=trust_roots&expiring_within_days=3');
    expect(narrow.items).toEqual([]);
    expect(narrow.categories).toHaveLength(1);

    const criticalOnly = await attentionOf(app, '?severity=critical');
    expect(criticalOnly.items.every((item) => item.severity === 'critical')).toBe(true);
    // Category summaries still report the full source counts.
    const reviews = criticalOnly.categories.find((entry) => entry.category === 'reviews');
    expect(reviews?.total).toBe(1);
    expect(reviews?.warning).toBe(1);

    const invalid = await app.request('/v1/attention?category=bogus');
    expect(invalid.status).toBe(400);
    await expect(invalid.json()).resolves.toMatchObject({ error: { code: 'VALIDATION_ERROR' } });
  });

  it('degrades a failing source to unavailable without failing the inbox', async () => {
    const { app, deps } = await buildTestApp();
    const original = deps.registryCore.listPendingReviews.bind(deps.registryCore);
    deps.registryCore.listPendingReviews = async () => {
      throw new Error('review store offline');
    };
    try {
      const body = await attentionOf(app);
      const reviews = body.categories.find((entry) => entry.category === 'reviews');
      expect(reviews).toMatchObject({ status: 'unavailable', total: 0, error: 'review store offline' });
      expect(body.totals.unavailable_categories).toBe(1);
      // Other categories still report ok.
      expect(body.categories.filter((entry) => entry.status === 'ok')).toHaveLength(4);
    } finally {
      deps.registryCore.listPendingReviews = original;
    }
  });
});