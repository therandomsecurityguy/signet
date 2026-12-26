import { describe, expect, it } from 'vitest';
import { createHash, generateKeyPairSync, sign as signBytes, type KeyObject } from 'node:crypto';

import { buildAppDependencies } from '../../src/app/dependencies.js';
import { buildApp } from '../../src/app/server.js';
import { loadEnv } from '../../src/infrastructure/config/env.js';
import type {
  OntologyRecertificationImpactQuery,
  PublishedOntologyImpactItem,
  RegistryOntologyCurrentDeclarations,
  RegistryOntologyCurrentStatus,
  RegistryOntologyRecertificationImpact,
  OntologyRecertificationImpactItem,
  RegistryPublishedOntologyImpactAttention,
} from '../../../registry/application/ports/registry-service.js';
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

type TestDeps = Awaited<ReturnType<typeof buildTestApp>>['deps'];

function currentStatus(
  ontology_kind: RegistryOntologyCurrentStatus['ontology_kind'],
  status: RegistryOntologyCurrentStatus['status'],
  reason?: string,
): RegistryOntologyCurrentStatus {
  return {
    ontology_kind,
    status,
    current_declaration: null,
    current_ontology: null,
    history: [],
    ...(reason ? { reason } : {}),
  };
}

function impactItem(input: {
  publication_urn: string;
  logical_key: string;
  version: number;
  assessment: OntologyRecertificationImpactItem['assessment'];
  reasons: string[];
  reason?: string;
}): OntologyRecertificationImpactItem {
  return {
    publication_urn: input.publication_urn,
    entity_type: 'SKILL_VERSION',
    logical_key: input.logical_key,
    version: input.version,
    lifecycle_status: 'certified',
    certified_at: '2026-12-01T00:00:00.000Z',
    certification_expires_at: null,
    version_ontology_version: 'skill-area:1',
    certification_ontology_version: 'skill-area:1',
    bound_ontology_version: 'skill-area:1',
    certification_policy_version: 'policy:v1',
    certification_evidence_artifact_urn: `urn:sg:artifact:sha256:${'1'.repeat(64)}`,
    certification_evidence_sha256: '1'.repeat(64),
    binding_source: 'exact_certification_snapshot',
    assessment: input.assessment,
    reasons: input.reasons,
    drift_ref: null,
    ...(input.reason ? { reason: input.reason } : {}),
  };
}

function impactReport(input: {
  ontology_kind?: RegistryOntologyRecertificationImpact['ontology_kind'];
  evaluated?: boolean;
  items?: OntologyRecertificationImpactItem[];
  total?: number;
  current?: RegistryOntologyRecertificationImpact['current'];
} = {}): RegistryOntologyRecertificationImpact {
  const items = input.items ?? [];
  const ontologyKind = input.ontology_kind ?? 'skill_area';
  return {
    advisory: true,
    read_only: true,
    automatic_recertification: false,
    evaluated: input.evaluated ?? true,
    ontology_kind: ontologyKind,
    lifecycle: 'certified',
    base_ontology_version: null,
    current: input.current ?? {
      ontology_kind: ontologyKind,
      status: 'declared',
      declaration_sha256: 'd'.repeat(64),
      ontology_package: {
        artifact_urn: `urn:sg:artifact:sha256:${'e'.repeat(64)}`,
        sha256: 'e'.repeat(64),
        ontology_version: ontologyKind === 'registry_shape' ? 'registry-shape:2' : 'skill-area:2',
        ontology_kind: ontologyKind,
        ontology_format: 'legacy-json-v1',
        canonical_rdf_sha256: 'f'.repeat(64),
      },
    },
    counts: {
      scanned_count: items.length,
      skipped_count: 0,
      unbound_count: 0,
      evidence_invalid_count: 0,
      evidence_mismatch_count: items.filter((item) => item.assessment === 'evidence_mismatch').length,
      aligned_count: 0,
      impacted_count: items.filter((item) => item.assessment !== 'evidence_mismatch').length,
      unreadable_count: items.filter((item) => item.assessment === 'ontology_unreadable').length,
    },
    items,
    drift_reports: [],
    total: input.total ?? items.length,
    limit: 200,
    offset: 0,
  };
}

function publishedImpactItem(input: {
  publication_urn: string;
  logical_key: string;
  version: number;
  assessment: PublishedOntologyImpactItem['assessment'];
  reasons: string[];
  reason?: string;
  validation_evidence_artifact_urn?: string;
  bound_ontology_version?: string;
  validated_at?: string;
}): PublishedOntologyImpactItem {
  const reportUrn =
    input.validation_evidence_artifact_urn ?? `urn:sg:artifact:sha256:${'2'.repeat(64)}`;
  return {
    publication_urn: input.publication_urn,
    entity_type: 'SKILL_VERSION',
    logical_key: input.logical_key,
    version: input.version,
    lifecycle_status: 'published',
    published_at: '2026-11-01T00:00:00.000Z',
    version_ontology_version: 'skill-area:1',
    version_policy_version: 'policy:v1',
    validation_policy_version: 'policy:v1',
    validation_policy_package_artifact_urn: `urn:sg:artifact:sha256:${'1'.repeat(64)}`,
    validation_policy_package_sha256: '1'.repeat(64),
    bound_ontology_version: input.bound_ontology_version ?? 'skill-area:1',
    validated_at: input.validated_at ?? '2026-12-02T00:00:00.000Z',
    validation_evidence_artifact_urn: reportUrn,
    validation_evidence_sha256: '2'.repeat(64),
    binding_source: 'exact_validation_report_snapshot',
    assessment: input.assessment,
    reasons: input.reasons,
    drift_ref: null,
    ...(input.reason ? { reason: input.reason } : {}),
  };
}

function publishedAttentionReport(input: {
  ontology_kind?: RegistryPublishedOntologyImpactAttention['ontology_kind'];
  evaluated?: boolean;
  items?: PublishedOntologyImpactItem[];
  total?: number;
  current?: RegistryPublishedOntologyImpactAttention['current'];
  reason?: string;
} = {}): RegistryPublishedOntologyImpactAttention {
  const items = input.items ?? [];
  const ontologyKind = input.ontology_kind ?? 'skill_area';
  return {
    advisory: true,
    read_only: true,
    automatic_recertification: false,
    automatic_certification: false,
    assessment_scope: 'published_validation_report',
    evidence_kind: 'validation_report',
    evaluated: input.evaluated ?? true,
    ontology_kind: ontologyKind,
    current: input.current ?? {
      ontology_kind: ontologyKind,
      status: 'declared',
      declaration_sha256: 'd'.repeat(64),
      ontology_package: {
        artifact_urn: `urn:sg:artifact:sha256:${'e'.repeat(64)}`,
        sha256: 'e'.repeat(64),
        ontology_version: ontologyKind === 'registry_shape' ? 'registry-shape:2' : 'skill-area:2',
        ontology_kind: ontologyKind,
        ontology_format: 'legacy-json-v1',
        canonical_rdf_sha256: 'f'.repeat(64),
      },
    },
    items,
    total: input.total ?? items.length,
    limit: 200,
    scanned_versions: items.length,
    scanned_reports: items.length,
    skipped_reports: 0,
    aligned_reports: 0,
    ...(input.reason ? { reason: input.reason } : {}),
  };
}

function stubOntology(
  deps: TestDeps,
  options: {
    current: () => Promise<RegistryOntologyCurrentDeclarations>;
    impact?: (input: OntologyRecertificationImpactQuery) => Promise<RegistryOntologyRecertificationImpact>;
    publishedAttention?: (input?: {
      limit?: number;
      ontology_kind?: 'skill_area' | 'registry_shape';
      other_kind_evidence?: 'mismatch' | 'omit';
      unreadable_evidence?: 'report' | 'omit';
    }) => Promise<RegistryPublishedOntologyImpactAttention>;
  },
): () => void {
  const originalList = deps.registryCore.listOntologyCurrentDeclarations.bind(deps.registryCore);
  const originalImpact = deps.registryCore.getOntologyRecertificationImpact.bind(deps.registryCore);
  const originalPublishedAttention = deps.registryCore.getPublishedOntologyImpactAttention.bind(
    deps.registryCore,
  );
  deps.registryCore.listOntologyCurrentDeclarations = options.current;
  if (options.impact) {
    deps.registryCore.getOntologyRecertificationImpact = options.impact;
  }
  deps.registryCore.getPublishedOntologyImpactAttention =
    options.publishedAttention ??
    (async (input) =>
      publishedAttentionReport({
        ontology_kind: input?.ontology_kind ?? 'skill_area',
      }));
  return () => {
    deps.registryCore.listOntologyCurrentDeclarations = originalList;
    deps.registryCore.getOntologyRecertificationImpact = originalImpact;
    deps.registryCore.getPublishedOntologyImpactAttention = originalPublishedAttention;
  };
}

describe('operator attention inbox', () => {
  it('returns an ontology current warning and all-ok categories on a fresh registry (reads stay public)', async () => {
    const { app } = await buildTestApp();
    const body = await attentionOf(app);
    expect(body.items).toHaveLength(1);
    expect(body.items[0]).toMatchObject({
      item_id: 'ontology:current_undeclared:skill_area',
      category: 'ontology',
      severity: 'warning',
      reason: 'ontology_current_undeclared',
      subject: 'skill_area',
      title: 'Operator-current skill-area ontology undeclared',
      href: '/v1/ontology-current',
    });
    expect(body.totals).toMatchObject({ total: 1, critical: 0, warning: 1, info: 0, unavailable_categories: 0 });
    expect(body.categories.map((entry) => entry.category)).toEqual([
      'trust_roots',
      'recertification',
      'ontology',
      'reviews',
      'advisories',
      'transparency',
    ]);
    expect(body.categories.every((entry) => entry.status === 'ok')).toBe(true);
    expect(body.categories.find((entry) => entry.category === 'ontology')).toMatchObject({
      status: 'ok',
      critical: 0,
      warning: 1,
      info: 0,
      total: 1,
    });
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
      // Other categories still report ok, including ontology.
      expect(body.categories.filter((entry) => entry.status === 'ok')).toHaveLength(5);
      expect(body.categories.find((entry) => entry.category === 'ontology')).toMatchObject({ status: 'ok' });
    } finally {
      deps.registryCore.listPendingReviews = original;
    }
  });

  it('surfaces invalid operator-current declarations as critical and never calls impact when current is not declared', async () => {
    const { app, deps } = await buildTestApp();
    const calls: OntologyRecertificationImpactQuery[] = [];
    const restore = stubOntology(deps, {
      current: async () => ({
        ontology_current: [
          currentStatus('registry_shape', 'invalid', 'registry_shape declaration chain digest mismatch'),
          currentStatus('skill_area', 'invalid', 'skill_area current target unreadable'),
        ],
      }),
      impact: async (input) => {
        calls.push(input);
        return impactReport();
      },
    });
    try {
      const body = await attentionOf(app, '?category=ontology');
      expect(calls).toEqual([]);
      expect(body.items.map((item) => item.item_id).sort()).toEqual([
        'ontology:current_invalid:registry_shape',
        'ontology:current_invalid:skill_area',
      ]);
      const bySubject = new Map(body.items.map((item) => [item.subject, item]));
      expect(bySubject.get('registry_shape')).toMatchObject({
        category: 'ontology',
        severity: 'critical',
        reason: 'ontology_current_invalid',
        title: 'Operator-current ontology invalid: registry_shape',
        href: '/v1/ontology-current',
      });
      expect(bySubject.get('registry_shape')?.detail).toContain('registry_shape declaration chain digest mismatch');
      expect(bySubject.get('registry_shape')?.detail).toContain('fail closed');
      expect(bySubject.get('skill_area')).toMatchObject({
        category: 'ontology',
        severity: 'critical',
        reason: 'ontology_current_invalid',
        title: 'Operator-current ontology invalid: skill_area',
        href: '/v1/ontology-current',
      });
      expect(bySubject.get('skill_area')?.detail).toContain('skill_area current target unreadable');
      expect(body.categories.find((entry) => entry.category === 'ontology')).toMatchObject({
        status: 'ok',
        critical: 2,
        warning: 0,
        info: 0,
        total: 2,
      });
    } finally {
      restore();
    }
  });

  it('emits only the skill_area warning for undeclared/cleared current declarations and stays quiet for registry_shape', async () => {
    const { app, deps } = await buildTestApp();
    const calls: OntologyRecertificationImpactQuery[] = [];
    const impact = async (input: OntologyRecertificationImpactQuery) => {
      calls.push(input);
      return impactReport();
    };

    let restore = stubOntology(deps, {
      current: async () => ({
        ontology_current: [
          currentStatus('registry_shape', 'undeclared'),
          currentStatus('skill_area', 'undeclared'),
        ],
      }),
      impact,
    });
    try {
      const body = await attentionOf(app, '?category=ontology');
      expect(calls).toEqual([]);
      expect(body.items).toHaveLength(1);
      expect(body.items[0]).toMatchObject({
        item_id: 'ontology:current_undeclared:skill_area',
        category: 'ontology',
        severity: 'warning',
        reason: 'ontology_current_undeclared',
        subject: 'skill_area',
        title: 'Operator-current skill-area ontology undeclared',
        href: '/v1/ontology-current',
      });
      expect(body.items[0]?.detail).toContain('fail closed');
    } finally {
      restore();
    }

    restore = stubOntology(deps, {
      current: async () => ({
        ontology_current: [currentStatus('registry_shape', 'cleared'), currentStatus('skill_area', 'cleared')],
      }),
      impact,
    });
    try {
      const body = await attentionOf(app, '?category=ontology');
      expect(calls).toEqual([]);
      expect(body.items).toHaveLength(1);
      expect(body.items[0]).toMatchObject({
        item_id: 'ontology:current_cleared:skill_area',
        category: 'ontology',
        severity: 'warning',
        reason: 'ontology_current_cleared',
        subject: 'skill_area',
        title: 'Operator-current skill-area ontology cleared',
        href: '/v1/ontology-current',
      });
    } finally {
      restore();
    }
  });

  it('maps declared skill-area impact items, truncation, and the exact impact query', async () => {
    const { app, deps } = await buildTestApp();
    const calls: OntologyRecertificationImpactQuery[] = [];
    const driftUrn = 'urn:sg:skill-version:skill:impact-drift@v1';
    const unreadableUrn = 'urn:sg:skill-version:skill:impact-unreadable@v1';
    const mismatchUrn = 'urn:sg:skill-version:skill:impact-mismatch@v1';
    const restore = stubOntology(deps, {
      current: async () => ({
        ontology_current: [currentStatus('registry_shape', 'undeclared'), currentStatus('skill_area', 'declared')],
      }),
      impact: async (input) => {
        calls.push(input);
        return impactReport({
          items: [
            impactItem({
              publication_urn: driftUrn,
              logical_key: 'skill:impact-drift',
              version: 1,
              assessment: 'drift_detected',
              reasons: [],
            }),
            impactItem({
              publication_urn: unreadableUrn,
              logical_key: 'skill:impact-unreadable',
              version: 2,
              assessment: 'ontology_unreadable',
              reasons: ['bound_ontology_package_unreadable'],
            }),
            impactItem({
              publication_urn: mismatchUrn,
              logical_key: 'skill:impact-mismatch',
              version: 3,
              assessment: 'evidence_mismatch',
              reasons: ['certification_evidence_ontology_mismatch'],
              reason: 'certification evidence fingerprint disagrees',
            }),
          ],
          total: 7,
        });
      },
    });
    const href = '/v1/recertification/ontology-impact?ontology_kind=skill_area';
    try {
      const body = await attentionOf(app, '?category=ontology');
      expect(calls).toEqual([{ ontology_kind: 'skill_area', lifecycle: 'certified', limit: 200 }]);
      expect(body.items.map((item) => item.item_id)).toEqual([
        `ontology:impact:evidence_mismatch:${mismatchUrn}`,
        `ontology:impact:drift_detected:${driftUrn}`,
        `ontology:impact:ontology_unreadable:${unreadableUrn}`,
        'ontology:impact_truncated:skill_area',
      ]);

      const bySubject = new Map(body.items.map((item) => [item.subject, item]));
      expect(bySubject.get(mismatchUrn)).toMatchObject({
        category: 'ontology',
        severity: 'critical',
        reason: 'ontology_impact_evidence_mismatch',
        item_id: `ontology:impact:evidence_mismatch:${mismatchUrn}`,
        title: 'Ontology evidence mismatch: skill:impact-mismatch@v3',
        href,
        occurred_at: '2026-12-01T00:00:00.000Z',
      });
      expect(bySubject.get(mismatchUrn)?.detail).toContain('certified');
      expect(bySubject.get(mismatchUrn)?.detail).toContain('skill-area:1');
      expect(bySubject.get(mismatchUrn)?.detail).toContain('current ontology skill-area:2');
      expect(bySubject.get(mismatchUrn)?.detail).toContain(
        'certification_evidence_ontology_mismatch',
      );
      expect(bySubject.get(mismatchUrn)?.detail).toContain(
        'certification evidence fingerprint disagrees',
      );

      expect(bySubject.get(driftUrn)).toMatchObject({
        severity: 'warning',
        reason: 'ontology_impact_drift_detected',
        title: 'Ontology drift detected: skill:impact-drift@v1',
        href,
      });
      expect(bySubject.get(driftUrn)?.detail).toContain('reasons: drift detected');
      expect(bySubject.get(unreadableUrn)).toMatchObject({
        severity: 'warning',
        reason: 'ontology_impact_ontology_unreadable',
        title: 'Bound ontology unreadable: skill:impact-unreadable@v2',
        href,
      });
      expect(bySubject.get(unreadableUrn)?.detail).toContain('bound_ontology_package_unreadable');

      expect(bySubject.get('skill_area')).toMatchObject({
        item_id: 'ontology:impact_truncated:skill_area',
        category: 'ontology',
        severity: 'info',
        reason: 'ontology_impact_truncated',
        title: 'Ontology impact queue truncated',
        href,
      });
      expect(bySubject.get('skill_area')?.detail).toContain(
        '7 affected certification-bearing versions; showing first 3 (limit 200)',
      );
      expect(body.categories.find((entry) => entry.category === 'ontology')).toMatchObject({
        status: 'ok',
        critical: 1,
        warning: 2,
        info: 1,
        total: 4,
      });
    } finally {
      restore();
    }
  });

  it('aggregates declared registry_shape impact and skips duplicate cross-kind mismatch rows', async () => {
    const { app, deps } = await buildTestApp();
    const calls: OntologyRecertificationImpactQuery[] = [];
    const skillUrn = 'urn:sg:skill-version:skill:shape-skill@v1';
    const shapeUrn = 'urn:sg:skill-version:skill:shape-bound@v1';
    const restore = stubOntology(deps, {
      current: async () => ({
        ontology_current: [
          currentStatus('registry_shape', 'declared'),
          currentStatus('skill_area', 'declared'),
        ],
      }),
      impact: async (input) => {
        calls.push(input);
        if (input.ontology_kind === 'registry_shape') {
          return impactReport({
            ontology_kind: 'registry_shape',
            items: [
              impactItem({
                publication_urn: shapeUrn,
                logical_key: 'skill:shape-bound',
                version: 1,
                assessment: 'drift_detected',
                reasons: ['operator_current_ontology_differs'],
              }),
            ],
            total: 2,
          });
        }
        return impactReport({
          items: [
            impactItem({
              publication_urn: skillUrn,
              logical_key: 'skill:shape-skill',
              version: 1,
              assessment: 'drift_detected',
              reasons: ['operator_current_ontology_differs'],
            }),
            // Legal registry_shape evidence appears as a soft kind mismatch
            // in the skill_area impact; the registry_shape pass covers it.
            impactItem({
              publication_urn: shapeUrn,
              logical_key: 'skill:shape-bound',
              version: 1,
              assessment: 'evidence_mismatch',
              reasons: ['ontology_evidence_kind_mismatch'],
              reason: 'Certification evidence is bound to an ontology kind outside skill_area impact scope.',
            }),
          ],
          total: 2,
        });
      },
    });
    try {
      const body = await attentionOf(app, '?category=ontology');
      expect(calls).toEqual([
        { ontology_kind: 'skill_area', lifecycle: 'certified', limit: 200 },
        { ontology_kind: 'registry_shape', lifecycle: 'certified', limit: 200 },
      ]);
      expect(body.items.map((item) => item.item_id)).toEqual([
        `ontology:impact:drift_detected:${shapeUrn}`,
        `ontology:impact:drift_detected:${skillUrn}`,
        'ontology:impact_truncated:registry_shape',
      ]);
      const bySubject = new Map(body.items.map((item) => [item.subject, item]));
      expect(bySubject.get(shapeUrn)).toMatchObject({
        severity: 'warning',
        reason: 'ontology_impact_drift_detected',
        href: '/v1/recertification/ontology-impact?ontology_kind=registry_shape',
      });
      expect(bySubject.get(shapeUrn)?.detail).toContain('current ontology registry-shape:2');
      expect(bySubject.get(skillUrn)).toMatchObject({
        severity: 'warning',
        title: 'Ontology drift detected: skill:shape-skill@v1',
        href: '/v1/recertification/ontology-impact?ontology_kind=skill_area',
      });
      expect(bySubject.get('registry_shape')).toMatchObject({
        item_id: 'ontology:impact_truncated:registry_shape',
        severity: 'info',
        href: '/v1/recertification/ontology-impact?ontology_kind=registry_shape',
      });
      expect(body.items.some((item) => item.item_id === `ontology:impact:evidence_mismatch:${shapeUrn}`)).toBe(false);
    } finally {
      restore();
    }
  });

  it('does not surface cross-kind mismatches for aligned publications when both kinds are declared', async () => {
    const { app, deps } = await buildTestApp();
    const shapeUrn = 'urn:sg:skill-version:skill:shape-aligned@v1';
    const calls: OntologyRecertificationImpactQuery[] = [];
    const restore = stubOntology(deps, {
      current: async () => ({
        ontology_current: [
          currentStatus('registry_shape', 'declared'),
          currentStatus('skill_area', 'declared'),
        ],
      }),
      impact: async (input) => {
        calls.push(input);
        if (input.ontology_kind === 'registry_shape') {
          // Aligned publications are counted but omitted from impact items.
          return impactReport({ ontology_kind: 'registry_shape', items: [], total: 0 });
        }
        return impactReport({
          items: [
            impactItem({
              publication_urn: shapeUrn,
              logical_key: 'skill:shape-aligned',
              version: 1,
              assessment: 'evidence_mismatch',
              reasons: ['ontology_evidence_kind_mismatch'],
              reason: 'Certification evidence is bound to an ontology kind outside skill_area impact scope.',
            }),
          ],
        });
      },
    });
    try {
      const body = await attentionOf(app, '?category=ontology');
      expect(calls).toEqual([
        { ontology_kind: 'skill_area', lifecycle: 'certified', limit: 200 },
        { ontology_kind: 'registry_shape', lifecycle: 'certified', limit: 200 },
      ]);
      expect(body.items).toEqual([]);
      expect(body.categories.find((entry) => entry.category === 'ontology')).toMatchObject({
        status: 'ok',
        critical: 0,
        warning: 0,
        info: 0,
        total: 0,
      });
    } finally {
      restore();
    }
  });

  it('deduplicates an unreadable bound ontology row across declared kinds', async () => {
    const { app, deps } = await buildTestApp();
    const unreadableUrn = 'urn:sg:skill-version:skill:unreadable-both@v1';
    const calls: OntologyRecertificationImpactQuery[] = [];
    const restore = stubOntology(deps, {
      current: async () => ({
        ontology_current: [
          currentStatus('registry_shape', 'declared'),
          currentStatus('skill_area', 'declared'),
        ],
      }),
      impact: async (input) => {
        calls.push(input);
        return impactReport({
          ontology_kind: input.ontology_kind,
          items: [
            impactItem({
              publication_urn: unreadableUrn,
              logical_key: 'skill:unreadable-both',
              version: 1,
              assessment: 'ontology_unreadable',
              reasons: ['bound_ontology_unreadable'],
            }),
          ],
        });
      },
    });
    try {
      const body = await attentionOf(app, '?category=ontology');
      expect(calls).toEqual([
        { ontology_kind: 'skill_area', lifecycle: 'certified', limit: 200 },
        { ontology_kind: 'registry_shape', lifecycle: 'certified', limit: 200 },
      ]);
      expect(body.items).toHaveLength(1);
      expect(body.items[0]).toMatchObject({
        item_id: `ontology:impact:ontology_unreadable:${unreadableUrn}`,
        severity: 'warning',
        reason: 'ontology_impact_ontology_unreadable',
        href: '/v1/recertification/ontology-impact?ontology_kind=skill_area',
      });
      expect(body.categories.find((entry) => entry.category === 'ontology')).toMatchObject({
        status: 'ok',
        critical: 0,
        warning: 1,
        info: 0,
        total: 1,
      });
    } finally {
      restore();
    }
  });

  it('keeps successful kind items when the other declared kind impact read fails', async () => {
    const { app, deps } = await buildTestApp();
    const driftUrn = 'urn:sg:skill-version:skill:failure-isolated@v1';
    const calls: OntologyRecertificationImpactQuery[] = [];
    const restore = stubOntology(deps, {
      current: async () => ({
        ontology_current: [
          currentStatus('registry_shape', 'declared'),
          currentStatus('skill_area', 'declared'),
        ],
      }),
      impact: async (input) => {
        calls.push(input);
        if (input.ontology_kind === 'registry_shape') {
          throw new Error('registry shape impact store offline');
        }
        return impactReport({
          items: [
            impactItem({
              publication_urn: driftUrn,
              logical_key: 'skill:failure-isolated',
              version: 1,
              assessment: 'drift_detected',
              reasons: ['operator_current_ontology_differs'],
            }),
          ],
        });
      },
    });
    try {
      const body = await attentionOf(app, '?category=ontology');
      expect(calls).toEqual([
        { ontology_kind: 'skill_area', lifecycle: 'certified', limit: 200 },
        { ontology_kind: 'registry_shape', lifecycle: 'certified', limit: 200 },
      ]);
      expect(body.categories.find((entry) => entry.category === 'ontology')).toMatchObject({
        status: 'ok',
        warning: 2,
        total: 2,
      });
      const byId = new Map(body.items.map((item) => [item.item_id, item]));
      expect(byId.get(`ontology:impact:drift_detected:${driftUrn}`)).toBeDefined();
      expect(byId.get('ontology:impact_unavailable:registry_shape')).toMatchObject({
        category: 'ontology',
        severity: 'warning',
        reason: 'ontology_impact_unavailable',
        subject: 'registry_shape',
        title: 'Ontology impact unavailable',
        href: '/v1/recertification/ontology-impact?ontology_kind=registry_shape',
      });
      expect(byId.get('ontology:impact_unavailable:registry_shape')?.detail).toContain(
        'registry shape impact store offline',
      );
    } finally {
      restore();
    }
  });

  it('emits a registry_shape impact-not-evaluated warning when its declared current fails closed', async () => {
    const { app, deps } = await buildTestApp();
    const calls: OntologyRecertificationImpactQuery[] = [];
    const restore = stubOntology(deps, {
      current: async () => ({
        ontology_current: [
          currentStatus('registry_shape', 'declared'),
          currentStatus('skill_area', 'undeclared'),
        ],
      }),
      impact: async (input) => {
        calls.push(input);
        return impactReport({
          ontology_kind: 'registry_shape',
          evaluated: false,
          current: {
            ontology_kind: 'registry_shape',
            status: 'invalid',
            declaration_sha256: null,
            ontology_package: null,
            reason: 'current declaration target unreadable',
          },
        });
      },
    });
    try {
      const body = await attentionOf(app, '?category=ontology');
      expect(calls).toEqual([
        { ontology_kind: 'registry_shape', lifecycle: 'certified', limit: 200 },
      ]);
      const notEvaluated = body.items.find(
        (item) => item.item_id === 'ontology:impact_not_evaluated:registry_shape',
      );
      expect(notEvaluated).toMatchObject({
        category: 'ontology',
        severity: 'warning',
        reason: 'ontology_impact_not_evaluated',
        subject: 'registry_shape',
        title: 'Ontology impact not evaluated',
        href: '/v1/recertification/ontology-impact?ontology_kind=registry_shape',
      });
      expect(notEvaluated?.detail).toContain('operator-current registry_shape ontology is invalid');
      expect(notEvaluated?.detail).toContain('current declaration target unreadable');
      expect(body.items.some((item) => item.item_id === 'ontology:current_undeclared:skill_area')).toBe(true);
    } finally {
      restore();
    }
  });

  it('emits a warning when declared skill-area impact is not evaluated', async () => {
    const { app, deps } = await buildTestApp();
    const calls: OntologyRecertificationImpactQuery[] = [];
    const restore = stubOntology(deps, {
      current: async () => ({
        ontology_current: [currentStatus('registry_shape', 'undeclared'), currentStatus('skill_area', 'declared')],
      }),
      impact: async (input) => {
        calls.push(input);
        return impactReport({
          evaluated: false,
          current: {
            ontology_kind: 'skill_area',
            status: 'invalid',
            declaration_sha256: null,
            ontology_package: null,
            reason: 'current declaration target unreadable',
          },
        });
      },
    });
    try {
      const body = await attentionOf(app, '?category=ontology');
      expect(calls).toEqual([{ ontology_kind: 'skill_area', lifecycle: 'certified', limit: 200 }]);
      expect(body.items).toHaveLength(1);
      expect(body.items[0]).toMatchObject({
        item_id: 'ontology:impact_not_evaluated:skill_area',
        category: 'ontology',
        severity: 'warning',
        reason: 'ontology_impact_not_evaluated',
        subject: 'skill_area',
        title: 'Ontology impact not evaluated',
        href: '/v1/recertification/ontology-impact?ontology_kind=skill_area',
      });
      expect(body.items[0]?.detail).toContain('invalid');
      expect(body.items[0]?.detail).toContain('current declaration target unreadable');
      expect(body.items[0]?.detail).toContain('fail closed');
    } finally {
      restore();
    }
  });

  it('filters ontology items by category and severity', async () => {
    const { app, deps } = await buildTestApp();
    const driftUrn = 'urn:sg:skill-version:skill:filter-drift@v1';
    const unreadableUrn = 'urn:sg:skill-version:skill:filter-unreadable@v1';
    const mismatchUrn = 'urn:sg:skill-version:skill:filter-mismatch@v1';
    const restore = stubOntology(deps, {
      current: async () => ({
        ontology_current: [currentStatus('registry_shape', 'undeclared'), currentStatus('skill_area', 'declared')],
      }),
      impact: async () =>
        impactReport({
          items: [
            impactItem({
              publication_urn: driftUrn,
              logical_key: 'skill:filter-drift',
              version: 1,
              assessment: 'drift_detected',
              reasons: ['added_concepts:foo'],
            }),
            impactItem({
              publication_urn: unreadableUrn,
              logical_key: 'skill:filter-unreadable',
              version: 2,
              assessment: 'ontology_unreadable',
              reasons: ['bound_ontology_package_unreadable'],
            }),
            impactItem({
              publication_urn: mismatchUrn,
              logical_key: 'skill:filter-mismatch',
              version: 3,
              assessment: 'evidence_mismatch',
              reasons: ['certification_evidence_ontology_mismatch'],
            }),
          ],
        }),
    });
    try {
      const all = await attentionOf(app, '?category=ontology');
      expect(all.categories.map((entry) => entry.category)).toEqual(['ontology']);
      expect(all.items.map((item) => item.category)).toEqual(['ontology', 'ontology', 'ontology']);
      expect(all.items.map((item) => item.severity)).toEqual(['critical', 'warning', 'warning']);

      const critical = await attentionOf(app, '?category=ontology&severity=critical');
      expect(critical.items).toHaveLength(1);
      expect(critical.items[0]).toMatchObject({ severity: 'critical', subject: mismatchUrn });
      expect(critical.categories).toEqual([
        { category: 'ontology', status: 'ok', critical: 1, warning: 2, info: 0, total: 3 },
      ]);

      const warnings = await attentionOf(app, '?category=ontology&severity=warning');
      expect(warnings.items.map((item) => item.subject)).toEqual([driftUrn, unreadableUrn]);
    } finally {
      restore();
    }
  });

  it('surfaces published validation-report impact rows, truncation, and canonical drill-down hrefs', async () => {
    const { app, deps } = await buildTestApp();
    const driftUrn = 'urn:sg:skill-version:skill:published-drift@v1';
    const unreadableUrn = 'urn:sg:skill-version:skill:published-unreadable@v1';
    const mismatchUrn = 'urn:sg:skill-version:skill:published-mismatch@v1';
    const reportA = `urn:sg:artifact:sha256:${'a'.repeat(64)}`;
    const reportB = `urn:sg:artifact:sha256:${'b'.repeat(64)}`;
    const reportC = `urn:sg:artifact:sha256:${'c'.repeat(64)}`;
    let publishedLimit: number | undefined;
    let impactCalls = 0;
    const restore = stubOntology(deps, {
      current: async () => ({
        ontology_current: [
          currentStatus('registry_shape', 'undeclared'),
          currentStatus('skill_area', 'declared'),
        ],
      }),
      impact: async () => {
        impactCalls += 1;
        return impactReport();
      },
      publishedAttention: async (input) => {
        publishedLimit = input?.limit;
        return publishedAttentionReport({
          items: [
            publishedImpactItem({
              publication_urn: driftUrn,
              logical_key: 'skill:published-drift',
              version: 1,
              assessment: 'drift_detected',
              reasons: ['operator_current_ontology_differs'],
              validation_evidence_artifact_urn: reportA,
              validated_at: '2026-12-03T00:00:00.000Z',
            }),
            publishedImpactItem({
              publication_urn: unreadableUrn,
              logical_key: 'skill:published-unreadable',
              version: 2,
              assessment: 'ontology_unreadable',
              reasons: ['bound_ontology_unreadable'],
              validation_evidence_artifact_urn: reportB,
              validated_at: '2026-12-04T00:00:00.000Z',
            }),
            publishedImpactItem({
              publication_urn: mismatchUrn,
              logical_key: 'skill:published-mismatch',
              version: 3,
              assessment: 'evidence_mismatch',
              reasons: ['ontology_evidence_package_mismatch'],
              reason: 'validation evidence fingerprint disagrees',
              validation_evidence_artifact_urn: reportC,
              validated_at: '2026-12-05T00:00:00.000Z',
            }),
          ],
          total: 5,
        });
      },
    });
    const publishedHref = (publicationUrn: string, reportUrn: string) => {
      const query = new URLSearchParams({
        ontology_kind: 'skill_area',
        publication_urn: publicationUrn,
        validation_report_artifact_urn: reportUrn,
      });
      return `/v1/recertification/published-ontology-impact?${query.toString()}`;
    };
    try {
      const body = await attentionOf(app, '?category=ontology');
      expect(impactCalls).toBe(1);
      expect(publishedLimit).toBe(200);
      const byId = new Map(body.items.map((item) => [item.item_id, item]));

      const mismatch = byId.get(
        `ontology:published_impact:evidence_mismatch:${mismatchUrn}:${reportC}`,
      );
      expect(mismatch).toMatchObject({
        category: 'ontology',
        severity: 'critical',
        reason: 'ontology_published_impact_evidence_mismatch',
        subject: mismatchUrn,
        title: 'Published validation evidence mismatch: skill:published-mismatch@v3',
        href: publishedHref(mismatchUrn, reportC),
        occurred_at: '2026-12-05T00:00:00.000Z',
      });
      expect(mismatch?.detail).toContain(`Published validation report ${reportC}`);
      expect(mismatch?.detail).toContain('bound ontology skill-area:1');
      expect(mismatch?.detail).toContain('current ontology skill-area:2');
      expect(mismatch?.detail).toContain('reasons: ontology_evidence_package_mismatch');
      expect(mismatch?.detail).toContain('detail: validation evidence fingerprint disagrees');
      expect(mismatch?.detail).toContain('validated at 2026-12-05T00:00:00.000Z');

      const drift = byId.get(
        `ontology:published_impact:drift_detected:${driftUrn}:${reportA}`,
      );
      expect(drift).toMatchObject({
        severity: 'warning',
        reason: 'ontology_published_impact_drift_detected',
        title: 'Published validation drift detected: skill:published-drift@v1',
        href: publishedHref(driftUrn, reportA),
      });
      expect(drift?.detail).toContain('reasons: operator_current_ontology_differs');

      const unreadable = byId.get(
        `ontology:published_impact:ontology_unreadable:${unreadableUrn}:${reportB}`,
      );
      expect(unreadable).toMatchObject({
        severity: 'warning',
        reason: 'ontology_published_impact_ontology_unreadable',
        title: 'Published validation ontology unreadable: skill:published-unreadable@v2',
        href: publishedHref(unreadableUrn, reportB),
      });
      expect(unreadable?.detail).toContain('reasons: bound_ontology_unreadable');

      const truncated = byId.get('ontology:published_impact_truncated:skill_area');
      expect(truncated).toMatchObject({
        category: 'ontology',
        severity: 'info',
        reason: 'ontology_published_impact_truncated',
        subject: 'skill_area',
        title: 'Published validation-report impact truncated',
        href: '/v1/recertification/published-ontology-impact?ontology_kind=skill_area',
      });
      expect(truncated?.detail).toContain(
        '5 affected published validation reports; showing first 3 (limit 200)',
      );
      expect(body.categories.find((entry) => entry.category === 'ontology')).toMatchObject({
        status: 'ok',
        critical: 1,
        warning: 2,
        info: 1,
        total: 4,
      });
    } finally {
      restore();
    }
  });

  it('emits a published validation-report not-evaluated warning when the scan fails closed', async () => {
    const { app, deps } = await buildTestApp();
    const restore = stubOntology(deps, {
      current: async () => ({
        ontology_current: [
          currentStatus('registry_shape', 'undeclared'),
          currentStatus('skill_area', 'declared'),
        ],
      }),
      impact: async () => impactReport(),
      publishedAttention: async () =>
        publishedAttentionReport({
          evaluated: false,
          current: {
            ontology_kind: 'skill_area',
            status: 'invalid',
            declaration_sha256: null,
            ontology_package: null,
            reason: 'current target unreadable',
          },
          reason: 'Current ontology declaration changed during impact evaluation.',
        }),
    });
    try {
      const body = await attentionOf(app, '?category=ontology');
      expect(body.items).toHaveLength(1);
      expect(body.items[0]).toMatchObject({
        item_id: 'ontology:published_impact_not_evaluated:skill_area',
        category: 'ontology',
        severity: 'warning',
        reason: 'ontology_published_impact_not_evaluated',
        subject: 'skill_area',
        title: 'Published validation-report impact not evaluated',
        href: '/v1/ontology-current',
      });
      expect(body.items[0]?.detail).toContain('invalid');
      expect(body.items[0]?.detail).toContain('current target unreadable');
      expect(body.items[0]?.detail).toContain(
        'Current ontology declaration changed during impact evaluation.',
      );
      expect(body.items[0]?.detail).toContain('fail closed');
      expect(body.categories.find((entry) => entry.category === 'ontology')).toMatchObject({
        status: 'ok',
        critical: 0,
        warning: 1,
        info: 0,
        total: 1,
      });
    } finally {
      restore();
    }
  });

  it('keeps certified ontology items and adds a warning when the published-report scan is unavailable', async () => {
    const { app, deps } = await buildTestApp();
    const driftUrn = 'urn:sg:skill-version:skill:certified-survives@v1';
    const restore = stubOntology(deps, {
      current: async () => ({
        ontology_current: [
          currentStatus('registry_shape', 'undeclared'),
          currentStatus('skill_area', 'declared'),
        ],
      }),
      impact: async () =>
        impactReport({
          items: [
            impactItem({
              publication_urn: driftUrn,
              logical_key: 'skill:certified-survives',
              version: 1,
              assessment: 'drift_detected',
              reasons: ['operator_current_ontology_differs'],
            }),
          ],
        }),
      publishedAttention: async () => {
        throw new Error('published validation report store offline');
      },
    });
    try {
      const body = await attentionOf(app, '?category=ontology');
      const byId = new Map(body.items.map((item) => [item.item_id, item]));
      expect(byId.get(`ontology:impact:drift_detected:${driftUrn}`)).toBeDefined();
      const unavailable = byId.get('ontology:published_impact_unavailable:skill_area');
      expect(unavailable).toMatchObject({
        category: 'ontology',
        severity: 'warning',
        reason: 'ontology_published_impact_unavailable',
        subject: 'skill_area',
        title: 'Published validation-report impact unavailable',
        href: '/v1/recertification/published-ontology-impact?ontology_kind=skill_area',
      });
      expect(unavailable?.detail).toContain('published validation report store offline');
      expect(unavailable?.detail).toContain('other ontology items remain available');
      expect(body.categories.find((entry) => entry.category === 'ontology')).toMatchObject({
        status: 'ok',
        critical: 0,
        warning: 2,
        info: 0,
        total: 2,
      });
    } finally {
      restore();
    }
  });

  it('scans published validation reports per declared kind with pre-pagination filtering options', async () => {
    const { app, deps } = await buildTestApp();
    const skillDriftUrn = 'urn:sg:skill-version:skill:published-kind-skill-drift@v1';
    const shapeDriftUrn = 'urn:sg:skill-version:skill:published-kind-shape-drift@v2';
    const reportA = `urn:sg:artifact:sha256:${'a'.repeat(64)}`;
    const reportC = `urn:sg:artifact:sha256:${'c'.repeat(64)}`;
    const calls: Array<{
      limit?: number;
      ontology_kind?: 'skill_area' | 'registry_shape';
      other_kind_evidence?: 'mismatch' | 'omit';
      unreadable_evidence?: 'report' | 'omit';
    }> = [];
    const restore = stubOntology(deps, {
      current: async () => ({
        ontology_current: [
          currentStatus('registry_shape', 'declared'),
          currentStatus('skill_area', 'declared'),
        ],
      }),
      impact: async (input) => impactReport({ ontology_kind: input.ontology_kind }),
      publishedAttention: async (input) => {
        calls.push(input ?? {});
        if (input?.ontology_kind === 'registry_shape') {
          return publishedAttentionReport({
            ontology_kind: 'registry_shape',
            items: [
              publishedImpactItem({
                publication_urn: shapeDriftUrn,
                logical_key: 'skill:published-kind-shape-drift',
                version: 2,
                assessment: 'drift_detected',
                reasons: ['operator_current_ontology_differs'],
                validation_evidence_artifact_urn: reportC,
                bound_ontology_version: 'registry-shape:1',
                validated_at: '2026-12-06T00:00:00.000Z',
              }),
            ],
          });
        }
        return publishedAttentionReport({
          ontology_kind: 'skill_area',
          items: [
            publishedImpactItem({
              publication_urn: skillDriftUrn,
              logical_key: 'skill:published-kind-skill-drift',
              version: 1,
              assessment: 'drift_detected',
              reasons: ['operator_current_ontology_differs'],
              validation_evidence_artifact_urn: reportA,
              validated_at: '2026-12-04T00:00:00.000Z',
            }),
          ],
          total: 2,
        });
      },
    });
    const publishedHref = (
      ontologyKind: 'skill_area' | 'registry_shape',
      publicationUrn: string,
      reportUrn: string,
    ) =>
      `/v1/recertification/published-ontology-impact?${new URLSearchParams({
        ontology_kind: ontologyKind,
        publication_urn: publicationUrn,
        validation_report_artifact_urn: reportUrn,
      }).toString()}`;
    try {
      const body = await attentionOf(app, '?category=ontology');
      expect(calls).toEqual([
        {
          ontology_kind: 'skill_area',
          limit: 200,
          other_kind_evidence: 'omit',
        },
        {
          ontology_kind: 'registry_shape',
          limit: 200,
          other_kind_evidence: 'omit',
          unreadable_evidence: 'omit',
        },
      ]);
      const byId = new Map(body.items.map((item) => [item.item_id, item]));
      expect(
        byId.get(`ontology:published_impact:drift_detected:${shapeDriftUrn}:${reportC}`),
      ).toMatchObject({
        severity: 'warning',
        reason: 'ontology_published_impact_drift_detected',
        href: publishedHref('registry_shape', shapeDriftUrn, reportC),
      });
      expect(
        byId.get(`ontology:published_impact:drift_detected:${skillDriftUrn}:${reportA}`),
      ).toMatchObject({
        severity: 'warning',
        reason: 'ontology_published_impact_drift_detected',
        href: publishedHref('skill_area', skillDriftUrn, reportA),
      });
      expect(byId.get('ontology:published_impact_truncated:skill_area')).toMatchObject({
        category: 'ontology',
        severity: 'info',
        reason: 'ontology_published_impact_truncated',
        subject: 'skill_area',
        href: '/v1/recertification/published-ontology-impact?ontology_kind=skill_area',
      });
      expect(byId.get('ontology:published_impact_truncated:skill_area')?.detail).toContain(
        '2 affected published validation reports; showing first 1 (limit 200)',
      );
      expect(byId.has('ontology:published_impact_truncated:registry_shape')).toBe(false);
    } finally {
      restore();
    }
  });

  it('emits each unreadable published report once across declared ontology kinds', async () => {
    const { app, deps } = await buildTestApp();
    const unreadableUrn = 'urn:sg:skill-version:skill:published-kind-unreadable@v1';
    const reportUrn = `urn:sg:artifact:sha256:${'e'.repeat(64)}`;
    const secondReportUrn = `urn:sg:artifact:sha256:${'f'.repeat(64)}`;
    const calls: Array<{
      ontology_kind?: 'skill_area' | 'registry_shape' | undefined;
      unreadable_evidence?: 'report' | 'omit' | undefined;
    }> = [];
    const restore = stubOntology(deps, {
      current: async () => ({
        ontology_current: [
          currentStatus('registry_shape', 'declared'),
          currentStatus('skill_area', 'declared'),
        ],
      }),
      impact: async (input) => impactReport({ ontology_kind: input.ontology_kind }),
      publishedAttention: async (input) => {
        calls.push({
          ontology_kind: input?.ontology_kind,
          unreadable_evidence: input?.unreadable_evidence,
        });
        if (input?.unreadable_evidence === 'omit') {
          return publishedAttentionReport({
            ontology_kind: input.ontology_kind ?? 'skill_area',
          });
        }
        return publishedAttentionReport({
          ontology_kind: input?.ontology_kind ?? 'skill_area',
          items: [
            publishedImpactItem({
              publication_urn: unreadableUrn,
              logical_key: 'skill:published-kind-unreadable',
              version: 1,
              assessment: 'ontology_unreadable',
              reasons: ['bound_ontology_unreadable'],
              validation_evidence_artifact_urn: reportUrn,
              bound_ontology_version: 'missing-kind/v1',
              validated_at: '2026-12-08T00:00:00.000Z',
            }),
            // A second distinct report on the same version must not be
            // collapsed by cross-kind deduplication.
            publishedImpactItem({
              publication_urn: unreadableUrn,
              logical_key: 'skill:published-kind-unreadable',
              version: 1,
              assessment: 'ontology_unreadable',
              reasons: ['bound_ontology_unreadable'],
              validation_evidence_artifact_urn: secondReportUrn,
              bound_ontology_version: 'missing-kind/v2',
              validated_at: '2026-12-09T00:00:00.000Z',
            }),
          ],
        });
      },
    });
    try {
      const body = await attentionOf(app, '?category=ontology');
      expect(calls).toEqual([
        { ontology_kind: 'skill_area', unreadable_evidence: undefined },
        { ontology_kind: 'registry_shape', unreadable_evidence: 'omit' },
      ]);
      const unreadableItems = body.items.filter(
        (item) => item.reason === 'ontology_published_impact_ontology_unreadable',
      );
      expect(unreadableItems.map((item) => item.item_id).sort()).toEqual([
        `ontology:published_impact:ontology_unreadable:${unreadableUrn}:${reportUrn}`,
        `ontology:published_impact:ontology_unreadable:${unreadableUrn}:${secondReportUrn}`,
      ].sort());
      expect(unreadableItems).toHaveLength(2);
      expect(unreadableItems[0]).toMatchObject({
        severity: 'warning',
        subject: unreadableUrn,
      });
      expect(body.items.some((item) => item.reason === 'ontology_published_impact_truncated')).toBe(
        false,
      );
    } finally {
      restore();
    }
  });

  it('keeps other kind published-report rows when one kind is not evaluated', async () => {
    const { app, deps } = await buildTestApp();
    const shapeDriftUrn = 'urn:sg:skill-version:skill:shape-scan-evaluated@v2';
    const reportUrn = `urn:sg:artifact:sha256:${'b'.repeat(64)}`;
    const calls: Array<{
      ontology_kind?: 'skill_area' | 'registry_shape' | undefined;
      other_kind_evidence?: 'mismatch' | 'omit' | undefined;
      unreadable_evidence?: 'report' | 'omit' | undefined;
    }> = [];
    const restore = stubOntology(deps, {
      current: async () => ({
        ontology_current: [
          currentStatus('registry_shape', 'declared'),
          currentStatus('skill_area', 'declared'),
        ],
      }),
      impact: async (input) => impactReport({ ontology_kind: input.ontology_kind }),
      publishedAttention: async (input) => {
        calls.push({
          ontology_kind: input?.ontology_kind,
          other_kind_evidence: input?.other_kind_evidence,
          unreadable_evidence: input?.unreadable_evidence,
        });
        if (input?.ontology_kind === 'skill_area') {
          return publishedAttentionReport({
            ontology_kind: 'skill_area',
            evaluated: false,
            current: {
              ontology_kind: 'skill_area',
              status: 'invalid',
              declaration_sha256: null,
              ontology_package: null,
              reason: 'skill_area current target unreadable',
            },
            reason: 'Current ontology declaration changed during impact evaluation.',
          });
        }
        return publishedAttentionReport({
          ontology_kind: 'registry_shape',
          items: [
            publishedImpactItem({
              publication_urn: shapeDriftUrn,
              logical_key: 'skill:shape-scan-evaluated',
              version: 2,
              assessment: 'drift_detected',
              reasons: ['operator_current_ontology_differs'],
              validation_evidence_artifact_urn: reportUrn,
              bound_ontology_version: 'registry-shape:1',
              validated_at: '2026-12-10T00:00:00.000Z',
            }),
          ],
        });
      },
    });
    try {
      const body = await attentionOf(app, '?category=ontology');
      // The first scan did not evaluate, so the second must not omit unreadable
      // evidence; it still hides cross-kind mismatches because both are declared.
      expect(calls).toEqual([
        {
          ontology_kind: 'skill_area',
          other_kind_evidence: 'omit',
          unreadable_evidence: undefined,
        },
        {
          ontology_kind: 'registry_shape',
          other_kind_evidence: 'omit',
          unreadable_evidence: undefined,
        },
      ]);
      const byId = new Map(body.items.map((item) => [item.item_id, item]));
      expect(
        byId.get(`ontology:published_impact:drift_detected:${shapeDriftUrn}:${reportUrn}`),
      ).toBeDefined();
      expect(byId.get('ontology:published_impact_not_evaluated:skill_area')).toMatchObject({
        category: 'ontology',
        severity: 'warning',
        reason: 'ontology_published_impact_not_evaluated',
        subject: 'skill_area',
        href: '/v1/ontology-current',
      });
    } finally {
      restore();
    }
  });

  it('keeps one kind published-report scan when the other kind scan is unavailable', async () => {
    const { app, deps } = await buildTestApp();
    const shapeDriftUrn = 'urn:sg:skill-version:skill:shape-scan-survives@v2';
    const reportUrn = `urn:sg:artifact:sha256:${'d'.repeat(64)}`;
    const restore = stubOntology(deps, {
      current: async () => ({
        ontology_current: [
          currentStatus('registry_shape', 'declared'),
          currentStatus('skill_area', 'declared'),
        ],
      }),
      impact: async (input) => impactReport({ ontology_kind: input.ontology_kind }),
      publishedAttention: async (input) => {
        if (input?.ontology_kind === 'skill_area') {
          throw new Error('skill-area report scan offline');
        }
        return publishedAttentionReport({
          ontology_kind: 'registry_shape',
          items: [
            publishedImpactItem({
              publication_urn: shapeDriftUrn,
              logical_key: 'skill:shape-scan-survives',
              version: 2,
              assessment: 'drift_detected',
              reasons: ['operator_current_ontology_differs'],
              validation_evidence_artifact_urn: reportUrn,
              bound_ontology_version: 'registry-shape:1',
              validated_at: '2026-12-07T00:00:00.000Z',
            }),
          ],
        });
      },
    });
    try {
      const body = await attentionOf(app, '?category=ontology');
      const byId = new Map(body.items.map((item) => [item.item_id, item]));
      expect(
        byId.get(`ontology:published_impact:drift_detected:${shapeDriftUrn}:${reportUrn}`),
      ).toBeDefined();
      expect(byId.get('ontology:published_impact_unavailable:skill_area')).toMatchObject({
        category: 'ontology',
        severity: 'warning',
        reason: 'ontology_published_impact_unavailable',
        subject: 'skill_area',
        title: 'Published validation-report impact unavailable',
        href: '/v1/recertification/published-ontology-impact?ontology_kind=skill_area',
      });
      expect(
        byId.get('ontology:published_impact_unavailable:skill_area')?.detail,
      ).toContain('skill-area report scan offline');
      expect(byId.get('ontology:published_impact_unavailable:skill_area')?.detail).toContain(
        'other ontology items remain available',
      );
    } finally {
      restore();
    }
  });

  it('does not scan published validation reports without a declared skill_area current', async () => {
    const { app, deps } = await buildTestApp();
    let called = false;
    const restore = stubOntology(deps, {
      current: async () => ({
        ontology_current: [
          currentStatus('registry_shape', 'undeclared'),
          currentStatus('skill_area', 'undeclared'),
        ],
      }),
      impact: async () => impactReport(),
      publishedAttention: async () => {
        called = true;
        return publishedAttentionReport();
      },
    });
    try {
      const body = await attentionOf(app, '?category=ontology');
      expect(called).toBe(false);
      expect(body.items.map((item) => item.item_id)).toEqual([
        'ontology:current_undeclared:skill_area',
      ]);
    } finally {
      restore();
    }
  });

  it('degrades ontology to unavailable when the impact source fails while other categories stay ok', async () => {
    const { app, deps } = await buildTestApp();
    const restore = stubOntology(deps, {
      current: async () => ({
        ontology_current: [currentStatus('registry_shape', 'undeclared'), currentStatus('skill_area', 'declared')],
      }),
      impact: async () => {
        throw new Error('ontology impact store offline');
      },
    });
    try {
      const body = await attentionOf(app);
      const ontology = body.categories.find((entry) => entry.category === 'ontology');
      expect(ontology).toMatchObject({
        status: 'unavailable',
        critical: 0,
        warning: 0,
        info: 0,
        total: 0,
        error: 'ontology impact store offline',
      });
      expect(body.totals.unavailable_categories).toBe(1);
      expect(body.categories.filter((entry) => entry.status === 'ok')).toHaveLength(5);
    } finally {
      restore();
    }
  });

  it('degrades ontology to unavailable when the current declarations source fails', async () => {
    const { app, deps } = await buildTestApp();
    const restore = stubOntology(deps, {
      current: async () => {
        throw new Error('ontology current store offline');
      },
    });
    try {
      const body = await attentionOf(app, '?category=ontology');
      expect(body.items).toEqual([]);
      expect(body.categories).toEqual([
        {
          category: 'ontology',
          status: 'unavailable',
          critical: 0,
          warning: 0,
          info: 0,
          total: 0,
          error: 'ontology current store offline',
        },
      ]);
      expect(body.totals.unavailable_categories).toBe(1);
    } finally {
      restore();
    }
  });
});
