import { describe, expect, it } from 'vitest';

import { buildApp } from '../src/server/app.js';
import type { Env } from '../src/server/config/env.js';
import {
  HttpRegistryApiClient,
  RegistryApiError,
  type GovernanceTransparencyComparison,
  type RegistryApiClient,
  type TransparencyLogCheckpoint,
  type TransparencyLogDetails,
  type TransparencyLogSummary,
  type TransparencyLogTimeline,
  type TransparencyLogVerification,
  type TransparencyWitnessCoverage,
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

const checkpointSha = 'b'.repeat(64);
const rightCheckpointSha = 'c'.repeat(64);

const summaryFixture: TransparencyLogSummary = {
  log_urn: 'urn:sg:transparency-log:sg-main-log',
  log_id: 'sg-main-log',
  origin: 'sg-main-log',
  checkpoint_key_ref: 'kms://registry/checkpoint',
  trust_status: 'trusted',
};

const currentCheckpoint: TransparencyLogCheckpoint = {
  checkpoint_artifact_urn: `urn:sg:artifact:sha256:${checkpointSha}`,
  sha256: checkpointSha,
  tree_size: 2,
  root_hash: 'base64:root-two',
  checkpoint_body: 'sg-main-log\n2\nbase64:root-two\n',
  checkpoint_signature: 'base64:sig-two',
  checkpoint_signature_valid: true,
  append_only_verified: true,
  witness_quorum_satisfied: true,
};

const detailsFixture: TransparencyLogDetails = {
  transparency_log: {
    urn: 'urn:sg:transparency-log:sg-main-log',
    properties: {
      log_id: 'sg-main-log',
      origin: 'sg-main-log',
      checkpoint_key_ref: 'kms://registry/checkpoint',
      trust_status: 'trusted',
      witness_quorum: 1,
      created_at: '2026-12-01T00:00:00.000Z',
    },
  },
  checkpoint_key: {
    key_urn: 'urn:sg:public-key:checkpoint',
    key_ref: 'kms://registry/checkpoint',
  },
  current_checkpoint: currentCheckpoint,
  checkpoints: [currentCheckpoint],
  witnesses: [
    {
      witness_urn: 'urn:sg:transparency-witness:witness-alpha',
      witness_id: 'witness-alpha',
      key_ref: 'kms://witness/alpha',
      trust_status: 'trusted',
    },
  ],
};

const emptyCheckpointChain: TransparencyLogVerification['checkpoint_chain'] = {
  status: 'empty',
  verified: false,
  total_checkpoints: 0,
  body_bindings_verified: false,
  checkpoint_signatures_verified: null,
  consistency_links_verified: true,
  entries: [],
  links: [],
};

const verifiedCheckpointChain: TransparencyLogVerification['checkpoint_chain'] = {
  status: 'verified',
  verified: true,
  total_checkpoints: 1,
  body_bindings_verified: true,
  checkpoint_signatures_verified: true,
  consistency_links_verified: true,
  entries: [
    {
      checkpoint_artifact_urn: currentCheckpoint.checkpoint_artifact_urn,
      tree_size: currentCheckpoint.tree_size,
      root_hash: currentCheckpoint.root_hash,
      body_binding_verified: true,
      checkpoint_signature_verified: true,
    },
  ],
  links: [],
};

const verificationFixture: TransparencyLogVerification = {
  transparency_log: {
    transparency_log: detailsFixture.transparency_log,
    checkpoint_key: {
      key_urn: 'urn:sg:public-key:checkpoint',
      key_ref: 'kms://registry/checkpoint',
    },
    current_checkpoint: currentCheckpoint,
    witnesses: detailsFixture.witnesses,
  },
  checkpoint_signature_valid: true,
  checkpoint_consistency_verified: true,
  trusted_checkpoint_key_resolved: true,
  witness_quorum_required: 1,
  witness_quorum_met: true,
  witness_checks: [
    {
      witness_id: 'witness-alpha',
      trusted_witness_resolved: true,
      trusted_key_resolved: true,
      signature_valid: true,
      note_cosignature_verified: true,
      verification_status: 'verified',
    },
  ],
  checkpoint_chain: verifiedCheckpointChain,
  checkpoint_history: [currentCheckpoint],
  observations: [{ observation_artifact_urn: 'urn:sg:artifact:sha256:observation' }],
  observation_provenance: [
    {
      source_key: 'peer:peer-beta',
      observed_from_type: 'peer',
      observed_from_id: 'peer-beta',
      observations: 2,
      distinct_roots: 1,
      tree_sizes: [1, 2],
      min_tree_size: 1,
      max_tree_size: 2,
      latest_tree_size: 2,
      latest_root_hash: 'base64:root-alt',
      latest_observed_at: '2026-12-21T01:00:00.000Z',
      latest_observation_artifact_urn: 'urn:sg:artifact:sha256:observation',
      source_channels: ['peer-fetch'],
      observer_ids: ['collector-1'],
      observer_types: ['system'],
      max_relay_hop_count: 1,
      conflicting_tree_sizes: [2],
      equivocation_detected: false,
      regression_detected: false,
    },
  ],
  split_view: {
    status: 'conflicting_roots',
    checkpoints: 1,
    observations: 2,
    evidence_sources: 2,
    observation_sources: 1,
    distinct_roots: 2,
    conflicting_tree_sizes: [2],
    conflicting_sources: ['log:sg-main-log', 'peer:peer-beta'],
    equivocating_sources: [],
    regressing_sources: [],
    witness_equivocation_ids: [],
    disagreement_kinds: ['same_size_different_root'],
  },
  disagreements: [
    {
      disagreement_id: 'disagreement-1',
      log_id: 'sg-main-log',
      kind: 'same_size_different_root',
      left_checkpoint_artifact_urn: `urn:sg:artifact:sha256:${checkpointSha}`,
      right_checkpoint_artifact_urn: `urn:sg:artifact:sha256:${rightCheckpointSha}`,
      reason: 'Same tree size with different root hashes.',
      occurred_at: '2026-12-21T01:00:00.000Z',
      tree_size: 2,
      source_ids: ['peer-beta'],
    },
  ],
  gossip_events: [{ gossip_event_urn: 'urn:sg:transparency-gossip:1' }],
  verification_status: 'verified',
};

const timelineFixture: TransparencyLogTimeline = {
  events: [
    {
      event_id: 'event-checkpoint-2',
      kind: 'checkpoint',
      occurred_at: '2026-12-20T00:00:00.000Z',
      summary: 'Checkpoint tree size 2 recorded.',
      related_urns: [`urn:sg:artifact:sha256:${checkpointSha}`],
    },
    {
      event_id: 'event-disagreement-1',
      kind: 'disagreement',
      occurred_at: '2026-12-21T01:00:00.000Z',
      summary: 'Same-size root disagreement detected.',
      related_urns: [],
    },
  ],
};

const witnessCoverageFixture: TransparencyWitnessCoverage = {
  totals: { logs: 2, witnesses: 2, cross_log_witnesses: 1 },
  witnesses: [
    {
      witness_id: 'witness-alpha',
      trust_status: 'trusted',
      logs: [
        {
          log_id: 'sg-main-log',
          log_trust_status: 'trusted',
          checkpoints_witnessed: 2,
          last_witnessed_at: '2026-12-20T00:00:00.000Z',
        },
        {
          log_id: 'sg-report-log',
          log_trust_status: 'trusted',
          checkpoints_witnessed: 1,
          last_witnessed_at: '2026-12-19T00:00:00.000Z',
        },
      ],
      logs_witnessed: 2,
      checkpoints_witnessed: 3,
      last_witnessed_at: '2026-12-20T00:00:00.000Z',
      scoring: {
        score: 82.5,
        components: { breadth: 1, participation: 0.75, recency: 0.9 },
        weights: { breadth: 0.4, participation: 0.35, recency: 0.25 },
        evidence: {
          logs_attached: 2,
          logs_total: 2,
          logs_witnessed: 2,
          checkpoints_witnessed: 3,
          checkpoints_available: 4,
          last_witnessed_at: '2026-12-20T00:00:00.000Z',
          newest_checkpoint_at: '2026-12-20T00:00:00.000Z',
        },
      },
    },
    {
      witness_id: 'witness-beta',
      trust_status: 'trusted',
      logs: [{ log_id: 'sg-main-log', log_trust_status: 'trusted', checkpoints_witnessed: 1 }],
      logs_witnessed: 1,
      checkpoints_witnessed: 1,
    },
  ],
};

const witnessCoverageWithoutScoring: TransparencyWitnessCoverage = {
  totals: witnessCoverageFixture.totals,
  witnesses: witnessCoverageFixture.witnesses.map((witness) => ({
    witness_id: witness.witness_id,
    ...(witness.trust_status !== undefined ? { trust_status: witness.trust_status } : {}),
    logs: witness.logs,
    logs_witnessed: witness.logs_witnessed,
    checkpoints_witnessed: witness.checkpoints_witnessed,
    ...(witness.last_witnessed_at !== undefined
      ? { last_witnessed_at: witness.last_witnessed_at }
      : {}),
  })),
};

const comparisonFixture: GovernanceTransparencyComparison = {
  log_id: 'sg-main-log',
  internal_tree_size: 5,
  companion_tree_size: 5,
  internal_events_anchored: 5,
  missing_anchors: [],
  missing_anchor_count: 0,
  companion_records_verified: 5,
  companion_record_mismatches: [],
  status: 'consistent',
  compared_at: '2026-12-21T02:00:00.000Z',
};

type ListOptions = { limit?: number; offset?: number };
type CoverageOptions = { includeScoring?: boolean };

function makeTransparencyApp(
  options: {
    list?: (
      opts?: ListOptions,
    ) => Promise<{ transparency_logs: TransparencyLogSummary[] }>;
    getLog?: (logId: string) => Promise<TransparencyLogDetails>;
    getVerification?: (logId: string) => Promise<TransparencyLogVerification>;
    getTimeline?: (logId: string) => Promise<TransparencyLogTimeline>;
    getCoverage?: (opts?: CoverageOptions) => Promise<TransparencyWitnessCoverage>;
    getComparison?: () => Promise<GovernanceTransparencyComparison>;
  } = {},
) {
  const calls = {
    list: [] as Array<{ opts: ListOptions | undefined }>,
    getLog: [] as Array<{ logId: string }>,
    getVerification: [] as Array<{ logId: string }>,
    getTimeline: [] as Array<{ logId: string }>,
    coverage: [] as Array<{ opts: CoverageOptions | undefined }>,
    comparison: 0,
  };
  const registryApi = {
    listTransparencyLogs: async (opts?: ListOptions) => {
      calls.list.push({ opts });
      if (options.list) return await options.list(opts);
      return { transparency_logs: [summaryFixture] };
    },
    getTransparencyLog: async (logId: string) => {
      calls.getLog.push({ logId });
      if (options.getLog) return await options.getLog(logId);
      return detailsFixture;
    },
    getTransparencyLogVerification: async (logId: string) => {
      calls.getVerification.push({ logId });
      if (options.getVerification) return await options.getVerification(logId);
      return verificationFixture;
    },
    getTransparencyLogTimeline: async (logId: string) => {
      calls.getTimeline.push({ logId });
      if (options.getTimeline) return await options.getTimeline(logId);
      return timelineFixture;
    },
    getWitnessCoverage: async (opts?: CoverageOptions) => {
      calls.coverage.push({ opts });
      if (options.getCoverage) return await options.getCoverage(opts);
      return opts?.includeScoring === true ? witnessCoverageFixture : witnessCoverageWithoutScoring;
    },
    getGovernanceTransparencyComparison: async () => {
      calls.comparison += 1;
      if (options.getComparison) return await options.getComparison();
      return comparisonFixture;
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

describe('HttpRegistryApiClient transparency log reads', () => {
  const apiOrigin = 'https://api.example.test';

  it('GETs log lists, details, verification, and timeline with encoded IDs and CF headers', async () => {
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
        const pathname = new URL(url).pathname;
        if (pathname === '/v1/transparency-logs') {
          return new Response(JSON.stringify({ transparency_logs: [summaryFixture] }), {
            status: 200,
          });
        }
        if (pathname.endsWith('/verification')) {
          return new Response(JSON.stringify(verificationFixture), { status: 200 });
        }
        if (pathname.endsWith('/timeline')) {
          return new Response(JSON.stringify(timelineFixture), { status: 200 });
        }
        return new Response(JSON.stringify(detailsFixture), { status: 200 });
      }) as unknown as typeof fetch,
    });

    await expect(client.listTransparencyLogs()).resolves.toEqual({
      transparency_logs: [summaryFixture],
    });
    await expect(client.listTransparencyLogs({ limit: 10, offset: 2 })).resolves.toEqual({
      transparency_logs: [summaryFixture],
    });
    await expect(client.getTransparencyLog('sg/main log')).resolves.toEqual(detailsFixture);
    await expect(client.getTransparencyLogVerification('sg/main log')).resolves.toEqual(
      verificationFixture,
    );
    await expect(client.getTransparencyLogTimeline('sg/main log')).resolves.toEqual(
      timelineFixture,
    );

    expect(seen.map((entry) => entry.url)).toEqual([
      `${apiOrigin}/v1/transparency-logs`,
      `${apiOrigin}/v1/transparency-logs?limit=10&offset=2`,
      `${apiOrigin}/v1/transparency-logs/sg%2Fmain%20log`,
      `${apiOrigin}/v1/transparency-logs/sg%2Fmain%20log/verification`,
      `${apiOrigin}/v1/transparency-logs/sg%2Fmain%20log/timeline`,
    ]);
    for (const entry of seen) {
      expect(entry.method).toBe('GET');
      expect(entry.headers.get('accept')).toBe('application/json');
      expect(entry.headers.get('authorization')).toBeNull();
      expect(entry.headers.get('cf-access-client-id')).toBe('st-id.access');
      expect(entry.headers.get('cf-access-client-secret')).toBe('st-secret');
    }
  });

  it('maps missing-log errors to RegistryApiError', async () => {
    const client = new HttpRegistryApiClient({
      apiOrigin,
      fetchFn: (async () =>
        new Response(
          JSON.stringify({
            error: {
              code: 'TRANSPARENCY_LOG_NOT_FOUND',
              message: 'Transparency log not found.',
            },
          }),
          { status: 404, headers: { 'content-type': 'application/json' } },
        )) as unknown as typeof fetch,
    });

    for (const makeCall of [
      () => client.getTransparencyLog('missing'),
      () => client.getTransparencyLogVerification('missing'),
      () => client.getTransparencyLogTimeline('missing'),
    ]) {
      const promise = makeCall();
      await expect(promise).rejects.toBeInstanceOf(RegistryApiError);
      await expect(promise).rejects.toMatchObject({
        status: 404,
        code: 'TRANSPARENCY_LOG_NOT_FOUND',
        message: 'Transparency log not found.',
      });
    }
  });

  it('GETs witness coverage with optional scoring and the governance transparency comparison', async () => {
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
        const pathname = new URL(url).pathname;
        if (pathname === '/v1/transparency-logs/witness/coverage') {
          return new Response(JSON.stringify(witnessCoverageFixture), { status: 200 });
        }
        if (pathname === '/v1/governance-log/transparency-comparison') {
          return new Response(JSON.stringify(comparisonFixture), { status: 200 });
        }
        return new Response(JSON.stringify({}), { status: 404 });
      }) as unknown as typeof fetch,
    });

    await expect(client.getWitnessCoverage()).resolves.toEqual(witnessCoverageFixture);
    await expect(client.getWitnessCoverage({ includeScoring: true })).resolves.toEqual(
      witnessCoverageFixture,
    );
    await expect(client.getWitnessCoverage({ includeScoring: false })).resolves.toEqual(
      witnessCoverageFixture,
    );
    await expect(client.getGovernanceTransparencyComparison()).resolves.toEqual(
      comparisonFixture,
    );

    expect(seen.map((entry) => entry.url)).toEqual([
      `${apiOrigin}/v1/transparency-logs/witness/coverage`,
      `${apiOrigin}/v1/transparency-logs/witness/coverage?include_scoring=true`,
      `${apiOrigin}/v1/transparency-logs/witness/coverage?include_scoring=false`,
      `${apiOrigin}/v1/governance-log/transparency-comparison`,
    ]);
    for (const entry of seen) {
      expect(entry.method).toBe('GET');
      expect(entry.headers.get('accept')).toBe('application/json');
      expect(entry.headers.get('authorization')).toBeNull();
      expect(entry.headers.get('cf-access-client-id')).toBe('st-id.access');
      expect(entry.headers.get('cf-access-client-secret')).toBe('st-secret');
    }
  });
});

describe('GET /transparency', () => {
  it('lists transparency logs with the default bounded page and a GET-only form', async () => {
    const { app, calls } = makeTransparencyApp();

    const res = await app.request('/transparency');
    expect(res.status).toBe(200);
    const html = await res.text();

    expect(calls.list).toEqual([{ opts: { limit: 100, offset: 0 } }]);
    expect(calls.getLog).toEqual([]);
    expect(calls.getVerification).toEqual([]);
    expect(calls.getTimeline).toEqual([]);
    expect(calls.coverage).toEqual([{ opts: undefined }]);
    expect(calls.comparison).toBe(1);
    expect(html).toContain(
      '<a class="nav-link" href="/transparency" aria-current="page">Transparency</a>',
    );
    expect(html).toContain('<form method="get" action="/transparency">');
    expect(html).toContain('name="log_id"');
    expect(html).toContain('type="text" maxlength="500"');
    expect(html).toContain('name="limit"');
    expect(html).toContain('name="offset"');
    expect(html).toContain('name="include_scoring"');
    expect(html).toContain('<option value="" selected>Omitted (no scoring)</option>');
    expect(html).toContain('min="1" max="500" step="1"');
    expect(html).toContain('placeholder="100"');
    expect(html).toContain('Nothing on this page creates logs, registers witnesses or checkpoints');
    expect(html).toContain('Governance transparency comparison');
    expect(html).toContain('<span class="state-badge published">consistent</span>');
    expect(html).toContain('No missing anchors.');
    expect(html).toContain('No companion record mismatches.');
    expect(html).toContain('Witness coverage');
    expect(html).toContain('Logs: 2');
    expect(html).toContain('Witnesses: 2');
    expect(html).toContain('Cross-log witnesses: 1');
    expect(html).toContain('id="transparency-witness-coverage-table"');
    expect(html).toContain('witness-alpha');
    expect(html).toContain('<th>Trust status</th>');
    expect(html).toContain('<th>Scoring</th>');
    expect(html).not.toContain('score 82.5');
    expect(html).toContain('id="transparency-logs-table"');
    expect(html).toContain('sg-main-log');
    expect(html).toContain('urn:sg:transparency-log:sg-main-log');
    expect(html).toContain('kms://registry/checkpoint');
    expect(html).toContain('<span class="state-badge published">trusted</span>');
    expect(html).toContain('/transparency?log_id=sg-main-log');
    expect(html).not.toContain('Selected transparency log');
    expect(html).not.toContain('Verification verdict');
    expect(html).not.toContain('id="transparency-timeline-table"');

    const formTags = [...html.matchAll(/<form\b[^>]*>/g)].map((match) => match[0]);
    expect(formTags).toEqual(['<form method="get" action="/transparency">']);
    expect(html).not.toContain('action="/v1/transparency-logs"');
    expect(html).not.toContain('>Create log<');
    expect(html).not.toContain('>Reconcile<');

    const post = await app.request('/transparency', { method: 'POST' });
    expect(post.status).toBe(404);
    expect(calls.list).toHaveLength(1);
  });

  it('renders a selected log, verification verdict, witness checks, checkpoints, disagreements, and timeline', async () => {
    const { app, calls } = makeTransparencyApp();

    const res = await app.request('/transparency?log_id=sg-main-log&limit=25&offset=5');
    expect(res.status).toBe(200);
    const html = await res.text();

    expect(calls.list).toEqual([{ opts: { limit: 25, offset: 5 } }]);
    expect(calls.getLog).toEqual([{ logId: 'sg-main-log' }]);
    expect(calls.getVerification).toEqual([{ logId: 'sg-main-log' }]);
    expect(calls.getTimeline).toEqual([{ logId: 'sg-main-log' }]);

    // Selected log details.
    expect(html).toContain('Selected transparency log <code>sg-main-log</code>');
    expect(html).toContain('Log URN <code>urn:sg:transparency-log:sg-main-log</code>');
    expect(html).toContain('Checkpoint key');
    expect(html).toContain('urn:sg:public-key:checkpoint');
    expect(html).toContain('witness_quorum');
    expect(html).toContain('2026-12-01T00:00:00.000Z');
    expect(html).toContain('Current checkpoint');
    expect(html).toContain('<code>2</code>');
    expect(html).toContain('base64:root-two');
    expect(html).toContain('urn:sg:artifact:sha256:' + checkpointSha);
    expect(html).toContain('bbbbbbbbbbbb…');
    expect(html).toContain('Checkpoint signature valid');
    expect(html).toContain('Append-only verified');
    expect(html).toContain('Witness quorum satisfied');
    expect(html).toContain('id="transparency-witnesses-table"');
    expect(html).toContain('witness-alpha');
    expect(html).toContain('kms://witness/alpha');
    expect(html).toContain('urn:sg:transparency-witness:witness-alpha');
    expect(html).toContain('<a role="button" class="secondary" href="/transparency">Clear selection</a>');

    // Verification verdict.
    expect(html).toContain('Verification verdict');
    expect(html).toContain('<span class="state-badge published">verified</span>');
    expect(html).toContain('checkpoint_signature_valid');
    expect(html).toContain('checkpoint_consistency_verified');
    expect(html).toContain('trusted_checkpoint_key_resolved');
    expect(html).toContain('witness_quorum_required');
    expect(html).toContain('witness_quorum_met');
    expect(html).toContain('Observations recorded');
    expect(html).toContain('Gossip events recorded');
    expect(html).toContain('id="transparency-witness-checks-table"');
    expect(html).toContain('Trusted witness');
    expect(html).toContain('Note cosignature');
    expect(html).toContain('Checkpoint chain');
    expect(html).toContain('id="transparency-checkpoint-chain-entries-table"');
    expect(html).toContain('Body binding verified');
    expect(html).toContain('No checkpoint transitions recorded.');
    expect(html).toContain('id="transparency-checkpoint-history-table"');
    expect(html).toContain('Append-only');
    expect(html).toContain('Split-view forensics');
    expect(html).toContain('split_view_status');
    expect(html).toContain('<span class="chip">conflicting_roots</span>');
    expect(html).toContain('id="transparency-observation-provenance-table"');
    expect(html).toContain('peer:peer-beta');
    expect(html).toContain('peer-fetch');
    expect(html).toContain('collector-1');
    expect(html).toContain('log:sg-main-log');
    expect(html).toContain('Witness equivocation IDs');
    expect(html).toContain('Disagreement kinds');
    expect(html).toContain('id="transparency-disagreements-table"');
    expect(html).toContain('same_size_different_root');
    expect(html).toContain('Same tree size with different root hashes.');
    expect(html).toContain('urn:sg:artifact:sha256:' + rightCheckpointSha);
    expect(html).toContain('2026-12-21T01:00:00.000Z');

    // Timeline.
    expect(html).toContain('id="transparency-timeline-table"');
    expect(html).toContain('event-checkpoint-2');
    expect(html).toContain('event-disagreement-1');
    expect(html).toContain('Checkpoint tree size 2 recorded.');
    expect(html).toContain('Same-size root disagreement detected.');
    expect(html).toContain('>checkpoint</span>');
    expect(html).toContain('>disagreement</span>');

    // Query values retained and form stays GET-only.
    expect(html).toContain('value="sg-main-log"');
    expect(html).toContain('value="25"');
    expect(html).toContain('value="5"');
    const formTags = [...html.matchAll(/<form\b[^>]*>/g)].map((match) => match[0]);
    expect(formTags).toEqual(['<form method="get" action="/transparency">']);
  });

  it('defaults the log list to limit 100 and offset 0 when a log is selected without pagination', async () => {
    const { app, calls } = makeTransparencyApp();

    const res = await app.request('/transparency?log_id=sg-main-log');
    expect(res.status).toBe(200);

    expect(calls.list).toEqual([{ opts: { limit: 100, offset: 0 } }]);
    expect(calls.getLog).toEqual([{ logId: 'sg-main-log' }]);
    expect(calls.getVerification).toEqual([{ logId: 'sg-main-log' }]);
    expect(calls.getTimeline).toEqual([{ logId: 'sg-main-log' }]);
  });

  it('trims query values before validation and forwarding', async () => {
    const { app, calls } = makeTransparencyApp();

    const res = await app.request(
      '/transparency?log_id=%20sg-main-log%20&limit=%2025%20&offset=%205%20',
    );
    expect(res.status).toBe(200);
    const html = await res.text();

    expect(calls.list).toEqual([{ opts: { limit: 25, offset: 5 } }]);
    expect(calls.getLog).toEqual([{ logId: 'sg-main-log' }]);
    expect(html).toContain('value="sg-main-log"');
    expect(html).toContain('value="25"');
    expect(html).toContain('value="5"');
  });

  it('accepts boundary pagination values 1, 500, and offset 0', async () => {
    const { app, calls } = makeTransparencyApp();

    const low = await app.request('/transparency?limit=1&offset=0');
    expect(low.status).toBe(200);
    const high = await app.request('/transparency?limit=500');
    expect(high.status).toBe(200);

    expect(calls.list).toEqual([
      { opts: { limit: 1, offset: 0 } },
      { opts: { limit: 500, offset: 0 } },
    ]);
  });

  it('accepts a 500-character boundary log_id', async () => {
    const { app, calls } = makeTransparencyApp();
    const logId = 'x'.repeat(500);

    const res = await app.request(`/transparency?log_id=${logId}`);
    expect(res.status).toBe(200);

    expect(calls.list).toEqual([{ opts: { limit: 100, offset: 0 } }]);
    expect(calls.getLog).toEqual([{ logId }]);
    expect(calls.getVerification).toEqual([{ logId }]);
    expect(calls.getTimeline).toEqual([{ logId }]);
  });

  it('renders non-verified verdict and witness tones with optional-field placeholders', async () => {
    const checkpointWithoutOptionals: TransparencyLogCheckpoint = {
      checkpoint_artifact_urn: `urn:sg:artifact:sha256:${checkpointSha}`,
      tree_size: 1,
      root_hash: 'base64:root-one',
      checkpoint_body: 'body',
      checkpoint_signature: 'sig',
      checkpoint_signature_valid: false,
    };
    const { app } = makeTransparencyApp({
      getLog: async () => ({
        ...detailsFixture,
        current_checkpoint: checkpointWithoutOptionals,
      }),
      getVerification: async () => ({
        ...verificationFixture,
        checkpoint_signature_valid: false,
        checkpoint_consistency_verified: false,
        trusted_checkpoint_key_resolved: false,
        witness_quorum_met: false,
        verification_status: 'consistency_failure',
        witness_checks: [
          {
            witness_id: 'witness-missing-key',
            trusted_witness_resolved: true,
            trusted_key_resolved: false,
            signature_valid: false,
            verification_status: 'missing_key',
          },
        ],
        checkpoint_chain: {
          status: 'empty',
          verified: false,
          total_checkpoints: 0,
          body_bindings_verified: false,
          checkpoint_signatures_verified: null,
          consistency_links_verified: true,
          entries: [],
          links: [],
        },
        checkpoint_history: [],
        observations: [],
        observation_provenance: [],
        split_view: {
          status: 'consistent',
          checkpoints: 0,
          observations: 0,
          evidence_sources: 0,
          observation_sources: 0,
          distinct_roots: 0,
          conflicting_tree_sizes: [],
          conflicting_sources: [],
          equivocating_sources: [],
          regressing_sources: [],
          witness_equivocation_ids: [],
          disagreement_kinds: [],
        },
        disagreements: [],
      }),
    });

    const res = await app.request('/transparency?log_id=sg-main-log');
    expect(res.status).toBe(200);
    const html = await res.text();

    expect(html).toContain('<span class="state-badge revoked">consistency_failure</span>');
    expect(html).toContain('<span class="state-badge pending">missing_key</span>');
    expect(html).toContain(
      '<span class="kv-key">Append-only verified</span><div class="kv-value"><span class="muted">—</span></div>',
    );
    expect(html).toContain(
      '<span class="kv-key">Witness quorum satisfied</span><div class="kv-value"><span class="muted">—</span></div>',
    );
    expect(html).toContain('No checkpoints in chain.');
    expect(html).toContain('No checkpoint transitions recorded.');
    expect(html).toContain('No checkpoint history recorded.');
    expect(html).toContain('No observation sources recorded.');
    expect(html).toContain('<span class="chip">consistent</span>');
    expect(html).toContain('No disagreements recorded.');
  });

  it('renders empty transparency log and selected-log states', async () => {
    const { app } = makeTransparencyApp({
      list: async () => ({ transparency_logs: [] }),
      getLog: async (logId) => ({
        transparency_log: {
          urn: `urn:sg:transparency-log:${logId}`,
          properties: { log_id: logId },
        },
        checkpoints: [],
        witnesses: [],
      }),
      getVerification: async (logId) => ({
        transparency_log: {
          transparency_log: {
            urn: `urn:sg:transparency-log:${logId}`,
            properties: { log_id: logId },
          },
          witnesses: [],
        },
        checkpoint_signature_valid: false,
        checkpoint_consistency_verified: false,
        trusted_checkpoint_key_resolved: false,
        witness_quorum_required: 0,
        witness_quorum_met: false,
        witness_checks: [],
        checkpoint_chain: emptyCheckpointChain,
        checkpoint_history: [],
        observations: [],
        observation_provenance: [],
        split_view: {
          status: 'no_evidence',
          checkpoints: 0,
          observations: 0,
          evidence_sources: 0,
          observation_sources: 0,
          distinct_roots: 0,
          conflicting_tree_sizes: [],
          conflicting_sources: [],
          equivocating_sources: [],
          regressing_sources: [],
          witness_equivocation_ids: [],
          disagreement_kinds: [],
        },
        disagreements: [],
        gossip_events: [],
        verification_status: 'missing_checkpoint',
      }),
      getTimeline: async () => ({ events: [] }),
    });

    const emptyList = await app.request('/transparency');
    expect(emptyList.status).toBe(200);
    const emptyListHtml = await emptyList.text();
    expect(emptyListHtml).toContain('No transparency logs are configured.');
    expect(emptyListHtml).not.toContain('id="transparency-logs-table"');

    const emptySelected = await app.request('/transparency?log_id=sg-empty-log');
    expect(emptySelected.status).toBe(200);
    const emptySelectedHtml = await emptySelected.text();
    expect(emptySelectedHtml).toContain('No current checkpoint recorded.');
    expect(emptySelectedHtml).toContain('No witnesses attached.');
    expect(emptySelectedHtml).toContain('No witness checks recorded.');
    expect(emptySelectedHtml).toContain('<span class="chip">no_evidence</span>');
    expect(emptySelectedHtml).toContain('No observation sources recorded.');
    expect(emptySelectedHtml).toContain('No checkpoints in chain.');
    expect(emptySelectedHtml).toContain('No checkpoint history recorded.');
    expect(emptySelectedHtml).toContain('No disagreements recorded.');
    expect(emptySelectedHtml).toContain('No transparency events recorded.');
    expect(emptySelectedHtml).toContain(
      '<span class="state-badge pending">missing_checkpoint</span>',
    );
    expect(emptySelectedHtml).not.toContain('id="transparency-witnesses-table"');
    expect(emptySelectedHtml).not.toContain('id="transparency-witness-checks-table"');
    expect(emptySelectedHtml).not.toContain('id="transparency-checkpoint-history-table"');
    expect(emptySelectedHtml).not.toContain('id="transparency-disagreements-table"');
    expect(emptySelectedHtml).not.toContain('id="transparency-timeline-table"');
  });

  it('escapes hostile log, verification, and timeline values including attributes', async () => {
    const hostileSummary: TransparencyLogSummary = {
      ...summaryFixture,
      log_id: '"><script>alert(1)</script>',
      log_urn: '<script>alert(2)</script>',
      origin: '<script>alert(3)</script>',
      checkpoint_key_ref: '<script>alert(4)</script>',
      trust_status: '<script>alert(5)</script>',
      revoked_at: '<script>alert(31)</script>',
      revoked_by: '<script>alert(32)</script>',
      revoked_reason: '<script>alert(33)</script>',
    };
    const hostileCheckpoint: TransparencyLogCheckpoint = {
      ...currentCheckpoint,
      checkpoint_artifact_urn: '"><script>alert(6)</script>',
      sha256: '<script>alert(7)</script>',
      root_hash: '<script>alert(8)</script>',
    };
    const hostileDetails: TransparencyLogDetails = {
      transparency_log: {
        urn: '<script>alert(9)</script>',
        properties: {
          log_id: '<script>alert(10)</script>',
          trust_status: '<script>alert(11)</script>',
          nested: '<script>alert(12)</script>',
        },
      },
      checkpoint_key: {
        key_urn: '<script>alert(13)</script>',
        key_ref: '<script>alert(14)</script>',
      },
      current_checkpoint: hostileCheckpoint,
      checkpoints: [hostileCheckpoint],
      witnesses: [
        {
          witness_urn: '<script>alert(15)</script>',
          witness_id: '<script>alert(16)</script>',
          key_ref: '<script>alert(17)</script>',
          trust_status: '<script>alert(18)</script>',
          revoked_at: '<script>alert(28)</script>',
          revoked_by: '<script>alert(29)</script>',
          revoked_reason: '<script>alert(30)</script>',
        },
      ],
    };
    const hostileVerification: TransparencyLogVerification = {
      ...verificationFixture,
      transparency_log: {
        transparency_log: hostileDetails.transparency_log,
        checkpoint_key: {
          key_urn: '<script>alert(13)</script>',
          key_ref: '<script>alert(14)</script>',
        },
        current_checkpoint: hostileCheckpoint,
        witnesses: hostileDetails.witnesses,
      },
      witness_checks: [
        {
          witness_id: '<script>alert(19)</script>',
          trusted_witness_resolved: true,
          trusted_key_resolved: true,
          signature_valid: false,
          verification_status: 'cryptographic_failure',
        },
      ],
      checkpoint_history: [hostileCheckpoint],
      observations: [{}, {}],
      disagreements: [
        {
          disagreement_id: 'disagreement-hostile',
          log_id: 'sg-main-log',
          kind: 'same_size_different_root',
          left_checkpoint_artifact_urn: '<script>alert(20)</script>',
          right_checkpoint_artifact_urn: '<script>alert(21)</script>',
          reason: '<script>alert(22)</script>',
          occurred_at: '<script>alert(23)</script>',
          tree_size: 2,
        },
      ],
      gossip_events: [{}],
    };
    const hostileTimeline: TransparencyLogTimeline = {
      events: [
        {
          event_id: '<script>alert(24)</script>',
          kind: 'checkpoint',
          occurred_at: '<script>alert(25)</script>',
          summary: '<script>alert(26)</script>',
          related_urns: ['<script>alert(27)</script>'],
        },
      ],
    };
    const { app } = makeTransparencyApp({
      list: async () => ({ transparency_logs: [hostileSummary] }),
      getLog: async () => hostileDetails,
      getVerification: async () => hostileVerification,
      getTimeline: async () => hostileTimeline,
    });

    const res = await app.request('/transparency?log_id=sg-main-log');
    expect(res.status).toBe(200);
    const html = await res.text();

    expect(html).not.toContain('<script>alert(');
    for (const marker of [1, 2, 5, 10, 18, 22, 26, 27, 28, 29, 30, 31, 32, 33]) {
      expect(html).toContain(`&lt;script&gt;alert(${marker})&lt;/script&gt;`);
    }
    expect(html).toContain('revoked &lt;script&gt;alert(28)&lt;/script&gt;');
    expect(html).toContain('by &lt;script&gt;alert(29)&lt;/script&gt;');
    expect(html).toContain('&lt;script&gt;alert(30)&lt;/script&gt;');
    expect(html).toContain('revoked &lt;script&gt;alert(31)&lt;/script&gt;');
    expect(html).toContain('by &lt;script&gt;alert(32)&lt;/script&gt;');
    expect(html).toContain('&lt;script&gt;alert(33)&lt;/script&gt;');
    expect(html).toContain('data-copy="&quot;&gt;&lt;script&gt;alert(6)&lt;/script&gt;"');
    expect(html).toContain('<span class="state-badge revoked">cryptographic_failure</span>');
    expect(html).toContain('<code>2</code>');
  });

  it.each(['0', '501', 'abc', '-1', '1.5', 'true', '1e2', '99999999999999999999'])(
    'rejects invalid limit=%s locally with status 400 and no API call',
    async (raw) => {
      const { app, calls } = makeTransparencyApp();

      const res = await app.request(
        `/transparency?log_id=sg-main-log&limit=${encodeURIComponent(raw)}`,
      );
      expect(res.status).toBe(400);
      const html = await res.text();

      expect(calls.list).toEqual([]);
      expect(calls.getLog).toEqual([]);
      expect(calls.getVerification).toEqual([]);
      expect(calls.getTimeline).toEqual([]);
      expect(calls.coverage).toEqual([]);
      expect(calls.comparison).toBe(0);
      expect(html).toContain('Limit must be an integer between 1 and 500.');
      expect(html).toContain(`value="${raw}"`);
      expect(html).toContain('value="sg-main-log"');
    },
  );

  it.each(['-1', 'abc', '1.5', 'true', '1e2', '99999999999999999999'])(
    'rejects invalid offset=%s locally with status 400 and no API call',
    async (raw) => {
      const { app, calls } = makeTransparencyApp();

      const res = await app.request(
        `/transparency?log_id=sg-main-log&offset=${encodeURIComponent(raw)}`,
      );
      expect(res.status).toBe(400);
      const html = await res.text();

      expect(calls.list).toEqual([]);
      expect(calls.getLog).toEqual([]);
      expect(calls.getVerification).toEqual([]);
      expect(calls.getTimeline).toEqual([]);
      expect(calls.coverage).toEqual([]);
      expect(calls.comparison).toBe(0);
      expect(html).toContain('Offset must be an integer of 0 or greater.');
      expect(html).toContain(`value="${raw}"`);
    },
  );

  it('rejects an overlong log_id locally and escapes joined raw error values', async () => {
    const { app, calls } = makeTransparencyApp();
    const overlong = 'x'.repeat(501);

    const overlongRes = await app.request(`/transparency?log_id=${overlong}`);
    expect(overlongRes.status).toBe(400);
    const overlongHtml = await overlongRes.text();
    expect(calls.list).toEqual([]);
    expect(overlongHtml).toContain('Log id must be at most 500 characters.');
    expect(overlongHtml).toContain(`value="${overlong}"`);

    const joined = await app.request(
      `/transparency?log_id=${'x'.repeat(501)}&limit=501&offset=%3Cscript%3Ealert(1)%3C%2Fscript%3E`,
    );
    expect(joined.status).toBe(400);
    const joinedHtml = await joined.text();
    expect(calls.list).toEqual([]);
    expect(joinedHtml).toContain('Log id must be at most 500 characters.');
    expect(joinedHtml).toContain('Limit must be an integer between 1 and 500.');
    expect(joinedHtml).toContain('Offset must be an integer of 0 or greater.');
    expect(joinedHtml).toContain('value="&lt;script&gt;alert(1)&lt;/script&gt;"');
    expect(joinedHtml).not.toContain('<script>alert(1)</script>');
  });

  it('maps list API errors with the mapped status', async () => {
    const { app, calls } = makeTransparencyApp({
      list: async () => {
        throw new RegistryApiError(
          'Transparency log store unavailable.',
          503,
          'TRANSPARENCY_LOG_UNAVAILABLE',
        );
      },
    });

    const res = await app.request('/transparency?limit=25');
    expect(res.status).toBe(503);
    const html = await res.text();

    expect(calls.list).toHaveLength(1);
    expect(calls.getLog).toEqual([]);
    expect(calls.coverage).toEqual([]);
    expect(calls.comparison).toBe(0);
    expect(html).toContain('Transparency log store unavailable.');
    expect(html).toContain('value="25"');
    expect(html).not.toContain('id="transparency-logs-table"');
    expect(html).not.toContain('Selected transparency log');
  });

  it('maps missing selected logs to 404 while keeping the transparency logs list', async () => {
    const { app, calls } = makeTransparencyApp({
      getLog: async () => {
        throw new RegistryApiError(
          'Transparency log not found.',
          404,
          'TRANSPARENCY_LOG_NOT_FOUND',
        );
      },
    });

    const res = await app.request('/transparency?log_id=missing');
    expect(res.status).toBe(404);
    const html = await res.text();

    expect(calls.list).toHaveLength(1);
    expect(calls.getLog).toEqual([{ logId: 'missing' }]);
    expect(calls.getVerification).toEqual([{ logId: 'missing' }]);
    expect(calls.getTimeline).toEqual([{ logId: 'missing' }]);
    expect(html).toContain('Transparency log not found.');
    expect(html).toContain('id="transparency-logs-table"');
    expect(html).toContain('Governance transparency comparison');
    expect(html).toContain('id="transparency-witness-coverage-table"');
    expect(html).not.toContain('Selected transparency log');
    expect(html).not.toContain('Verification verdict');
    expect(html).not.toContain('id="transparency-timeline-table"');
  });

  it('maps selected verification failures while keeping the transparency logs list', async () => {
    const { app, calls } = makeTransparencyApp({
      getVerification: async () => {
        throw new RegistryApiError(
          'Verification unavailable.',
          500,
          'TRANSPARENCY_VERIFICATION_FAILED',
        );
      },
    });

    const res = await app.request('/transparency?log_id=sg-main-log');
    expect(res.status).toBe(500);
    const html = await res.text();

    expect(calls.list).toHaveLength(1);
    expect(calls.getLog).toHaveLength(1);
    expect(calls.getVerification).toHaveLength(1);
    expect(calls.getTimeline).toHaveLength(1);
    expect(html).toContain('Verification unavailable.');
    expect(html).toContain('id="transparency-logs-table"');
    expect(html).toContain('Governance transparency comparison');
    expect(html).toContain('id="transparency-witness-coverage-table"');
    expect(html).not.toContain('Selected transparency log');
    expect(html).not.toContain('Verification verdict');
    expect(html).not.toContain('id="transparency-timeline-table"');
  });

  it('forwards include_scoring true/false and renders advisory scoring components and evidence', async () => {
    const { app, calls } = makeTransparencyApp();

    const withScoring = await app.request('/transparency?include_scoring=true');
    expect(withScoring.status).toBe(200);
    const withHtml = await withScoring.text();

    expect(calls.coverage).toEqual([{ opts: { includeScoring: true } }]);
    expect(calls.comparison).toBe(1);
    expect(withHtml).toContain(
      '<option value="true" selected>Include advisory scoring</option>',
    );
    expect(withHtml).toContain('score 82.5');
    expect(withHtml).toContain(
      'breadth 1 × 0.4 · participation 0.75 × 0.35 · recency 0.9 × 0.25',
    );
    expect(withHtml).toContain(
      'evidence: logs 2/2 attached (witnessed 2), checkpoints 3/4, last 2026-12-20T00:00:00.000Z, newest checkpoint 2026-12-20T00:00:00.000Z',
    );
    expect(withHtml).toContain('sg-report-log');
    expect(withHtml).toContain('sg-report-log</code>: <code>1</code> checkpoint(s)');

    const without = await app.request('/transparency?include_scoring=false');
    expect(without.status).toBe(200);
    const withoutHtml = await without.text();

    expect(calls.coverage).toEqual([
      { opts: { includeScoring: true } },
      { opts: { includeScoring: false } },
    ]);
    expect(calls.comparison).toBe(2);
    expect(withoutHtml).toContain(
      '<option value="false" selected>Exclude advisory scoring</option>',
    );
    expect(withoutHtml).not.toContain('score 82.5');
  });

  it('rejects invalid include_scoring locally with status 400 and no API calls', async () => {
    const { app, calls } = makeTransparencyApp();

    for (const raw of ['bogus', 'TRUE', '1', '<x>']) {
      const res = await app.request(
        `/transparency?log_id=sg-main-log&limit=25&include_scoring=${encodeURIComponent(raw)}`,
      );
      expect(res.status).toBe(400);
      const html = await res.text();
      expect(html).toContain('include_scoring must be true or false.');
      expect(html).toContain('value="sg-main-log"');
      expect(html).toContain('value="25"');
      expect(html).toContain('<option value="" selected>Omitted (no scoring)</option>');
    }
    expect(calls.list).toEqual([]);
    expect(calls.coverage).toEqual([]);
    expect(calls.comparison).toBe(0);
  });

  it('renders divergent comparison anchors/mismatches and coverage scoring details', async () => {
    const divergentComparison: GovernanceTransparencyComparison = {
      ...comparisonFixture,
      internal_tree_size: 4,
      companion_tree_size: 3,
      internal_events_anchored: 2,
      missing_anchors: [
        { leaf_index: 2, event_artifact_urn: `urn:sg:artifact:sha256:${'1'.repeat(64)}` },
        { leaf_index: 3, event_artifact_urn: `urn:sg:artifact:sha256:${'2'.repeat(64)}` },
      ],
      missing_anchor_count: 2,
      companion_records_verified: 1,
      companion_record_mismatches: [
        {
          companion_leaf_index: 1,
          companion_leaf_hash: '3'.repeat(64),
          derived_leaf_hash: '4'.repeat(64),
        },
      ],
      status: 'divergent',
      compared_at: '2026-12-21T03:00:00.000Z',
    };
    const { app } = makeTransparencyApp({
      getComparison: async () => divergentComparison,
      getCoverage: async () => witnessCoverageFixture,
    });

    const res = await app.request('/transparency?include_scoring=true');
    expect(res.status).toBe(200);
    const html = await res.text();

    expect(html).toContain('<span class="state-badge revoked">divergent</span>');
    expect(html).toContain('id="transparency-missing-anchors-table"');
    expect(html).toContain(`urn:sg:artifact:sha256:${'1'.repeat(64)}`);
    expect(html).toContain(`urn:sg:artifact:sha256:${'2'.repeat(64)}`);
    expect(html).toContain('id="transparency-record-mismatches-table"');
    expect(html).toContain('333333333333…');
    expect(html).toContain('444444444444…');
    expect(html).toContain('2026-12-21T03:00:00.000Z');
    expect(html).toContain('score 82.5');
    expect(html).toContain(
      'breadth 1 × 0.4 · participation 0.75 × 0.35 · recency 0.9 × 0.25',
    );
    expect(html).toContain('sg-report-log');
  });

  it('renders inline coverage and comparison errors while still rendering logs', async () => {
    const { app, calls } = makeTransparencyApp({
      getCoverage: async () => {
        throw new RegistryApiError(
          'Witness coverage unavailable.',
          503,
          'WITNESS_COVERAGE_UNAVAILABLE',
        );
      },
      getComparison: async () => {
        throw new RegistryApiError(
          'Companion transparency log is not configured.',
          409,
          'TRANSPARENCY_RECONCILIATION_NOT_CONFIGURED',
        );
      },
    });

    const res = await app.request('/transparency');
    expect(res.status).toBe(200);
    const html = await res.text();

    expect(calls.list).toHaveLength(1);
    expect(calls.coverage).toHaveLength(1);
    expect(calls.comparison).toBe(1);
    expect(html).toContain('Witness coverage unavailable.');
    expect(html).toContain('Companion transparency log is not configured.');
    expect(html).toContain('id="transparency-logs-table"');
    expect(html).not.toContain('id="transparency-witness-coverage-table"');
    expect(html).not.toContain('transparency-missing-anchors-table');
  });

  it('keeps coverage and logs visible when only the comparison fails', async () => {
    const { app, calls } = makeTransparencyApp({
      getComparison: async () => {
        throw new RegistryApiError(
          'Companion transparency log is not configured.',
          409,
          'TRANSPARENCY_RECONCILIATION_NOT_CONFIGURED',
        );
      },
    });

    const res = await app.request('/transparency');
    expect(res.status).toBe(200);
    const html = await res.text();

    expect(calls.list).toHaveLength(1);
    expect(calls.coverage).toHaveLength(1);
    expect(calls.comparison).toBe(1);
    expect(html).toContain('Companion transparency log is not configured.');
    expect(html).toContain('id="transparency-witness-coverage-table"');
    expect(html).toContain('id="transparency-logs-table"');
    expect(html).not.toContain('transparency-missing-anchors-table');
  });

  it('renders empty witness coverage and companion_empty comparison states', async () => {
    const { app } = makeTransparencyApp({
      getCoverage: async () => ({
        totals: { logs: 0, witnesses: 0, cross_log_witnesses: 0 },
        witnesses: [],
      }),
      getComparison: async () => ({
        ...comparisonFixture,
        internal_tree_size: 4,
        companion_tree_size: 0,
        internal_events_anchored: 0,
        companion_records_verified: 0,
        status: 'companion_empty',
      }),
    });

    const res = await app.request('/transparency');
    expect(res.status).toBe(200);
    const html = await res.text();

    expect(html).toContain('<span class="state-badge pending">companion_empty</span>');
    expect(html).toContain('Logs: 0');
    expect(html).toContain('No witnesses attached to transparency logs.');
    expect(html).toContain('No missing anchors.');
    expect(html).toContain('No companion record mismatches.');
    expect(html).not.toContain('id="transparency-witness-coverage-table"');
  });

  it('escapes hostile coverage and comparison values including attributes', async () => {
    const hostileComparison: GovernanceTransparencyComparison = {
      ...comparisonFixture,
      log_id: '"><script>alert(1)</script>',
      missing_anchors: [{ leaf_index: 0, event_artifact_urn: '<script>alert(2)</script>' }],
      missing_anchor_count: 1,
      companion_record_mismatches: [
        {
          companion_leaf_index: 0,
          companion_leaf_hash: '"><script>alert(3)</script>',
          derived_leaf_hash: '<script>alert(4)</script>',
        },
      ],
      status: 'divergent',
      compared_at: '<script>alert(5)</script>',
    };
    const hostileCoverage: TransparencyWitnessCoverage = {
      totals: { logs: 1, witnesses: 1, cross_log_witnesses: 0 },
      witnesses: [
        {
          witness_id: '"><script>alert(6)</script>',
          logs: [
            {
              log_id: '<script>alert(7)</script>',
              checkpoints_witnessed: 1,
              last_witnessed_at: '<script>alert(8)</script>',
            },
          ],
          logs_witnessed: 1,
          checkpoints_witnessed: 1,
          last_witnessed_at: '<script>alert(9)</script>',
          scoring: {
            score: 50,
            components: { breadth: 1, participation: 1, recency: 1 },
            weights: { breadth: 1, participation: 1, recency: 1 },
            evidence: {
              logs_attached: 1,
              logs_total: 1,
              logs_witnessed: 1,
              checkpoints_witnessed: 1,
              checkpoints_available: 1,
              last_witnessed_at: '<script>alert(10)</script>',
              newest_checkpoint_at: '<script>alert(11)</script>',
            },
          },
        },
      ],
    };
    const { app } = makeTransparencyApp({
      getCoverage: async () => hostileCoverage,
      getComparison: async () => hostileComparison,
    });

    const res = await app.request('/transparency?include_scoring=true');
    expect(res.status).toBe(200);
    const html = await res.text();

    expect(html).not.toContain('<script>alert(');
    for (const marker of [1, 2, 4, 5, 6, 7, 8, 9, 10, 11]) {
      expect(html).toContain(`&lt;script&gt;alert(${marker})&lt;/script&gt;`);
    }
    expect(html).toContain('data-copy="&quot;&gt;&lt;script&gt;alert(3)&lt;/script&gt;"');
  });
});
