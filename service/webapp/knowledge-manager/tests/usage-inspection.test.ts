import { describe, expect, it } from 'vitest';

import { buildApp } from '../src/server/app.js';
import type { Env } from '../src/server/config/env.js';
import {
  HttpRegistryApiClient,
  RegistryApiError,
  type RegistryApiClient,
  type RegistryUsageSignal,
  type UsageFeedbackSummary,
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

const publicationUrn = 'urn:sg:skill-version:skill:demo@v1';

const usageSignalFixture: RegistryUsageSignal = {
  kind: 'version',
  publication_urn: publicationUrn,
  load_count: 12,
  artifact_fetch_count: 3,
  verify_count: 5,
  verify_failure_count: 1,
  last_loaded_at: '2026-04-01T10:00:00.000Z',
  last_fetched_at: '2026-04-01T10:05:00.000Z',
  last_verified_at: '2026-04-01T10:06:00.000Z',
  last_verify_failed_at: '2026-04-01T10:07:00.000Z',
  updated_at: '2026-04-01T10:07:00.000Z',
};

const artifactUsageSignalFixture: RegistryUsageSignal = {
  kind: 'artifact',
  artifact_sha256: 'a'.repeat(64),
  load_count: 0,
  artifact_fetch_count: 9,
  verify_count: 2,
  verify_failure_count: 0,
  last_loaded_at: null,
  last_fetched_at: '2026-04-02T00:00:00.000Z',
  last_verified_at: '2026-04-02T00:01:00.000Z',
  last_verify_failed_at: null,
  updated_at: '2026-04-02T00:01:00.000Z',
};

const feedbackFixture: UsageFeedbackSummary = {
  publication_urn: publicationUrn,
  evaluated_at: '2026-04-03T00:00:00.000Z',
  window_days: 30,
  advisory: true,
  affects_trust_ranking: false,
  report_count: 7,
  distinct_reporters: 4,
  invocations: 21,
  outcomes: { success: 4, partial: 1, failure: 1, blocked: 1 },
  adverse_report_count: 2,
  distinct_adverse_reporters: 3,
  last_reported_at: '2026-04-02T12:00:00.000Z',
  last_adverse_at: '2026-04-02T11:00:00.000Z',
  environments: [
    { environment: 'production', report_count: 5, distinct_reporters: 4 },
    { environment: 'staging', report_count: 2, distinct_reporters: 3 },
  ],
  recertification: {
    posture: 'review_recommended',
    reasons: ['three_distinct_adverse_reporters_30d'],
  },
};

const feedback90Fixture: UsageFeedbackSummary = {
  ...feedbackFixture,
  window_days: 90,
  report_count: 9,
  distinct_reporters: 5,
  invocations: 30,
};

const emptyFeedbackFixture: UsageFeedbackSummary = {
  publication_urn: publicationUrn,
  evaluated_at: '2026-04-03T00:00:00.000Z',
  window_days: 30,
  advisory: true,
  affects_trust_ranking: false,
  report_count: 0,
  distinct_reporters: 0,
  invocations: 0,
  outcomes: { success: 0, partial: 0, failure: 0, blocked: 0 },
  adverse_report_count: 0,
  distinct_adverse_reporters: 0,
  last_reported_at: null,
  last_adverse_at: null,
  environments: [],
  recertification: { posture: 'none', reasons: [] },
};

function makeUsageApp(
  options: {
    signal?: (input: {
      publicationUrn?: string;
      artifactSha256?: string;
    }) => Promise<RegistryUsageSignal | null>;
    feedback?: (input: {
      publicationUrn: string;
      windowDays?: 30 | 90;
    }) => Promise<UsageFeedbackSummary>;
  } = {},
) {
  const calls = {
    signals: [] as Array<{ publicationUrn?: string; artifactSha256?: string }>,
    feedbacks: [] as Array<{ publicationUrn: string; windowDays?: 30 | 90 }>,
  };
  const registryApi = {
    getUsageSignal: async (input: {
      publicationUrn?: string;
      artifactSha256?: string;
    }) => {
      calls.signals.push(input);
      if (options.signal) return await options.signal(input);
      return input.artifactSha256 ? artifactUsageSignalFixture : usageSignalFixture;
    },
    getUsageFeedback: async (input: {
      publicationUrn: string;
      windowDays?: 30 | 90;
    }) => {
      calls.feedbacks.push(input);
      if (options.feedback) return await options.feedback(input);
      return input.windowDays === 90 ? feedback90Fixture : feedbackFixture;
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

describe('HttpRegistryApiClient usage and feedback reads', () => {
  const apiOrigin = 'https://api.example.test';

  it('GETs usage signals and feedback summaries with CF headers', async () => {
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
        if (url.endsWith(`artifact_sha256=${'a'.repeat(64)}`)) {
          return new Response(JSON.stringify({ usage: null }), { status: 200 });
        }
        if (url.includes('/v1/usage-signals')) {
          return new Response(JSON.stringify({ usage: usageSignalFixture }), { status: 200 });
        }
        return new Response(JSON.stringify(feedbackFixture), { status: 200 });
      }) as unknown as typeof fetch,
    });

    await expect(client.getUsageSignal({ publicationUrn })).resolves.toEqual(usageSignalFixture);
    await expect(client.getUsageSignal({ artifactSha256: 'a'.repeat(64) })).resolves.toBeNull();
    await expect(client.getUsageFeedback({ publicationUrn })).resolves.toEqual(feedbackFixture);
    await expect(
      client.getUsageFeedback({ publicationUrn, windowDays: 90 }),
    ).resolves.toEqual(feedbackFixture);

    expect(seen.map((entry) => entry.url)).toEqual([
      `${apiOrigin}/v1/usage-signals?publication_urn=${encodeURIComponent(publicationUrn)}`,
      `${apiOrigin}/v1/usage-signals?artifact_sha256=${'a'.repeat(64)}`,
      `${apiOrigin}/v1/usage-feedback?publication_urn=${encodeURIComponent(publicationUrn)}`,
      `${apiOrigin}/v1/usage-feedback?publication_urn=${encodeURIComponent(publicationUrn)}&window_days=90`,
    ]);
    for (const entry of seen) {
      expect(entry.method).toBe('GET');
      expect(entry.headers.get('accept')).toBe('application/json');
      expect(entry.headers.get('authorization')).toBeNull();
      expect(entry.headers.get('cf-access-client-id')).toBe('st-id.access');
      expect(entry.headers.get('cf-access-client-secret')).toBe('st-secret');
    }
  });

  it('maps missing feedback version errors to RegistryApiError', async () => {
    const client = new HttpRegistryApiClient({
      apiOrigin,
      fetchFn: (async () =>
        new Response(
          JSON.stringify({
            error: {
              code: 'USAGE_FEEDBACK_PUBLICATION_NOT_FOUND',
              message: 'Exact publication version not found.',
            },
          }),
          { status: 404, headers: { 'content-type': 'application/json' } },
        )) as unknown as typeof fetch,
    });

    const promise = client.getUsageFeedback({ publicationUrn: 'missing' });
    await expect(promise).rejects.toBeInstanceOf(RegistryApiError);
    await expect(promise).rejects.toMatchObject({
      status: 404,
      code: 'USAGE_FEEDBACK_PUBLICATION_NOT_FOUND',
      message: 'Exact publication version not found.',
    });
  });
});

describe('GET /usage', () => {
  it('renders a GET-only lookup form with guidance and no API calls when no target is provided', async () => {
    const { app, calls } = makeUsageApp();

    const res = await app.request('/usage');
    expect(res.status).toBe(200);
    const html = await res.text();

    expect(calls.signals).toEqual([]);
    expect(calls.feedbacks).toEqual([]);
    expect(html).toContain('<a class="nav-link" href="/usage" aria-current="page">Usage</a>');
    expect(html).toContain('<form method="get" action="/usage">');
    expect(html).toContain('name="publication_urn"');
    expect(html).toContain('type="text" maxlength="500"');
    expect(html).toContain('name="artifact_sha256"');
    expect(html).toContain('type="text" maxlength="64"');
    expect(html).toContain('name="window_days"');
    expect(html).toContain('<option value="" selected>Default (30 days)</option>');
    expect(html).toContain('<option value="30">30 days</option>');
    expect(html).toContain('<option value="90">90 days</option>');
    expect(html).toContain(
      'Enter an exact publication URN or a 64-hex artifact SHA-256 to inspect aggregate usage.',
    );
    expect(html).toContain('Consumer reliability feedback is advisory');
    expect(html).not.toContain('id="usage-signal-panel"');
    expect(html).not.toContain('id="usage-feedback-panel"');

    const formTags = [...html.matchAll(/<form\b[^>]*>/g)].map((match) => match[0]);
    expect(formTags).toEqual(['<form method="get" action="/usage">']);
    expect(html).not.toContain('action="/v1/usage');
    expect(html).not.toContain('method="post"');
    expect(html).not.toContain('>Record<');

    const post = await app.request('/usage', { method: 'POST' });
    expect(post.status).toBe(404);
    expect(calls.signals).toEqual([]);
    expect(calls.feedbacks).toEqual([]);
  });

  it('renders a publication usage signal and advisory feedback summary', async () => {
    const { app, calls } = makeUsageApp();

    const res = await app.request('/usage?publication_urn=urn%3Asg%3Askill-version%3Askill%3Ademo%40v1');
    expect(res.status).toBe(200);
    const html = await res.text();

    expect(calls.signals).toEqual([{ publicationUrn }]);
    expect(calls.feedbacks).toEqual([{ publicationUrn }]);
    expect(html).toContain('id="usage-signal-panel"');
    expect(html).toContain('Usage signal <span class="chip">version</span>');
    expect(html).toContain(`<code>${publicationUrn}</code>`);
    expect(html).toContain('load_count');
    expect(html).toContain('<code>12</code>');
    expect(html).toContain('artifact_fetch_count');
    expect(html).toContain('verify_failure_count');
    expect(html).toContain('2026-04-01T10:07:00.000Z');
    expect(html).toContain(
      'Aggregate deployment-local counts and timestamps only; no identities are stored or returned.',
    );

    expect(html).toContain('id="usage-feedback-panel"');
    expect(html).toContain('Consumer usage feedback <span class="chip">advisory</span> <span class="chip">30d</span>');
    expect(html).toContain('Affects trust ranking');
    expect(html).toContain('outcomes.success');
    expect(html).toContain('outcomes.blocked');
    expect(html).toContain('adverse_report_count');
    expect(html).toContain('distinct_adverse_reporters');
    expect(html).toContain('review recommended');
    expect(html).toContain('three_distinct_adverse_reporters_30d');
    expect(html).toContain('id="usage-feedback-environments-table"');
    expect(html).toContain('<code>production</code>');
    expect(html).toContain('<code>staging</code>');
    expect(html).toContain(
      'Advisory evidence only — it does not change trust ranking, freshness, lifecycle state, publication gates, or verification verdicts.',
    );
    expect(html).toContain('Actor identities are never returned.');
    expect(html).toContain(`value="${publicationUrn}"`);
    expect(html).not.toContain('Enter an exact publication URN');
  });

  it('renders an artifact usage signal without calling feedback even when window_days is supplied', async () => {
    const { app, calls } = makeUsageApp();

    const res = await app.request(
      `/usage?artifact_sha256=${'a'.repeat(64)}&window_days=90`,
    );
    expect(res.status).toBe(200);
    const html = await res.text();

    expect(calls.signals).toEqual([{ artifactSha256: 'a'.repeat(64) }]);
    expect(calls.feedbacks).toEqual([]);
    expect(html).toContain('id="usage-signal-panel"');
    expect(html).toContain('Usage signal <span class="chip">artifact</span>');
    expect(html).toContain('Artifact SHA-256');
    expect(html).toContain('<code>9</code>');
    expect(html).toContain('last_loaded_at');
    expect(html).toContain('<span class="muted">—</span>');
    expect(html).toContain('<option value="90" selected>90 days</option>');
    expect(html).not.toContain('id="usage-feedback-panel"');
    expect(html).not.toContain('Enter an exact publication URN');
  });

  it('forwards trimmed targets and window days, accepts 30/90, and treats blanks as absent', async () => {
    const { app, calls } = makeUsageApp();

    const trimmed = await app.request(
      `/usage?publication_urn=${encodeURIComponent(` ${publicationUrn} `)}&window_days=${encodeURIComponent(
        ' 90 ',
      )}`,
    );
    expect(trimmed.status).toBe(200);
    const trimmedHtml = await trimmed.text();
    expect(calls.signals).toEqual([{ publicationUrn }]);
    expect(calls.feedbacks).toEqual([{ publicationUrn, windowDays: 90 }]);
    expect(trimmedHtml).toContain(`value="${publicationUrn}"`);
    expect(trimmedHtml).toContain('<option value="90" selected>90 days</option>');
    expect(trimmedHtml).toContain('<span class="chip">90d</span>');

    const explicit30 = await app.request(`/usage?publication_urn=${publicationUrn}&window_days=30`);
    expect(explicit30.status).toBe(200);
    expect(calls.feedbacks.at(-1)).toEqual({ publicationUrn, windowDays: 30 });

    const longUrn = 'u'.repeat(500);
    const boundary = await app.request(`/usage?publication_urn=${longUrn}`);
    expect(boundary.status).toBe(200);
    expect(calls.signals.at(-1)).toEqual({ publicationUrn: longUrn });
    expect(calls.feedbacks.at(-1)).toEqual({ publicationUrn: longUrn });

    const uppercaseSha = 'A'.repeat(64);
    const artifact = await app.request(`/usage?artifact_sha256=${uppercaseSha}`);
    expect(artifact.status).toBe(200);
    expect(calls.signals.at(-1)).toEqual({ artifactSha256: uppercaseSha });

    const signalCount = calls.signals.length;
    const feedbackCount = calls.feedbacks.length;
    const blank = await app.request(
      '/usage?publication_urn=%20&artifact_sha256=%20&window_days=%20',
    );
    expect(blank.status).toBe(200);
    const blankHtml = await blank.text();
    expect(blankHtml).toContain('Enter an exact publication URN');
    expect(calls.signals).toHaveLength(signalCount);
    expect(calls.feedbacks).toHaveLength(feedbackCount);
  });

  it('rejects overlong targets, dual targets, bad artifact hashes, invalid windows, and joined hostile errors locally', async () => {
    const { app, calls } = makeUsageApp();

    const overlong = await app.request(`/usage?publication_urn=${'u'.repeat(501)}`);
    expect(overlong.status).toBe(400);
    const overlongHtml = await overlong.text();
    expect(overlongHtml).toContain('Publication URN must be at most 500 characters.');
    expect(overlongHtml).toContain(`value="${'u'.repeat(501)}"`);

    const dual = await app.request(
      `/usage?publication_urn=${encodeURIComponent(publicationUrn)}&artifact_sha256=${'a'.repeat(64)}`,
    );
    expect(dual.status).toBe(400);
    expect(await dual.text()).toContain(
      'Provide either publication_urn or artifact_sha256, not both.',
    );

    for (const raw of [
      'abc',
      'a'.repeat(63),
      'a'.repeat(65),
      'g'.repeat(64),
      `${'a'.repeat(63)}z`,
    ]) {
      const res = await app.request(`/usage?artifact_sha256=${encodeURIComponent(raw)}`);
      expect(res.status).toBe(400);
      const html = await res.text();
      expect(html).toContain('Artifact SHA-256 must be 64 hexadecimal characters.');
      expect(html).toContain(`value="${raw}"`);
    }

    for (const raw of ['29', '60', '90d', 'abc', '30,90', '-30']) {
      const res = await app.request(
        `/usage?publication_urn=${encodeURIComponent(publicationUrn)}&window_days=${encodeURIComponent(raw)}`,
      );
      expect(res.status).toBe(400);
      const html = await res.text();
      expect(html).toContain('Window days must be 30 or 90.');
    }

    const hostilePub = `"><script>alert(1)</script>${'u'.repeat(500)}`;
    const hostileSha = `"><script>alert(2)</script>`;
    const hostileWindow = '<script>alert(3)</script>';
    const joined = await app.request(
      `/usage?publication_urn=${encodeURIComponent(hostilePub)}&artifact_sha256=${encodeURIComponent(
        hostileSha,
      )}&window_days=${encodeURIComponent(hostileWindow)}`,
    );
    expect(joined.status).toBe(400);
    const joinedHtml = await joined.text();
    expect(joinedHtml).toContain('Publication URN must be at most 500 characters.');
    expect(joinedHtml).toContain('Provide either publication_urn or artifact_sha256, not both.');
    expect(joinedHtml).toContain('Artifact SHA-256 must be 64 hexadecimal characters.');
    expect(joinedHtml).toContain('Window days must be 30 or 90.');
    expect(joinedHtml).toContain('&lt;script&gt;alert(1)&lt;/script&gt;');
    expect(joinedHtml).toContain('&lt;script&gt;alert(2)&lt;/script&gt;');
    expect(joinedHtml).not.toContain('<script>alert(');

    expect(calls.signals).toEqual([]);
    expect(calls.feedbacks).toEqual([]);
  });

  it('renders unrecorded usage and zero-report feedback with no environment buckets', async () => {
    const { app } = makeUsageApp({
      signal: async () => null,
      feedback: async () => emptyFeedbackFixture,
    });

    const res = await app.request(`/usage?publication_urn=${publicationUrn}`);
    expect(res.status).toBe(200);
    const html = await res.text();
    expect(html).toContain('id="usage-signal-panel"');
    expect(html).toContain('No usage recorded for this target.');
    expect(html).toContain('id="usage-feedback-panel"');
    expect(html).toContain('Consumer usage feedback');
    expect(html).toContain('none');
    expect(html).toContain(
      'No environment buckets reported for this window (buckets with fewer than three distinct reporters are suppressed).',
    );
    expect(html).not.toContain('id="usage-feedback-environments-table"');
  });

  it('fails soft across signal and feedback reads with 5xx precedence and deduped errors', async () => {
    const signalFailure = makeUsageApp({
      signal: async () => {
        throw new RegistryApiError('Usage signal unavailable.', 500, 'USAGE_SIGNAL_UNAVAILABLE');
      },
    });
    const signalRes = await signalFailure.app.request(`/usage?publication_urn=${publicationUrn}`);
    expect(signalRes.status).toBe(500);
    const signalHtml = await signalRes.text();
    expect(signalHtml).toContain('Usage signal unavailable.');
    expect(signalHtml).not.toContain('id="usage-signal-panel"');
    expect(signalHtml).toContain('id="usage-feedback-panel"');
    expect(signalFailure.calls.feedbacks).toEqual([{ publicationUrn }]);

    const feedbackFailure = makeUsageApp({
      feedback: async () => {
        throw new RegistryApiError(
          'Exact publication version not found.',
          404,
          'USAGE_FEEDBACK_PUBLICATION_NOT_FOUND',
        );
      },
    });
    const feedbackRes = await feedbackFailure.app.request(`/usage?publication_urn=${publicationUrn}`);
    expect(feedbackRes.status).toBe(404);
    const feedbackHtml = await feedbackRes.text();
    expect(feedbackHtml).toContain('Exact publication version not found.');
    expect(feedbackHtml).toContain('id="usage-signal-panel"');
    expect(feedbackHtml).not.toContain('id="usage-feedback-panel"');
    expect(feedbackHtml).toContain(`value="${publicationUrn}"`);

    const bothFailure = makeUsageApp({
      signal: async () => {
        throw new RegistryApiError('Usage feedback store unavailable.', 503, 'STORE_UNAVAILABLE');
      },
      feedback: async () => {
        throw new RegistryApiError('Usage feedback store unavailable.', 503, 'STORE_UNAVAILABLE');
      },
    });
    const bothRes = await bothFailure.app.request(`/usage?publication_urn=${publicationUrn}`);
    expect(bothRes.status).toBe(503);
    const bothHtml = await bothRes.text();
    expect(bothHtml.match(/Usage feedback store unavailable\./g)).toHaveLength(1);
    expect(bothHtml).not.toContain('id="usage-signal-panel"');
    expect(bothHtml).not.toContain('id="usage-feedback-panel"');

    const precedence = makeUsageApp({
      signal: async () => {
        throw new RegistryApiError('Usage signal not found.', 404, 'USAGE_SIGNAL_NOT_FOUND');
      },
      feedback: async () => {
        throw new RegistryApiError('Usage feedback store unavailable.', 503, 'STORE_UNAVAILABLE');
      },
    });
    const precedenceRes = await precedence.app.request(`/usage?publication_urn=${publicationUrn}`);
    expect(precedenceRes.status).toBe(503);
    const precedenceHtml = await precedenceRes.text();
    expect(precedenceHtml).toContain('Usage signal not found. Usage feedback store unavailable.');
  });

  it('escapes hostile usage signals, feedback summaries, environment buckets, and form values', async () => {
    const hostileSignal: RegistryUsageSignal = {
      kind: 'version',
      publication_urn: '<script>alert(1)</script>',
      artifact_sha256: '<script>alert(2)</script>',
      load_count: 1,
      artifact_fetch_count: 2,
      verify_count: 3,
      verify_failure_count: 4,
      last_loaded_at: '<script>alert(3)</script>',
      last_fetched_at: '<script>alert(4)</script>',
      last_verified_at: '<script>alert(5)</script>',
      last_verify_failed_at: '<script>alert(6)</script>',
      updated_at: '<script>alert(7)</script>',
    };
    const hostileFeedback: UsageFeedbackSummary = {
      publication_urn: '<script>alert(8)</script>',
      evaluated_at: '<script>alert(9)</script>',
      window_days: 30,
      advisory: true,
      affects_trust_ranking: false,
      report_count: 1,
      distinct_reporters: 1,
      invocations: 1,
      outcomes: { success: 0, partial: 0, failure: 1, blocked: 0 },
      adverse_report_count: 1,
      distinct_adverse_reporters: 1,
      last_reported_at: '<script>alert(10)</script>',
      last_adverse_at: '<script>alert(11)</script>',
      environments: [
        {
          environment: '<script>alert(12)</script>',
          report_count: 1,
          distinct_reporters: 3,
        },
      ],
      recertification: {
        posture: 'review_recommended',
        reasons: ['<script>alert(13)</script>'],
      },
    };
    const { app } = makeUsageApp({
      signal: async () => hostileSignal,
      feedback: async () => hostileFeedback,
    });

    const hostileFormValue = '<script>alert(14)</script>';
    const res = await app.request(
      `/usage?publication_urn=${encodeURIComponent(hostileFormValue)}`,
    );
    expect(res.status).toBe(200);
    const html = await res.text();

    expect(html).not.toContain('<script>alert(');
    for (let marker = 1; marker <= 14; marker += 1) {
      expect(html).toContain(`&lt;script&gt;alert(${marker})&lt;/script&gt;`);
    }
    expect(html).toContain('data-copy="&lt;script&gt;alert(1)&lt;/script&gt;"');
  });
});
