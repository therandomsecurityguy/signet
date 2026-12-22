import { describe, expect, it } from 'vitest';

import { buildApp } from '../src/server/app.js';
import type { Env } from '../src/server/config/env.js';
import {
  HttpRegistryApiClient,
  RegistryApiError,
  type GovernanceEvent,
  type GovernanceEventPage,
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

const publishEvent: GovernanceEvent = {
  position: 4,
  event_artifact_urn: `urn:sg:artifact:sha256:${'a'.repeat(64)}`,
  event_sha256: 'a'.repeat(64),
  event_type: 'publish',
  occurred_at: '2026-12-20T12:00:00.000Z',
  actor: 'operator',
  logical_urn: 'urn:sg:skill:skill:demo',
  entity_type: 'SKILL_VERSION',
  publication_urn: 'urn:sg:skill-version:skill:demo@v1',
  task_urn: 'urn:sg:task:publish',
  policy_version: 'registry-policy/v1',
  ontology_version: 'skill-area/v1',
  envelope_sha256: 'b'.repeat(64),
};

const revokeEvent: GovernanceEvent = {
  position: 3,
  event_artifact_urn: `urn:sg:artifact:sha256:${'c'.repeat(64)}`,
  event_sha256: 'c'.repeat(64),
  event_type: 'revoke',
  occurred_at: '2026-12-19T12:00:00.000Z',
  actor: 'threat-intel',
  logical_urn: 'urn:sg:agent:cursor:test',
  entity_type: 'AGENT_VERSION',
  publication_urn: 'urn:sg:agent-version:cursor:test@v2',
  task_urn: 'urn:sg:task:revoke',
};

const eventsPageFixture: GovernanceEventPage = {
  events: [publishEvent, revokeEvent],
  latest_position: 4,
};

type ListEventsOptions = {
  eventType?: string;
  publicationUrn?: string;
  logicalKey?: string;
  since?: string;
  until?: string;
  afterPosition?: number;
  limit?: number;
};

function makeEventsApp(
  options: {
    listEvents?: (opts?: ListEventsOptions) => Promise<GovernanceEventPage>;
  } = {},
) {
  const calls: Array<{ opts: ListEventsOptions | undefined }> = [];
  const registryApi = {
    listEvents: async (opts?: ListEventsOptions) => {
      calls.push({ opts });
      if (options.listEvents) return await options.listEvents(opts);
      return eventsPageFixture;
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

describe('HttpRegistryApiClient governance event reads', () => {
  const apiOrigin = 'https://api.example.test';

  it('GETs the event feed with exact snake_case query parameters and CF headers', async () => {
    const seen: Array<{ url: string; method: string; headers: Headers }> = [];
    const client = new HttpRegistryApiClient({
      apiOrigin,
      accessServiceHeaders: {
        'CF-Access-Client-Id': 'st-id.access',
        'CF-Access-Client-Secret': 'st-secret',
      },
      fetchFn: (async (input: URL | string, init?: RequestInit) => {
        seen.push({
          url: String(input),
          method: init?.method ?? 'GET',
          headers: new Headers(init?.headers),
        });
        return new Response(JSON.stringify(eventsPageFixture), { status: 200 });
      }) as unknown as typeof fetch,
    });

    await expect(client.listEvents()).resolves.toEqual(eventsPageFixture);
    await expect(client.listEvents({ eventType: 'publish' })).resolves.toEqual(
      eventsPageFixture,
    );
    await expect(client.listEvents({ afterPosition: 0, limit: 20 })).resolves.toEqual(
      eventsPageFixture,
    );
    await expect(
      client.listEvents({
        eventType: 'publish',
        publicationUrn: 'urn:sg:skill-version:skill:demo@v1',
        logicalKey: 'skill:demo',
        since: '2026-12-01T00:00:00.000Z',
        until: '2026-12-31T23:59:59.999Z',
        afterPosition: 4,
        limit: 10,
      }),
    ).resolves.toEqual(eventsPageFixture);

    expect(seen.map((entry) => entry.url)).toEqual([
      `${apiOrigin}/v1/events`,
      `${apiOrigin}/v1/events?event_type=publish`,
      `${apiOrigin}/v1/events?after_position=0&limit=20`,
      `${apiOrigin}/v1/events?${new URLSearchParams({
        event_type: 'publish',
        publication_urn: 'urn:sg:skill-version:skill:demo@v1',
        logical_key: 'skill:demo',
        since: '2026-12-01T00:00:00.000Z',
        until: '2026-12-31T23:59:59.999Z',
        after_position: '4',
        limit: '10',
      }).toString()}`,
    ]);
    for (const entry of seen) {
      expect(entry.method).toBe('GET');
      expect(entry.headers.get('accept')).toBe('application/json');
      expect(entry.headers.get('authorization')).toBeNull();
      expect(entry.headers.get('cf-access-client-id')).toBe('st-id.access');
      expect(entry.headers.get('cf-access-client-secret')).toBe('st-secret');
    }
  });

  it('URL-encodes special characters in string filters', async () => {
    const seen: string[] = [];
    const client = new HttpRegistryApiClient({
      apiOrigin,
      fetchFn: (async (input: URL | string) => {
        seen.push(String(input));
        return new Response(JSON.stringify({ events: [], latest_position: null }), {
          status: 200,
        });
      }) as unknown as typeof fetch,
    });

    await client.listEvents({
      eventType: 'publish & "test"',
      logicalKey: 'skill:demo=a b',
    });

    const url = new URL(seen[0] ?? '');
    expect(url.pathname).toBe('/v1/events');
    expect([...url.searchParams.keys()]).toEqual(['event_type', 'logical_key']);
    expect(url.searchParams.get('event_type')).toBe('publish & "test"');
    expect(url.searchParams.get('logical_key')).toBe('skill:demo=a b');
  });

  it('maps API errors to RegistryApiError', async () => {
    const client = new HttpRegistryApiClient({
      apiOrigin,
      fetchFn: (async () =>
        new Response(
          JSON.stringify({
            error: {
              code: 'VALIDATION_ERROR',
              message: 'Invalid event query parameters.',
            },
          }),
          { status: 400, headers: { 'content-type': 'application/json' } },
        )) as unknown as typeof fetch,
    });

    const promise = client.listEvents({ limit: 200 });
    await expect(promise).rejects.toBeInstanceOf(RegistryApiError);
    await expect(promise).rejects.toMatchObject({
      status: 400,
      code: 'VALIDATION_ERROR',
      message: 'Invalid event query parameters.',
    });
  });
});

describe('GET /events', () => {
  it('renders the default newest-first feed with event lineage and a GET-only form', async () => {
    const { app, calls } = makeEventsApp();

    const res = await app.request('/events');
    expect(res.status).toBe(200);
    const html = await res.text();

    expect(calls).toEqual([{ opts: {} }]);
    expect(html).toContain('<a class="nav-link" href="/events" aria-current="page">Events</a>');
    expect(html).toContain('<form method="get" action="/events">');
    expect(html).toContain('name="event_type"');
    expect(html).toContain('type="text" maxlength="100"');
    expect(html).toContain('name="publication_urn"');
    expect(html).toContain('type="text" maxlength="500"');
    expect(html).toContain('name="logical_key"');
    expect(html).toContain('name="since"');
    expect(html).toContain('name="until"');
    expect(html).toContain('name="after_position"');
    expect(html).toContain('type="number" min="0" step="1"');
    expect(html).toContain('name="limit"');
    expect(html).toContain('min="1" max="200" step="1"');
    expect(html).toContain('placeholder="50"');
    expect(html).toContain('Apply filters');
    expect(html).toContain('Reset filters');
    expect(html).toContain('No events are written and the SSE stream remains API-only.');

    expect(html).toContain('Events returned: 2');
    expect(html).toContain('Latest position: 4');
    expect(html).toContain('Newest first');
    expect(html).toContain('id="governance-events-table"');
    expect(html).toContain('<code>4</code>');
    expect(html).toContain('<code>3</code>');
    expect(html).toContain('<span class="chip">publish</span>');
    expect(html).toContain('<span class="chip">revoke</span>');
    expect(html).toContain('SKILL_VERSION');
    expect(html).toContain('AGENT_VERSION');
    expect(html).toContain('2026-12-20T12:00:00.000Z');
    expect(html).toContain('2026-12-19T12:00:00.000Z');
    expect(html).toContain('operator');
    expect(html).toContain('threat-intel');
    expect(html).toContain('urn:sg:skill-version:skill:demo@v1');
    expect(html).toContain('urn:sg:skill:skill:demo');
    expect(html).toContain('urn:sg:agent-version:cursor:test@v2');
    expect(html).toContain('urn:sg:agent:cursor:test');
    expect(html).toContain('urn:sg:task:publish');
    expect(html).toContain('urn:sg:task:revoke');
    expect(html).toContain('aaaaaaaaaaaa…');
    expect(html).toContain('cccccccccccc…');
    expect(html).toContain(`urn:sg:artifact:sha256:${'a'.repeat(64)}`);
    expect(html).toContain('policy <code>registry-policy/v1</code>');
    expect(html).toContain('ontology <code>skill-area/v1</code>');
    expect(html).toContain('bbbbbbbbbbbb…');

    const formTags = [...html.matchAll(/<form\b[^>]*>/g)].map((match) => match[0]);
    expect(formTags).toEqual(['<form method="get" action="/events">']);
    expect(html).not.toContain('action="/v1/events"');
    expect(html).not.toContain('method="post"');

    const post = await app.request('/events', { method: 'POST' });
    expect(post.status).toBe(404);
    expect(calls).toHaveLength(1);
  });

  it('forwards all valid filters and retains them in the form', async () => {
    const { app, calls } = makeEventsApp();

    const res = await app.request(
      `/events?event_type=publish&publication_urn=urn%3Asg%3Askill-version%3Askill%3Ademo%40v1&logical_key=skill%3Ademo&since=2026-12-01T00%3A00%3A00.000Z&until=2026-12-31T23%3A59%3A59.999Z&after_position=4&limit=10`,
    );
    expect(res.status).toBe(200);
    const html = await res.text();

    expect(calls).toEqual([
      {
        opts: {
          eventType: 'publish',
          publicationUrn: 'urn:sg:skill-version:skill:demo@v1',
          logicalKey: 'skill:demo',
          since: '2026-12-01T00:00:00.000Z',
          until: '2026-12-31T23:59:59.999Z',
          afterPosition: 4,
          limit: 10,
        },
      },
    ]);
    expect(html).toContain('value="publish"');
    expect(html).toContain('value="urn:sg:skill-version:skill:demo@v1"');
    expect(html).toContain('value="skill:demo"');
    expect(html).toContain('value="2026-12-01T00:00:00.000Z"');
    expect(html).toContain('value="2026-12-31T23:59:59.999Z"');
    expect(html).toContain('value="4"');
    expect(html).toContain('value="10"');
    expect(html).toContain('Ascending after position 4');
    expect(html).toContain('Ascending after the supplied position; since/until are not applied with after_position.');
  });

  it('trims query values before validation and forwarding', async () => {
    const { app, calls } = makeEventsApp();

    const res = await app.request(
      `/events?event_type=%20publish%20&publication_urn=%20urn%3Asg%3Askill-version%3Askill%3Ademo%40v1%20&logical_key=%20skill%3Ademo%20&since=%202026-12-01T00%3A00%3A00.000Z%20&until=%202026-12-31T23%3A59%3A59.999Z%20&after_position=%204%20&limit=%2010%20`,
    );
    expect(res.status).toBe(200);
    const html = await res.text();

    expect(calls).toEqual([
      {
        opts: {
          eventType: 'publish',
          publicationUrn: 'urn:sg:skill-version:skill:demo@v1',
          logicalKey: 'skill:demo',
          since: '2026-12-01T00:00:00.000Z',
          until: '2026-12-31T23:59:59.999Z',
          afterPosition: 4,
          limit: 10,
        },
      },
    ]);
    expect(html).toContain('value="publish"');
    expect(html).toContain('value="4"');
    expect(html).toContain('value="10"');
  });

  it('treats blank filters as absent and accepts boundary values 0, 1, and 200', async () => {
    const { app, calls } = makeEventsApp();

    const blank = await app.request(
      '/events?event_type=&publication_urn=&logical_key=&since=&until=&after_position=&limit=',
    );
    expect(blank.status).toBe(200);
    const low = await app.request('/events?after_position=0&limit=1');
    expect(low.status).toBe(200);
    const high = await app.request('/events?limit=200');
    expect(high.status).toBe(200);

    expect(calls).toEqual([
      { opts: {} },
      { opts: { afterPosition: 0, limit: 1 } },
      { opts: { limit: 200 } },
    ]);
  });

  it('renders empty event feed states with latest or absent log positions', async () => {
    const empty = makeEventsApp({
      listEvents: async () => ({ events: [], latest_position: null }),
    });
    const emptyRes = await empty.app.request('/events');
    expect(emptyRes.status).toBe(200);
    const emptyHtml = await emptyRes.text();
    expect(emptyHtml).toContain('Events returned: 0');
    expect(emptyHtml).toContain('Latest position: none');
    expect(emptyHtml).toContain('No governance events recorded yet.');
    expect(emptyHtml).not.toContain('id="governance-events-table"');

    const filtered = makeEventsApp({
      listEvents: async () => ({ events: [], latest_position: 9 }),
    });
    const filteredRes = await filtered.app.request('/events?event_type=revoke');
    expect(filteredRes.status).toBe(200);
    const filteredHtml = await filteredRes.text();
    expect(filteredHtml).toContain('Latest position: 9');
    expect(filteredHtml).toContain('No governance events matched these filters.');
    expect(filteredHtml).not.toContain('id="governance-events-table"');
  });

  it('renders ascending after_position=0 and latest_position=0 edge states', async () => {
    const { app, calls } = makeEventsApp({
      listEvents: async () => ({ events: [], latest_position: 0 }),
    });

    const res = await app.request('/events?after_position=0');
    expect(res.status).toBe(200);
    const html = await res.text();

    expect(calls).toEqual([{ opts: { afterPosition: 0 } }]);
    expect(html).toContain('Ascending after position 0');
    expect(html).toContain('Latest position: 0');
    expect(html).toContain(
      'Ascending after the supplied position; since/until are not applied with after_position.',
    );
    expect(html).toContain('No governance events matched these filters.');
    expect(html).not.toContain('No governance events recorded yet.');
  });

  it('escapes hostile event values including attributes', async () => {
    const hostileEvent: GovernanceEvent = {
      position: 1,
      event_artifact_urn: '"><script>alert(1)</script>',
      event_sha256: '<script>alert(2)</script>',
      event_type: '<script>alert(3)</script>',
      occurred_at: '<script>alert(4)</script>',
      actor: '<script>alert(5)</script>',
      logical_urn: '<script>alert(6)</script>',
      entity_type: '<script>alert(7)</script>',
      publication_urn: '"><script>alert(8)</script>',
      task_urn: '"><script>alert(9)</script>',
      policy_version: '<script>alert(10)</script>',
      ontology_version: '<script>alert(11)</script>',
      envelope_sha256: '<script>alert(12)</script>',
    };
    const { app } = makeEventsApp({
      listEvents: async () => ({ events: [hostileEvent], latest_position: 1 }),
    });

    const res = await app.request('/events');
    expect(res.status).toBe(200);
    const html = await res.text();

    expect(html).not.toContain('<script>alert(');
    for (const marker of [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12]) {
      expect(html).toContain(`&lt;script&gt;alert(${marker})&lt;/script&gt;`);
    }
    expect(html).toContain('data-copy="&quot;&gt;&lt;script&gt;alert(1)&lt;/script&gt;"');
    expect(html).toContain('data-copy="&quot;&gt;&lt;script&gt;alert(8)&lt;/script&gt;"');
    expect(html).toContain('data-copy="&quot;&gt;&lt;script&gt;alert(9)&lt;/script&gt;"');
  });

  it('rejects overlong string filters locally with status 400 and no API call', async () => {
    const { app, calls } = makeEventsApp();
    const longEventType = 'x'.repeat(101);
    const longPublication = 'p'.repeat(501);
    const longLogical = 'l'.repeat(501);
    const longSince = 's'.repeat(101);
    const longUntil = 'u'.repeat(101);

    const res = await app.request(
      `/events?event_type=${longEventType}&publication_urn=${longPublication}&logical_key=${longLogical}&since=${longSince}&until=${longUntil}`,
    );
    expect(res.status).toBe(400);
    const html = await res.text();

    expect(calls).toEqual([]);
    expect(html).toContain('Event type must be at most 100 characters.');
    expect(html).toContain('Publication URN must be at most 500 characters.');
    expect(html).toContain('Logical key must be at most 500 characters.');
    expect(html).toContain('Since must be at most 100 characters.');
    expect(html).toContain('Until must be at most 100 characters.');
    expect(html).toContain(`value="${longEventType}"`);
    expect(html).toContain(`value="${longPublication}"`);
    expect(html).toContain(`value="${longLogical}"`);
    expect(html).toContain(`value="${longSince}"`);
    expect(html).toContain(`value="${longUntil}"`);
  });

  it.each(['-1', 'abc', '1.5', 'true', '1e2', '99999999999999999999'])(
    'rejects invalid after_position=%s locally with status 400 and no API call',
    async (raw) => {
      const { app, calls } = makeEventsApp();

      const res = await app.request(
        `/events?event_type=publish&after_position=${encodeURIComponent(raw)}`,
      );
      expect(res.status).toBe(400);
      const html = await res.text();

      expect(calls).toEqual([]);
      expect(html).toContain('After position must be an integer of 0 or greater.');
      expect(html).toContain(`value="${raw}"`);
      expect(html).toContain('value="publish"');
    },
  );

  it.each(['0', '201', 'abc', '-1', '1.5', 'true', '1e2', '99999999999999999999'])(
    'rejects invalid limit=%s locally with status 400 and no API call',
    async (raw) => {
      const { app, calls } = makeEventsApp();

      const res = await app.request(
        `/events?event_type=publish&limit=${encodeURIComponent(raw)}`,
      );
      expect(res.status).toBe(400);
      const html = await res.text();

      expect(calls).toEqual([]);
      expect(html).toContain('Limit must be an integer between 1 and 200.');
      expect(html).toContain(`value="${raw}"`);
      expect(html).toContain('value="publish"');
    },
  );

  it('joins multiple validation errors and escapes hostile retained values', async () => {
    const { app, calls } = makeEventsApp();

    const res = await app.request(
      `/events?event_type=${'x'.repeat(101)}&after_position=%3Cscript%3Ealert(1)%3C%2Fscript%3E&limit=201`,
    );
    expect(res.status).toBe(400);
    const html = await res.text();

    expect(calls).toEqual([]);
    expect(html).toContain('Event type must be at most 100 characters.');
    expect(html).toContain('After position must be an integer of 0 or greater.');
    expect(html).toContain('Limit must be an integer between 1 and 200.');
    expect(html).toContain('value="&lt;script&gt;alert(1)&lt;/script&gt;"');
    expect(html).not.toContain('<script>alert(1)</script>');
  });

  it('maps API errors with the mapped status and retains filters', async () => {
    const { app, calls } = makeEventsApp({
      listEvents: async () => {
        throw new RegistryApiError(
          'Governance event feed unavailable.',
          503,
          'EVENTS_UNAVAILABLE',
        );
      },
    });

    const res = await app.request('/events?event_type=publish&limit=25');
    expect(res.status).toBe(503);
    const html = await res.text();

    expect(calls).toHaveLength(1);
    expect(html).toContain('Governance event feed unavailable.');
    expect(html).toContain('value="publish"');
    expect(html).toContain('value="25"');
    expect(html).not.toContain('id="governance-events-table"');
    expect(html).not.toContain('Latest position:');
  });
});
