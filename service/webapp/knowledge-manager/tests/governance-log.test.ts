import { describe, expect, it } from 'vitest';

import { buildApp } from '../src/server/app.js';
import type { Env } from '../src/server/config/env.js';
import {
  HttpRegistryApiClient,
  RegistryApiError,
  type GovernanceLogProof,
  type GovernanceLogReplay,
  type GovernanceLogState,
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

const logStateFixture: GovernanceLogState = {
  log_id: 'signet-governance-log',
  tree_size: 3,
  root_hash: 'a'.repeat(64),
  updated_at: '2026-12-21T00:00:00.000Z',
  leaves: [
    {
      leaf_index: 0,
      leaf_hash: '1'.repeat(64),
      event_artifact_urn: `urn:sg:artifact:sha256:${'b'.repeat(64)}`,
    },
    { leaf_index: 1, leaf_hash: '2'.repeat(64) },
    {
      leaf_index: 2,
      leaf_hash: '3'.repeat(64),
      event_artifact_urn: `urn:sg:artifact:sha256:${'c'.repeat(64)}`,
    },
  ],
};

const replayFixture: GovernanceLogReplay = {
  log_id: 'signet-governance-log',
  tree_size: 3,
  recorded_root_hash: 'a'.repeat(64),
  recomputed_root_hash: 'a'.repeat(64),
  consistent: true,
};

const proofFixture: GovernanceLogProof = {
  log_id: 'signet-governance-log',
  leaf_index: 1,
  tree_size: 3,
  leaf_hash: `hex:${'2'.repeat(64)}`,
  proof_hashes: [`hex:${'3'.repeat(64)}`, `hex:${'4'.repeat(64)}`],
  root_hash: `hex:${'5'.repeat(64)}`,
  event_artifact_urn: `urn:sg:artifact:sha256:${'d'.repeat(64)}`,
};

function makeGovernanceLogApp(
  options: {
    getState?: () => Promise<GovernanceLogState>;
    getReplay?: () => Promise<GovernanceLogReplay>;
    getProof?: (leafIndex: number) => Promise<GovernanceLogProof>;
  } = {},
) {
  const calls = {
    state: 0,
    replay: 0,
    proof: [] as number[],
  };
  const registryApi = {
    getGovernanceLog: async () => {
      calls.state += 1;
      if (options.getState) return await options.getState();
      return logStateFixture;
    },
    replayGovernanceLog: async () => {
      calls.replay += 1;
      if (options.getReplay) return await options.getReplay();
      return replayFixture;
    },
    getGovernanceLogProof: async (leafIndex: number) => {
      calls.proof.push(leafIndex);
      if (options.getProof) return await options.getProof(leafIndex);
      return { ...proofFixture, leaf_index: leafIndex };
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

describe('HttpRegistryApiClient governance log reads', () => {
  const apiOrigin = 'https://api.example.test';

  it('GETs log state, inclusion proofs, and replay with CF headers', async () => {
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
        if (pathname === '/v1/governance-log') {
          return new Response(JSON.stringify(logStateFixture), { status: 200 });
        }
        if (pathname.endsWith('/replay')) {
          return new Response(JSON.stringify(replayFixture), { status: 200 });
        }
        return new Response(JSON.stringify(proofFixture), { status: 200 });
      }) as unknown as typeof fetch,
    });

    await expect(client.getGovernanceLog()).resolves.toEqual(logStateFixture);
    await expect(client.getGovernanceLogProof(0)).resolves.toEqual(proofFixture);
    await expect(client.getGovernanceLogProof(4)).resolves.toEqual(proofFixture);
    await expect(client.replayGovernanceLog()).resolves.toEqual(replayFixture);

    expect(seen.map((entry) => entry.url)).toEqual([
      `${apiOrigin}/v1/governance-log`,
      `${apiOrigin}/v1/governance-log/proofs/0`,
      `${apiOrigin}/v1/governance-log/proofs/4`,
      `${apiOrigin}/v1/governance-log/replay`,
    ]);
    for (const entry of seen) {
      expect(entry.method).toBe('GET');
      expect(entry.headers.get('accept')).toBe('application/json');
      expect(entry.headers.get('authorization')).toBeNull();
      expect(entry.headers.get('cf-access-client-id')).toBe('st-id.access');
      expect(entry.headers.get('cf-access-client-secret')).toBe('st-secret');
    }
  });

  it('maps missing-leaf errors to RegistryApiError', async () => {
    const client = new HttpRegistryApiClient({
      apiOrigin,
      fetchFn: (async () =>
        new Response(
          JSON.stringify({
            error: {
              code: 'GOVERNANCE_LOG_LEAF_NOT_FOUND',
              message: 'Governance log leaf not found.',
            },
          }),
          { status: 404, headers: { 'content-type': 'application/json' } },
        )) as unknown as typeof fetch,
    });

    const promise = client.getGovernanceLogProof(9);
    await expect(promise).rejects.toBeInstanceOf(RegistryApiError);
    await expect(promise).rejects.toMatchObject({
      status: 404,
      code: 'GOVERNANCE_LOG_LEAF_NOT_FOUND',
      message: 'Governance log leaf not found.',
    });
  });
});

describe('GET /governance-log', () => {
  it('renders log state and replay consistency with a GET-only proof form', async () => {
    const { app, calls } = makeGovernanceLogApp();

    const res = await app.request('/governance-log');
    expect(res.status).toBe(200);
    const html = await res.text();

    expect(calls).toEqual({ state: 1, replay: 1, proof: [] });
    expect(html).toContain(
      '<a class="nav-link" href="/governance-log" aria-current="page">Governance log</a>',
    );
    expect(html).toContain('<form method="get" action="/governance-log">');
    expect(html).toContain('name="leaf_index"');
    expect(html).toContain('type="number" min="0" step="1"');
    expect(html).toContain('Inspect log');
    expect(html).toContain('Reset');
    expect(html).toContain('Read-only: no leaves are appended and no log state is written');

    expect(html).toContain('Log: signet-governance-log');
    expect(html).toContain('Tree size: 3');
    expect(html).toContain('Leaves returned: 3');
    expect(html).toContain('Updated: 2026-12-21T00:00:00.000Z');
    expect(html).toContain('Governance log state');
    expect(html).toContain('aaaaaaaaaaaa…');
    expect(html).toContain('id="governance-log-leaves-table"');
    expect(html).toContain('111111111111…');
    expect(html).toContain('222222222222…');
    expect(html).toContain('333333333333…');
    expect(html).toContain(`urn:sg:artifact:sha256:${'b'.repeat(64)}`);
    expect(html).toContain(`urn:sg:artifact:sha256:${'c'.repeat(64)}`);

    expect(html).toContain('Replay consistency');
    expect(html).toContain('<span class="state-badge published">consistent</span>');
    expect(html).toContain('Recorded root hash');
    expect(html).toContain('Recomputed root hash');
    expect(html).not.toContain('Inclusion proof for leaf');
    expect(html).not.toContain('id="governance-log-proof-hashes-table"');

    const formTags = [...html.matchAll(/<form\b[^>]*>/g)].map((match) => match[0]);
    expect(formTags).toEqual(['<form method="get" action="/governance-log">']);
    expect(html).not.toContain('action="/v1/governance-log');
    expect(html).not.toContain('method="post"');
    expect(html).not.toContain('>Append<');

    const post = await app.request('/governance-log', { method: 'POST' });
    expect(post.status).toBe(404);
    expect(calls.state).toBe(1);
  });

  it('renders an inclusion proof for the requested leaf', async () => {
    const { app, calls } = makeGovernanceLogApp();

    const res = await app.request('/governance-log?leaf_index=1');
    expect(res.status).toBe(200);
    const html = await res.text();

    expect(calls).toEqual({ state: 1, replay: 1, proof: [1] });
    expect(html).toContain('Inclusion proof for leaf <code>1</code>');
    expect(html).toContain('RFC 6962');
    expect(html).toContain(`<code>hex:${'2'.repeat(64)}</code>`);
    expect(html).toContain(`<code>hex:${'3'.repeat(64)}</code>`);
    expect(html).toContain(`<code>hex:${'4'.repeat(64)}</code>`);
    expect(html).toContain(`hex:${'5'.repeat(8)}…`);
    expect(html).toContain(`urn:sg:artifact:sha256:${'d'.repeat(64)}`);
    expect(html).toContain('id="governance-log-proof-hashes-table"');
    expect(html).toContain('value="1"');
    expect(html).toContain('Governance log state');
    expect(html).toContain('Replay consistency');
  });

  it('accepts leaf_index=0 and trims whitespace before forwarding', async () => {
    const { app, calls } = makeGovernanceLogApp();

    const zero = await app.request('/governance-log?leaf_index=0');
    expect(zero.status).toBe(200);
    const zeroHtml = await zero.text();
    expect(zeroHtml).toContain('value="0"');
    expect(zeroHtml).toContain('Inclusion proof for leaf <code>0</code>');

    const trimmed = await app.request('/governance-log?leaf_index=%200%20');
    expect(trimmed.status).toBe(200);
    const trimmedHtml = await trimmed.text();
    expect(trimmedHtml).toContain('value="0"');

    expect(calls.proof).toEqual([0, 0]);
  });

  it('renders empty log, empty proof, and inconsistent replay states', async () => {
    const { app } = makeGovernanceLogApp({
      getState: async () => ({
        log_id: 'signet-governance-log',
        tree_size: 0,
        root_hash: null,
        leaves: [],
      }),
      getReplay: async () => ({
        log_id: 'signet-governance-log',
        tree_size: 0,
        recorded_root_hash: null,
        recomputed_root_hash: null,
        consistent: false,
      }),
      getProof: async (leafIndex) => ({
        log_id: 'signet-governance-log',
        leaf_index: leafIndex,
        tree_size: 1,
        leaf_hash: `hex:${'9'.repeat(64)}`,
        proof_hashes: [],
        root_hash: `hex:${'9'.repeat(64)}`,
      }),
    });

    const res = await app.request('/governance-log?leaf_index=0');
    expect(res.status).toBe(200);
    const html = await res.text();

    expect(html).toContain('No leaves recorded in the governance log.');
    expect(html).not.toContain('id="governance-log-leaves-table"');
    expect(html).not.toContain('Updated:');
    expect(html).toContain('<span class="state-badge revoked">inconsistent</span>');
    expect(html).toContain('No sibling hashes (the leaf covers the log tree).');
    expect(html).not.toContain('id="governance-log-proof-hashes-table"');
    expect(html).toContain('Recorded root hash</span><div class="kv-value"><span class="muted">—</span></div>');
  });

  it('escapes hostile log, leaf, replay, and proof values', async () => {
    const hostileState: GovernanceLogState = {
      log_id: '"><script>alert(1)</script>',
      tree_size: 1,
      root_hash: '"><script>alert(2)</script>',
      updated_at: '<script>alert(3)</script>',
      leaves: [
        {
          leaf_index: 0,
          leaf_hash: '"><script>alert(4)</script>',
          event_artifact_urn: '"><script>alert(5)</script>',
        },
      ],
    };
    const hostileReplay: GovernanceLogReplay = {
      log_id: '<script>alert(6)</script>',
      tree_size: 1,
      recorded_root_hash: '<script>alert(7)</script>',
      recomputed_root_hash: '<script>alert(8)</script>',
      consistent: true,
    };
    const hostileProof: GovernanceLogProof = {
      log_id: '<script>alert(9)</script>',
      leaf_index: 0,
      tree_size: 1,
      leaf_hash: '"><script>alert(10)</script>',
      proof_hashes: ['"><script>alert(11)</script>'],
      root_hash: '<script>alert(12)</script>',
      event_artifact_urn: '"><script>alert(13)</script>',
    };
    const { app } = makeGovernanceLogApp({
      getState: async () => hostileState,
      getReplay: async () => hostileReplay,
      getProof: async () => hostileProof,
    });

    const res = await app.request('/governance-log?leaf_index=0');
    expect(res.status).toBe(200);
    const html = await res.text();

    expect(html).not.toContain('<script>alert(');
    for (let marker = 1; marker <= 13; marker += 1) {
      expect(html).toContain(`&lt;script&gt;alert(${marker})&lt;/script&gt;`);
    }
    expect(html).toContain('data-copy="&quot;&gt;&lt;script&gt;alert(5)&lt;/script&gt;"');
    expect(html).toContain('data-copy="&quot;&gt;&lt;script&gt;alert(11)&lt;/script&gt;"');
  });

  it.each(['-1', 'abc', '1.5', 'true', '1e2', '99999999999999999999'])(
    'rejects invalid leaf_index=%s locally with status 400 and no API calls',
    async (raw) => {
      const { app, calls } = makeGovernanceLogApp();

      const res = await app.request(
        `/governance-log?leaf_index=${encodeURIComponent(raw)}`,
      );
      expect(res.status).toBe(400);
      const html = await res.text();

      expect(calls).toEqual({ state: 0, replay: 0, proof: [] });
      expect(html).toContain('Leaf index must be an integer of 0 or greater.');
      expect(html).toContain(`value="${raw}"`);
      expect(html).toContain('Governance log');
    },
  );

  it('escapes hostile invalid leaf_index input without calling the API', async () => {
    const { app, calls } = makeGovernanceLogApp();

    const res = await app.request(
      '/governance-log?leaf_index=%3Cscript%3Ealert(1)%3C%2Fscript%3E',
    );
    expect(res.status).toBe(400);
    const html = await res.text();

    expect(calls).toEqual({ state: 0, replay: 0, proof: [] });
    expect(html).toContain('value="&lt;script&gt;alert(1)&lt;/script&gt;"');
    expect(html).not.toContain('<script>alert(1)</script>');
  });

  it('treats a blank leaf_index as absent', async () => {
    const { app, calls } = makeGovernanceLogApp();

    const res = await app.request('/governance-log?leaf_index=');
    expect(res.status).toBe(200);

    expect(calls).toEqual({ state: 1, replay: 1, proof: [] });
  });

  it('maps missing proof leaves to 404 while retaining state and replay panels', async () => {
    const { app, calls } = makeGovernanceLogApp({
      getProof: async () => {
        throw new RegistryApiError(
          'Governance log leaf not found.',
          404,
          'GOVERNANCE_LOG_LEAF_NOT_FOUND',
        );
      },
    });

    const res = await app.request('/governance-log?leaf_index=9');
    expect(res.status).toBe(404);
    const html = await res.text();

    expect(calls).toEqual({ state: 1, replay: 1, proof: [9] });
    expect(html).toContain('Governance log leaf not found.');
    expect(html).toContain('Governance log state');
    expect(html).toContain('Replay consistency');
    expect(html).not.toContain('Inclusion proof for leaf');
    expect(html).toContain('value="9"');
  });

  it('maps state/replay API errors with the mapped status and no partial panels', async () => {
    const { app, calls } = makeGovernanceLogApp({
      getState: async () => {
        throw new RegistryApiError(
          'Governance log unavailable.',
          503,
          'GOVERNANCE_LOG_UNAVAILABLE',
        );
      },
    });

    const res = await app.request('/governance-log?leaf_index=1');
    expect(res.status).toBe(503);
    const html = await res.text();

    expect(calls).toEqual({ state: 1, replay: 1, proof: [] });
    expect(html).toContain('Governance log unavailable.');
    expect(html).toContain('value="1"');
    expect(html).not.toContain('Governance log state');
    expect(html).not.toContain('Replay consistency');
    expect(html).not.toContain('Inclusion proof for leaf');
  });

  it('maps replay failures while escaping the error message and retaining the form', async () => {
    const { app, calls } = makeGovernanceLogApp({
      getReplay: async () => {
        throw new RegistryApiError(
          'Replay failed for <script>alert(1)</script>.',
          500,
          'GOVERNANCE_LOG_REPLAY_FAILED',
        );
      },
    });

    const res = await app.request('/governance-log?leaf_index=1');
    expect(res.status).toBe(500);
    const html = await res.text();

    expect(calls).toEqual({ state: 1, replay: 1, proof: [] });
    expect(html).toContain('Replay failed for &lt;script&gt;alert(1)&lt;/script&gt;.');
    expect(html).not.toContain('<script>alert(1)</script>');
    expect(html).toContain('value="1"');
    expect(html).not.toContain('Governance log state');
    expect(html).not.toContain('Replay consistency');
    expect(html).not.toContain('Inclusion proof for leaf');
  });
});
