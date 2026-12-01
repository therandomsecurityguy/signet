import { afterEach, describe, expect, it, vi } from 'vitest';

import { createD1RestClient } from '../../../registry/domain/signet/db/graph/freeform/registry/d1-rest-client.js';

function okResponse(payload: unknown): Response {
  return new Response(JSON.stringify(payload), {
    status: 200,
    headers: { 'content-type': 'application/json' },
  });
}

describe('createD1RestClient', () => {
  afterEach(() => {
    vi.restoreAllMocks();
  });

  it('posts statements to the D1 query endpoint and parses rows', async () => {
    const fetchMock = vi.spyOn(globalThis, 'fetch').mockResolvedValue(
      okResponse({ success: true, errors: [], result: [{ success: true, results: [{ urn: 'u1' }] }] }),
    );
    const client = createD1RestClient({ account_id: 'acc', database_id: 'db', api_token: 'tok' });

    const rows = await client.query('SELECT * FROM graph_nodes WHERE urn = ?', ['u1']);
    expect(rows).toEqual([{ urn: 'u1' }]);
    expect(fetchMock.mock.calls[0]?.[0]).toBe(
      'https://api.cloudflare.com/client/v4/accounts/acc/d1/database/db/query',
    );
    expect(fetchMock.mock.calls[0]?.[1]).toMatchObject({
      method: 'POST',
      headers: { authorization: 'Bearer tok', 'content-type': 'application/json' },
    });
    expect((fetchMock.mock.calls[0]?.[1] as RequestInit).body).toBe(
      JSON.stringify({ sql: 'SELECT * FROM graph_nodes WHERE urn = ?', params: ['u1'] }),
    );
  });

  it('omits params for parameterless statements', async () => {
    const fetchMock = vi.spyOn(globalThis, 'fetch').mockResolvedValue(
      okResponse({ success: true, errors: [], result: [{ success: true, results: [] }] }),
    );
    const client = createD1RestClient({ account_id: 'acc', database_id: 'db', api_token: 'tok' });

    await client.execute('CREATE TABLE IF NOT EXISTS x (id TEXT)');
    expect((fetchMock.mock.calls[0]?.[1] as RequestInit).body).toBe(
      JSON.stringify({ sql: 'CREATE TABLE IF NOT EXISTS x (id TEXT)' }),
    );
  });

  it('honors a custom base url (self-hosted proxy workers)', async () => {
    const fetchMock = vi.spyOn(globalThis, 'fetch').mockResolvedValue(
      okResponse({ success: true, result: [{ success: true, results: [] }] }),
    );
    const client = createD1RestClient({
      account_id: 'acc',
      database_id: 'db',
      api_token: 'tok',
      base_url: 'https://d1-proxy.internal/base/',
    });

    await client.query('SELECT 1');
    expect(fetchMock.mock.calls[0]?.[0]).toBe(
      'https://d1-proxy.internal/base/accounts/acc/d1/database/db/query',
    );
  });

  it('throws on HTTP errors', async () => {
    vi.spyOn(globalThis, 'fetch').mockResolvedValue(new Response('nope', { status: 500 }));
    const client = createD1RestClient({ account_id: 'acc', database_id: 'db', api_token: 'tok' });
    await expect(client.query('SELECT 1')).rejects.toThrow('D1 query failed with HTTP 500');
  });

  it('throws when the API reports failure', async () => {
    vi.spyOn(globalThis, 'fetch').mockResolvedValue(
      okResponse({ success: false, errors: [{ message: 'no such table' }], result: [] }),
    );
    const client = createD1RestClient({ account_id: 'acc', database_id: 'db', api_token: 'tok' });
    await expect(client.execute('SELECT * FROM missing')).rejects.toThrow(
      'D1 query failed: no such table',
    );
  });

  it('throws when the statement itself fails', async () => {
    vi.spyOn(globalThis, 'fetch').mockResolvedValue(
      okResponse({ success: true, errors: [], result: [{ success: false, results: [] }] }),
    );
    const client = createD1RestClient({ account_id: 'acc', database_id: 'db', api_token: 'tok' });
    await expect(client.query('SELECT broken')).rejects.toThrow('D1 query failed');
  });

  it('returns empty rows for statements without result sets', async () => {
    vi.spyOn(globalThis, 'fetch').mockResolvedValue(
      okResponse({ success: true, errors: [], result: [{ success: true }] }),
    );
    const client = createD1RestClient({ account_id: 'acc', database_id: 'db', api_token: 'tok' });
    await expect(client.query('CREATE INDEX IF NOT EXISTS i ON x (id)')).resolves.toEqual([]);
  });
});
