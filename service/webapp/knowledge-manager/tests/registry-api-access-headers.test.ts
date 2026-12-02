import { describe, expect, it } from 'vitest';

import { HttpRegistryApiClient } from '../src/server/clients/registry-api.js';

describe('HttpRegistryApiClient Access service headers', () => {
  it('attaches the CF-Access service-token pair to every request when configured', async () => {
    const seen: Headers[] = [];
    const client = new HttpRegistryApiClient({
      apiOrigin: 'https://signet-api.randomsecurity.dev',
      accessServiceHeaders: {
        'CF-Access-Client-Id': 'st-id.access',
        'CF-Access-Client-Secret': 'st-secret',
      },
      fetchFn: (async (_url: string, init?: RequestInit) => {
        seen.push(new Headers(init?.headers));
        return new Response(JSON.stringify({ ok: true }), { status: 200 });
      }) as unknown as typeof fetch,
    });

    await client.health();

    expect(seen).toHaveLength(1);
    expect(seen[0]?.get('cf-access-client-id')).toBe('st-id.access');
    expect(seen[0]?.get('cf-access-client-secret')).toBe('st-secret');
  });

  it('sends no service-token headers when not configured', async () => {
    const seen: Headers[] = [];
    const client = new HttpRegistryApiClient({
      apiOrigin: 'https://signet-api.randomsecurity.dev',
      fetchFn: (async (_url: string, init?: RequestInit) => {
        seen.push(new Headers(init?.headers));
        return new Response(JSON.stringify({ ok: true }), { status: 200 });
      }) as unknown as typeof fetch,
    });

    await client.health();

    expect(seen[0]?.get('cf-access-client-id')).toBeNull();
    expect(seen[0]?.get('cf-access-client-secret')).toBeNull();
  });
});
