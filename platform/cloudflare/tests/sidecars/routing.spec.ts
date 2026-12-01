import { expect, it } from 'vitest';

import { routeSidecars } from '../../sidecars/index.js';

// The sidecars Worker is a transport: these tests pin the routing contract
// (prefix stripping, header passthrough, singleton instance names) with
// stubbed container stubs — live container behavior needs Docker and is
// exercised by `wrangler dev`/deploy, not CI.
type Seen = { name: string; url: string; auth: string | null };

function stubEnv() {
  const seen: Seen[] = [];
  const env = {
    TESSERA_SIDECAR: {
      getByName(name: string) {
        return {
          fetch: async (request: Request) => {
            const url = new URL(request.url);
            seen.push({ name, url: `${url.pathname}${url.search}`, auth: request.headers.get('authorization') });
            return new Response(`tessera:${url.pathname}`, { status: 200 });
          },
        };
      },
    },
    SHACL_RUNTIME: {
      getByName(name: string) {
        return {
          fetch: async (request: Request) => {
            const url = new URL(request.url);
            seen.push({ name, url: `${url.pathname}${url.search}`, auth: request.headers.get('authorization') });
            return new Response(`shacl:${url.pathname}`, { status: 200 });
          },
        };
      },
    },
  };
  return { env: env as never, seen };
}

it('routes /tessera/* to the singleton sidecar, stripping the prefix and keeping query + auth', async () => {
  const { env, seen } = stubEnv();
  const response = await routeSidecars(
    new Request('https://sidecars.example/tessera/v1/entries?limit=2', {
      method: 'POST',
      headers: { authorization: 'Bearer sidecar-token' },
    }),
    env,
  );
  expect(response.status).toBe(200);
  expect(await response.text()).toBe('tessera:/v1/entries');
  expect(seen).toEqual([
    { name: 'tessera-sidecar', url: '/v1/entries?limit=2', auth: 'Bearer sidecar-token' },
  ]);
});

it('routes /shacl/* to the singleton runtime, stripping the prefix', async () => {
  const { env, seen } = stubEnv();
  const response = await routeSidecars(
    new Request('https://sidecars.example/shacl/v1/validate'),
    env,
  );
  expect(await response.text()).toBe('shacl:/v1/validate');
  expect(seen).toEqual([{ name: 'shacl-runtime', url: '/v1/validate', auth: null }]);
});

it('answers /healthz and 404s unknown routes without touching a container', async () => {
  const { env, seen } = stubEnv();
  const health = await routeSidecars(new Request('https://sidecars.example/healthz'), env);
  expect(health.status).toBe(200);
  expect(await health.json()).toMatchObject({ ok: true, worker: 'sidecars' });

  const missing = await routeSidecars(new Request('https://sidecars.example/other'), env);
  expect(missing.status).toBe(404);
  expect(seen).toEqual([]);
});
