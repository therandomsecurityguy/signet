import { expect, it } from 'vitest';

import { routeWebapp } from '../../webapp/index.js';

// The webapp Worker is a transport: this test pins the contract — every
// request goes unchanged (path, query, headers, including the Access
// assertion) to the singleton container instance — with a stubbed container
// stub. Live container behavior needs Docker and is exercised by deploy, not
// CI.
type Seen = { name: string; url: string; assertion: string | null };

it('forwards every request unchanged to the singleton webapp container', async () => {
  const seen: Seen[] = [];
  const env = {
    WEBAPP: {
      getByName(name: string) {
        return {
          fetch: async (request: Request) => {
            const url = new URL(request.url);
            seen.push({
              name,
              url: `${url.pathname}${url.search}`,
              assertion: request.headers.get('cf-access-jwt-assertion'),
            });
            return new Response('webapp:ok', { status: 200 });
          },
        };
      },
    },
  };

  const response = await routeWebapp(
    new Request('https://signet.randomsecurity.dev/v1/agents?page=2', {
      headers: { 'cf-access-jwt-assertion': 'edge.assertion.sig' },
    }),
    env as never,
  );

  expect(response.status).toBe(200);
  expect(await response.text()).toBe('webapp:ok');
  expect(seen).toEqual([
    { name: 'webapp', url: '/v1/agents?page=2', assertion: 'edge.assertion.sig' },
  ]);
});
