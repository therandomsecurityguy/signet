import { WebappContainer } from './containers.js';

// The container class must be exported from the Worker entry so wrangler can
// register it ([[containers]] + the durable_objects binding reference it).
export { WebappContainer };

// Webapp Worker: a thin transport in front of the knowledge-manager
// container. Every request is forwarded as-is — path, query, and headers,
// including the `Cf-Access-Jwt-Assertion` the webapp itself verifies.
// Sessions live in D1, so the single named instance is interchangeable and
// scales to zero (sleepAfter) between operator visits.
type WebappBindings = {
  WEBAPP: ContainerBindingLike;
} & Record<string, unknown>;

export async function routeWebapp(request: Request, env: WebappBindings): Promise<Response> {
  return await env.WEBAPP.getByName('webapp').fetch(request);
}

export default {
  async fetch(request: Request, env: WebappBindings, _ctx: ExecutionContext): Promise<Response> {
    return await routeWebapp(request, env);
  },
};
