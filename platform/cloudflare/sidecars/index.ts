import { ShaclRuntime, TesseraSidecar } from './containers.js';

// Both container classes must be exported from the Worker entry so wrangler
// can register them ([[containers]] and the durable_objects bindings
// reference the class names).
export { ShaclRuntime, TesseraSidecar };

// Sidecar containers Worker: a thin transport in front of the containerized
// sidecars. The containers keep their own auth tokens; this Worker forwards
// the request (including its Authorization header) unchanged, stripping only
// the route prefix — so api/mcp point their TESSERA_SIDECAR_URL at
// `<this-worker>/tessera` and SHACL_RUNTIME_URL at `<this-worker>/shacl`.
//
// One named instance per sidecar (max_instances = 1 in the config): the
// tessera sidecar's tree state is external (R2 S3 API), and a single
// instance keeps app-level sequencing coherent, mirroring the single-replica
// sidecar deployment on the k8s lane.
type SidecarBindings = {
  TESSERA_SIDECAR: ContainerBindingLike;
  SHACL_RUNTIME: ContainerBindingLike;
} & Record<string, unknown>;

function stripPrefix(request: Request, prefix: string): Request {
  const url = new URL(request.url);
  const rest = url.pathname.slice(prefix.length);
  url.pathname = rest.length === 0 ? '/' : rest;
  return new Request(url, request);
}

export async function routeSidecars(request: Request, env: SidecarBindings): Promise<Response> {
  const { pathname } = new URL(request.url);

  if (pathname === '/healthz') {
    return Response.json({ ok: true, worker: 'sidecars' });
  }
  if (pathname === '/tessera' || pathname.startsWith('/tessera/')) {
    return await env.TESSERA_SIDECAR.getByName('tessera-sidecar').fetch(
      stripPrefix(request, '/tessera'),
    );
  }
  if (pathname === '/shacl' || pathname.startsWith('/shacl/')) {
    return await env.SHACL_RUNTIME.getByName('shacl-runtime').fetch(stripPrefix(request, '/shacl'));
  }
  return Response.json(
    { error: { code: 'NOT_FOUND', message: 'No such sidecar route.' } },
    { status: 404 },
  );
}

export default {
  async fetch(request: Request, env: SidecarBindings, _ctx: ExecutionContext): Promise<Response> {
    return await routeSidecars(request, env);
  },
};
