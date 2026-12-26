// Curated Workers typings for the Cloudflare-native target.
//
// The services typecheck against `@types/node` (same as every other service
// in this repo); workerd's full runtime type set conflicts with that (e.g.
// TextDecoderConstructorOptions), so this file declares only what this
// package actually uses: the D1 binding surface, the worker env shape, the
// `cloudflare:workers` module the tests read `env`/`exports` from, and the
// fetch execution context. `wrangler types` output is deliberately not used
// here — see README.md.

// D1 binding surface used by adapters/d1-binding.ts (the full binding API is
// larger; extend when a new member is actually consumed).
interface D1Result<T = Record<string, unknown>> {
  results: T[];
  success: boolean;
}

interface D1PreparedStatement {
  bind(...values: unknown[]): D1PreparedStatement;
  all<T = Record<string, unknown>>(): Promise<D1Result<T>>;
  run<T = Record<string, unknown>>(): Promise<D1Result<T>>;
}

interface D1Database {
  prepare(query: string): D1PreparedStatement;
  batch<T = unknown>(statements: D1PreparedStatement[]): Promise<Array<D1Result<T>>>;
}

// R2 binding surface used by adapters/r2-artifacts.ts (subset, mirroring the
// D1 note above).
interface R2HTTPMetadata {
  contentType?: string;
}

interface R2ObjectBodyLike {
  size: number;
  httpMetadata?: R2HTTPMetadata;
  customMetadata?: Record<string, string>;
  arrayBuffer(): Promise<ArrayBuffer>;
}

interface R2BucketLike {
  put(
    key: string,
    value: Uint8Array,
    options?: {
      httpMetadata?: R2HTTPMetadata;
      customMetadata?: Record<string, string>;
    },
  ): Promise<unknown>;
  get(key: string): Promise<R2ObjectBodyLike | null>;
}

// Durable Object surface used by adapters/rate-limit-do.ts (subset, mirroring
// the notes above).
interface DurableObjectStorageLike {
  get<T>(key: string): Promise<T | undefined>;
  put<T>(key: string, value: T): Promise<void>;
  delete(key: string): Promise<boolean>;
  setAlarm(scheduledTime: number): Promise<void>;
}

interface DurableObjectStateLike {
  storage: DurableObjectStorageLike;
}

interface DurableObjectStubLike {
  fetch(input: string | URL | Request, init?: RequestInit): Promise<Response>;
}

interface DurableObjectNamespaceLike {
  idFromName(name: string): unknown;
  get(id: unknown): DurableObjectStubLike;
}

// Container bindings (sidecars Worker): `getByName` returns a stub the
// @cloudflare/containers class answers on (fetch proxies into the container).
interface ContainerStubLike {
  fetch(input: string | URL | Request, init?: RequestInit): Promise<Response>;
}

interface ContainerBindingLike {
  getByName(name: string): ContainerStubLike;
}

declare namespace Cloudflare {
  interface Env {
    DB: D1Database;
    BUCKET: R2BucketLike;
    RATE_LIMITER: DurableObjectNamespaceLike;
    TESSERA_SIDECAR: ContainerBindingLike;
    SHACL_RUNTIME: ContainerBindingLike;
    WEBAPP: ContainerBindingLike;
    NODE_ENV: string;
    SERVICE_NAME: string;
    LOG_LEVEL: string;
    REGISTRY_GRAPH_BACKEND: string;
    DATABASE_URL: string;
    REGISTRY_ARTIFACT_INTEGRITY_MODE: string;
    AUTH_MODE: string;
    REGISTRY_NAMESPACE_ENFORCEMENT: string;
    REGISTRY_NAMESPACES: string;
    TUF_ENABLED: string;
    TUF_REQUIRE_PQC: string;
    TUF_ROOT_BOOTSTRAP: string;
    OKTA_MODE: string;
    API_KEY_PEPPER: string;
  }
}

// The runtime module the vitest plugin exposes in the test worker
// (`cloudflare:workers`): `env` is the wrangler bindings+vars, and
// `exports.default` is the service binding to the entry under test.
declare module 'cloudflare:workers' {
  export const env: Cloudflare.Env;
  export const exports: {
    default: {
      fetch(input: string | URL | Request, init?: RequestInit): Promise<Response>;
    };
  };
  // Base classes for Durable Objects / entrypoints. Only what this package
  // extends is declared (@cloudflare/containers extends DurableObject).
  export class DurableObject<Env = Cloudflare.Env> {
    ctx: unknown;
    env: Env;
    constructor(ctx: unknown, env: Env);
  }
  export class WorkerEntrypoint<Env = Cloudflare.Env> {
    ctx: unknown;
    env: Env;
    constructor(ctx: unknown, env: Env);
  }
}

// Cron-trigger controller (the members the api scheduled handler could use).
interface ScheduledController {
  scheduledTime: number;
  cron: string;
  noRetry(): void;
}

// Fetch handler execution context (the members the entry uses; `props`/
// `exports` mirror Hono's compatibility fields).
interface ExecutionContext {
  waitUntil(promise: Promise<unknown>): void;
  passThroughOnException(): void;
  props: unknown;
  exports?: unknown;
}
