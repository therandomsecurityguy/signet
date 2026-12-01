// Workers shim for `@duckdb/node-api` (MotherDuck / DuckDB).
//
// The driver is a native NAPI addon; duckdb/MotherDuck stays container-side
// on the Cloudflare track (see the hosting plan's scope notes). This shim
// keeps the module graph loadable and fails explicitly when an instance is
// requested.
//
// Plain JS on purpose: see shims/readable-stream.js.
const unavailable = () => {
  throw new Error(
    '@duckdb/node-api is not available on the Cloudflare Workers target; the MotherDuck connector stays container-side on this lane.',
  );
};

export class DuckDBInstance {
  static fromCache() {
    unavailable();
  }

  static create() {
    unavailable();
  }
}

export default { DuckDBInstance };
