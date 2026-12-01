// Workers shim for `snowflake-sdk`.
//
// The Snowflake connector uses a TCP driver whose dependency tree (winston ->
// winston-transport -> vendored readable-stream) cannot load in workerd. Per
// the Cloudflare track, Snowflake stays container-side; this shim keeps the
// module graph loadable and fails explicitly when a connection is attempted.
//
// Plain JS on purpose: see shims/readable-stream.js.
const unavailable = () => {
  throw new Error(
    'snowflake-sdk is not available on the Cloudflare Workers target; the Snowflake connector stays container-side on this lane.',
  );
};

export function createConnection() {
  unavailable();
}

export default { createConnection };
