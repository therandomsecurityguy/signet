// Workers shim for the `pg` Postgres driver.
//
// The k8s services connect to RDS through pg; on Workers the SQL lane is D1.
// `pg` reaches for node:net/node:tls at module load, which workerd does not
// provide — this shim keeps the module graph loadable and fails explicitly
// if a Postgres URL is ever used on this target.
//
// Plain JS on purpose: see shims/readable-stream.js.
const unavailable = () => {
  throw new Error(
    'pg is not available on the Cloudflare Workers target; use D1 (the DB binding or d1:// via D1ClientLike).',
  );
};

export default {
  Client: class PgClientUnavailable {
    constructor() {
      unavailable();
    }
  },
  Pool: class PgPoolUnavailable {
    constructor() {
      unavailable();
    }
  },
};
