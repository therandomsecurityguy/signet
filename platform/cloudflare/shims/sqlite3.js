// Workers shim for the native `sqlite3` driver.
//
// The k8s services open embedded SQLite files through this driver; workerd
// has no filesystem, so the lane here is D1 (the DB binding, or d1:// via the
// REST client) — see platform/cloudflare/adapters/d1-binding.ts. Any attempt
// to actually open a sqlite file fails with this message instead of a
// module-load failure inside the native-addon loader.
//
// Plain JS on purpose: see shims/readable-stream.js.
const unavailable = () => {
  throw new Error(
    'sqlite3 is not available on the Cloudflare Workers target; use D1 (the DB binding or d1:// via D1ClientLike).',
  );
};

export default {
  Database: class Sqlite3Unavailable {
    constructor() {
      unavailable();
    }
  },
  verbose: () => unavailable(),
};
