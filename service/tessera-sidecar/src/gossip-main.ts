import {
  dialGossipPeers,
  loadGossipPeersFromDirectory,
  mergeGossipPeers,
  parseGossipPeers,
} from './gossip.js';

// CronJob entry point: dial configured/discovered peer logs' tlog-tiles
// checkpoints and submit them to the registry as peer observations. The
// registry verifies every checkpoint fail-closed; this job only transports
// bytes.
//
// Env:
//   TESSERA_GOSSIP_PEERS                  comma-separated <logId>=<tilesBaseUrl>[#token]
//   TESSERA_GOSSIP_PEER_DIRECTORY_URL     optional peer directory JSON feed URL
//   TESSERA_GOSSIP_PEER_DIRECTORY_TOKEN   optional bearer token for the directory feed
//   TESSERA_GOSSIP_API_ORIGIN             registry API origin (default http://127.0.0.1:3100)
//   TESSERA_GOSSIP_API_TOKEN              bearer token with transparency write scope
//   TESSERA_GOSSIP_OBSERVER_ID            observer identity (default signet-gossip-dialer)
//
// Without peers configured the job is a no-op success (gossip is opt-in).
// A configured directory feed that fails to load fails the job closed.

let peers;
try {
  const staticPeers = parseGossipPeers(process.env['TESSERA_GOSSIP_PEERS']);
  const directoryUrl = process.env['TESSERA_GOSSIP_PEER_DIRECTORY_URL']?.trim();
  const directoryToken = process.env['TESSERA_GOSSIP_PEER_DIRECTORY_TOKEN'];
  const directoryPeers = directoryUrl
    ? await loadGossipPeersFromDirectory({
        url: directoryUrl,
        ...(directoryToken ? { token: directoryToken } : {}),
      })
    : [];
  peers = mergeGossipPeers(staticPeers, directoryPeers);
} catch (error) {
  console.error(
    JSON.stringify({
      ok: false,
      detail: error instanceof Error ? error.message : String(error),
    }),
  );
  process.exit(1);
}

if (peers.length === 0) {
  console.log(JSON.stringify({ ok: true, peers: 0, detail: 'no gossip peers configured' }));
  process.exit(0);
}

const apiToken = process.env['TESSERA_GOSSIP_API_TOKEN'];
if (!apiToken) {
  console.error('TESSERA_GOSSIP_API_TOKEN is required when gossip peers are configured.');
  process.exit(1);
}

const results = await dialGossipPeers({
  peers,
  registry: {
    apiOrigin: process.env['TESSERA_GOSSIP_API_ORIGIN'] ?? 'http://127.0.0.1:3100',
    apiToken,
    observerId: process.env['TESSERA_GOSSIP_OBSERVER_ID'] ?? 'signet-gossip-dialer',
  },
});

console.log(JSON.stringify({ ok: results.every((r) => r.status !== 'failed'), results }, null, 2));
// A failed dial keeps the job history visible; unchanged/observed are success.
process.exit(results.some((r) => r.status === 'failed') ? 1 : 0);