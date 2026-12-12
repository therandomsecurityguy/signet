import { dialGossipPeers, parseGossipPeers } from './gossip.js';

// CronJob entry point: dial configured peer logs' tlog-tiles checkpoints and
// submit them to the registry as peer observations. The registry verifies
// every checkpoint fail-closed; this job only transports bytes.
//
// Env:
//   TESSERA_GOSSIP_PEERS        comma-separated <logId>=<tilesBaseUrl>[#token]
//   TESSERA_GOSSIP_API_ORIGIN   registry API origin (default http://127.0.0.1:3100)
//   TESSERA_GOSSIP_API_TOKEN    bearer token with transparency write scope
//   TESSERA_GOSSIP_OBSERVER_ID  observer identity (default signet-gossip-dialer)
//
// Without peers configured the job is a no-op success (gossip is opt-in).

const peers = parseGossipPeers(process.env['TESSERA_GOSSIP_PEERS']);
if (peers.length === 0) {
  console.log(JSON.stringify({ ok: true, peers: 0, detail: 'no gossip peers configured' }));
  process.exit(0);
}

const apiToken = process.env['TESSERA_GOSSIP_API_TOKEN'];
if (!apiToken) {
  console.error('TESSERA_GOSSIP_API_TOKEN is required when TESSERA_GOSSIP_PEERS is set.');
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