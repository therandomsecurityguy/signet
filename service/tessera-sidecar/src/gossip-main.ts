import { mkdir, readFile, rename, writeFile } from 'node:fs/promises';
import { dirname } from 'node:path';

import {
  dialGossipPeers,
  loadGossipPeersFromDirectory,
  loadGossipPeersFromRegistryAnnouncements,
  loadSignedGossipPeersFromDirectory,
  mergeGossipPeers,
  parseGossipPeerDirectoryKeys,
  parseGossipPeerTokenRefs,
  parseGossipPeers,
  type GossipPeer,
} from './gossip.js';

// CronJob entry point: dial configured/signed-directory/announcement-discovered
// peer logs' tlog-tiles checkpoints and submit them to the registry as peer
// observations. The registry verifies every checkpoint fail-closed; this job
// only transports bytes.
//
// Env:
//   TESSERA_GOSSIP_PEERS                       comma-separated <logId>=<tilesBaseUrl>[#token]
//   TESSERA_GOSSIP_PEER_DIRECTORY_URL          optional peer directory JSON feed URL
//   TESSERA_GOSSIP_PEER_DIRECTORY_TOKEN        optional bearer token for the directory feed
//   TESSERA_GOSSIP_PEER_DIRECTORY_KEYS         optional JSON map key_id -> {algorithm, public_key_pem} enabling signed directory verification
//   TESSERA_GOSSIP_PEER_DIRECTORY_TOKENS       optional JSON map token_ref -> bearer token (never inline in signed directory)
//   TESSERA_GOSSIP_PEER_DIRECTORY_SEQUENCE_FILE optional file storing the last accepted signed directory sequence
//   TESSERA_GOSSIP_ALLOW_INSECURE_HTTP         explicit local-dev opt-in for HTTP directory/peer URLs (default false)
//   TESSERA_GOSSIP_REGISTRY_PEER_ANNOUNCEMENTS opt-in fetch of active registry peer announcements (default false)
//   TESSERA_GOSSIP_API_ORIGIN                  registry API origin (default http://127.0.0.1:3100)
//   TESSERA_GOSSIP_API_TOKEN                   bearer token with transparency write scope
//   TESSERA_GOSSIP_OBSERVER_ID                 observer identity (default signet-gossip-dialer)
//
// Without peers configured the job is a no-op success (gossip is opt-in).
// A configured directory/announcement feed that fails to load fails the job
// closed.

function parseBooleanEnv(name: string): boolean {
  const raw = process.env[name];
  if (raw === undefined || raw === '') return false;
  if (raw === 'true') return true;
  if (raw === 'false') return false;
  throw new Error(`${name} must be true or false`);
}

async function readSequenceState(path: string): Promise<number | undefined> {
  let text: string;
  try {
    text = await readFile(path, 'utf8');
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code === 'ENOENT') return undefined;
    throw error;
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(text) as unknown;
  } catch {
    throw new Error('gossip peer directory sequence state file is not valid JSON');
  }
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    throw new Error('gossip peer directory sequence state file must be an object');
  }
  const sequence = (parsed as { last_sequence?: unknown }).last_sequence;
  if (sequence === undefined) return undefined;
  if (typeof sequence !== 'number' || !Number.isSafeInteger(sequence) || sequence < 1) {
    throw new Error('gossip peer directory sequence state file has an invalid last_sequence');
  }
  return sequence;
}

async function writeSequenceState(
  path: string,
  input: { last_sequence: number; directory_sha256: string },
): Promise<void> {
  await mkdir(dirname(path), { recursive: true });
  const tempPath = `${path}.tmp-${process.pid}`;
  await writeFile(tempPath, JSON.stringify(input), { encoding: 'utf8', mode: 0o600 });
  await rename(tempPath, path);
}

let peers;
try {
  const allowInsecureHttp = parseBooleanEnv('TESSERA_GOSSIP_ALLOW_INSECURE_HTTP');
  const registryPeerAnnouncements = parseBooleanEnv('TESSERA_GOSSIP_REGISTRY_PEER_ANNOUNCEMENTS');
  const staticPeers = parseGossipPeers(process.env['TESSERA_GOSSIP_PEERS']);
  const directoryUrl = process.env['TESSERA_GOSSIP_PEER_DIRECTORY_URL']?.trim();
  const directoryToken = process.env['TESSERA_GOSSIP_PEER_DIRECTORY_TOKEN'];
  let directoryPeers: GossipPeer[] = [];
  if (directoryUrl) {
    const trustedKeys = parseGossipPeerDirectoryKeys(
      process.env['TESSERA_GOSSIP_PEER_DIRECTORY_KEYS'],
    );
    if (Object.keys(trustedKeys).length > 0) {
      const stateFile = process.env['TESSERA_GOSSIP_PEER_DIRECTORY_STATE_FILE']?.trim();
      const previousSequence = stateFile ? await readSequenceState(stateFile) : undefined;
      const tokenRefs = parseGossipPeerTokenRefs(
        process.env['TESSERA_GOSSIP_PEER_DIRECTORY_TOKENS'],
      );
      const signed = await loadSignedGossipPeersFromDirectory({
        url: directoryUrl,
        ...(directoryToken ? { token: directoryToken } : {}),
        trustedKeys,
        ...(previousSequence !== undefined ? { previousSequence } : {}),
        allowInsecureHttp,
        ...(Object.keys(tokenRefs).length > 0 ? { tokenRefs } : {}),
      });
      directoryPeers = signed.peers;
      if (stateFile) {
        await writeSequenceState(stateFile, {
          last_sequence: signed.sequence,
          directory_sha256: signed.canonical_sha256,
        });
      }
    } else {
      if (process.env['TESSERA_GOSSIP_PEER_DIRECTORY_KEYS'] !== undefined) {
        throw new Error('TESSERA_GOSSIP_PEER_DIRECTORY_KEYS must contain at least one trusted key');
      }
      directoryPeers = await loadGossipPeersFromDirectory({
        url: directoryUrl,
        ...(directoryToken ? { token: directoryToken } : {}),
      });
    }
  }
  const announcementPeers = registryPeerAnnouncements
    ? await loadGossipPeersFromRegistryAnnouncements({
        apiOrigin: process.env['TESSERA_GOSSIP_API_ORIGIN'] ?? 'http://127.0.0.1:3100',
        ...(process.env['TESSERA_GOSSIP_API_TOKEN']
          ? { token: process.env['TESSERA_GOSSIP_API_TOKEN'] }
          : {}),
        allowInsecurePeerHttp: allowInsecureHttp,
      })
    : [];
  peers = mergeGossipPeers(staticPeers, [...directoryPeers, ...announcementPeers]);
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
