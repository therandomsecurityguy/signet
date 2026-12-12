// External witness gossip transport: dial configured peer logs' C2SP
// tlog-tiles checkpoints and submit them to the registry as checkpoint
// observations (observed_from_type: 'peer'). The registry's existing
// fail-closed ingestion verifies the checkpoint signature against the
// trusted checkpoint key and any witness cosignatures against attached
// witnesses — this transport only fetches and submits bytes; it never
// decides trust.
//
// Pure functions + an injectable fetch so the dialer is testable without
// network; the CronJob entry point lives in gossip-main.ts.

import { fetchWithRetry } from './fetch-with-retry.js';

export type GossipPeer = {
  /** Registry log id the peer's checkpoints belong to. */
  logId: string;
  /** Base URL of the peer's tlog-tiles read API (…/tiles/<logId>). */
  tilesBaseUrl: string;
  /** Optional bearer token for the peer's read API. */
  token?: string | undefined;
};

export type GossipDialResult = {
  logId: string;
  tilesBaseUrl: string;
  status: 'observed' | 'unchanged' | 'failed';
  detail: string;
  treeSize?: number;
};

export type GossipRegistryTarget = {
  /** Registry API origin (…/v1/transparency-logs/{logId}/observations). */
  apiOrigin: string;
  /** Bearer token with transparency write scope. */
  apiToken: string;
  /** Identity recorded as the observer (this sidecar's operator id). */
  observerId: string;
};

// Parse the peer list from env: comma-separated
// <logId>=<tilesBaseUrl>[#<token>] entries. The token fragment is optional;
// keep tokens in deployment secrets, never in committed config.
export function parseGossipPeers(raw: string | undefined): GossipPeer[] {
  if (!raw) return [];
  const peers: GossipPeer[] = [];
  for (const entry of raw.split(',')) {
    const trimmed = entry.trim();
    if (!trimmed) continue;
    const eq = trimmed.indexOf('=');
    if (eq <= 0) {
      throw new Error(`invalid gossip peer entry (expected <logId>=<tilesBaseUrl>): ${trimmed}`);
    }
    const logId = trimmed.slice(0, eq).trim();
    const rest = trimmed.slice(eq + 1).trim();
    const hash = rest.indexOf('#');
    const tilesBaseUrl = (hash >= 0 ? rest.slice(0, hash) : rest).replace(/\/+$/, '');
    const token = hash >= 0 ? rest.slice(hash + 1) : undefined;
    if (!logId || !tilesBaseUrl || !/^https?:\/\//.test(tilesBaseUrl)) {
      throw new Error(`invalid gossip peer entry: ${trimmed}`);
    }
    peers.push({ logId, tilesBaseUrl, ...(token ? { token } : {}) });
  }
  return peers;
}

/** Extract the tree size from a checkpoint note body (second line). */
export function checkpointTreeSize(note: string): number | null {
  const body = note.split('\n\n')[0] ?? '';
  const lines = body.trimEnd().split('\n');
  if (lines.length < 3) return null;
  const size = Number(lines[1]);
  return Number.isSafeInteger(size) && size >= 0 ? size : null;
}

export async function dialGossipPeers(input: {
  peers: GossipPeer[];
  registry: GossipRegistryTarget;
  /** Last observed tree size per log id (from the previous run / registry). */
  lastObserved?: Map<string, number>;
  fetchImpl?: typeof fetch;
}): Promise<GossipDialResult[]> {
  const fetchImpl = input.fetchImpl ?? fetch;
  const results: GossipDialResult[] = [];
  for (const peer of input.peers) {
    try {
      const checkpointUrl = `${peer.tilesBaseUrl}/checkpoint`;
      const response = await fetchWithRetry(
        checkpointUrl,
        { headers: peer.token ? { authorization: `Bearer ${peer.token}` } : {} },
        { timeoutMs: 10_000, retries: 1 },
        fetchImpl,
      );
      if (!response.ok) {
        results.push({
          logId: peer.logId,
          tilesBaseUrl: peer.tilesBaseUrl,
          status: 'failed',
          detail: `peer checkpoint returned ${response.status}`,
        });
        continue;
      }
      const note = await response.text();
      const treeSize = checkpointTreeSize(note);
      if (treeSize === null) {
        results.push({
          logId: peer.logId,
          tilesBaseUrl: peer.tilesBaseUrl,
          status: 'failed',
          detail: 'peer checkpoint is not a parseable signed note',
        });
        continue;
      }
      const previous = input.lastObserved?.get(peer.logId);
      if (previous !== undefined && treeSize <= previous) {
        results.push({
          logId: peer.logId,
          tilesBaseUrl: peer.tilesBaseUrl,
          status: 'unchanged',
          detail: `tree size ${treeSize} not newer than last observed ${previous}`,
          treeSize,
        });
        continue;
      }
      // Submit the raw signed note; the registry verifies the checkpoint
      // signature + cosignatures fail-closed before storing anything.
      const submit = await fetchWithRetry(
        `${input.registry.apiOrigin.replace(/\/+$/, '')}/v1/transparency-logs/${encodeURIComponent(peer.logId)}/observations`,
        {
          method: 'POST',
          headers: {
            'content-type': 'application/json',
            authorization: `Bearer ${input.registry.apiToken}`,
          },
          body: JSON.stringify({
            signed_note: note,
            observed_from_type: 'peer',
            observed_from_id: peer.tilesBaseUrl,
            source_channel: 'tlog-tiles-gossip',
            observer_id: input.registry.observerId,
            observer_type: 'gossip-dialer',
          }),
        },
        { timeoutMs: 10_000, retries: 1 },
        fetchImpl,
      );
      if (!submit.ok) {
        const body = (await submit.json().catch(() => ({}))) as { error?: { code?: string; message?: string } };
        results.push({
          logId: peer.logId,
          tilesBaseUrl: peer.tilesBaseUrl,
          status: 'failed',
          detail: `registry rejected observation: ${body.error?.code ?? submit.status} ${body.error?.message ?? ''}`.trim(),
          treeSize,
        });
        continue;
      }
      results.push({
        logId: peer.logId,
        tilesBaseUrl: peer.tilesBaseUrl,
        status: 'observed',
        detail: `observed checkpoint at tree size ${treeSize}`,
        treeSize,
      });
    } catch (err) {
      results.push({
        logId: peer.logId,
        tilesBaseUrl: peer.tilesBaseUrl,
        status: 'failed',
        detail: err instanceof Error ? err.message : 'gossip dial failed',
      });
    }
  }
  return results;
}