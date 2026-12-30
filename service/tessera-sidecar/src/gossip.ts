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

export const MAX_GOSSIP_PEERS = 64;
export const MAX_GOSSIP_DIRECTORY_BYTES = 256 * 1024;

function normalizeGossipPeer(input: {
  logId: unknown;
  tilesBaseUrl: unknown;
  token?: unknown;
  source: string;
}): GossipPeer {
  if (
    typeof input.logId !== 'string' ||
    input.logId.length === 0 ||
    input.logId.length > 500 ||
    /[\s\x00-\x1f\x7f]/.test(input.logId)
  ) {
    throw new Error(`invalid gossip peer log id in ${input.source}`);
  }
  if (
    typeof input.tilesBaseUrl !== 'string' ||
    input.tilesBaseUrl.length === 0 ||
    /[\s\x00-\x1f\x7f]/.test(input.tilesBaseUrl) ||
    !/^https?:\/\//.test(input.tilesBaseUrl)
  ) {
    throw new Error(`invalid gossip peer tiles base URL in ${input.source}`);
  }
  let parsedUrl: URL;
  try {
    parsedUrl = new URL(input.tilesBaseUrl);
  } catch {
    throw new Error(`invalid gossip peer tiles base URL in ${input.source}`);
  }
  if (
    (parsedUrl.protocol !== 'http:' && parsedUrl.protocol !== 'https:') ||
    parsedUrl.username ||
    parsedUrl.password ||
    parsedUrl.search ||
    parsedUrl.hash
  ) {
    throw new Error(`invalid gossip peer tiles base URL in ${input.source}`);
  }
  const tilesBaseUrl = input.tilesBaseUrl.replace(/\/+$/, '');
  if (tilesBaseUrl.length === 0) {
    throw new Error(`invalid gossip peer tiles base URL in ${input.source}`);
  }
  if (input.token !== undefined) {
    if (
      typeof input.token !== 'string' ||
      input.token.length === 0 ||
      input.token.length > 4096 ||
      /[\r\n\x00]/.test(input.token)
    ) {
      throw new Error(`invalid gossip peer token in ${input.source}`);
    }
  }
  return {
    logId: input.logId,
    tilesBaseUrl,
    ...(input.token !== undefined ? { token: input.token as string } : {}),
  };
}

// Parse the peer list from env: comma-separated
// <logId>=<tilesBaseUrl>[#<token>] entries. The token fragment is optional;
// keep tokens in deployment secrets, never in committed config.
export function parseGossipPeers(raw: string | undefined): GossipPeer[] {
  if (!raw) return [];
  const peers: GossipPeer[] = [];
  for (const entry of raw.split(',')) {
    const trimmed = entry.trim();
    if (!trimmed) continue;
    if (peers.length >= MAX_GOSSIP_PEERS) {
      throw new Error(`gossip peer list may contain at most ${MAX_GOSSIP_PEERS} peers`);
    }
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
    peers.push(
      normalizeGossipPeer({
        logId,
        tilesBaseUrl,
        ...(token !== undefined ? { token } : {}),
        source: `gossip peer entry: ${trimmed}`,
      }),
    );
  }
  return peers;
}

function validateGossipDirectoryUrl(raw: string): string {
  if (typeof raw !== 'string' || raw.length === 0 || raw.length > 2048 || /[\s\x00-\x1f\x7f]/.test(raw)) {
    throw new Error('invalid gossip peer directory URL');
  }
  let parsed: URL;
  try {
    parsed = new URL(raw);
  } catch {
    throw new Error('invalid gossip peer directory URL');
  }
  if (
    (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') ||
    parsed.username ||
    parsed.password
  ) {
    throw new Error('invalid gossip peer directory URL');
  }
  return parsed.toString();
}

/**
 * Fetch a bounded peer directory feed (`{ peers: [{ log_id, tiles_base_url,
 * token? }] }`) from a monitor directory endpoint. Each entry is validated
 * and normalized into the same shape as `TESSERA_GOSSIP_PEERS`; the directory
 * only supplies candidate peers — the registry still verifies every
 * checkpoint signature/cosignature fail-closed.
 */
export async function loadGossipPeersFromDirectory(input: {
  url: string;
  token?: string | undefined;
  fetchImpl?: typeof fetch;
  timeoutMs?: number;
  maxBytes?: number;
  maxPeers?: number;
}): Promise<GossipPeer[]> {
  const directoryUrl = validateGossipDirectoryUrl(input.url);
  const maxBytes = input.maxBytes ?? MAX_GOSSIP_DIRECTORY_BYTES;
  const maxPeers = input.maxPeers ?? MAX_GOSSIP_PEERS;
  if (!Number.isSafeInteger(maxBytes) || maxBytes < 1 || maxBytes > MAX_GOSSIP_DIRECTORY_BYTES) {
    throw new Error(`gossip peer directory maxBytes must be between 1 and ${MAX_GOSSIP_DIRECTORY_BYTES}`);
  }
  if (!Number.isSafeInteger(maxPeers) || maxPeers < 1 || maxPeers > MAX_GOSSIP_PEERS) {
    throw new Error(`gossip peer directory maxPeers must be between 1 and ${MAX_GOSSIP_PEERS}`);
  }
  if (
    input.token !== undefined &&
    (typeof input.token !== 'string' ||
      input.token.length === 0 ||
      input.token.length > 4096 ||
      /[\r\n\x00]/.test(input.token))
  ) {
    throw new Error('invalid gossip peer directory token');
  }
  const fetchImpl = input.fetchImpl ?? fetch;
  const response = await fetchWithRetry(
    directoryUrl,
    {
      headers: {
        accept: 'application/json',
        ...(input.token ? { authorization: `Bearer ${input.token}` } : {}),
      },
    },
    { timeoutMs: input.timeoutMs ?? 10_000, retries: 1 },
    fetchImpl,
  );
  if (!response.ok) {
    throw new Error(`gossip peer directory returned ${response.status}`);
  }
  const contentLength = response.headers.get('content-length');
  if (contentLength !== null && Number(contentLength) > maxBytes) {
    throw new Error(`gossip peer directory response exceeds ${maxBytes} bytes`);
  }
  const text = await response.text();
  if (Buffer.byteLength(text, 'utf8') > maxBytes) {
    throw new Error(`gossip peer directory response exceeds ${maxBytes} bytes`);
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(text) as unknown;
  } catch {
    throw new Error('gossip peer directory response is not valid JSON');
  }
  if (
    typeof parsed !== 'object' ||
    parsed === null ||
    Array.isArray(parsed) ||
    !Array.isArray((parsed as { peers?: unknown }).peers)
  ) {
    throw new Error('gossip peer directory response must be an object with a peers array');
  }
  const rawPeers = (parsed as { peers: unknown[] }).peers;
  if (rawPeers.length > maxPeers) {
    throw new Error(`gossip peer directory may contain at most ${maxPeers} peers`);
  }
  const peers: GossipPeer[] = [];
  const seen = new Set<string>();
  for (const [index, rawPeer] of rawPeers.entries()) {
    if (typeof rawPeer !== 'object' || rawPeer === null || Array.isArray(rawPeer)) {
      throw new Error(`invalid gossip peer directory entry at index ${index}`);
    }
    const record = rawPeer as Record<string, unknown>;
    for (const key of Object.keys(record)) {
      if (key !== 'log_id' && key !== 'tiles_base_url' && key !== 'token') {
        throw new Error(`invalid gossip peer directory entry field ${key} at index ${index}`);
      }
    }
    const peer = normalizeGossipPeer({
      logId: record['log_id'],
      tilesBaseUrl: record['tiles_base_url'],
      ...(record['token'] !== undefined ? { token: record['token'] } : {}),
      source: `gossip peer directory entry ${index}`,
    });
    const key = `${peer.logId}\0${peer.tilesBaseUrl}`;
    if (seen.has(key)) continue;
    seen.add(key);
    peers.push(peer);
  }
  return peers;
}

/** Merge static and directory-discovered peers, deduping exact pairs and bounding the result. */
export function mergeGossipPeers(
  staticPeers: GossipPeer[],
  directoryPeers: GossipPeer[],
  maxPeers: number = MAX_GOSSIP_PEERS,
): GossipPeer[] {
  if (!Number.isSafeInteger(maxPeers) || maxPeers < 1 || maxPeers > MAX_GOSSIP_PEERS) {
    throw new Error(`merged gossip peer limit must be between 1 and ${MAX_GOSSIP_PEERS}`);
  }
  const merged: GossipPeer[] = [];
  const seen = new Set<string>();
  for (const peer of [...staticPeers, ...directoryPeers]) {
    const key = `${peer.logId}\0${peer.tilesBaseUrl}`;
    if (seen.has(key)) continue;
    seen.add(key);
    merged.push(peer);
    if (merged.length > maxPeers) {
      throw new Error(`merged gossip peer list exceeds ${maxPeers} peers`);
    }
  }
  return merged;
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