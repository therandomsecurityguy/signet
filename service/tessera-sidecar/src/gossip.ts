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

import { createHash, createPublicKey, verify as verifySignature } from 'node:crypto';

import { fetchWithRetry } from './fetch-with-retry.js';

export type GossipPeer = {
  /** Registry log id the peer's checkpoints belong to. */
  logId: string;
  /** Base URL of the peer's tlog-tiles read API (…/tiles/<logId>). */
  tilesBaseUrl: string;
  /** Optional bearer token for the peer's read API. */
  token?: string | undefined;
  /** Optional declared origin (discovery metadata only). */
  origin?: string | undefined;
  /** Optional witness ids (advisory discovery metadata only). */
  witnessIds?: string[] | undefined;
};

export type GossipPeerDirectoryKey = {
  algorithm: 'ed25519' | 'ecdsa-p256-sha256';
  public_key_pem: string;
};

export type SignedGossipPeerDirectory = {
  version: 'signet-peer-directory-v1';
  sequence: number;
  issued_at: string;
  expires_at: string;
  peers: GossipPeer[];
};

export type ParsedSignedGossipPeerDirectory = {
  directory: SignedGossipPeerDirectory;
  key_id: string;
  canonical_sha256: string;
};

export const MAX_SIGNED_DIRECTORY_KEYS = 16;
export const MAX_SIGNED_DIRECTORY_SEQUENCE_SKEW_MS = 5 * 60 * 1000;
export const MAX_SIGNED_DIRECTORY_VALIDITY_MS = 365 * 86_400_000;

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

function isPrivateGossipHostname(hostname: string): boolean {
  const host = hostname.toLowerCase().replace(/^\[|\]$/g, '');
  if (host === 'localhost' || host.endsWith('.localhost')) return true;
  if (/^\d{1,3}(?:\.\d{1,3}){3}$/.test(host)) {
    const octets = host.split('.').map(Number);
    if (octets.some((octet) => !Number.isInteger(octet) || octet < 0 || octet > 255)) return true;
    const [a, b] = octets as [number, number, number, number];
    return (
      a === 0 ||
      a === 10 ||
      a === 127 ||
      (a === 169 && b === 254) ||
      (a === 172 && b >= 16 && b <= 31) ||
      (a === 192 && b === 168)
    );
  }
  if (host === '::1' || host === '::') return true;
  if (/^f[cd][0-9a-f]{2}:/.test(host) || /^fe[89ab][0-9a-f]:/.test(host)) return true;
  if (host.startsWith('::ffff:')) return isPrivateGossipHostname(host.slice('::ffff:'.length));
  return false;
}

function normalizeGossipPeer(input: {
  logId: unknown;
  tilesBaseUrl: unknown;
  token?: unknown;
  origin?: unknown;
  witnessIds?: unknown;
  requireHttps?: boolean;
  allowPrivateNetworks?: boolean;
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
    (input.requireHttps === true && parsedUrl.protocol !== 'https:') ||
    (input.allowPrivateNetworks !== true && isPrivateGossipHostname(parsedUrl.hostname)) ||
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
  if (input.origin !== undefined) {
    if (
      typeof input.origin !== 'string' ||
      input.origin.length === 0 ||
      input.origin.length > 500 ||
      /[\s\x00-\x1f\x7f]/.test(input.origin)
    ) {
      throw new Error(`invalid gossip peer origin in ${input.source}`);
    }
  }
  let witnessIds: string[] | undefined;
  if (input.witnessIds !== undefined) {
    if (!Array.isArray(input.witnessIds) || input.witnessIds.length > 64) {
      throw new Error(`invalid gossip peer witness ids in ${input.source}`);
    }
    const ids: string[] = [];
    for (const witnessId of input.witnessIds) {
      if (
        typeof witnessId !== 'string' ||
        witnessId.length === 0 ||
        witnessId.length > 500 ||
        /[\s\x00-\x1f\x7f]/.test(witnessId)
      ) {
        throw new Error(`invalid gossip peer witness ids in ${input.source}`);
      }
      if (!ids.includes(witnessId)) ids.push(witnessId);
    }
    if (ids.length > 0) witnessIds = ids.sort();
  }
  return {
    logId: input.logId,
    tilesBaseUrl,
    ...(input.token !== undefined ? { token: input.token as string } : {}),
    ...(input.origin !== undefined ? { origin: input.origin as string } : {}),
    ...(witnessIds !== undefined ? { witnessIds } : {}),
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
      redirect: 'error',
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

export function canonicalGossipJsonString(value: unknown): string {
  if (value === null || typeof value !== 'object') {
    const encoded = JSON.stringify(value);
    if (encoded === undefined) throw new Error('value is not canonical JSON');
    return encoded;
  }
  if (Array.isArray(value)) {
    return `[${value.map(canonicalGossipJsonString).join(',')}]`;
  }
  const record = value as Record<string, unknown>;
  const keys = Object.keys(record).sort();
  return `{${keys
    .filter((key) => record[key] !== undefined)
    .map((key) => `${JSON.stringify(key)}:${canonicalGossipJsonString(record[key])}`)
    .join(',')}}`;
}

export function parseGossipPeerTokenRefs(raw: string | undefined): Record<string, string> {
  if (!raw || raw.trim().length === 0) return {};
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw) as unknown;
  } catch {
    throw new Error('TESSERA_GOSSIP_PEER_DIRECTORY_TOKENS must be a JSON object');
  }
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    throw new Error('TESSERA_GOSSIP_PEER_DIRECTORY_TOKENS must be a JSON object');
  }
  const record = parsed as Record<string, unknown>;
  const keys = Object.keys(record);
  if (keys.length > MAX_GOSSIP_PEERS) {
    throw new Error(`gossip peer token refs must contain at most ${MAX_GOSSIP_PEERS} entries`);
  }
  const result: Record<string, string> = {};
  for (const key of keys.sort()) {
    if (key.length < 1 || key.length > 200 || /[\s\x00-\x1f\x7f]/.test(key)) {
      throw new Error('invalid gossip peer token ref name');
    }
    const token = record[key];
    if (
      typeof token !== 'string' ||
      token.length < 1 ||
      token.length > 4096 ||
      /[\r\n\x00]/.test(token)
    ) {
      throw new Error(`invalid gossip peer token for ref ${key}`);
    }
    result[key] = token;
  }
  return result;
}

export function parseGossipPeerDirectoryKeys(
  raw: string | undefined,
): Record<string, GossipPeerDirectoryKey> {
  if (!raw || raw.trim().length === 0) return {};
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw) as unknown;
  } catch {
    throw new Error('TESSERA_GOSSIP_PEER_DIRECTORY_KEYS must be a JSON object');
  }
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    throw new Error('TESSERA_GOSSIP_PEER_DIRECTORY_KEYS must be a JSON object');
  }
  const record = parsed as Record<string, unknown>;
  const keys = Object.keys(record);
  if (keys.length === 0 || keys.length > MAX_SIGNED_DIRECTORY_KEYS) {
    throw new Error(`directory trusted keys must contain 1..${MAX_SIGNED_DIRECTORY_KEYS} entries`);
  }
  const result: Record<string, GossipPeerDirectoryKey> = {};
  for (const keyId of keys.sort()) {
    if (keyId.length < 1 || keyId.length > 200 || /[\s\x00-\x1f\x7f]/.test(keyId)) {
      throw new Error('invalid gossip peer directory key id');
    }
    const entry = record[keyId];
    if (!entry || typeof entry !== 'object' || Array.isArray(entry)) {
      throw new Error(`invalid gossip peer directory key ${keyId}`);
    }
    const keyRecord = entry as Record<string, unknown>;
    const algorithm = keyRecord['algorithm'];
    const publicKeyPem = keyRecord['public_key_pem'];
    if (algorithm !== 'ed25519' && algorithm !== 'ecdsa-p256-sha256') {
      throw new Error(`unsupported gossip peer directory key algorithm for ${keyId}`);
    }
    if (
      typeof publicKeyPem !== 'string' ||
      publicKeyPem.length < 1 ||
      publicKeyPem.length > 16_384 ||
      !publicKeyPem.includes('BEGIN PUBLIC KEY') ||
      publicKeyPem.includes('PRIVATE KEY')
    ) {
      throw new Error(`invalid gossip peer directory public key for ${keyId}`);
    }
    result[keyId] = { algorithm, public_key_pem: publicKeyPem };
  }
  return result;
}

export function verifySignedGossipPeerDirectory(input: {
  body: unknown;
  trustedKeys: Record<string, GossipPeerDirectoryKey>;
  nowMs?: number;
  previousSequence?: number;
  allowInsecureHttp?: boolean;
  tokenRefs?: Record<string, string>;
  maxPeers?: number;
}): ParsedSignedGossipPeerDirectory {
  const maxPeers = input.maxPeers ?? MAX_GOSSIP_PEERS;
  if (!Number.isSafeInteger(maxPeers) || maxPeers < 1 || maxPeers > MAX_GOSSIP_PEERS) {
    throw new Error(`signed gossip peer directory maxPeers must be between 1 and ${MAX_GOSSIP_PEERS}`);
  }
  if (
    !input.body ||
    typeof input.body !== 'object' ||
    Array.isArray(input.body)
  ) {
    throw new Error('signed gossip peer directory envelope must be an object');
  }
  const envelope = input.body as Record<string, unknown>;
  for (const key of Object.keys(envelope)) {
    if (key !== 'directory' && key !== 'signature') {
      throw new Error(`signed gossip peer directory has unexpected field ${key}`);
    }
  }
  const directory = envelope['directory'];
  const signature = envelope['signature'];
  if (
    !directory ||
    typeof directory !== 'object' ||
    Array.isArray(directory) ||
    !signature ||
    typeof signature !== 'object' ||
    Array.isArray(signature)
  ) {
    throw new Error('signed gossip peer directory requires directory and signature objects');
  }
  const directoryRecord = directory as Record<string, unknown>;
  for (const key of Object.keys(directoryRecord)) {
    if (
      key !== 'version' &&
      key !== 'sequence' &&
      key !== 'issued_at' &&
      key !== 'expires_at' &&
      key !== 'peers'
    ) {
      throw new Error(`signed gossip peer directory has unexpected directory field ${key}`);
    }
  }
  if (directoryRecord['version'] !== 'signet-peer-directory-v1') {
    throw new Error('unsupported signed gossip peer directory version');
  }
  const sequence = directoryRecord['sequence'];
  if (typeof sequence !== 'number' || !Number.isSafeInteger(sequence) || sequence < 1) {
    throw new Error('signed gossip peer directory sequence must be a positive safe integer');
  }
  if (input.previousSequence !== undefined && sequence < input.previousSequence) {
    throw new Error(
      `signed gossip peer directory sequence downgrade: ${sequence} < ${input.previousSequence}`,
    );
  }
  const issuedAt = directoryRecord['issued_at'];
  const expiresAt = directoryRecord['expires_at'];
  if (typeof issuedAt !== 'string' || typeof expiresAt !== 'string') {
    throw new Error('signed gossip peer directory requires issued_at and expires_at');
  }
  const issuedMs = Date.parse(issuedAt);
  const expiresMs = Date.parse(expiresAt);
  const nowMs = input.nowMs ?? Date.now();
  if (!Number.isFinite(issuedMs) || !Number.isFinite(expiresMs)) {
    throw new Error('signed gossip peer directory validity timestamps must be parseable');
  }
  if (expiresMs <= issuedMs) {
    throw new Error('signed gossip peer directory expires_at must be after issued_at');
  }
  if (expiresMs - issuedMs > MAX_SIGNED_DIRECTORY_VALIDITY_MS) {
    throw new Error('signed gossip peer directory validity window is too long');
  }
  if (nowMs > expiresMs) {
    throw new Error('signed gossip peer directory is expired');
  }
  if (nowMs < issuedMs - MAX_SIGNED_DIRECTORY_SEQUENCE_SKEW_MS) {
    throw new Error('signed gossip peer directory is not yet valid');
  }
  const signatureRecord = signature as Record<string, unknown>;
  for (const key of Object.keys(signatureRecord)) {
    if (key !== 'key_id' && key !== 'algorithm' && key !== 'signature') {
      throw new Error(`signed gossip peer directory signature has unexpected field ${key}`);
    }
  }
  const keyId = signatureRecord['key_id'];
  const algorithm = signatureRecord['algorithm'];
  const signatureValue = signatureRecord['signature'];
  if (
    typeof keyId !== 'string' ||
    typeof algorithm !== 'string' ||
    typeof signatureValue !== 'string' ||
    signatureValue.length < 1 ||
    signatureValue.length > 2048 ||
    !/^[A-Za-z0-9+/]+={0,2}$/.test(signatureValue) ||
    signatureValue.length % 4 !== 0
  ) {
    throw new Error('signed gossip peer directory signature is malformed');
  }
  const trustedKey = input.trustedKeys[keyId];
  if (!trustedKey) {
    throw new Error(`signed gossip peer directory signature key is not trusted: ${keyId}`);
  }
  if (trustedKey.algorithm !== algorithm) {
    throw new Error('signed gossip peer directory signature algorithm does not match trusted key');
  }
  const canonical = canonicalGossipJsonString(directoryRecord);
  let verified = false;
  try {
    const key = createPublicKey(trustedKey.public_key_pem);
    const keyType = key.asymmetricKeyType;
    if (algorithm === 'ed25519') {
      if (keyType !== 'ed25519') throw new Error('key type mismatch');
      verified = verifySignature(null, Buffer.from(canonical, 'utf8'), key, Buffer.from(signatureValue, 'base64'));
    } else {
      if (keyType !== 'ec' || key.asymmetricKeyDetails?.namedCurve !== 'prime256v1') {
        throw new Error('key type mismatch');
      }
      verified = verifySignature('sha256', Buffer.from(canonical, 'utf8'), key, Buffer.from(signatureValue, 'base64'));
    }
  } catch {
    verified = false;
  }
  if (!verified) {
    throw new Error('signed gossip peer directory signature is invalid');
  }
  const rawPeers = directoryRecord['peers'];
  if (!Array.isArray(rawPeers)) {
    throw new Error('signed gossip peer directory peers must be an array');
  }
  if (rawPeers.length > maxPeers) {
    throw new Error(`signed gossip peer directory may contain at most ${maxPeers} peers`);
  }
  const peers: GossipPeer[] = [];
  const seen = new Set<string>();
  for (const [index, rawPeer] of rawPeers.entries()) {
    if (!rawPeer || typeof rawPeer !== 'object' || Array.isArray(rawPeer)) {
      throw new Error(`invalid signed gossip peer directory entry at index ${index}`);
    }
    const record = rawPeer as Record<string, unknown>;
    for (const key of Object.keys(record)) {
      if (
        key !== 'log_id' &&
        key !== 'tiles_base_url' &&
        key !== 'origin' &&
        key !== 'witness_ids' &&
        key !== 'token_ref'
      ) {
        throw new Error(`invalid signed gossip peer directory entry field ${key} at index ${index}`);
      }
    }
    let token: string | undefined;
    if (record['token_ref'] !== undefined) {
      if (
        typeof record['token_ref'] !== 'string' ||
        record['token_ref'].length < 1 ||
        record['token_ref'].length > 200 ||
        /[\s\x00-\x1f\x7f]/.test(record['token_ref'])
      ) {
        throw new Error(`invalid signed gossip peer token_ref at index ${index}`);
      }
      token = input.tokenRefs?.[record['token_ref']];
      if (!token) {
        throw new Error(`unknown signed gossip peer token_ref ${record['token_ref']} at index ${index}`);
      }
    }
    const peer = normalizeGossipPeer({
      logId: record['log_id'],
      tilesBaseUrl: record['tiles_base_url'],
      ...(token !== undefined ? { token } : {}),
      ...(record['origin'] !== undefined ? { origin: record['origin'] } : {}),
      ...(record['witness_ids'] !== undefined ? { witnessIds: record['witness_ids'] } : {}),
      requireHttps: input.allowInsecureHttp !== true,
      allowPrivateNetworks: input.allowInsecureHttp === true,
      source: `signed gossip peer directory entry ${index}`,
    });
    const key = `${peer.logId}\0${peer.tilesBaseUrl}`;
    if (seen.has(key)) continue;
    seen.add(key);
    peers.push(peer);
  }
  return {
    directory: {
      version: 'signet-peer-directory-v1',
      sequence,
      issued_at: issuedAt,
      expires_at: expiresAt,
      peers,
    },
    key_id: keyId,
    canonical_sha256: createHashSha256(canonical),
  };
}

function createHashSha256(value: string): string {
  return createHash('sha256').update(value, 'utf8').digest('hex');
}

function validateDirectoryFetchUrl(
  raw: string,
  requireHttps: boolean,
  allowPrivateNetworks = false,
): string {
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
    (requireHttps && parsed.protocol !== 'https:') ||
    (!allowPrivateNetworks && isPrivateGossipHostname(parsed.hostname)) ||
    parsed.username ||
    parsed.password ||
    parsed.search ||
    parsed.hash
  ) {
    throw new Error('invalid gossip peer directory URL');
  }
  return parsed.toString();
}

export async function loadSignedGossipPeersFromDirectory(input: {
  url: string;
  token?: string | undefined;
  trustedKeys: Record<string, GossipPeerDirectoryKey>;
  previousSequence?: number;
  nowMs?: number;
  allowInsecureHttp?: boolean;
  tokenRefs?: Record<string, string>;
  fetchImpl?: typeof fetch;
  timeoutMs?: number;
  maxBytes?: number;
  maxPeers?: number;
}): Promise<SignedGossipPeerDirectory & { key_id: string; canonical_sha256: string }> {
  const directoryUrl = validateDirectoryFetchUrl(
    input.url,
    input.allowInsecureHttp !== true,
    input.allowInsecureHttp === true,
  );
  const maxBytes = input.maxBytes ?? MAX_GOSSIP_DIRECTORY_BYTES;
  if (!Number.isSafeInteger(maxBytes) || maxBytes < 1 || maxBytes > MAX_GOSSIP_DIRECTORY_BYTES) {
    throw new Error(`gossip peer directory maxBytes must be between 1 and ${MAX_GOSSIP_DIRECTORY_BYTES}`);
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
      redirect: 'error',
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
  const verified = verifySignedGossipPeerDirectory({
    body: parsed,
    trustedKeys: input.trustedKeys,
    ...(input.nowMs !== undefined ? { nowMs: input.nowMs } : {}),
    ...(input.previousSequence !== undefined ? { previousSequence: input.previousSequence } : {}),
    ...(input.allowInsecureHttp !== undefined ? { allowInsecureHttp: input.allowInsecureHttp } : {}),
    ...(input.tokenRefs !== undefined ? { tokenRefs: input.tokenRefs } : {}),
    ...(input.maxPeers !== undefined ? { maxPeers: input.maxPeers } : {}),
  });
  return {
    ...verified.directory,
    key_id: verified.key_id,
    canonical_sha256: verified.canonical_sha256,
  };
}

export async function loadGossipPeersFromRegistryAnnouncements(input: {
  apiOrigin: string;
  token?: string | undefined;
  allowInsecurePeerHttp?: boolean;
  fetchImpl?: typeof fetch;
  timeoutMs?: number;
  maxBytes?: number;
  maxPeers?: number;
}): Promise<GossipPeer[]> {
  const origin = input.apiOrigin.replace(/\/+$/, '');
  let originUrl: URL;
  try {
    originUrl = new URL(origin);
  } catch {
    throw new Error('invalid gossip registry API origin');
  }
  if (
    (originUrl.protocol !== 'http:' && originUrl.protocol !== 'https:') ||
    originUrl.username ||
    originUrl.password ||
    originUrl.search ||
    originUrl.hash
  ) {
    throw new Error('invalid gossip registry API origin');
  }
  const maxBytes = input.maxBytes ?? MAX_GOSSIP_DIRECTORY_BYTES;
  const maxPeers = input.maxPeers ?? MAX_GOSSIP_PEERS;
  if (!Number.isSafeInteger(maxBytes) || maxBytes < 1 || maxBytes > MAX_GOSSIP_DIRECTORY_BYTES) {
    throw new Error(`gossip peer announcement maxBytes must be between 1 and ${MAX_GOSSIP_DIRECTORY_BYTES}`);
  }
  if (!Number.isSafeInteger(maxPeers) || maxPeers < 1 || maxPeers > MAX_GOSSIP_PEERS) {
    throw new Error(`gossip peer announcement maxPeers must be between 1 and ${MAX_GOSSIP_PEERS}`);
  }
  const fetchImpl = input.fetchImpl ?? fetch;
  const response = await fetchWithRetry(
    `${origin}/v1/transparency-logs/gossip-peer-announcements?active_only=true`,
    {
      redirect: 'error',
      headers: {
        accept: 'application/json',
        ...(input.token ? { authorization: `Bearer ${input.token}` } : {}),
      },
    },
    { timeoutMs: input.timeoutMs ?? 10_000, retries: 1 },
    fetchImpl,
  );
  if (!response.ok) {
    throw new Error(`gossip peer announcements returned ${response.status}`);
  }
  const contentLength = response.headers.get('content-length');
  if (contentLength !== null && Number(contentLength) > maxBytes) {
    throw new Error(`gossip peer announcements response exceeds ${maxBytes} bytes`);
  }
  const text = await response.text();
  if (Buffer.byteLength(text, 'utf8') > maxBytes) {
    throw new Error(`gossip peer announcements response exceeds ${maxBytes} bytes`);
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(text) as unknown;
  } catch {
    throw new Error('gossip peer announcements response is not valid JSON');
  }
  if (
    !parsed ||
    typeof parsed !== 'object' ||
    Array.isArray(parsed) ||
    !Array.isArray((parsed as { announcements?: unknown }).announcements)
  ) {
    throw new Error('gossip peer announcements response must be an object with an announcements array');
  }
  const rawAnnouncements = (parsed as { announcements: unknown[] }).announcements;
  if (rawAnnouncements.length > maxPeers) {
    throw new Error(`gossip peer announcements may contain at most ${maxPeers} peers`);
  }
  const peers: GossipPeer[] = [];
  const seen = new Set<string>();
  for (const [index, rawAnnouncement] of rawAnnouncements.entries()) {
    if (!rawAnnouncement || typeof rawAnnouncement !== 'object' || Array.isArray(rawAnnouncement)) {
      throw new Error(`invalid gossip peer announcement at index ${index}`);
    }
    const record = rawAnnouncement as Record<string, unknown>;
    if (record['status'] !== 'active') continue;
    const peer = normalizeGossipPeer({
      logId: record['log_id'],
      tilesBaseUrl: record['tiles_base_url'],
      ...(record['witness_ids'] !== undefined ? { witnessIds: record['witness_ids'] } : {}),
      requireHttps: input.allowInsecurePeerHttp !== true,
      allowPrivateNetworks: input.allowInsecurePeerHttp === true,
      source: `gossip peer announcement ${index}`,
    });
    const key = `${peer.logId}\0${peer.tilesBaseUrl}`;
    if (seen.has(key)) continue;
    seen.add(key);
    peers.push(peer);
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
        { headers: peer.token ? { authorization: `Bearer ${peer.token}` } : {}, redirect: 'error' },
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
          redirect: 'error',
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