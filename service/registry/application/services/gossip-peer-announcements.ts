/**
 * Signed gossip peer announcements (bounded discovery profile).
 *
 * Operators sign a canonical announcement over a registered transparency log's
 * public tlog-tiles base URL. The registry verifies the signature against a
 * currently-trusted key and persists the announcement as CAS evidence plus a
 * graph record. Announcements are discovery hints only: the sidecar dialer
 * transports bytes, and the registry still verifies every checkpoint
 * signature/cosignature fail-closed.
 */

import { canonicalJsonString } from './canonical-json.js';

export const GOSSIP_PEER_ANNOUNCEMENT_TYPE = 'signet.gossip-peer-announcement.v1';
export const GOSSIP_PEER_ANNOUNCEMENT_MAX_VALIDITY_DAYS = 365;
export const GOSSIP_PEER_ANNOUNCEMENT_MAX_WITNESS_IDS = 64;

export type GossipPeerAnnouncementPayload = {
  log_id: string;
  tiles_base_url: string;
  witness_ids: string[];
  valid_from: string;
  valid_until: string;
  sequence: number;
};

export type GossipPeerAnnouncementStatus =
  | 'active'
  | 'pending'
  | 'expired'
  | 'superseded';

export function normalizeGossipPeerLogId(raw: unknown): string {
  if (
    typeof raw !== 'string' ||
    raw.length < 1 ||
    raw.length > 500 ||
    /[\s\x00-\x1f\x7f]/.test(raw)
  ) {
    throw new Error('invalid gossip peer log id');
  }
  return raw;
}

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

export function normalizeGossipPeerTilesBaseUrl(raw: unknown): string {
  if (
    typeof raw !== 'string' ||
    raw.length < 1 ||
    raw.length > 2048 ||
    /[\s\x00-\x1f\x7f]/.test(raw)
  ) {
    throw new Error('invalid gossip peer tiles base URL');
  }
  let parsed: URL;
  try {
    parsed = new URL(raw);
  } catch {
    throw new Error('invalid gossip peer tiles base URL');
  }
  if (
    parsed.protocol !== 'https:' ||
    parsed.username ||
    parsed.password ||
    parsed.search ||
    parsed.hash ||
    isPrivateGossipHostname(parsed.hostname)
  ) {
    throw new Error(
      'gossip peer tiles base URL must be public HTTPS without credentials, query, or fragment',
    );
  }
  const normalized = raw.replace(/\/+$/, '');
  if (normalized.length === 0) {
    throw new Error('invalid gossip peer tiles base URL');
  }
  return normalized;
}

export function normalizeGossipPeerWitnessIds(raw: unknown): string[] {
  if (raw === undefined) return [];
  if (!Array.isArray(raw) || raw.length > GOSSIP_PEER_ANNOUNCEMENT_MAX_WITNESS_IDS) {
    throw new Error(
      `gossip peer witness_ids must be an array of at most ${GOSSIP_PEER_ANNOUNCEMENT_MAX_WITNESS_IDS} ids`,
    );
  }
  const ids: string[] = [];
  for (const value of raw) {
    if (
      typeof value !== 'string' ||
      value.length < 1 ||
      value.length > 500 ||
      /[\s\x00-\x1f\x7f]/.test(value)
    ) {
      throw new Error('invalid gossip peer witness id');
    }
    if (!ids.includes(value)) ids.push(value);
  }
  return ids.sort();
}

export function normalizeGossipPeerValidityWindow(input: {
  valid_from: unknown;
  valid_until: unknown;
  nowMs: number;
}): { valid_from: string; valid_until: string } {
  if (typeof input.valid_from !== 'string' || typeof input.valid_until !== 'string') {
    throw new Error('gossip peer announcement requires valid_from and valid_until timestamps');
  }
  const fromMs = Date.parse(input.valid_from);
  const untilMs = Date.parse(input.valid_until);
  if (!Number.isFinite(fromMs) || !Number.isFinite(untilMs)) {
    throw new Error('gossip peer announcement validity timestamps must be parseable');
  }
  if (untilMs <= fromMs) {
    throw new Error('gossip peer announcement valid_until must be after valid_from');
  }
  if (untilMs <= input.nowMs) {
    throw new Error('gossip peer announcement valid_until must be in the future');
  }
  if (untilMs - fromMs > GOSSIP_PEER_ANNOUNCEMENT_MAX_VALIDITY_DAYS * 86_400_000) {
    throw new Error(
      `gossip peer announcement validity must not exceed ${GOSSIP_PEER_ANNOUNCEMENT_MAX_VALIDITY_DAYS} days`,
    );
  }
  if (fromMs - input.nowMs > GOSSIP_PEER_ANNOUNCEMENT_MAX_VALIDITY_DAYS * 86_400_000) {
    throw new Error('gossip peer announcement valid_from is too far in the future');
  }
  return {
    valid_from: new Date(fromMs).toISOString(),
    valid_until: new Date(untilMs).toISOString(),
  };
}

export function normalizeGossipPeerSequence(raw: unknown): number {
  if (typeof raw !== 'number' || !Number.isSafeInteger(raw) || raw < 1) {
    throw new Error('gossip peer announcement sequence must be a positive safe integer');
  }
  return raw;
}

export function buildGossipPeerAnnouncementMessage(
  payload: GossipPeerAnnouncementPayload,
): string {
  return canonicalJsonString({
    type: GOSSIP_PEER_ANNOUNCEMENT_TYPE,
    log_id: payload.log_id,
    tiles_base_url: payload.tiles_base_url,
    witness_ids: [...payload.witness_ids].sort(),
    valid_from: payload.valid_from,
    valid_until: payload.valid_until,
    sequence: payload.sequence,
  });
}

export function gossipPeerAnnouncementStatus(input: {
  valid_from: string;
  valid_until: string;
  sequence: number;
  max_sequence: number;
  now_ms: number;
}): GossipPeerAnnouncementStatus {
  if (input.sequence < input.max_sequence) return 'superseded';
  const fromMs = Date.parse(input.valid_from);
  const untilMs = Date.parse(input.valid_until);
  if (!Number.isFinite(fromMs) || !Number.isFinite(untilMs) || input.now_ms > untilMs) {
    return 'expired';
  }
  if (input.now_ms < fromMs) return 'pending';
  return 'active';
}
