import type { DataPeekValue } from '../../contracts/tools/data-peek.js';

// Shape-only value projection for data.peek (docs/data-peek-design.md): the
// raw content never crosses this boundary. A value becomes its byte length,
// a best-effort encoding, JSON field names with type hints (capped), and —
// since Tier 1 of the value-escalation ladder (§4.1) — content-free
// `fingerprint_v1` value classes: formats and shapes only, never content.
const FIELD_HINT_MAX = 50;

// Classification is bounded work: oversized values are not fingerprinted.
const FINGERPRINT_MAX_BYTES = 4_096;

// Conservative high-entropy warning: long, whitespace-free strings whose
// per-character entropy suggests opaque identifier/secret material.
const ENTROPY_MIN_LENGTH = 24;
const ENTROPY_MIN_BITS_PER_CHAR = 4.0;

export function shapeOfValue(bytes: Uint8Array): DataPeekValue {
  if (bytes.length === 0) {
    return { bytes: 0, encoding: 'empty' };
  }
  const classify = bytes.length <= FINGERPRINT_MAX_BYTES;
  const text = decodeUtf8(bytes);
  if (text !== null) {
    const jsonShape = tryJsonShape(text, classify);
    if (jsonShape !== undefined) {
      return {
        bytes: bytes.length,
        encoding: 'json',
        shape: {
          format: 'json',
          ...(jsonShape.fields ? { fields: jsonShape.fields } : {}),
          ...(jsonShape.fingerprints && Object.keys(jsonShape.fingerprints).length > 0
            ? { field_fingerprints: jsonShape.fingerprints }
            : {}),
        },
        ...(jsonShape.selfFingerprint ? { fingerprint: jsonShape.selfFingerprint } : {}),
      };
    }
    if (isPrintableText(text)) {
      const fingerprint = classify ? fingerprintOfString(text.trim()) : null;
      return {
        bytes: bytes.length,
        encoding: 'text',
        ...(fingerprint ? { fingerprint } : {}),
      };
    }
  }
  return { bytes: bytes.length, encoding: 'binary' };
}

/**
 * fingerprint_v1: a deterministic, frozen vocabulary of content-free value
 * classes. `high_entropy` is a warning class, not a format. A string that
 * matches nothing yields null — never a guess. Extensions to the vocabulary
 * always ship as a new version.
 */
export function fingerprintOfString(value: string): string | null {
  for (const matcher of FINGERPRINT_MATCHERS) {
    if (matcher.test(value)) return matcher.name;
  }
  if (
    value.length >= ENTROPY_MIN_LENGTH &&
    !/\s/.test(value) &&
    shannonEntropy(value) >= ENTROPY_MIN_BITS_PER_CHAR
  ) {
    return 'high_entropy';
  }
  return null;
}

type FingerprintMatcher = { name: string; test: (value: string) => boolean };

const FINGERPRINT_MATCHERS: FingerprintMatcher[] = [
  {
    name: 'uuid_v4',
    test: (v) =>
      /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i.test(v),
  },
  {
    name: 'uuid',
    test: (v) =>
      /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(v),
  },
  {
    name: 'iso8601_utc',
    test: (v) =>
      /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d{1,9})?Z$/.test(v) &&
      !Number.isNaN(Date.parse(v)),
  },
  {
    name: 'date',
    test: (v) => /^\d{4}-\d{2}-\d{2}$/.test(v) && !Number.isNaN(Date.parse(v)),
  },
  {
    name: 'epoch_ms',
    test: (v) =>
      /^\d{13}$/.test(v) &&
      Number(v) >= 946_684_800_000 &&
      Number(v) <= 4_102_444_800_000,
  },
  {
    name: 'epoch_s',
    test: (v) =>
      /^\d{10}$/.test(v) &&
      Number(v) >= 946_684_800 &&
      Number(v) <= 4_102_444_800,
  },
  { name: 'url_shape', test: (v) => /^https?:\/\/\S+$/i.test(v) },
  { name: 'email_shape', test: (v) => /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(v) },
  { name: 'phone_shape', test: (v) => /^\+[0-9][0-9 ()\-.]{6,}$/.test(v) },
  { name: 'boolean_like', test: (v) => /^(true|false)$/i.test(v) },
];

function decodeUtf8(bytes: Uint8Array): string | null {
  try {
    return new TextDecoder('utf-8', { fatal: true }).decode(bytes);
  } catch {
    return null;
  }
}

// `undefined` = not JSON; `{}` = JSON that is not a plain object (number,
// array, null) with no field hints; string JSON scalars classify themselves.
function tryJsonShape(
  text: string,
  classify: boolean,
): {
  fields?: Record<string, string>;
  fingerprints?: Record<string, string>;
  selfFingerprint?: string;
} | undefined {
  let parsed: unknown;
  try {
    parsed = JSON.parse(text);
  } catch {
    return undefined;
  }
  if (parsed === null || typeof parsed !== 'object' || Array.isArray(parsed)) {
    if (classify && typeof parsed === 'string') {
      const fingerprint = fingerprintOfString(parsed);
      return fingerprint ? { selfFingerprint: fingerprint } : {};
    }
    return {};
  }
  const fields: Record<string, string> = {};
  const fingerprints: Record<string, string> = {};
  let count = 0;
  for (const [key, value] of Object.entries(parsed as Record<string, unknown>)) {
    if (count >= FIELD_HINT_MAX) break;
    fields[key] = typeHint(value);
    if (classify && typeof value === 'string') {
      const fingerprint = fingerprintOfString(value);
      if (fingerprint) fingerprints[key] = fingerprint;
    }
    count += 1;
  }
  return {
    fields,
    ...(classify ? { fingerprints } : {}),
  };
}

function typeHint(value: unknown): string {
  if (value === null) return 'null';
  if (Array.isArray(value)) return `array(${value.length})`;
  switch (typeof value) {
    case 'string':
      return `string(${value.length})`;
    case 'number':
      return 'number';
    case 'boolean':
      return 'boolean';
    case 'object':
      return 'object';
    default:
      return 'unknown';
  }
}

function isPrintableText(text: string): boolean {
  for (const ch of text) {
    const code = ch.codePointAt(0) ?? 0;
    if (code === 0x7f) return false;
    if (code < 0x20 && ch !== '\t' && ch !== '\n' && ch !== '\r') return false;
  }
  return true;
}

function shannonEntropy(value: string): number {
  const counts = new Map<string, number>();
  let total = 0;
  for (const ch of value) {
    counts.set(ch, (counts.get(ch) ?? 0) + 1);
    total += 1;
  }
  let bits = 0;
  for (const count of counts.values()) {
    const p = count / total;
    bits -= p * Math.log2(p);
  }
  return bits;
}
