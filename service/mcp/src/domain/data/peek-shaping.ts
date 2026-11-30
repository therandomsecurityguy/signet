import type { DataPeekValue } from '../../contracts/tools/data-peek.js';

// Shape-only value projection for data.peek (docs/data-peek-design.md): the
// raw content never crosses this boundary. A value becomes its byte length,
// a best-effort encoding, and — for JSON objects — top-level field names with
// type hints (capped; a hint, not a schema).
const FIELD_HINT_MAX = 50;

export function shapeOfValue(bytes: Uint8Array): DataPeekValue {
  if (bytes.length === 0) {
    return { bytes: 0, encoding: 'empty' };
  }
  const text = decodeUtf8(bytes);
  if (text !== null) {
    const jsonShape = tryJsonShape(text);
    if (jsonShape !== undefined) {
      return {
        bytes: bytes.length,
        encoding: 'json',
        shape: {
          format: 'json',
          ...(jsonShape.fields ? { fields: jsonShape.fields } : {}),
        },
      };
    }
    if (isPrintableText(text)) {
      return { bytes: bytes.length, encoding: 'text' };
    }
  }
  return { bytes: bytes.length, encoding: 'binary' };
}

function decodeUtf8(bytes: Uint8Array): string | null {
  try {
    return new TextDecoder('utf-8', { fatal: true }).decode(bytes);
  } catch {
    return null;
  }
}

// `undefined` = not JSON; `{}` = JSON that is not a plain object (number,
// string, array, null) with no field hints.
function tryJsonShape(text: string): { fields?: Record<string, string> } | undefined {
  let parsed: unknown;
  try {
    parsed = JSON.parse(text);
  } catch {
    return undefined;
  }
  if (parsed === null || typeof parsed !== 'object' || Array.isArray(parsed)) {
    return {};
  }
  const fields: Record<string, string> = {};
  let count = 0;
  for (const [key, value] of Object.entries(parsed as Record<string, unknown>)) {
    if (count >= FIELD_HINT_MAX) break;
    fields[key] = typeHint(value);
    count += 1;
  }
  return { fields };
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
