import { describe, expect, it } from 'vitest';

import { shapeOfValue } from '../../src/domain/data/peek-shaping.js';

// Shape-only value projection for data.peek (docs/data-peek-design.md): byte
// size, best-effort encoding, JSON field hints — never raw content.
describe('peek value shaping', () => {
  it('summarizes JSON objects with field hints', () => {
    const value = shapeOfValue(
      Buffer.from('{"order_id":"abc","amount":12.5,"ok":true,"tags":["a","b"],"meta":null}'),
    );
    expect(value.encoding).toBe('json');
    expect(value.shape).toEqual({
      format: 'json',
      fields: {
        order_id: 'string(3)',
        amount: 'number',
        ok: 'boolean',
        tags: 'array(2)',
        meta: 'null',
      },
    });
  });

  it('marks non-object JSON as json without field hints', () => {
    const value = shapeOfValue(Buffer.from('[1,2,3]'));
    expect(value).toEqual({ bytes: 7, encoding: 'json', shape: { format: 'json' } });
  });

  it('classifies text, binary, and empty values', () => {
    expect(shapeOfValue(Buffer.from('plain note'))).toEqual({ bytes: 10, encoding: 'text' });
    expect(shapeOfValue(new Uint8Array([0x01, 0x02, 0xff, 0xfe])).encoding).toBe('binary');
    expect(shapeOfValue(new Uint8Array([]))).toEqual({ bytes: 0, encoding: 'empty' });
  });

  it('caps field hints for wide JSON objects', () => {
    const wide: Record<string, number> = {};
    for (let i = 0; i < 60; i += 1) wide[`f${i}`] = i;
    const value = shapeOfValue(Buffer.from(JSON.stringify(wide)));
    expect(Object.keys(value.shape?.fields ?? {})).toHaveLength(50);
  });

  it('never returns raw content', () => {
    const value = shapeOfValue(Buffer.from('{"secret":"hunter2"}'));
    expect(JSON.stringify(value)).not.toContain('hunter2');
  });
});

describe('fingerprint_v1 value classes (design §4.1, Tier 1)', () => {
  it('classifies JSON string leaves without exposing content', () => {
    const value = shapeOfValue(
      Buffer.from(
        JSON.stringify({
          order_id: 'f47ac10b-58cc-4372-a567-0e02b2c3d479',
          created_at: '2026-01-15T12:00:00.000Z',
          day: '2026-01-15',
          ms: '1736942400000',
          s: '1736942400',
          site: 'https://example.com/x',
          email: 'user@example.com',
          phone: '+14155550123',
          flag: 'true',
          note: 'a plain note',
        }),
      ),
    );
    expect(value.shape?.field_fingerprints).toEqual({
      order_id: 'uuid_v4',
      created_at: 'iso8601_utc',
      day: 'date',
      ms: 'epoch_ms',
      s: 'epoch_s',
      site: 'url_shape',
      email: 'email_shape',
      phone: 'phone_shape',
      flag: 'boolean_like',
    });
    expect(JSON.stringify(value)).not.toContain('f47ac10b');
    expect(JSON.stringify(value)).not.toContain('@example.com');
  });

  it('classifies whole text values and JSON string scalars', () => {
    expect(
      shapeOfValue(Buffer.from('f47ac10b-58cc-4372-a567-0e02b2c3d479')),
    ).toMatchObject({ encoding: 'text', fingerprint: 'uuid_v4' });
    expect(shapeOfValue(Buffer.from('"2026-01-15T12:00:00.000Z"'))).toMatchObject({
      encoding: 'json',
      fingerprint: 'iso8601_utc',
    });
    expect(shapeOfValue(Buffer.from('not a class 123'))).toEqual({
      bytes: 15,
      encoding: 'text',
    });
  });

  it('warns on long high-entropy tokens without returning them', () => {
    // Split so the fixture never reads as a literal secret in scans.
    const opaque = 'aB3xK9mQ2pR7sT4uV6wY8z' + 'C1dE5fG0hJ';
    const value = shapeOfValue(Buffer.from(JSON.stringify({ api_key: opaque })));
    expect(value.shape?.field_fingerprints).toEqual({ api_key: 'high_entropy' });
    expect(JSON.stringify(value)).not.toContain(opaque);
  });

  it('does not warn on ordinary whitespace-bearing text', () => {
    const value = shapeOfValue(
      Buffer.from(
        JSON.stringify({ note: 'this is a plain sentence with plenty of length' }),
      ),
    );
    expect(value.shape?.field_fingerprints).toBeUndefined();
  });

  it('is deterministic and leaves unclassifiable strings unfingered', () => {
    const input = Buffer.from(JSON.stringify({ a: 'not-a-class-123', b: 'abc' }));
    expect(shapeOfValue(input)).toEqual(shapeOfValue(input));
    expect(shapeOfValue(input).shape?.field_fingerprints).toBeUndefined();
  });

  it('skips classification for oversized values', () => {
    const big = Buffer.from('x'.repeat(4_100));
    const value = shapeOfValue(big);
    expect(value.encoding).toBe('text');
    expect(value.fingerprint).toBeUndefined();
  });
});
