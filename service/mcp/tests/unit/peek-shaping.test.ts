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
