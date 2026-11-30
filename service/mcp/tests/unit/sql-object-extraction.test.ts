import { describe, expect, it } from 'vitest';

import { extractTableRefs } from '../../src/domain/sql/object-extraction.js';

describe('sql object extraction (stage 2)', () => {
  it('extracts simple FROM/JOIN references', () => {
    const { refs, unparseable } = extractTableRefs(
      'select * from db.schema.table t join "db2"."sch2"."tbl2" on t.id = 1',
    );
    expect(refs).toEqual([
      { database: 'db', schema: 'schema', table: 'table' },
      { database: 'db2', schema: 'sch2', table: 'tbl2' },
    ]);
    expect(unparseable).toBe(false);
  });

  it('handles unqualified tables', () => {
    const { refs, unparseable } = extractTableRefs('select 1 from users');
    expect(refs).toEqual([{ table: 'users' }]);
    expect(unparseable).toBe(false);
  });

  it('handles backticked and bracketed identifiers', () => {
    const { refs, unparseable } = extractTableRefs(
      'select * from `db`.`sch`.`tbl` join [other_tbl] on 1=1',
    );
    expect(refs).toEqual([
      { database: 'db', schema: 'sch', table: 'tbl' },
      { table: 'other_tbl' },
    ]);
    expect(unparseable).toBe(false);
  });

  it('yields no refs for non-identifier FROM sources so callers can fail closed', () => {
    const { refs, unparseable } = extractTableRefs('select * from (select 1) sub');
    expect(refs).toEqual([]);
    expect(unparseable).toBe(false);
  });

  it('scans derived tables for their own FROM/JOIN references', () => {
    const { refs, unparseable } = extractTableRefs(
      'select * from (select x from inner_t) sub',
    );
    expect(refs).toEqual([{ table: 'inner_t' }]);
    expect(unparseable).toBe(false);
  });

  it('extracts comma-separated source lists, including after aliases', () => {
    const { refs, unparseable } = extractTableRefs(
      'select * from allowed as a, secret s, db2.tbl2 where a.id = s.id',
    );
    expect(refs).toEqual([
      { table: 'allowed' },
      { table: 'secret' },
      { schema: 'db2', table: 'tbl2' },
    ]);
    expect(unparseable).toBe(false);
  });

  it('keeps quoted identifiers with non-basic characters whole', () => {
    const { refs, unparseable } = extractTableRefs(
      'select * from `orders-v1`, "revenue-fact", [audit-log]',
    );
    expect(refs).toEqual([
      { table: 'orders-v1' },
      { table: 'revenue-fact' },
      { table: 'audit-log' },
    ]);
    expect(unparseable).toBe(false);
  });

  it('preserves quoted content exactly (no whitespace normalization inside quotes)', () => {
    const { refs } = extractTableRefs('select * from "two  spaces"');
    expect(refs).toEqual([{ table: 'two  spaces' }]);
  });

  it('unescapes doubled closing delimiters inside quoted identifiers', () => {
    const { refs } = extractTableRefs('select * from "a""b" join `c``d` on 1=1');
    expect(refs).toEqual([{ table: 'a"b' }, { table: 'c`d' }]);
  });

  it('flags table functions, stages, and exotic unquoted names as unparseable', () => {
    expect(extractTableRefs('select * from table(flatten(input => x))').unparseable).toBe(true);
    expect(extractTableRefs('select * from @stage/file.csv').unparseable).toBe(true);
    expect(extractTableRefs('select * from caf\u00e9').unparseable).toBe(true);
    expect(extractTableRefs('select * from "unterminated').unparseable).toBe(true);
    expect(extractTableRefs('select * from ""').unparseable).toBe(true);
  });

  it('stops the source list at JOIN/clause keywords without consuming them', () => {
    const { refs, unparseable } = extractTableRefs(
      'select * from a natural join b where a.x = b.y group by a.x',
    );
    expect(refs).toEqual([{ table: 'a' }, { table: 'b' }]);
    expect(unparseable).toBe(false);
  });

  it('ignores from/join inside strings, patterns, and quoted identifiers', () => {
    const pattern = extractTableRefs(
      "select * from allowed where note like '%from%'",
    );
    expect(pattern.refs).toEqual([{ table: 'allowed' }]);
    expect(pattern.unparseable).toBe(false);

    const quoted = extractTableRefs('select * from "from"');
    expect(quoted.refs).toEqual([{ table: 'from' }]);
    expect(quoted.unparseable).toBe(false);
  });

  it('dedupes repeated references', () => {
    const { refs } = extractTableRefs(
      'select * from t join t on 1=1 join t t2 on 1=1',
    );
    expect(refs).toEqual([{ table: 't' }]);
  });
});
