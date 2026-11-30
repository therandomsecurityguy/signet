export type SqlObjectRef = {
  database?: string;
  schema?: string;
  table: string;
};

export type SqlTableExtraction = {
  refs: SqlObjectRef[];
  /**
   * True when a FROM/JOIN segment could not be resolved to plain object
   * names (table functions, unquoted non-basic identifiers, trailing
   * tokens). Callers must fail closed (`unparseable_object_refs`): the
   * allowlist cannot be applied to an object the extractor cannot name.
   */
  unparseable: boolean;
};

// Conservative extractor for Stage 2:
// - handles FROM/JOIN sources, including quoted ("t", `t`, [t]) identifiers
//   and comma-separated source lists (`from a, b as x, `db`.`t`)
// - does not attempt full SQL parsing: a segment it cannot name (table
//   functions, stages, exotic unquoted identifiers) is reported as
//   `unparseable` and the caller denies
// - parenthesized sources (derived tables) are containers: their own
//   FROM/JOIN keywords are scanned by the same pass
//
// Whitespace is never normalized, so quoted identifiers keep their exact
// content (including runs of spaces, which the SQL backends preserve).
export function extractTableRefs(sql: string): SqlTableExtraction {
  const refs: SqlObjectRef[] = [];
  let unparseable = false;

  const keyword = /\b(from|join)\b/gi;
  let match: RegExpExecArray | null;
  while ((match = keyword.exec(sql)) !== null) {
    // Only a keyword in source position counts: `from`/`join` inside
    // strings, patterns (`'%from%'`), or quoted identifiers is skipped.
    const after = match.index + match[0].length;
    const nextCh = sql.charAt(after);
    if (nextCh !== '' && nextCh !== '(' && !/\s/.test(nextCh)) continue;
    const pos = skipSpaces(sql, after);
    if (sql.charAt(pos) === '(') {
      // Parenthesized source (derived table / subquery): inner FROM/JOIN
      // keywords are picked up by this same scan; nothing to name here.
      continue;
    }
    const parsed = parseSourceList(sql, pos);
    refs.push(...parsed.refs);
    if (parsed.unparseable) unparseable = true;
  }

  return { refs: dedupe(refs), unparseable };
}

// Words that legally follow a table source inside a FROM/JOIN segment; they
// terminate the optional alias slot instead of being consumed as an alias.
const SEGMENT_TERMINATORS = new Set([
  'on',
  'using',
  'join',
  'inner',
  'left',
  'right',
  'full',
  'outer',
  'cross',
  'natural',
  'where',
  'group',
  'having',
  'order',
  'limit',
  'offset',
  'fetch',
  'for',
  'union',
  'except',
  'intersect',
  'qualify',
  'window',
  'sample',
  'tablesample',
  'cluster',
  'distribute',
  'sort',
  'lateral',
  'when',
  'connect',
  'start',
  'pivot',
  'unpivot',
  'model',
]);

function parseSourceList(
  sql: string,
  start: number,
): { refs: SqlObjectRef[]; unparseable: boolean } {
  const refs: SqlObjectRef[] = [];
  let pos = start;
  for (;;) {
    const name = parseQualifiedName(sql, pos);
    if (!name) return { refs, unparseable: true };
    const ref = refFromParts(name.parts);
    if (!ref) return { refs, unparseable: true };
    refs.push(ref);
    pos = name.end;

    // A name immediately followed by `(` is a table function call; the
    // actual source cannot be named, so fail closed.
    if (sql.charAt(pos) === '(') return { refs, unparseable: true };

    // Optional alias: `<name>` or `as <name>`, where a bare candidate that
    // is a segment terminator (`join`, `where`, …) is not an alias.
    const spaced = skipSpaces(sql, pos);
    if (wordAt(sql, spaced)?.toLowerCase() === 'as') {
      const alias = parseSinglePart(sql, skipSpaces(sql, spaced + 2));
      if (!alias) return { refs, unparseable: true };
      pos = alias.end;
    } else {
      const candidate = parseSinglePart(sql, spaced);
      if (candidate && !SEGMENT_TERMINATORS.has(candidate.part.toLowerCase())) {
        pos = candidate.end;
      } else {
        pos = spaced;
      }
    }

    // The list continues on `,`; anything else must be a known terminator
    // or the end of the segment — otherwise tokens went unaccounted for.
    const boundary = skipSpaces(sql, pos);
    const ch = sql.charAt(boundary);
    if (ch === '' || ch === ';' || ch === ')') break;
    if (ch === ',') {
      pos = skipSpaces(sql, boundary + 1);
      continue;
    }
    const word = wordAt(sql, boundary);
    if (word && SEGMENT_TERMINATORS.has(word.toLowerCase())) break;
    return { refs, unparseable: true };
  }
  return { refs, unparseable: false };
}

function parseQualifiedName(
  sql: string,
  pos: number,
): { parts: string[]; end: number } | null {
  const first = parseSinglePart(sql, skipSpaces(sql, pos));
  if (!first) return null;
  const parts = [first.part];
  let end = first.end;
  for (;;) {
    const dot = skipSpaces(sql, end);
    if (sql.charAt(dot) !== '.') break;
    const next = parseSinglePart(sql, skipSpaces(sql, dot + 1));
    if (!next) return null;
    parts.push(next.part);
    end = next.end;
  }
  return { parts, end };
}

function parseSinglePart(sql: string, pos: number): { part: string; end: number } | null {
  const ch = sql.charAt(pos);
  if (ch === '"' || ch === '`') return parseQuoted(sql, pos, ch);
  if (ch === '[') return parseQuoted(sql, pos, ']');
  return parseBare(sql, pos);
}

// Reads a quoted identifier opened at `pos` (the delimiter is `sql[pos]`)
// and closed by `close`; a doubled closing delimiter is an escaped one.
// The content is preserved exactly — no whitespace normalization.
function parseQuoted(
  sql: string,
  pos: number,
  close: string,
): { part: string; end: number } | null {
  let i = pos + 1;
  let content = '';
  while (i < sql.length) {
    const ch = sql.charAt(i);
    if (ch === close) {
      if (sql.charAt(i + 1) === close) {
        content += close;
        i += 2;
        continue;
      }
      if (content.length === 0) return null;
      return { part: content, end: i + 1 };
    }
    content += ch;
    i += 1;
  }
  return null; // unterminated quoted identifier
}

function parseBare(sql: string, pos: number): { part: string; end: number } | null {
  const match = /^[A-Za-z_][A-Za-z0-9_]*/.exec(sql.slice(pos));
  const part = match?.[0];
  if (!part) return null;
  return { part, end: pos + part.length };
}

function wordAt(sql: string, pos: number): string | null {
  return parseBare(sql, pos)?.part ?? null;
}

function skipSpaces(sql: string, pos: number): number {
  let i = pos;
  while (i < sql.length && /\s/.test(sql.charAt(i))) i += 1;
  return i;
}

function refFromParts(parts: string[]): SqlObjectRef | null {
  if (parts.length === 1) {
    const table = parts[0];
    return table ? { table } : null;
  }
  if (parts.length === 2) {
    const schema = parts[0];
    const table = parts[1];
    return schema && table ? { schema, table } : null;
  }
  const database = parts[parts.length - 3];
  const schema = parts[parts.length - 2];
  const table = parts[parts.length - 1];
  return database && schema && table ? { database, schema, table } : null;
}

function dedupe(refs: SqlObjectRef[]): SqlObjectRef[] {
  const seen = new Set<string>();
  const out: SqlObjectRef[] = [];
  for (const r of refs) {
    const key = `${r.database ?? ''}.${r.schema ?? ''}.${r.table}`;
    if (seen.has(key)) continue;
    seen.add(key);
    out.push(r);
  }
  return out;
}
