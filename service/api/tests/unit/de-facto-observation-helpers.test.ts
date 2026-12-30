import { describe, expect, it } from 'vitest';

import {
  DE_FACTO_OBSERVATION_MAX_ONTOLOGY_VERSIONS,
  DE_FACTO_OBSERVATION_MAX_PRINCIPAL_REFS,
  deFactoObservationDay,
  deFactoObservationRequestKey,
  deFactoObservationRetentionMinDayMs,
  deFactoPrincipalBucket,
  mergeDeFactoObservationBuckets,
  normalizeDeFactoObservationBatch,
  parseDeFactoAnalysisFilters,
  parseDeFactoObservationBuckets,
} from '../../../registry/application/services/de-facto-observations.js';
import { RegistryCoreError } from '../../../registry/application/errors/registry-core-error.js';

describe('de facto observation helpers', () => {
  it('clamps observed_at into the retention window and rejects unsafe identifiers', () => {
    const nowMs = Date.parse('2026-12-30T12:00:00.000Z');
    const old = '2020-01-01T00:00:00.000Z';
    const futureWithinSlack = '2026-12-30T12:04:00.000Z';
    const batch = normalizeDeFactoObservationBatch(
      {
        actor_type: 'api_key',
        actor_ref: 'a'.repeat(64),
        request_id: 'batch-1',
        observations: [
          { term: '  Data   Processing ', source: 'mcp_search', observed_at: old },
          { term: 'Other_Term', source: 'custom', observed_at: futureWithinSlack },
        ],
      },
      nowMs,
      { retention_days: 30, max_terms: 10, principal_daily_limit: 10 },
    );
    expect(batch.observations[0]).toMatchObject({
      term: 'data-processing',
      observed_at: new Date(deFactoObservationRetentionMinDayMs(nowMs, 30)).toISOString(),
    });
    expect(batch.observations[1]).toMatchObject({
      term: 'other-term',
      observed_at: new Date(nowMs).toISOString(),
    });
    expect(batch.digest).toMatch(/^[0-9a-f]{64}$/);
    expect(deFactoObservationRequestKey('a'.repeat(64), 'batch-1')).toMatch(/^[0-9a-f]{64}$/);

    for (const bad of [
      { observations: [{ term: 'x', source: 'mcp_search' }], actor_ref: 'short', actor_type: 'api_key' },
      { observations: [{ term: 'x', source: 'mcp_search', extra: 1 }], actor_ref: 'a'.repeat(64), actor_type: 'api_key' },
      { observations: [{ term: 'x', source: 'mcp_search', observed_at: '2026-12-30T12:06:00Z' }], actor_ref: 'a'.repeat(64), actor_type: 'api_key' },
      { observations: [{ term: 'bad\u0007term', source: 'mcp_search' }], actor_ref: 'a'.repeat(64), actor_type: 'api_key' },
      { observations: [], actor_ref: 'a'.repeat(64), actor_type: 'api_key' },
    ]) {
      expect(() =>
        normalizeDeFactoObservationBatch(bad as never, nowMs),
      ).toThrowError(RegistryCoreError);
    }
  });

  it('computes privacy buckets and caps per-day principal/ontology cardinality', () => {
    expect(deFactoPrincipalBucket(new Set(), false)).toBe('0');
    expect(deFactoPrincipalBucket(new Set(['a']), false)).toBe('1');
    expect(deFactoPrincipalBucket(new Set(['a', 'b']), false)).toBe('2');
    expect(deFactoPrincipalBucket(new Set(['a', 'b', 'c']), false)).toBe('3-5');
    expect(deFactoPrincipalBucket(new Set(['a', 'b', 'c', 'd', 'e', 'f']), false)).toBe('6-10');
    expect(deFactoPrincipalBucket(new Set(['a']), true)).toBe('11+');
    expect(deFactoPrincipalBucket(new Set(Array.from({ length: 11 }, (_, index) => `r${index}`)), false)).toBe('11+');

    const nowMs = Date.parse('2026-12-30T12:00:00.000Z');
    let buckets: Record<string, unknown> = {};
    for (let index = 0; index < 20; index += 1) {
      const normalized = normalizeDeFactoObservationBatch(
        {
          actor_type: 'api_key',
          actor_ref: index.toString(16).padStart(64, 'a'),
          observations: [
            {
              term: 'burst',
              source: 'custom',
              ontology_version: `skill-area/v${index}`,
            },
          ],
        },
        nowMs,
      );
      buckets = mergeDeFactoObservationBuckets({
        existing: buckets,
        observations: normalized.observations,
        actorRef: index.toString(16).padStart(64, 'a'),
        nowMs,
        retentionDays: 90,
      });
    }
    const day = deFactoObservationDay(nowMs);
    const bucket = (buckets as Record<string, Record<string, unknown>>)[day]!;
    expect(bucket['count']).toBe(20);
    expect(bucket['principal_refs']).toHaveLength(DE_FACTO_OBSERVATION_MAX_PRINCIPAL_REFS);
    expect(bucket['principal_overflow']).toBe(true);
    expect(Object.keys(bucket['ontology_versions'] as Record<string, unknown>)).toHaveLength(
      DE_FACTO_OBSERVATION_MAX_ONTOLOGY_VERSIONS,
    );
    expect(bucket['ontology_versions_overflow']).toBe(4);
  });

  it('sanitizes corrupted stored buckets and validates analysis filter windows', () => {
    const sanitized = parseDeFactoObservationBuckets({
      bad: { count: 1 },
      '2026-12-30': {
        count: 2,
        sources: { mcp_search: 1, api_search: 1, mcp_load: -1, custom: 'x' },
        first_observed_at: '2026-12-30T00:00:00.000Z',
        last_observed_at: '2026-12-30T01:00:00.000Z',
        principal_refs: ['a'.repeat(64), 'not-a-hash', ...Array.from({ length: 20 }, (_, i) => i.toString(16).padStart(64, 'b'))],
        ontology_versions: Object.fromEntries(
          Array.from({ length: 20 }, (_, index) => [`v${index}`, 1]),
        ),
        ontology_versions_overflow: -5,
      },
    });
    expect(Object.keys(sanitized)).toEqual(['2026-12-30']);
    expect(sanitized['2026-12-30']?.sources).toEqual({
      mcp_search: 1,
      api_search: 1,
      mcp_load: 0,
      custom: 0,
    });
    expect(sanitized['2026-12-30']?.principal_refs).toHaveLength(
      DE_FACTO_OBSERVATION_MAX_PRINCIPAL_REFS,
    );
    expect(Object.keys(sanitized['2026-12-30']?.ontology_versions ?? {})).toHaveLength(
      DE_FACTO_OBSERVATION_MAX_ONTOLOGY_VERSIONS,
    );
    expect(sanitized['2026-12-30']?.ontology_versions_overflow).toBe(0);

    const nowMs = Date.parse('2026-12-30T12:00:00.000Z');
    expect(
      parseDeFactoAnalysisFilters(
        {
          origin: 'runtime_observation',
          since: '2026-12-01T00:00:00.000Z',
          until: '2026-12-30T00:00:00.000Z',
          window_days: 30,
        },
        nowMs,
      ),
    ).toMatchObject({
      origin: 'runtime_observation',
      minDay: '2026-12-01',
      maxDay: '2026-12-30',
    });
    for (const bad of [
      { origin: 'bogus' },
      { since: 'not-a-date' },
      { until: 'not-a-date' },
      { since: '2026-12-30T00:00:00Z', until: '2026-12-01T00:00:00Z' },
      { window_days: 0 },
      { window_days: 366 },
    ]) {
      expect(() => parseDeFactoAnalysisFilters(bad as never, nowMs)).toThrowError(
        RegistryCoreError,
      );
    }
  });
});
