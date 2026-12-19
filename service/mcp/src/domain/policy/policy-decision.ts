export type PolicyEffect = 'allow' | 'deny';

export type ExecutionLimits = {
  max_rows: number;
  timeout_ms: number;
  max_output_bytes: number;
};

export type PolicyConstraints = {
  /**
   * Entitlement-derived object patterns (`topics` when set, otherwise
   * `tables`) for `data.list_tables`. Absent means no authz restriction;
   * present (possibly empty) means listed objects are filtered by name so
   * only allowed objects are returned (an empty list returns none).
   */
  table_patterns?: string[];
  /**
   * Entitlement-derived Kafka consumer-group patterns for `data.describe_table`
   * lag detail. Absent means no authz restriction; present (possibly empty)
   * means group IDs are filtered locally and only matching groups have
   * offsets/lag fetched and returned (an empty list skips group reads and
   * exposes no consumer-group detail).
   */
  consumer_groups?: string[];
};

export type PolicyDecision = {
  effect: PolicyEffect;
  reason: string;
  limits_applied: ExecutionLimits;
  constraints?: PolicyConstraints;
};

