import { z } from 'zod';

const WildcardList = z.array(z.string().min(1));
const DataSourceRuleSchema = z.object({
  databases: WildcardList.default(['*']),
  schemas: WildcardList.default(['*']),
  tables: WildcardList.default(['*']),
  // Stream sources: topic and consumer-group patterns; when `topics` is set
  // it replaces `tables` for object-name checks (describe/list/query).
  // `consumer_groups` is a separate explicit grant. `peek` gates bounded
  // message sampling (docs/data-peek-design.md) — a separate grant, never
  // implied by `topics`.
  topics: WildcardList.optional(),
  consumer_groups: WildcardList.optional(),
  peek: WildcardList.optional(),
});

const DataSourcesSchema = z
  .object({
    snowflake: DataSourceRuleSchema.optional(),
    athena: DataSourceRuleSchema.optional(),
    motherduck: DataSourceRuleSchema.optional(),
    // Pinot is flat (no databases/schemas): pattern the `tables` allowlist;
    // the other fields default to wildcards.
    pinot: DataSourceRuleSchema.optional(),
    // Stream sources are metadata-only: `topics` patterns cover topic names
    // (Kafka) and stream names (Kinesis).
    kafka: DataSourceRuleSchema.optional(),
    kinesis: DataSourceRuleSchema.optional(),
  })
  .default({});

export const AuthzRulesSchema = z.object({
  rules: z.array(
    z.object({
      id: z.string().min(1),
      when: z.object({
        any_group: z.array(z.string().min(1)).default([]),
      }),
      allow: z.object({
        tools: z.array(z.string().min(1)).default([]),
        data_sources: DataSourcesSchema,
      }),
    }),
  ),
});

export type AuthzRules = z.infer<typeof AuthzRulesSchema>;

export function parseAuthzRules(json: string | undefined): AuthzRules | null {
  if (!json) return null;
  const parsed = JSON.parse(json) as unknown;
  return AuthzRulesSchema.parse(parsed);
}

export function matchAuthzRule(input: {
  rules: AuthzRules;
  groups: string[];
}): AuthzRules['rules'][number] | null {
  for (const rule of input.rules.rules) {
    if (rule.when.any_group.length === 0) continue;
    if (rule.when.any_group.some((g) => input.groups.includes(g))) return rule;
  }
  return null;
}

export { matchesPattern } from '../../domain/policy/pattern-match.js';

