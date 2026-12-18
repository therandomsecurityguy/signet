import { z } from 'zod';

/**
 * Operator attention inbox: one read-only aggregate over the registry's
 * existing attention surfaces (trust-root posture, recertification queue,
 * ontology governance, pending reviews, threat-intel advisories,
 * transparency verification). Derived on read — nothing is written, and no
 * new trust machinery exists here: every item points at the canonical surface
 * that produced it.
 *
 * Fail-soft per category: an unavailable source degrades that category to
 * `status: "unavailable"` instead of failing the whole request.
 */

export const AttentionCategorySchema = z.enum([
  'trust_roots',
  'recertification',
  'ontology',
  'reviews',
  'advisories',
  'transparency',
]);

export const AttentionSeveritySchema = z.enum(['critical', 'warning', 'info']);

export const AttentionItemSchema = z.object({
  /** Deterministic id: `<category>:<reason>:<subject>`. */
  item_id: z.string(),
  category: AttentionCategorySchema,
  severity: AttentionSeveritySchema,
  /** Stable machine-readable reason (e.g. `expiring_soon`, `recertification_due`). */
  reason: z.string(),
  /** The affected subject: key_ref, publication urn, advisory id, or log id. */
  subject: z.string(),
  title: z.string(),
  detail: z.string(),
  /** Canonical API path where the operator acts on / inspects this item. */
  href: z.string(),
  occurred_at: z.string().optional(),
});

export const AttentionCategorySummarySchema = z.object({
  category: AttentionCategorySchema,
  status: z.enum(['ok', 'unavailable']),
  critical: z.number().int().min(0),
  warning: z.number().int().min(0),
  info: z.number().int().min(0),
  total: z.number().int().min(0),
  /** Present when status is `unavailable`: why the source could not be read. */
  error: z.string().optional(),
});

export const AttentionInputSchema = z.object({
  category: AttentionCategorySchema.optional(),
  severity: AttentionSeveritySchema.optional(),
  /** Trust-root expiry window forwarded to the posture report (default 30). */
  expiring_within_days: z.coerce.number().int().min(1).max(365).optional(),
});

export const AttentionOutputSchema = z.object({
  evaluated_at: z.string(),
  /** Items sorted severity-first (critical, warning, info), then category, then item_id. */
  items: z.array(AttentionItemSchema),
  categories: z.array(AttentionCategorySummarySchema),
  totals: z.object({
    critical: z.number().int().min(0),
    warning: z.number().int().min(0),
    info: z.number().int().min(0),
    total: z.number().int().min(0),
    unavailable_categories: z.number().int().min(0),
  }),
});

export type AttentionCategory = z.infer<typeof AttentionCategorySchema>;
export type AttentionSeverity = z.infer<typeof AttentionSeveritySchema>;
export type AttentionItem = z.infer<typeof AttentionItemSchema>;
export type AttentionCategorySummary = z.infer<typeof AttentionCategorySummarySchema>;
export type AttentionOutput = z.infer<typeof AttentionOutputSchema>;