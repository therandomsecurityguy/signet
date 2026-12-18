import { z } from 'zod';

export const RegistryGetAttentionCategorySchema = z.enum([
  'trust_roots',
  'recertification',
  'ontology',
  'reviews',
  'advisories',
  'transparency',
]);

export const RegistryGetAttentionSeveritySchema = z.enum(['critical', 'warning', 'info']);

export const RegistryGetAttentionInputSchema = z.object({
  category: RegistryGetAttentionCategorySchema.optional(),
  severity: RegistryGetAttentionSeveritySchema.optional(),
  expiring_within_days: z.number().int().min(1).max(365).optional(),
});

export const RegistryGetAttentionItemSchema = z.object({
  item_id: z.string(),
  category: RegistryGetAttentionCategorySchema,
  severity: RegistryGetAttentionSeveritySchema,
  reason: z.string(),
  subject: z.string(),
  title: z.string(),
  detail: z.string(),
  href: z.string(),
  occurred_at: z.string().optional(),
});

export const RegistryGetAttentionCategorySummarySchema = z.object({
  category: RegistryGetAttentionCategorySchema,
  status: z.enum(['ok', 'unavailable']),
  critical: z.number().int().nonnegative(),
  warning: z.number().int().nonnegative(),
  info: z.number().int().nonnegative(),
  total: z.number().int().nonnegative(),
  error: z.string().optional(),
});

export const RegistryGetAttentionOutputSchema = z.object({
  evaluated_at: z.string(),
  items: z.array(RegistryGetAttentionItemSchema),
  categories: z.array(RegistryGetAttentionCategorySummarySchema),
  totals: z.object({
    critical: z.number().int().nonnegative(),
    warning: z.number().int().nonnegative(),
    info: z.number().int().nonnegative(),
    total: z.number().int().nonnegative(),
    unavailable_categories: z.number().int().nonnegative(),
  }),
});

export type RegistryGetAttentionInput = z.infer<typeof RegistryGetAttentionInputSchema>;
export type RegistryGetAttentionOutput = z.infer<typeof RegistryGetAttentionOutputSchema>;
