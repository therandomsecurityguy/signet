export type TimeAwareTemporalInput = {
  valid_at?: string | undefined;
  transaction_as_of?: string | undefined;
};

export function temporalQuery(
  input: TimeAwareTemporalInput,
): { valid_at?: string; transaction_as_of?: string } | undefined {
  const query = {
    ...(input.valid_at ? { valid_at: input.valid_at } : {}),
    ...(input.transaction_as_of ? { transaction_as_of: input.transaction_as_of } : {}),
  };
  return Object.keys(query).length > 0 ? query : undefined;
}
