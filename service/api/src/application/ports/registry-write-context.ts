/**
 * Trusted writer context injected by API middleware. It is intentionally not
 * part of request-body contracts so callers cannot spoof namespace ownership.
 */
export type RegistryWriteContext = {
  namespace_id?: string;
};
