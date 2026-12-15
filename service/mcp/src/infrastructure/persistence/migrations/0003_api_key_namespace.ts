export const migration_0003_api_key_namespace = {
  id: '0003_api_key_namespace',
  up: [
    // Keep the shared API-key schema aligned with the API management plane.
    // MCP is read-only in v1 and does not use namespace authorization yet.
    `ALTER TABLE api_keys ADD COLUMN namespace_id TEXT NOT NULL DEFAULT 'global';`,
  ],
};
