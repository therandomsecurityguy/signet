export const migration_0003_api_key_namespace = {
  id: '0003_api_key_namespace',
  up: [
    // Writer-isolation namespace. Existing keys and logical records migrate
    // to the reserved `global` namespace so enabling enforcement cannot
    // silently strand pre-namespace writers.
    `ALTER TABLE api_keys ADD COLUMN namespace_id TEXT NOT NULL DEFAULT 'global';`,
  ],
};
