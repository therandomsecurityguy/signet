import { migration_0001_init } from './0001_init.js';
import { migration_0002_api_key_metadata } from './0002_api_key_metadata.js';
import { migration_0003_api_key_namespace } from './0003_api_key_namespace.js';

export const migrations = [migration_0001_init, migration_0002_api_key_metadata, migration_0003_api_key_namespace] as const;
