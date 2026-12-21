import * as path from 'node:path';

import { FsCasArtifactStore } from '../../../../registry/domain/signet/db/graph/freeform/registry/artifact-store.js';
import type { GraphStore } from '../../../../registry/domain/signet/db/graph/freeform/registry/graph-store.js';
import { InMemoryGraphStore } from '../../../../registry/domain/signet/db/graph/freeform/registry/graph-store.js';
import { JsonFileGraphStore } from '../../../../registry/domain/signet/db/graph/freeform/registry/json-file-graph-store.js';
import { SparqlGraphStore } from '../../../../registry/domain/signet/db/graph/freeform/registry/sparql-graph-store.js';
import { buildTimeAwareCore } from '../../../../registry/application/time-aware/build-time-aware-core.js';

export type TimeAwareReadConfig = {
  TIME_AWARE_GRAPH_BACKEND: 'json_file' | 'memory' | 'sparql';
  TIME_AWARE_GRAPH_STATE_FILE: string;
  TIME_AWARE_SPARQL_QUERY_URL?: string | undefined;
  TIME_AWARE_SPARQL_UPDATE_URL?: string | undefined;
  TIME_AWARE_SPARQL_USERNAME?: string | undefined;
  TIME_AWARE_SPARQL_PASSWORD?: string | undefined;
  TIME_AWARE_OBJECTS_DIR: string;
};

export function buildTimeAwareReadCore(env: TimeAwareReadConfig) {
  const graph = buildTimeAwareGraph(env);
  const cas = new FsCasArtifactStore(path.resolve(env.TIME_AWARE_OBJECTS_DIR));
  return buildTimeAwareCore({ graph, cas });
}

function buildTimeAwareGraph(env: TimeAwareReadConfig): GraphStore {
  switch (env.TIME_AWARE_GRAPH_BACKEND) {
    case 'memory':
      return new InMemoryGraphStore();
    case 'sparql':
      if (!env.TIME_AWARE_SPARQL_QUERY_URL) {
        throw new Error('sparql_query_url is required when backend=sparql');
      }
      return new SparqlGraphStore({
        query_url: env.TIME_AWARE_SPARQL_QUERY_URL,
        ...(env.TIME_AWARE_SPARQL_UPDATE_URL
          ? { update_url: env.TIME_AWARE_SPARQL_UPDATE_URL }
          : {}),
        ...(env.TIME_AWARE_SPARQL_USERNAME ? { username: env.TIME_AWARE_SPARQL_USERNAME } : {}),
        ...(env.TIME_AWARE_SPARQL_PASSWORD ? { password: env.TIME_AWARE_SPARQL_PASSWORD } : {}),
      });
    case 'json_file':
    default:
      if (!env.TIME_AWARE_GRAPH_STATE_FILE) {
        throw new Error('state_file is required when backend=json_file');
      }
      return new JsonFileGraphStore({
        state_file: path.resolve(env.TIME_AWARE_GRAPH_STATE_FILE),
      });
  }
}
