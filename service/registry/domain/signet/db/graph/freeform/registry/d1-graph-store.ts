import type { D1ClientLike } from './d1-client.js';
import {
  assertRevisionTransition,
  type EntityType,
  type GraphEdge,
  type GraphNode,
  type GraphStore,
  type InsertNodeResult,
  type ListOptions,
  type UpdateNodeIfRevisionResult,
} from './graph-store.js';

// Deterministic schema bootstrap, executed once per store instance
// (`CREATE IF NOT EXISTS`, plus the indexes the read paths rely on).
const SCHEMA_STATEMENTS: string[] = [
  `CREATE TABLE IF NOT EXISTS graph_nodes (
     urn TEXT PRIMARY KEY,
     entity_type TEXT NOT NULL,
     properties TEXT NOT NULL
   )`,
  `CREATE INDEX IF NOT EXISTS graph_nodes_entity_type ON graph_nodes (entity_type, urn)`,
  `CREATE TABLE IF NOT EXISTS graph_edges (
     from_urn TEXT NOT NULL,
     predicate TEXT NOT NULL,
     to_urn TEXT NOT NULL,
     properties TEXT NOT NULL,
     PRIMARY KEY (from_urn, predicate, to_urn)
   )`,
  `CREATE INDEX IF NOT EXISTS graph_edges_to ON graph_edges (to_urn, predicate)`,
];

// D1 (SQLite) graph backend — the Cloudflare-native / self-hosted D1 lane
// for the registry graph (docs/registry-model.md). Semantics match the
// GraphStore port; rows are ordered deterministically by urn / predicate /
// to_urn, because D1 offers no insertion order (unlike the file backends,
// which preserve it).
export class D1GraphStore implements GraphStore {
  private schemaPromise: Promise<void> | undefined;

  constructor(private readonly client: D1ClientLike) {}

  async upsertNode(node: GraphNode): Promise<void> {
    await this.ensureSchema();
    await this.client.execute(
      `INSERT INTO graph_nodes (urn, entity_type, properties)
       VALUES (?, ?, ?)
       ON CONFLICT(urn) DO UPDATE SET
         entity_type = excluded.entity_type,
         properties = excluded.properties`,
      [node.urn, node.entity_type, serializeProperties(node.properties)],
    );
  }

  async insertNodeIfAbsent(node: GraphNode): Promise<InsertNodeResult> {
    await this.ensureSchema();
    // A single INSERT ... ON CONFLICT DO NOTHING RETURNING statement is the
    // allocation primitive; no read/check/write race is possible on D1.
    const rows = await this.client.query(
      `INSERT INTO graph_nodes (urn, entity_type, properties)
       VALUES (?, ?, ?)
       ON CONFLICT(urn) DO NOTHING
       RETURNING urn`,
      [node.urn, node.entity_type, serializeProperties(node.properties)],
    );
    const existing = await this.getNode(node.urn);
    if (!existing) throw new Error('Graph node allocation did not produce a readable node.');
    return { created: rows.length > 0, node: existing };
  }

  async updateNodeIfRevision(
    node: GraphNode,
    expected_revision: number,
  ): Promise<UpdateNodeIfRevisionResult> {
    assertRevisionTransition(node, expected_revision);
    await this.ensureSchema();
    const rows = await this.client.query(
      `UPDATE graph_nodes
       SET entity_type = ?, properties = ?
       WHERE urn = ?
         AND json_type(properties, '$.revision') = 'integer'
         AND CAST(json_extract(properties, '$.revision') AS INTEGER) = ?
       RETURNING urn, entity_type, properties`,
      [node.entity_type, serializeProperties(node.properties), node.urn, expected_revision],
    );
    const existing = await this.getNode(node.urn);
    return { updated: rows.length > 0, node: existing };
  }

  async getNode(urn: string): Promise<GraphNode | null> {
    await this.ensureSchema();
    const rows = await this.client.query(
      'SELECT urn, entity_type, properties FROM graph_nodes WHERE urn = ?',
      [urn],
    );
    const row = rows[0];
    return row ? rowToNode(row) : null;
  }

  async listNodesByType(entity_type: EntityType, opts?: ListOptions): Promise<GraphNode[]> {
    await this.ensureSchema();
    const rows = await this.client.query(
      `SELECT urn, entity_type, properties FROM graph_nodes
       WHERE entity_type = ?
       ORDER BY urn
       LIMIT ? OFFSET ?`,
      [entity_type, opts?.limit ?? -1, opts?.offset ?? 0],
    );
    return rows.map(rowToNode);
  }

  async upsertEdge(edge: GraphEdge): Promise<void> {
    await this.ensureSchema();
    await this.client.execute(
      `INSERT INTO graph_edges (from_urn, predicate, to_urn, properties)
       VALUES (?, ?, ?, ?)
       ON CONFLICT(from_urn, predicate, to_urn) DO UPDATE SET
         properties = excluded.properties`,
      [edge.from_urn, edge.predicate, edge.to_urn, serializeProperties(edge.properties)],
    );
  }

  async listEdgesFrom(from_urn: string, predicate?: string): Promise<GraphEdge[]> {
    await this.ensureSchema();
    const rows = predicate
      ? await this.client.query(
          `SELECT from_urn, predicate, to_urn, properties FROM graph_edges
           WHERE from_urn = ? AND predicate = ?
           ORDER BY predicate, to_urn`,
          [from_urn, predicate],
        )
      : await this.client.query(
          `SELECT from_urn, predicate, to_urn, properties FROM graph_edges
           WHERE from_urn = ?
           ORDER BY predicate, to_urn`,
          [from_urn],
        );
    return rows.map(rowToEdge);
  }

  async listEdgesTo(to_urn: string, predicate?: string): Promise<GraphEdge[]> {
    await this.ensureSchema();
    const rows = predicate
      ? await this.client.query(
          `SELECT from_urn, predicate, to_urn, properties FROM graph_edges
           WHERE to_urn = ? AND predicate = ?
           ORDER BY predicate, from_urn`,
          [to_urn, predicate],
        )
      : await this.client.query(
          `SELECT from_urn, predicate, to_urn, properties FROM graph_edges
           WHERE to_urn = ?
           ORDER BY predicate, from_urn`,
          [to_urn],
        );
    return rows.map(rowToEdge);
  }

  private async ensureSchema(): Promise<void> {
    if (!this.schemaPromise) {
      this.schemaPromise = this.bootstrapSchema();
    }
    try {
      await this.schemaPromise;
    } catch (err) {
      // Do not cache a failed bootstrap: the next operation retries.
      this.schemaPromise = undefined;
      throw err;
    }
  }

  private async bootstrapSchema(): Promise<void> {
    for (const statement of SCHEMA_STATEMENTS) {
      await this.client.execute(statement);
    }
  }
}

function serializeProperties(properties: Record<string, unknown> | undefined): string {
  return JSON.stringify(properties ?? {});
}

function parseProperties(raw: unknown): Record<string, unknown> {
  if (typeof raw !== 'string') return {};
  try {
    const parsed = JSON.parse(raw) as unknown;
    return parsed && typeof parsed === 'object' && !Array.isArray(parsed)
      ? (parsed as Record<string, unknown>)
      : {};
  } catch {
    return {};
  }
}

function rowToNode(row: Record<string, unknown>): GraphNode {
  return {
    urn: String(row['urn']),
    entity_type: row['entity_type'] as EntityType,
    properties: parseProperties(row['properties']),
  };
}

function rowToEdge(row: Record<string, unknown>): GraphEdge {
  return {
    from_urn: String(row['from_urn']),
    predicate: String(row['predicate']),
    to_urn: String(row['to_urn']),
    properties: parseProperties(row['properties']),
  };
}
