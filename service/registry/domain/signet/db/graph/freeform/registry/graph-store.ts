export const GRAPH_ENTITY_TYPES = [
  'AGENT',
  'AGENT_VERSION',
  'SKILL',
  'SKILL_VERSION',
  'TASK',
  'ARTIFACT',
  'ARTIFACT_BLOB',
  'ARTIFACT_MANIFEST',
  'COMMIT',
  'REF',
  'POINTER_HISTORY',
  'TAG',
  'WORKSPACE',
  'RETENTION_ROOT',
  'GC_JOB',
  'GC_JOB_EXECUTION',
  'GC_JOB_RECLAMATION',
  'GC_JOB_RECLAMATION_APPROVAL',
  'REVALIDATION_JOB',
  'REVALIDATION_JOB_CLAIM',
  'USAGE_SIGNAL',
  'HARNESS',
  'TOOL',
  'PUBLIC_KEY',
  'PROV_AGENT',
  'GOVERNANCE_LOG',
  'DEFACTO_TERM',
  'DEFACTO_OBSERVATION_TERM',
  'DEFACTO_OBSERVATION_STATE',
  'TRANSPARENCY_LOG',
  'TRANSPARENCY_WITNESS',
  'TRANSPARENCY_GOSSIP_EVENT',
  'WEBHOOK_SUBSCRIPTION',
  'WEBHOOK_DELIVERY',
  'USAGE_FEEDBACK_REPORT',
  'TUF_REPOSITORY',
  'TUF_METADATA',
  'TUF_CLIENT_STATE',
  'TUF_REVOCATION',
  'ONTOLOGY_PACKAGE_VERSION',
  'ONTOLOGY_CURRENT',
  'ONTOLOGY_CURRENT_DECLARATION',
  'GOSSIP_PEER_ANNOUNCEMENT',
  'TRANSPARENCY_WITNESS_POLICY',
] as const;

export type EntityType = (typeof GRAPH_ENTITY_TYPES)[number];

export type GraphNode = {
  urn: string;
  entity_type: EntityType;
  properties: Record<string, unknown>;
};

export type GraphEdge = {
  from_urn: string;
  to_urn: string;
  predicate: string;
  properties: Record<string, unknown>;
};

export type ListOptions = {
  limit?: number;
  offset?: number;
};

export type InsertNodeResult = {
  created: boolean;
  node: GraphNode;
};

export type UpdateNodeIfRevisionResult = {
  updated: boolean;
  node: GraphNode | null;
};

export interface GraphStore {
  upsertNode(node: GraphNode): Promise<void>;
  /**
   * Atomically allocate a logical identity. Returns the existing node without
   * replacing it when the URN is already present; callers use this to keep
   * immutable root ownership stable under concurrent first-creation.
   */
  insertNodeIfAbsent(node: GraphNode): Promise<InsertNodeResult>;
  /**
   * Atomically replace an existing revisioned node only when its current
   * numeric `properties.revision` equals expected_revision. The replacement
   * must carry exactly expected_revision + 1. The returned node is always the
   * durable current value after the operation, whether or not this writer won.
   */
  updateNodeIfRevision(node: GraphNode, expected_revision: number): Promise<UpdateNodeIfRevisionResult>;
  /**
   * Atomically replace a node only when its durable entity_type and
   * properties still equal the expected snapshot. Used by optimistic
   * multi-step writers that are not based on the numeric `revision` field.
   * The returned node is always the durable current value after the attempt.
   */
  replaceNodeIfUnchanged(
    node: GraphNode,
    expected: { entity_type: EntityType; properties: Record<string, unknown> },
  ): Promise<UpdateNodeIfRevisionResult>;
  getNode(urn: string): Promise<GraphNode | null>;
  listNodesByType(entity_type: EntityType, opts?: ListOptions): Promise<GraphNode[]>;

  upsertEdge(edge: GraphEdge): Promise<void>;
  deleteEdge(from_urn: string, predicate: string, to_urn: string): Promise<void>;
  listEdgesFrom(from_urn: string, predicate?: string): Promise<GraphEdge[]>;
  listEdgesTo(to_urn: string, predicate?: string): Promise<GraphEdge[]>;
}

export class InMemoryGraphStore implements GraphStore {
  private readonly nodes = new Map<string, GraphNode>();
  private readonly edges = new Map<string, GraphEdge>();
  private readonly edgesByFrom = new Map<string, Set<string>>();
  private readonly edgesByTo = new Map<string, Set<string>>();

  async upsertNode(node: GraphNode): Promise<void> {
    this.nodes.set(node.urn, { ...node, properties: { ...node.properties } });
  }

  async insertNodeIfAbsent(node: GraphNode): Promise<InsertNodeResult> {
    const existing = this.nodes.get(node.urn);
    if (existing) return { created: false, node: cloneNode(existing) };
    const inserted = cloneNode(node);
    this.nodes.set(node.urn, inserted);
    return { created: true, node: cloneNode(inserted) };
  }

  async updateNodeIfRevision(node: GraphNode, expected_revision: number): Promise<UpdateNodeIfRevisionResult> {
    assertRevisionTransition(node, expected_revision);
    const existing = this.nodes.get(node.urn);
    if (!existing) return { updated: false, node: null };
    if (existing.properties['revision'] !== expected_revision) {
      return { updated: false, node: cloneNode(existing) };
    }
    const updated = cloneNode(node);
    this.nodes.set(node.urn, updated);
    return { updated: true, node: cloneNode(updated) };
  }

  async replaceNodeIfUnchanged(
    node: GraphNode,
    expected: { entity_type: EntityType; properties: Record<string, unknown> },
  ): Promise<UpdateNodeIfRevisionResult> {
    const existing = this.nodes.get(node.urn);
    if (!existing) return { updated: false, node: null };
    if (
      existing.entity_type !== expected.entity_type ||
      !graphPropertiesEqual(existing.properties, expected.properties)
    ) {
      return { updated: false, node: cloneNode(existing) };
    }
    const updated = cloneNode(node);
    this.nodes.set(node.urn, updated);
    return { updated: true, node: cloneNode(updated) };
  }

  async getNode(urn: string): Promise<GraphNode | null> {
    const n = this.nodes.get(urn);
    return n ? { ...n, properties: { ...n.properties } } : null;
  }

  async listNodesByType(entity_type: EntityType, opts?: ListOptions): Promise<GraphNode[]> {
    const all = [...this.nodes.values()].filter((n) => n.entity_type === entity_type);
    const offset = opts?.offset ?? 0;
    const limit = opts?.limit ?? all.length;
    return all.slice(offset, offset + limit).map((n) => ({ ...n, properties: { ...n.properties } }));
  }

  async upsertEdge(edge: GraphEdge): Promise<void> {
    const key = edgeKey(edge);
    this.edges.set(key, { ...edge, properties: { ...edge.properties } });
    addIndex(this.edgesByFrom, edge.from_urn, key);
    addIndex(this.edgesByTo, edge.to_urn, key);
  }

  async deleteEdge(from_urn: string, predicate: string, to_urn: string): Promise<void> {
    const key = `${from_urn} ${predicate} ${to_urn}`;
    if (!this.edges.delete(key)) return;
    this.edgesByFrom.get(from_urn)?.delete(key);
    this.edgesByTo.get(to_urn)?.delete(key);
  }

  async listEdgesFrom(from_urn: string, predicate?: string): Promise<GraphEdge[]> {
    const keys = this.edgesByFrom.get(from_urn);
    if (!keys) return [];
    const out: GraphEdge[] = [];
    for (const k of keys) {
      const e = this.edges.get(k);
      if (!e) continue;
      if (predicate && e.predicate !== predicate) continue;
      out.push({ ...e, properties: { ...e.properties } });
    }
    return out;
  }

  async listEdgesTo(to_urn: string, predicate?: string): Promise<GraphEdge[]> {
    const keys = this.edgesByTo.get(to_urn);
    if (!keys) return [];
    const out: GraphEdge[] = [];
    for (const k of keys) {
      const e = this.edges.get(k);
      if (!e) continue;
      if (predicate && e.predicate !== predicate) continue;
      out.push({ ...e, properties: { ...e.properties } });
    }
    return out;
  }
}

export function assertRevisionTransition(node: GraphNode, expected_revision: number): void {
  const nextRevision = expected_revision + 1;
  if (
    !Number.isSafeInteger(expected_revision) ||
    expected_revision < 0 ||
    node.properties['revision'] !== nextRevision
  ) {
    throw new Error(`Graph node revision must advance exactly from ${expected_revision} to ${nextRevision}.`);
  }
}

function cloneNode(node: GraphNode): GraphNode {
  return { urn: node.urn, entity_type: node.entity_type, properties: { ...node.properties } };
}

export function graphPropertiesEqual(
  left: Record<string, unknown>,
  right: Record<string, unknown>,
): boolean {
  return JSON.stringify(canonicalizeProperties(left)) === JSON.stringify(canonicalizeProperties(right));
}

function canonicalizeProperties(value: unknown): unknown {
  if (Array.isArray(value)) return value.map(canonicalizeProperties);
  if (value !== null && typeof value === 'object') {
    const record = value as Record<string, unknown>;
    const out: Record<string, unknown> = {};
    for (const key of Object.keys(record).sort()) {
      out[key] = canonicalizeProperties(record[key]);
    }
    return out;
  }
  return value;
}

function edgeKey(e: GraphEdge): string {
  return `${e.from_urn} ${e.predicate} ${e.to_urn}`;
}

function addIndex(map: Map<string, Set<string>>, k: string, edgeK: string) {
  const s = map.get(k);
  if (s) {
    s.add(edgeK);
  } else {
    map.set(k, new Set([edgeK]));
  }
}

