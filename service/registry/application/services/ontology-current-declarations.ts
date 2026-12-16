import { createHash } from 'node:crypto';

import { RegistryCoreError } from '../errors/registry-core-error.js';
import type {
  CreateOntologyCurrentDeclarationInput,
  OntologyCurrentDeclaration,
  OntologyCurrentKind,
  OntologyCurrentTarget,
  RegistryOntologyCurrentDeclarations,
  RegistryOntologyCurrentStatus,
} from '../ports/registry-service.js';
import type { ArtifactStore } from '../../domain/signet/db/graph/freeform/registry/artifact-store.js';
import type { GraphNode, GraphStore } from '../../domain/signet/db/graph/freeform/registry/graph-store.js';
import {
  artifactUrn,
  ontologyCurrentDeclarationUrn,
  ontologyCurrentUrn,
} from '../../domain/signet/db/graph/freeform/registry/urn.js';
import { canonicalJsonString } from './canonical-json.js';

const CURRENT_DECLARATION_SCHEMA = 'signet-ontology-current-declaration-v1';
const DECLARES_CURRENT_PREDICATE = 'sg:declaresCurrentOntology';
const SHA256_PATTERN = /^[0-9a-f]{64}$/;
const ONTOLOGY_KINDS: readonly OntologyCurrentKind[] = ['registry_shape', 'skill_area'];
const MAX_IDENTIFIER_LENGTH = 200;
const MAX_RATIONALE_LENGTH = 2_000;

type DeclarationSemanticPayload = {
  declaration_id: string;
  ontology_kind: OntologyCurrentKind;
  revision: number;
  action: 'declare' | 'clear';
  previous_declaration_sha256: string | null;
  previous_declaration_urn: string | null;
  declared_by: string;
  declared_by_type: string;
  rationale: string;
  ontology_package: OntologyCurrentTarget | null;
};

type DeclarationEnvelope = DeclarationSemanticPayload & {
  schema: typeof CURRENT_DECLARATION_SCHEMA;
  declared_at: string;
  request_sha256: string;
};

type VerifiedDeclaration = {
  node: GraphNode;
  envelope: DeclarationEnvelope;
  summary: OntologyCurrentDeclaration;
};

type CurrentChain = {
  status: RegistryOntologyCurrentStatus;
  head: GraphNode | null;
  declarations: VerifiedDeclaration[];
};

type OntologyCurrentDependencies = {
  graph: GraphStore;
  cas: ArtifactStore;
  resolvePackage(ontology_version: string): Promise<OntologyCurrentTarget>;
};

export class OntologyCurrentDeclarations {
  constructor(private readonly deps: OntologyCurrentDependencies) {}

  async list(): Promise<RegistryOntologyCurrentDeclarations> {
    const statuses = await Promise.all(ONTOLOGY_KINDS.map((kind) => this.readChain(kind)));
    return { ontology_current: statuses.map((chain) => chain.status) };
  }

  async get(kind: OntologyCurrentKind): Promise<RegistryOntologyCurrentStatus> {
    return (await this.readChain(kind)).status;
  }

  async declare(input: CreateOntologyCurrentDeclarationInput): Promise<{
    ontology_current: RegistryOntologyCurrentStatus[];
    declaration: OntologyCurrentDeclaration;
    created: boolean;
  }> {
    validateInput(input);
    const target = input.action === 'declare' ? await this.resolveTarget(input) : null;
    const chain = await this.readChain(input.ontology_kind);
    if (chain.status.status === 'invalid') {
      throw new RegistryCoreError('ONTOLOGY_CURRENT_CONFLICT', 'Current ontology declaration history is invalid.');
    }
    const declarationUrn = ontologyCurrentDeclarationUrn(input.ontology_kind, input.declaration_id);
    const existingDeclaration = await this.deps.graph.getNode(declarationUrn);

    let created = false;
    let verified: VerifiedDeclaration;
    if (existingDeclaration) {
      const payload = payloadFromNode(existingDeclaration);
      this.assertMatchesPayload(payload, input, target);
      const recordedUrn = stringOrUndefined(existingDeclaration.properties['artifact_urn']);
      const recordedSha = stringOrUndefined(existingDeclaration.properties['sha256']);
      if (!recordedUrn && !recordedSha) {
        // A crash before CAS/materialization leaves only the first-writer
        // allocation. The exact request may finish it; a different request gets
        // a new id and can still advance from the unchanged current head.
        const expectedRevision = (chain.head ? Number(chain.head.properties['revision']) : 0) + 1;
        if (
          payload.revision !== expectedRevision ||
          payload.previous_declaration_sha256 !==
            (chain.status.current_declaration?.declaration_sha256 ?? null)
        ) {
          throw new RegistryCoreError('ONTOLOGY_CURRENT_CONFLICT', 'Unfinished declaration is stale.');
        }
        const materialized = await this.materializeDeclaration(existingDeclaration, payload);
        verified = await this.verifyDeclaration(materialized);
        await this.acceptDeclarationHead(verified, input);
      } else {
        const alreadyAccepted = chain.declarations.some((item) => item.node.urn === declarationUrn);
        if (alreadyAccepted) {
          verified = await this.verifyDeclaration(existingDeclaration);
          return {
            ontology_current: (await this.list()).ontology_current,
            declaration: verified.summary,
            created: false,
          };
        }
        if (
          payload.previous_declaration_sha256 !==
          (chain.status.current_declaration?.declaration_sha256 ?? null)
        ) {
          throw new RegistryCoreError(
            'ONTOLOGY_CURRENT_CONFLICT',
            'Declaration was not accepted and its expected previous current declaration is stale.',
          );
        }
        // The CAS-backed node may have materialized before a crash while its
        // target edge is still missing. Re-run idempotent materialization before
        // verification; corrupt bytes or conflicting edges still fail closed.
        const repaired = await this.materializeDeclaration(existingDeclaration, payload);
        verified = await this.verifyDeclaration(repaired);
        await this.acceptDeclarationHead(verified, input);
      }
    } else {
      const expectedPreviousSha = chain.status.current_declaration?.declaration_sha256 ?? null;
      if (input.expected_current_declaration_sha256 !== expectedPreviousSha) {
        throw new RegistryCoreError(
          'ONTOLOGY_CURRENT_CONFLICT',
          'Expected current ontology declaration does not match the current head.',
        );
      }
      const previousHead = chain.head;
      const payload: DeclarationSemanticPayload = {
        declaration_id: input.declaration_id,
        ontology_kind: input.ontology_kind,
        revision: (previousHead ? Number(previousHead.properties['revision']) : 0) + 1,
        action: input.action,
        previous_declaration_sha256: expectedPreviousSha,
        previous_declaration_urn: previousHead
          ? String(previousHead.properties['current_declaration_urn'])
          : null,
        declared_by: input.declared_by,
        declared_by_type: input.declared_by_type,
        rationale: input.rationale,
        ontology_package: target,
      };
      const proposed = this.declarationNode(payload, nowIso());
      const allocation = await this.deps.graph.insertNodeIfAbsent(proposed);
      if (allocation.node.properties['request_sha256'] !== proposed.properties['request_sha256']) {
        throw new RegistryCoreError(
          'ONTOLOGY_CURRENT_CONFLICT',
          'Declaration id is already allocated to a different request.',
        );
      }
      created = allocation.created;
      const node = await this.materializeDeclaration(allocation.node, payload);
      verified = await this.verifyDeclaration(node);
      await this.acceptDeclarationHead(verified, input);
    }

    return {
      ontology_current: (await this.list()).ontology_current,
      declaration: verified.summary,
      created,
    };
  }

  private async readChain(kind: OntologyCurrentKind): Promise<CurrentChain> {
    const undeclared: CurrentChain = {
      status: {
        ontology_kind: kind,
        status: 'undeclared',
        current_declaration: null,
        current_ontology: null,
        history: [],
      },
      head: null,
      declarations: [],
    };
    try {
      const head = await this.deps.graph.getNode(ontologyCurrentUrn(kind));
      if (!head) return undeclared;
      const status = validateHead(head, kind);
      if (!status) return invalidChain(kind, 'Current ontology declaration head is invalid.');
      const revision = status.revision;
      let expectedUrn = status.declarationUrn;
      let expectedSha = status.declarationSha;
      let expectedRevision = revision;
      const backward: VerifiedDeclaration[] = [];
      const visited = new Set<string>();

      while (true) {
        if (visited.has(expectedUrn)) return invalidChain(kind, 'Current ontology declaration history contains a cycle.');
        visited.add(expectedUrn);
        const node = await this.deps.graph.getNode(expectedUrn);
        if (!node) return invalidChain(kind, 'Current ontology declaration evidence is missing.');
        const verified = await this.verifyDeclaration(node);
        if (
          verified.envelope.ontology_kind !== kind ||
          verified.envelope.revision !== expectedRevision ||
          verified.node.properties['sha256'] !== expectedSha
        ) {
          return invalidChain(kind, 'Current ontology declaration history is inconsistent.');
        }
        backward.push(verified);
        if (expectedRevision === 1) {
          if (
            verified.envelope.previous_declaration_sha256 !== null ||
            verified.envelope.previous_declaration_urn !== null
          ) {
            return invalidChain(kind, 'The first current ontology declaration has a predecessor.');
          }
          break;
        }
        const previousSha = verified.envelope.previous_declaration_sha256;
        const previousUrn = verified.envelope.previous_declaration_urn;
        if (!previousSha || !previousUrn) {
          return invalidChain(kind, 'Current ontology declaration history is incomplete.');
        }
        expectedRevision = verified.envelope.revision - 1;
        expectedUrn = previousUrn;
        expectedSha = previousSha;
      }

      const declarations = backward.reverse();
      const current = declarations[declarations.length - 1]!;
      if (
        head.properties['updated_by'] !== current.envelope.declared_by ||
        head.properties['updated_by_type'] !== current.envelope.declared_by_type
      ) {
        return invalidChain(kind, 'Current ontology declaration head actor does not match its evidence.');
      }
      return {
        head,
        declarations,
        status: {
          ontology_kind: kind,
          status: current.envelope.action === 'clear' ? 'cleared' : 'declared',
          current_declaration: current.summary,
          current_ontology: current.envelope.ontology_package,
          history: declarations.map((item) => item.summary),
        },
      };
    } catch {
      return invalidChain(kind, 'Current ontology declaration evidence is invalid or unreadable.');
    }
  }

  private async verifyDeclaration(node: GraphNode): Promise<VerifiedDeclaration> {
    if (node.entity_type !== 'ONTOLOGY_CURRENT_DECLARATION') {
      throw new RegistryCoreError('ONTOLOGY_CURRENT_INVALID', 'Current declaration has the wrong entity type.');
    }
    const payload = payloadFromNode(node);
    const declaredAt = requiredString(node.properties['declared_at'], 'declared_at', MAX_IDENTIFIER_LENGTH);
    if (!Number.isFinite(Date.parse(declaredAt))) {
      throw new RegistryCoreError('ONTOLOGY_CURRENT_INVALID', 'Current declaration timestamp is invalid.');
    }
    const requestSha = requiredSha(node.properties['request_sha256'], 'request_sha256');
    const expectedRequestSha = requestHash(payload);
    if (requestSha !== expectedRequestSha) {
      throw new RegistryCoreError('ONTOLOGY_CURRENT_INVALID', 'Current declaration request digest is invalid.');
    }
    const envelope: DeclarationEnvelope = {
      schema: CURRENT_DECLARATION_SCHEMA,
      ...payload,
      declared_at: declaredAt,
      request_sha256: requestSha,
    };
    const canonical = canonicalJsonString(envelope);
    const sha256 = sha256Hex(canonical);
    if (
      stringOrUndefined(node.properties['artifact_urn']) !== artifactUrn(sha256) ||
      stringOrUndefined(node.properties['sha256']) !== sha256
    ) {
      throw new RegistryCoreError('ONTOLOGY_CURRENT_INVALID', 'Current declaration evidence identity is invalid.');
    }
    const stored = await this.deps.cas.getBySha256(sha256);
    if (
      !stored ||
      !stored.digest_verified ||
      stored.computed_sha256 !== sha256 ||
      new TextDecoder('utf-8', { fatal: true }).decode(stored.bytes) !== canonical
    ) {
      throw new RegistryCoreError('ONTOLOGY_CURRENT_INVALID', 'Current declaration CAS bytes are invalid.');
    }

    const edges = await this.deps.graph.listEdgesFrom(node.urn, DECLARES_CURRENT_PREDICATE);
    if (envelope.action === 'clear') {
      if (edges.length !== 0 || envelope.ontology_package !== null) {
        throw new RegistryCoreError('ONTOLOGY_CURRENT_INVALID', 'Clear declaration contains an ontology target.');
      }
    } else {
      const target = envelope.ontology_package;
      if (
        !target ||
        edges.length !== 1 ||
        edges[0]!.to_urn !== target.artifact_urn ||
        Object.keys(edges[0]!.properties).length !== 0
      ) {
        throw new RegistryCoreError('ONTOLOGY_CURRENT_INVALID', 'Current declaration target edge is invalid.');
      }
      const currentTarget = await this.deps.resolvePackage(target.ontology_version);
      if (canonicalJsonString(currentTarget) !== canonicalJsonString(target)) {
        throw new RegistryCoreError('ONTOLOGY_CURRENT_INVALID', 'Current declaration target package no longer matches.');
      }
    }

    return {
      node,
      envelope,
      summary: {
        declaration_id: envelope.declaration_id,
        declaration_urn: node.urn,
        declaration_sha256: sha256,
        generation: envelope.revision,
        ontology_kind: envelope.ontology_kind,
        action: envelope.action,
        declared_by: envelope.declared_by,
        declared_by_type: envelope.declared_by_type,
        declared_at: envelope.declared_at,
        rationale: envelope.rationale,
        previous_declaration_sha256: envelope.previous_declaration_sha256,
        ontology_package: envelope.ontology_package,
      },
    };
  }

  private async materializeDeclaration(
    node: GraphNode,
    expectedPayload: DeclarationSemanticPayload,
  ): Promise<GraphNode> {
    if (node.entity_type !== 'ONTOLOGY_CURRENT_DECLARATION') {
      throw new RegistryCoreError('ONTOLOGY_CURRENT_CONFLICT', 'Declaration allocation has the wrong entity type.');
    }
    const actualPayload = payloadFromNode(node);
    if (canonicalJsonString(actualPayload) !== canonicalJsonString(expectedPayload)) {
      throw new RegistryCoreError('ONTOLOGY_CURRENT_CONFLICT', 'Declaration allocation changed its semantic payload.');
    }
    const declaredAt = requiredString(node.properties['declared_at'], 'declared_at', MAX_IDENTIFIER_LENGTH);
    if (!Number.isFinite(Date.parse(declaredAt))) {
      throw new RegistryCoreError('ONTOLOGY_CURRENT_CONFLICT', 'Declaration allocation timestamp is invalid.');
    }
    const envelope: DeclarationEnvelope = {
      schema: CURRENT_DECLARATION_SCHEMA,
      ...actualPayload,
      declared_at: declaredAt,
      request_sha256: requiredSha(node.properties['request_sha256'], 'request_sha256'),
    };
    if (envelope.request_sha256 !== requestHash(actualPayload)) {
      throw new RegistryCoreError('ONTOLOGY_CURRENT_CONFLICT', 'Declaration allocation request digest is invalid.');
    }
    const canonical = canonicalJsonString(envelope);
    const bytes = Buffer.from(canonical, 'utf8');
    const sha256 = sha256Hex(bytes);
    const artifactURN = artifactUrn(sha256);
    const recordedUrn = stringOrUndefined(node.properties['artifact_urn']);
    const recordedSha = stringOrUndefined(node.properties['sha256']);
    if (
      (recordedUrn !== undefined && recordedUrn !== artifactURN) ||
      (recordedSha !== undefined && recordedSha !== sha256)
    ) {
      throw new RegistryCoreError('ONTOLOGY_CURRENT_CONFLICT', 'Declaration allocation evidence does not match.');
    }

    const existingEdges = await this.deps.graph.listEdgesFrom(node.urn, DECLARES_CURRENT_PREDICATE);
    const expectedTarget = actualPayload.ontology_package?.artifact_urn;
    if (
      expectedTarget
        ? existingEdges.some((edge) => edge.to_urn !== expectedTarget || Object.keys(edge.properties).length > 0)
        : existingEdges.length > 0
    ) {
      throw new RegistryCoreError('ONTOLOGY_CURRENT_CONFLICT', 'Declaration already has conflicting target evidence.');
    }

    const stored = await this.deps.cas.getBySha256(sha256);
    if (stored) {
      if (
        !stored.digest_verified ||
        stored.computed_sha256 !== sha256 ||
        Buffer.from(stored.bytes).equals(bytes) === false
      ) {
        throw new RegistryCoreError('ONTOLOGY_CURRENT_CONFLICT', 'Refusing to overwrite corrupt declaration CAS bytes.');
      }
    }
    const artifact = await this.deps.cas.put({
      bytes,
      media_type: 'application/json',
      original_path: `ontology-current/${actualPayload.ontology_kind}-${actualPayload.revision}.json`,
    });
    if (artifact.sha256 !== sha256) {
      throw new RegistryCoreError('ONTOLOGY_CURRENT_CREATE_FAILED', 'Declaration CAS returned an unexpected digest.');
    }
    const materialized: GraphNode = {
      urn: node.urn,
      entity_type: 'ONTOLOGY_CURRENT_DECLARATION',
      properties: {
        ...node.properties,
        artifact_urn: artifactURN,
        sha256,
        size_bytes: artifact.size_bytes,
        media_type: 'application/json',
        original_path: artifact.original_path,
      },
    };
    await this.deps.graph.upsertNode(materialized);
    if (expectedTarget) {
      await this.deps.graph.upsertEdge({
        from_urn: node.urn,
        to_urn: expectedTarget,
        predicate: DECLARES_CURRENT_PREDICATE,
        properties: {},
      });
    }
    return materialized;
  }

  private async acceptDeclarationHead(
    declaration: VerifiedDeclaration,
    input: CreateOntologyCurrentDeclarationInput,
  ): Promise<void> {
    const headUrn = ontologyCurrentUrn(input.ontology_kind);
    const headProperties = {
      ontology_kind: input.ontology_kind,
      revision: declaration.envelope.revision,
      current_declaration_urn: declaration.node.urn,
      current_declaration_sha256: declaration.summary.declaration_sha256,
      updated_at: nowIso(),
      updated_by: input.declared_by,
      updated_by_type: input.declared_by_type,
    };
    const currentHead = await this.deps.graph.getNode(headUrn);
    if (!currentHead) {
      if (declaration.envelope.revision !== 1) {
        throw new RegistryCoreError('ONTOLOGY_CURRENT_CONFLICT', 'Current declaration head is missing.');
      }
      const allocation = await this.deps.graph.insertNodeIfAbsent({
        urn: headUrn,
        entity_type: 'ONTOLOGY_CURRENT',
        properties: headProperties,
      });
      if (
        this.isAcceptedHead(allocation.node, declaration) ||
        await this.isDeclarationAccepted(declaration)
      ) {
        return;
      }
      throw new RegistryCoreError('ONTOLOGY_CURRENT_CONFLICT', 'The current ontology head advanced concurrently.');
    }
    if (this.isAcceptedHead(currentHead, declaration)) return;
    const expectedRevision = declaration.envelope.revision - 1;
    if (
      !Number.isSafeInteger(currentHead.properties['revision']) ||
      Number(currentHead.properties['revision']) !== expectedRevision ||
      currentHead.properties['current_declaration_sha256'] !==
        declaration.envelope.previous_declaration_sha256 ||
      (currentHead.properties['current_declaration_urn'] ?? null) !==
        declaration.envelope.previous_declaration_urn
    ) {
      throw new RegistryCoreError('ONTOLOGY_CURRENT_CONFLICT', 'The current ontology head advanced concurrently.');
    }
    const updated = await this.deps.graph.updateNodeIfRevision(
      { urn: headUrn, entity_type: 'ONTOLOGY_CURRENT', properties: headProperties },
      expectedRevision,
    );
    if (
      updated.updated ||
      (updated.node && this.isAcceptedHead(updated.node, declaration)) ||
      await this.isDeclarationAccepted(declaration)
    ) {
      return;
    }
    throw new RegistryCoreError('ONTOLOGY_CURRENT_CONFLICT', 'The current ontology head advanced concurrently.');
  }

  private async isDeclarationAccepted(declaration: VerifiedDeclaration): Promise<boolean> {
    const chain = await this.readChain(declaration.envelope.ontology_kind);
    return chain.declarations.some((item) => item.node.urn === declaration.node.urn);
  }

  private isAcceptedHead(head: GraphNode, declaration: VerifiedDeclaration): boolean {
    return (
      head.entity_type === 'ONTOLOGY_CURRENT' &&
      head.properties['revision'] === declaration.envelope.revision &&
      head.properties['current_declaration_urn'] === declaration.node.urn &&
      head.properties['current_declaration_sha256'] === declaration.summary.declaration_sha256
    );
  }

  private assertMatchesPayload(
    payload: DeclarationSemanticPayload,
    input: CreateOntologyCurrentDeclarationInput,
    target: OntologyCurrentTarget | null,
  ): void {
    if (
      payload.declaration_id !== input.declaration_id ||
      payload.ontology_kind !== input.ontology_kind ||
      payload.action !== input.action ||
      payload.declared_by !== input.declared_by ||
      payload.declared_by_type !== input.declared_by_type ||
      payload.rationale !== input.rationale ||
      payload.previous_declaration_sha256 !== input.expected_current_declaration_sha256 ||
      canonicalJsonString(payload.ontology_package) !== canonicalJsonString(target)
    ) {
      throw new RegistryCoreError('ONTOLOGY_CURRENT_CONFLICT', 'Declaration id is reused with a different request.');
    }
  }

  private async resolveTarget(input: CreateOntologyCurrentDeclarationInput): Promise<OntologyCurrentTarget | null> {
    if (input.action !== 'declare') return null;
    const target = await this.deps.resolvePackage(input.ontology_version!);
    if (target.ontology_kind !== input.ontology_kind) {
      throw new RegistryCoreError('ONTOLOGY_CURRENT_INVALID', 'Ontology package kind does not match the declaration.');
    }
    return target;
  }

  private declarationNode(payload: DeclarationSemanticPayload, declaredAt: string): GraphNode {
    const properties: Record<string, unknown> = {
      declaration_id: payload.declaration_id,
      ontology_kind: payload.ontology_kind,
      revision: payload.revision,
      action: payload.action,
      declared_by: payload.declared_by,
      declared_by_type: payload.declared_by_type,
      declared_at: declaredAt,
      rationale: payload.rationale,
      request_sha256: requestHash(payload),
      ...(payload.previous_declaration_sha256
        ? { previous_declaration_sha256: payload.previous_declaration_sha256 }
        : {}),
      ...(payload.previous_declaration_urn ? { previous_declaration_urn: payload.previous_declaration_urn } : {}),
    };
    if (payload.ontology_package) {
      const target = payload.ontology_package;
      Object.assign(properties, {
        ontology_version: target.ontology_version,
        ontology_artifact_urn: target.artifact_urn,
        ontology_sha256: target.sha256,
        canonical_rdf_sha256: target.canonical_rdf_sha256,
        ontology_format: target.ontology_format,
      });
    }
    return {
      urn: ontologyCurrentDeclarationUrn(payload.ontology_kind, payload.declaration_id),
      entity_type: 'ONTOLOGY_CURRENT_DECLARATION',
      properties,
    };
  }
}

function validateInput(input: CreateOntologyCurrentDeclarationInput): void {
  if (
    typeof input.declaration_id !== 'string' ||
    input.declaration_id.length < 1 ||
    input.declaration_id.length > MAX_IDENTIFIER_LENGTH ||
    !ONTOLOGY_KINDS.includes(input.ontology_kind) ||
    (input.action !== 'declare' && input.action !== 'clear') ||
    (input.expected_current_declaration_sha256 !== null &&
      (typeof input.expected_current_declaration_sha256 !== 'string' ||
        !SHA256_PATTERN.test(input.expected_current_declaration_sha256))) ||
    typeof input.rationale !== 'string' ||
    input.rationale.length < 1 ||
    input.rationale.length > MAX_RATIONALE_LENGTH ||
    typeof input.declared_by !== 'string' ||
    input.declared_by.length < 1 ||
    input.declared_by.length > MAX_IDENTIFIER_LENGTH ||
    typeof input.declared_by_type !== 'string' ||
    input.declared_by_type.length < 1 ||
    input.declared_by_type.length > MAX_IDENTIFIER_LENGTH ||
    (input.action === 'declare' &&
      (typeof input.ontology_version !== 'string' ||
        input.ontology_version.length < 1 ||
        input.ontology_version.length > MAX_IDENTIFIER_LENGTH)) ||
    (input.action === 'clear' && input.ontology_version !== undefined)
  ) {
    throw new RegistryCoreError('ONTOLOGY_CURRENT_INVALID', 'Invalid current ontology declaration input.');
  }
  validateUrnIdentifier(input.declaration_id);
}

function validateHead(
  head: GraphNode,
  expectedKind: OntologyCurrentKind,
): { revision: number; declarationUrn: string; declarationSha: string } | null {
  try {
    if (
      head.entity_type !== 'ONTOLOGY_CURRENT' ||
      head.urn !== ontologyCurrentUrn(expectedKind) ||
      head.properties['ontology_kind'] !== expectedKind ||
      !Number.isSafeInteger(head.properties['revision']) ||
      Number(head.properties['revision']) < 1
    ) {
      return null;
    }
    const updatedAt = requiredString(head.properties['updated_at'], 'updated_at', MAX_IDENTIFIER_LENGTH);
    if (!Number.isFinite(Date.parse(updatedAt))) return null;
    requiredString(head.properties['updated_by'], 'updated_by', MAX_IDENTIFIER_LENGTH);
    requiredString(head.properties['updated_by_type'], 'updated_by_type', MAX_IDENTIFIER_LENGTH);
    return {
      revision: Number(head.properties['revision']),
      declarationUrn: requiredString(head.properties['current_declaration_urn'], 'current_declaration_urn', 2_500),
      declarationSha: requiredSha(head.properties['current_declaration_sha256'], 'current_declaration_sha256'),
    };
  } catch {
    return null;
  }
}

function payloadFromNode(node: GraphNode): DeclarationSemanticPayload {
  const kind = node.properties['ontology_kind'];
  if (kind !== 'registry_shape' && kind !== 'skill_area') {
    throw new RegistryCoreError('ONTOLOGY_CURRENT_INVALID', 'Current declaration kind is invalid.');
  }
  const declarationId = requiredString(node.properties['declaration_id'], 'declaration_id', MAX_IDENTIFIER_LENGTH);
  validateUrnIdentifier(declarationId);
  const revision = node.properties['revision'];
  if (!Number.isSafeInteger(revision) || Number(revision) < 1 || node.urn !== ontologyCurrentDeclarationUrn(kind, declarationId)) {
    throw new RegistryCoreError('ONTOLOGY_CURRENT_INVALID', 'Current declaration identity is invalid.');
  }
  const action = node.properties['action'];
  if (action !== 'declare' && action !== 'clear') {
    throw new RegistryCoreError('ONTOLOGY_CURRENT_INVALID', 'Current declaration action is invalid.');
  }
  const previousSha = stringOrUndefined(node.properties['previous_declaration_sha256']) ?? null;
  const previousUrn = stringOrUndefined(node.properties['previous_declaration_urn']) ?? null;
  if ((previousSha === null) !== (previousUrn === null)) {
    throw new RegistryCoreError('ONTOLOGY_CURRENT_INVALID', 'Current declaration predecessor identity is incomplete.');
  }
  if (previousSha !== null && !SHA256_PATTERN.test(previousSha)) {
    throw new RegistryCoreError('ONTOLOGY_CURRENT_INVALID', 'Current declaration predecessor digest is invalid.');
  }
  let ontologyPackage: OntologyCurrentTarget | null = null;
  if (action === 'declare') {
    const ontologyFormat = node.properties['ontology_format'];
    if (ontologyFormat !== 'legacy-json-v1' && ontologyFormat !== 'owl-turtle') {
      throw new RegistryCoreError('ONTOLOGY_CURRENT_INVALID', 'Current declaration target format is invalid.');
    }
    const sha256 = requiredSha(node.properties['ontology_sha256'], 'ontology_sha256');
    const artifactURN = requiredString(node.properties['ontology_artifact_urn'], 'ontology_artifact_urn', 100);
    if (artifactURN !== artifactUrn(sha256)) {
      throw new RegistryCoreError('ONTOLOGY_CURRENT_INVALID', 'Current declaration target artifact identity is invalid.');
    }
    ontologyPackage = {
      artifact_urn: artifactURN,
      sha256,
      ontology_version: requiredString(node.properties['ontology_version'], 'ontology_version', MAX_IDENTIFIER_LENGTH),
      ontology_kind: kind,
      ontology_format: ontologyFormat,
      canonical_rdf_sha256: requiredSha(node.properties['canonical_rdf_sha256'], 'canonical_rdf_sha256'),
    };
  } else if (
    node.properties['ontology_version'] !== undefined ||
    node.properties['ontology_artifact_urn'] !== undefined ||
    node.properties['ontology_sha256'] !== undefined ||
    node.properties['canonical_rdf_sha256'] !== undefined ||
    node.properties['ontology_format'] !== undefined
  ) {
    throw new RegistryCoreError('ONTOLOGY_CURRENT_INVALID', 'Clear declaration contains target metadata.');
  }
  return {
    declaration_id: declarationId,
    ontology_kind: kind,
    revision: Number(revision),
    action,
    previous_declaration_sha256: previousSha,
    previous_declaration_urn: previousUrn,
    declared_by: requiredString(node.properties['declared_by'], 'declared_by', MAX_IDENTIFIER_LENGTH),
    declared_by_type: requiredString(node.properties['declared_by_type'], 'declared_by_type', MAX_IDENTIFIER_LENGTH),
    rationale: requiredString(node.properties['rationale'], 'rationale', MAX_RATIONALE_LENGTH),
    ontology_package: ontologyPackage,
  };
}

function requestHash(payload: DeclarationSemanticPayload): string {
  return sha256Hex(canonicalJsonString(payload));
}

function invalidChain(kind: OntologyCurrentKind, reason: string): CurrentChain {
  return {
    status: {
      ontology_kind: kind,
      status: 'invalid',
      current_declaration: null,
      current_ontology: null,
      history: [],
      reason,
    },
    head: null,
    declarations: [],
  };
}

function requiredString(value: unknown, field: string, maxLength: number): string {
  if (typeof value !== 'string' || value.length < 1 || value.length > maxLength) {
    throw new RegistryCoreError('ONTOLOGY_CURRENT_INVALID', `Current declaration ${field} is invalid.`);
  }
  return value;
}

function requiredSha(value: unknown, field: string): string {
  if (typeof value !== 'string' || !SHA256_PATTERN.test(value)) {
    throw new RegistryCoreError('ONTOLOGY_CURRENT_INVALID', `Current declaration ${field} is invalid.`);
  }
  return value;
}

function stringOrUndefined(value: unknown): string | undefined {
  return typeof value === 'string' && value.length > 0 ? value : undefined;
}

function validateUrnIdentifier(value: string): void {
  try {
    ontologyCurrentDeclarationUrn('registry_shape', value);
  } catch {
    throw new RegistryCoreError('ONTOLOGY_CURRENT_INVALID', 'Declaration id must be valid Unicode.');
  }
}

function sha256Hex(value: string | Uint8Array): string {
  return createHash('sha256').update(value).digest('hex');
}

function nowIso(): string {
  return new Date().toISOString();
}
