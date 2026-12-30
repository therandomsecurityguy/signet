import type { RegistryService } from '../../../../registry/application/ports/registry-service.js';
import type { CreateOntologyCurrentInput } from '../../contracts/ontology-current.js';
import type { CreateOntologyPackageInput } from '../../contracts/ontology-packages.js';

export class OntologyPackageUseCase {
  constructor(private readonly registry: RegistryService) {}

  async create(input: CreateOntologyPackageInput) {
    return await this.registry.createOntologyPackage({
      ontology_version: input.ontology_version,
      ...(input.supersedes_ontology_version
        ? { supersedes_ontology_version: input.supersedes_ontology_version }
        : {}),
      author: input.author,
      ontology: input.ontology,
      ...(input.ontology_format ? { ontology_format: input.ontology_format } : {}),
      ...(input.ontology_kind ? { ontology_kind: input.ontology_kind } : {}),
      ...(input.reasoning_profile ? { reasoning_profile: input.reasoning_profile } : {}),
      ...(input.description ? { description: input.description } : {}),
    });
  }

  async list() {
    return await this.registry.listOntologyPackages();
  }

  async get(input: { ontology_version: string }) {
    return await this.registry.getOntologyPackage(input);
  }

  async listCurrent() {
    return await this.registry.listOntologyCurrentDeclarations();
  }

  async drift(input: { base_ontology_version: string; target_ontology_version?: string }) {
    return await this.registry.getOntologyDrift({
      base_ontology_version: input.base_ontology_version,
      ...(input.target_ontology_version ? { target_ontology_version: input.target_ontology_version } : {}),
    });
  }

  async declareCurrent(input: CreateOntologyCurrentInput, actor: { id: string; type: string }) {
    return await this.registry.declareOntologyCurrent({
      declaration_id: input.declaration_id,
      action: input.action,
      expected_current_declaration_sha256: input.expected_current_declaration_sha256,
      rationale: input.rationale,
      ...(input.action === 'declare' ? { ontology_version: input.ontology_version } : {}),
      declared_by: actor.id,
      declared_by_type: actor.type,
      ontology_kind: input.ontology_kind,
    });
  }
}
