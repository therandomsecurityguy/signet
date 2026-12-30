import type {
  OntologyRecertificationImpactQuery,
  RegistryOntologyRecertificationImpact,
  RegistryPublishedOntologyImpact,
  RegistryRecertificationQueue,
  RegistryAutoRecertifyJobDrainResult,
  RegistryOntologyImpactJobDrainResult,
  RegistryRevalidationJobAuthority,
  RegistryRevalidationJobMode,
  RegistryRevalidationJobScope,
  RegistryRevalidationJobSummary,
  RegistryValidationReportSelection,
} from '../../../../registry/application/ports/registry-service.js';
import type { RegistryService } from '../../../../registry/application/ports/registry-service.js';

export class RevalidationUseCase {
  constructor(private readonly registry: RegistryService) {}

  async getQueue(input: {
    state?: 'due' | 'approaching' | 'all';
    entity_type?: 'skill' | 'agent' | 'all';
    limit?: number;
    offset?: number;
  }): Promise<RegistryRecertificationQueue> {
    return await this.registry.getRecertificationQueue(input);
  }

  async getOntologyImpact(
    input: OntologyRecertificationImpactQuery,
  ): Promise<RegistryOntologyRecertificationImpact> {
    return await this.registry.getOntologyRecertificationImpact(input);
  }

  async getPublishedOntologyImpact(input: RegistryValidationReportSelection): Promise<RegistryPublishedOntologyImpact> {
    return await this.registry.getPublishedOntologyImpact(input);
  }

  async getLatestPublishedOntologyImpact(input: {
    ontology_kind?: 'skill_area' | 'registry_shape';
    target_ontology_version?: string;
    entity_type?: 'skill' | 'agent' | 'all';
    limit?: number;
    offset?: number;
  }) {
    return await this.registry.getLatestPublishedOntologyImpact(input);
  }

  async createJob(input: {
    job_id: string;
    author: string;
    created_by?: string;
    scope?: RegistryRevalidationJobScope;
    entity_type?: 'skill' | 'agent' | 'all';
    limit?: number;
    mode?: RegistryRevalidationJobMode;
    ontology_kind?: 'skill_area' | 'registry_shape';
    base_ontology_version?: string;
  }): Promise<{ value: RegistryRevalidationJobSummary; created: boolean }> {
    return await this.registry.createRevalidationJob(input);
  }

  async executeJob(input: {
    job_id: string;
    author: string;
    authority?: RegistryRevalidationJobAuthority;
  }): Promise<RegistryRevalidationJobSummary> {
    return await this.registry.executeRevalidationJob(input);
  }

  async createAutoRecertifyJob(input: {
    author: string;
    created_by?: string;
    limit?: number;
  }): Promise<{ value: RegistryRevalidationJobSummary; created: boolean }> {
    return await this.registry.createAutoRecertifyJob(input);
  }

  async drainPlannedAutoRecertifyJobs(input: {
    author: string;
    authority?: RegistryRevalidationJobAuthority;
    limit?: number;
  }): Promise<RegistryAutoRecertifyJobDrainResult> {
    return await this.registry.drainPlannedAutoRecertifyJobs(input);
  }

  async drainPlannedOntologyImpactJobs(input: {
    author: string;
    authority?: RegistryRevalidationJobAuthority;
    limit?: number;
  }): Promise<RegistryOntologyImpactJobDrainResult> {
    return await this.registry.drainPlannedOntologyImpactJobs(input);
  }

  async getJob(input: { job_id: string }): Promise<RegistryRevalidationJobSummary | null> {
    return await this.registry.getRevalidationJob(input);
  }

  async listJobs(input?: { limit?: number; offset?: number }): Promise<{ jobs: RegistryRevalidationJobSummary[] }> {
    return await this.registry.listRevalidationJobs(input);
  }
}
