import type { RegistryService } from '../../../../registry/application/ports/registry-service.js';
import type { CreatePolicyPackageInput } from '../../contracts/policy-packages.js';

export class PolicyPackageUseCase {
  constructor(private readonly registry: RegistryService) {}

  async create(input: CreatePolicyPackageInput) {
    return await this.registry.createPolicyPackage({
      policy_version: input.policy_version,
      author: input.author,
      shapes: input.shapes,
      ...(input.shapes_format ? { shapes_format: input.shapes_format } : {}),
      ...(input.description ? { description: input.description } : {}),
      ...(input.reclamation_approval
        ? {
            reclamation_approval: {
              quorum: input.reclamation_approval.quorum,
              ...(input.reclamation_approval.require_signed_approvals !== undefined
                ? {
                    require_signed_approvals:
                      input.reclamation_approval.require_signed_approvals,
                  }
                : {}),
              ...(input.reclamation_approval.allowed_approver_key_refs !== undefined
                ? {
                    allowed_approver_key_refs:
                      input.reclamation_approval.allowed_approver_key_refs,
                  }
                : {}),
            },
          }
        : {}),
      ...(input.recertification_renewal !== undefined
        ? {
            recertification_renewal: {
              ...(input.recertification_renewal.auto_renew !== undefined
                ? { auto_renew: input.recertification_renewal.auto_renew }
                : {}),
              ...(input.recertification_renewal.max_certifications_per_run !== undefined
                ? {
                    max_certifications_per_run:
                      input.recertification_renewal.max_certifications_per_run,
                  }
                : {}),
              ...(input.recertification_renewal.minimum_days_since_certified !== undefined
                ? {
                    minimum_days_since_certified:
                      input.recertification_renewal.minimum_days_since_certified,
                  }
                : {}),
              ...(input.recertification_renewal.require_review !== undefined
                ? { require_review: input.recertification_renewal.require_review }
                : {}),
              ...(input.recertification_renewal.allowed_entities !== undefined
                ? { allowed_entities: input.recertification_renewal.allowed_entities }
                : {}),
              ...(input.recertification_renewal.expiry_window_days !== undefined
                ? { expiry_window_days: input.recertification_renewal.expiry_window_days }
                : {}),
              ...(input.recertification_renewal.allow_ontology_drift !== undefined
                ? { allow_ontology_drift: input.recertification_renewal.allow_ontology_drift }
                : {}),
            },
          }
        : {}),
      ...(input.require_human_review !== undefined ? { require_human_review: input.require_human_review } : {}),
      ...(input.require_validation !== undefined ? { require_validation: input.require_validation } : {}),
      ...(input.require_signature !== undefined ? { require_signature: input.require_signature } : {}),
      ...(input.require_trusted_publisher !== undefined
        ? { require_trusted_publisher: input.require_trusted_publisher }
        : {}),
      ...(input.require_build_provenance !== undefined
        ? { require_build_provenance: input.require_build_provenance }
        : {}),
      ...(input.require_sbom !== undefined ? { require_sbom: input.require_sbom } : {}),
      ...(input.require_pqc_signature !== undefined ? { require_pqc_signature: input.require_pqc_signature } : {}),
      ...(input.required_ontology_version !== undefined
        ? { required_ontology_version: input.required_ontology_version }
        : {}),
    });
  }

  async list() {
    return await this.registry.listPolicyPackages();
  }

  async get(input: { policy_version: string }) {
    return await this.registry.getPolicyPackage(input);
  }

  async simulate(input: { policy_version: string; publication_urns: string[] }) {
    return await this.registry.simulatePolicyPackage(input);
  }
}
