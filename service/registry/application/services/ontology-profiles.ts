/**
 * Versioned authored-OWL/SKOS reasoning profiles and capability predicates.
 *
 * Profiles are strictly layered: each later profile is a superset of the
 * previous one. Existing profile behavior and digests are never changed by a
 * later profile; registration must select the profile explicitly.
 */

export type OntologyReasoningProfile =
  | 'signet-owl-profile-v1'
  | 'signet-owl-profile-v2'
  | 'signet-owl-profile-v3'
  | 'signet-owl-profile-v4'
  | 'signet-owl-profile-v5'
  | 'signet-owl-profile-v6'
  | 'signet-owl-profile-v7';

export const ONTOLOGY_REASONING_PROFILES: readonly OntologyReasoningProfile[] = [
  'signet-owl-profile-v1',
  'signet-owl-profile-v2',
  'signet-owl-profile-v3',
  'signet-owl-profile-v4',
  'signet-owl-profile-v5',
  'signet-owl-profile-v6',
  'signet-owl-profile-v7',
];

const PROFILE_RANK = new Map<OntologyReasoningProfile, number>([
  ['signet-owl-profile-v1', 1],
  ['signet-owl-profile-v2', 2],
  ['signet-owl-profile-v3', 3],
  ['signet-owl-profile-v4', 4],
  ['signet-owl-profile-v5', 5],
  ['signet-owl-profile-v6', 6],
  ['signet-owl-profile-v7', 7],
]);

export function ontologyProfileRank(profile: OntologyReasoningProfile): number {
  return PROFILE_RANK.get(profile) ?? 1;
}

export function ontologyProfileFromRank(rank: number): OntologyReasoningProfile {
  for (const profile of ONTOLOGY_REASONING_PROFILES) {
    if (ontologyProfileRank(profile) === rank) return profile;
  }
  return 'signet-owl-profile-v1';
}

export function ontologyProfileSupportsClassExpressions(
  profile: OntologyReasoningProfile,
): boolean {
  return ontologyProfileRank(profile) >= 2;
}

export function ontologyProfileSupportsImports(profile: OntologyReasoningProfile): boolean {
  return ontologyProfileRank(profile) >= 3;
}

export function ontologyProfileSupportsObjectProperties(
  profile: OntologyReasoningProfile,
): boolean {
  return ontologyProfileRank(profile) >= 4;
}

export function ontologyProfileSupportsSkosMapping(profile: OntologyReasoningProfile): boolean {
  return ontologyProfileRank(profile) >= 5;
}

export function ontologyProfileSupportsEquivalentProperty(
  profile: OntologyReasoningProfile,
): boolean {
  return ontologyProfileRank(profile) >= 6;
}

export function ontologyProfileSupportsImportedIriResolution(
  profile: OntologyReasoningProfile,
): boolean {
  return ontologyProfileRank(profile) >= 6;
}

export function ontologyProfileSupportsNestedExpressions(
  profile: OntologyReasoningProfile,
): boolean {
  return ontologyProfileRank(profile) >= 7;
}
