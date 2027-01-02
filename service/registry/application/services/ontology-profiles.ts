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
  | 'signet-owl-profile-v7'
  | 'signet-owl-profile-v8'
  | 'signet-owl-profile-v9'
  | 'signet-owl-profile-v10'
  | 'signet-owl-profile-v11'
  | 'signet-owl-profile-v12';

export const ONTOLOGY_REASONING_PROFILES: readonly OntologyReasoningProfile[] = [
  'signet-owl-profile-v1',
  'signet-owl-profile-v2',
  'signet-owl-profile-v3',
  'signet-owl-profile-v4',
  'signet-owl-profile-v5',
  'signet-owl-profile-v6',
  'signet-owl-profile-v7',
  'signet-owl-profile-v8',
  'signet-owl-profile-v9',
  'signet-owl-profile-v10',
  'signet-owl-profile-v11',
  'signet-owl-profile-v12',
];

const PROFILE_RANK = new Map<OntologyReasoningProfile, number>([
  ['signet-owl-profile-v1', 1],
  ['signet-owl-profile-v2', 2],
  ['signet-owl-profile-v3', 3],
  ['signet-owl-profile-v4', 4],
  ['signet-owl-profile-v5', 5],
  ['signet-owl-profile-v6', 6],
  ['signet-owl-profile-v7', 7],
  ['signet-owl-profile-v8', 8],
  ['signet-owl-profile-v9', 9],
  ['signet-owl-profile-v10', 10],
  ['signet-owl-profile-v11', 11],
  ['signet-owl-profile-v12', 12],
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

export function ontologyProfileSupportsPropertyCharacteristics(
  profile: OntologyReasoningProfile,
): boolean {
  return ontologyProfileRank(profile) >= 8;
}

export function ontologyProfileSupportsInverseOf(
  profile: OntologyReasoningProfile,
): boolean {
  return ontologyProfileRank(profile) >= 8;
}

export function ontologyProfileSupportsPropertyDisjointWith(
  profile: OntologyReasoningProfile,
): boolean {
  return ontologyProfileRank(profile) >= 9;
}

export function ontologyProfileSupportsPropertyChains(
  profile: OntologyReasoningProfile,
): boolean {
  return ontologyProfileRank(profile) >= 9;
}

export function ontologyProfileSupportsObjectCardinality(
  profile: OntologyReasoningProfile,
): boolean {
  return ontologyProfileRank(profile) >= 10;
}

export function ontologyProfileSupportsHasSelf(
  profile: OntologyReasoningProfile,
): boolean {
  return ontologyProfileRank(profile) >= 10;
}

export function ontologyProfileSupportsDataProperties(
  profile: OntologyReasoningProfile,
): boolean {
  return ontologyProfileRank(profile) >= 11;
}

export function ontologyProfileSupportsIndividuals(
  profile: OntologyReasoningProfile,
): boolean {
  return ontologyProfileRank(profile) >= 12;
}
