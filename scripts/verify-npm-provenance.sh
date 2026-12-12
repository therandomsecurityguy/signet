#!/usr/bin/env bash
# Verifies that published client package versions carry npm provenance before
# they are referenced in docs or relied on by consumers: checks the registry
# attestation metadata, then re-verifies signatures on the installed
# tarballs with `npm audit signatures`.
#
# The two packages version independently (release-please components), so
# pass each version explicitly:
#
# Usage:
#   scripts/verify-npm-provenance.sh <sdk-version> <operator-version>
#   scripts/verify-npm-provenance.sh 0.1.27 0.1.14
set -euo pipefail

sdk_version="${1:-}"
operator_version="${2:-}"
if [[ -z "$sdk_version" || -z "$operator_version" ]]; then
  echo "usage: $0 <sdk-version> <operator-version>" >&2
  exit 2
fi

packages=("@signet-registry/sdk@${sdk_version}" "@signet-registry/operator@${operator_version}")

for spec in "${packages[@]}"; do
  echo "== ${spec} =="
  attestations="$(npm view "${spec}" dist.attestations --json 2>/dev/null || true)"
  if [[ -z "$attestations" || "$attestations" == "null" || "$attestations" == "undefined" ]]; then
    echo "  no dist.attestations on the registry" >&2
    echo "  versions published while the source repository was internal (up to" >&2
    echo "  sdk 0.1.26 / operator 0.1.13) carry no provenance — npm rejected it" >&2
    echo "  (E422). Newer versions must carry attestations; if one is missing," >&2
    echo "  the publish workflow's --provenance flag or repo visibility regressed." >&2
    echo "  See docs/runbooks/npm-release.md" >&2
    exit 1
  fi
  node -e '
const attestations = JSON.parse(process.argv[1]);
for (const [name, value] of Object.entries(attestations)) {
  console.log(`  ${name}: ${value && value.url ? value.url : JSON.stringify(value)}`);
}
' "$attestations"
done

workdir="$(mktemp -d)"
trap 'rm -rf "$workdir"' EXIT
cd "$workdir"
npm init -y >/dev/null 2>&1
for spec in "${packages[@]}"; do
  npm install --ignore-scripts --no-save "${spec}" >/dev/null
done

echo "== npm audit signatures =="
npm audit signatures