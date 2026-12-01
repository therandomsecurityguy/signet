#!/usr/bin/env bash
# Verifies the Cloudflare-native Worker bundles attached to a signet release
# before they are deployed from: the per-bundle keyless blob signatures and
# the release's cloudflare-bundles-SHA256SUMS.
#
# Run before uploading a bundle with `wrangler versions upload` (verify
# before load). Requires: cosign, gh (or a downloaded bundle directory).
#
# Usage:
#   scripts/verify-cloudflare-bundles.sh v0.1.114
#   scripts/verify-cloudflare-bundles.sh v0.1.114 /path/to/bundle-dir
set -euo pipefail

tag="${1:-}"
if [[ -z "$tag" ]]; then
  echo "usage: $0 <vX.Y.Z> [bundle-dir]" >&2
  exit 2
fi
bundle_dir="${2:-}"

# Same keyless identity as the rest of the release (release.yaml at the tag,
# or on main for manual re-publishes).
identity_regexp="${SIGNET_RELEASE_IDENTITY_REGEXP:-^https://github\.com/therandomsecurityguy/signet/\.github/workflows/release\.yaml@(refs/tags/v.*|refs/heads/main)$}"
oidc_issuer="${SIGNET_RELEASE_OIDC_ISSUER:-https://token.actions.githubusercontent.com}"

for tool in cosign gh; do
  if ! command -v "$tool" >/dev/null 2>&1; then
    echo "missing required tool: $tool" >&2
    exit 2
  fi
done

if [[ -n "$bundle_dir" ]]; then
  workdir="$(cd "$bundle_dir" && pwd)"
else
  workdir="$(mktemp -d)"
  trap 'rm -rf "$workdir"' EXIT
  echo "== downloading cloudflare bundles for $tag =="
  gh release download "$tag" \
    --pattern "signet-*-worker-$tag.tar.gz" \
    --pattern "signet-*-worker-$tag.tar.gz.sigstore.json" \
    --pattern "cloudflare-*-bundle.spdx.json" \
    --pattern "cloudflare-bundles-SHA256SUMS" \
    --dir "$workdir" --clobber
fi

sums="$workdir/cloudflare-bundles-SHA256SUMS"
if [[ ! -f "$sums" ]]; then
  echo "missing $sums" >&2
  exit 2
fi

fail=0

echo "== bundle checksums =="
if ( cd "$workdir" && sha256sum -c cloudflare-bundles-SHA256SUMS >/dev/null ); then
  echo "ok   cloudflare-bundles-SHA256SUMS"
else
  echo "FAIL cloudflare-bundles-SHA256SUMS" >&2
  ( cd "$workdir" && sha256sum -c cloudflare-bundles-SHA256SUMS || true )
  fail=1
fi

echo "== bundle signatures (keyless) =="
found=0
for tarball in "$workdir"/signet-*-worker-"$tag".tar.gz; do
  [[ -f "$tarball" ]] || continue
  found=1
  name="$(basename "$tarball")"
  sig="$tarball.sigstore.json"
  if [[ ! -f "$sig" ]]; then
    echo "FAIL $name (missing $name.sigstore.json)" >&2
    fail=1
    continue
  fi
  if cosign verify-blob \
    --bundle "$sig" \
    --certificate-identity-regexp "$identity_regexp" \
    --certificate-oidc-issuer "$oidc_issuer" \
    "$tarball" >/dev/null; then
    echo "ok   $name"
  else
    echo "FAIL $name signature" >&2
    fail=1
  fi
done

if [[ "$found" -ne 1 ]]; then
  echo "FAIL no signet-*-worker-$tag.tar.gz bundles found" >&2
  fail=1
fi

if [[ "$fail" -ne 0 ]]; then
  echo "cloudflare bundle verification failed" >&2
  exit 1
fi
echo "all cloudflare bundle signatures verified for $tag"
