#!/usr/bin/env bash
# Builds the Cloudflare-native Worker bundles for a release tag and packages
# them as deterministic tarballs with checksums. Run by .github/workflows/
# release.yaml (the `cloudflare-bundles` job) after `npm ci` installed
# platform/cloudflare AND the services whose sources the bundles resolve
# (service/registry, service/api, service/mcp).
#
# The bundles are the deployable Worker code only: bindings, vars, container
# apps, and routes are environment-specific and stay with the deployer (the
# tarball's DEPLOY.md spells out what to wire). Signing/attestation happens in
# the workflow; this script is build + package + checksums.
#
# Usage:
#   scripts/build-cloudflare-worker-bundles.sh v0.1.114 [outdir]
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
tag="${1:-}"
outdir="${2:-$root/dist/cloudflare}"
# Wrangler runs from platform/cloudflare (it resolves configs/entrypoints
# there), so a relative outdir would otherwise resolve inside that directory
# while the packaging checks run from the caller's CWD. Absolutize once.
if [[ "$outdir" != /* ]]; then
  outdir="$PWD/$outdir"
fi

if [[ ! "$tag" =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
  echo "usage: $0 <vX.Y.Z> [outdir]" >&2
  exit 2
fi

for tool in node npx tar gzip sha256sum; do
  if ! command -v "$tool" >/dev/null 2>&1; then
    echo "missing required tool: $tool" >&2
    exit 2
  fi
done

build_worker() {
  local name="$1" config="$2"; shift 2
  local out="$outdir/$name"
  rm -rf "$out"
  mkdir -p "$out"
  # Keep the build output for diagnosis; the bundle itself must appear in
  # $out or the release job must fail with the captured wrangler output.
  ( cd "$root/platform/cloudflare" && npx wrangler deploy --dry-run --config "$config" --outdir "$out" "$@" ) > "$out/build.log" 2>&1 || {
    echo "wrangler failed for $name ($config):" >&2
    cat "$out/build.log" >&2
    exit 1
  }
  if [[ ! -f "$out/index.js" ]]; then
    echo "bundle build produced no index.js for $name ($config); outdir contents and build log follow:" >&2
    ls -la "$out" >&2 || true
    cat "$out/build.log" >&2
    exit 1
  fi
  # wrangler stamps the map's sourceRoot with the build directory; normalize
  # it so artifacts do not leak runner paths and rebuild byte-identically
  # from any checkout location.
  if [[ -f "$out/index.js.map" ]]; then
    node -e '
      const fs = require("node:fs");
      const p = process.argv[1];
      const map = JSON.parse(fs.readFileSync(p, "utf8"));
      if (map.sourceRoot) {
        map.sourceRoot = "";
        fs.writeFileSync(p, JSON.stringify(map));
      }
    ' "$out/index.js.map"
  fi
}

echo "== building worker bundles for $tag =="
build_worker mcp wrangler.toml
build_worker api wrangler.api.toml
# The container Workers bundle without building or touching containers: the
# image lifecycle is their own deployment concern — `wrangler deploy` builds
# and pushes the images at deploy time (the sidecar images additionally ship
# as signed release artifacts).
build_worker sidecars wrangler.sidecars.toml --containers-rollout none
build_worker webapp wrangler.webapp.toml --containers-rollout none

package_worker() {
  local name="$1"
  local dir="$outdir/$name"
  local tarball="$outdir/signet-$name-worker-$tag.tar.gz"
  local bindings_note
  case "$name" in
    mcp|api) bindings_note="DB (D1), BUCKET (R2), RATE_LIMITER (Durable Object) + the service vars/secrets";;
    sidecars) bindings_note="TESSERA_SIDECAR and SHACL_RUNTIME container bindings + migrations";;
    webapp) bindings_note="WEBAPP container binding + migrations (the container image is built by wrangler deploy at the deployment)";;
    *) bindings_note="see the release's wrangler config for this Worker";;
  esac
  ## DEPLOY.md keeps the bundle self-describing for operators deploying from
  ## release assets with their own Cloudflare credentials.
  cat > "$dir/DEPLOY.md" <<EOF
# signet $name Worker ($tag)

Prebuilt Cloudflare Worker bundle from the signet release $tag. Verify
integrity first (see the Cloudflare target README for
scripts/verify-cloudflare-bundles.sh), then deploy it with YOUR OWN wrangler
configuration — bindings, vars, and routes are environment-specific:

  npx wrangler versions upload --no-bundle --config wrangler.<env>.toml

The prebuilt files are index.js (the module) and index.js.map (source map).
The binding set this bundle expects: $bindings_note.
EOF
  # Deterministic archive: fixed timestamps (touch works everywhere — BSD
  # tar has no --mtime), fixed ownership, and name-sorted entries on GNU tar
  # (the release runner) — the same tag rebuilds byte-identical tarballs.
  # build.log stays out of the archive.
  touch -t 197001010000.00 "$dir/index.js" "$dir/index.js.map" "$dir/DEPLOY.md"
  local tar_flags=( --owner=0 --group=0 --numeric-owner )
  if tar --version 2>/dev/null | grep -q GNU; then
    tar_flags=( --sort=name "${tar_flags[@]}" )
  fi
  ( cd "$dir" && tar "${tar_flags[@]}" -cf - index.js index.js.map DEPLOY.md | gzip -9n ) > "$tarball"
  echo "ok   $tarball"
}

echo "== packaging =="
package_worker mcp
package_worker api
package_worker sidecars
package_worker webapp

echo "== checksums =="
( cd "$outdir" && sha256sum signet-*-worker-"$tag".tar.gz > cloudflare-bundles-SHA256SUMS && cat cloudflare-bundles-SHA256SUMS )
