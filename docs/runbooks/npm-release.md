# Client npm releases (`@signet-registry/sdk`, `@signet-registry/operator`)

Where this goes: the **public npm registry** (`https://registry.npmjs.org`),
scope `@signet`. Both packages are world-readable (`--access public`); they
are the adoption surfaces for the registry, so the published tarballs must be
reviewed before they leave the machine.

How publishing is authenticated: **npm trusted publishing (OIDC)** — GitHub
mints a short-lived OIDC token for the tagged workflow run and npm exchanges
it for a one-time publish credential. There is no `NPM_TOKEN`, no long-lived
credential to leak. Reference:
<https://docs.npmjs.com/trusted-publishers>.

**Provenance is enabled**: the source repository is public, so both
workflows publish with `--provenance` (trusted publishing defaults it to
on). Every published version carries a sigstore build-provenance
attestation; `scripts/verify-npm-provenance.sh <sdk-version> <operator-version>`
is the release gate — run it before referencing versions in docs or relying
on them (the two packages version independently).
(History: while the repository was internal, npm rejected provenance with
`E422 … Only public source repositories are supported`, so publishes ran
with `NPM_CONFIG_PROVENANCE=false`. Versions published in that window —
everything up to sdk 0.1.26 / operator 0.1.13 — carry registry signatures
but no provenance attestation; that is expected and cannot be retro-added.
sdk 0.1.27 / operator 0.1.14 were the first provenance-carrying releases.)

**Publishing is staged by default**: tag pushes run `npm stage publish`, so
the version lands staged and a maintainer's 2FA approval publishes it (see
"Staged publishing" below). The end-to-end flow is: merge → tags → CI
stages → maintainer inspects + approves → provenance gate.

Publish workflows: `.github/workflows/publish-registry-sdk.yml` and
`.github/workflows/publish-registry-cli.yml`, triggered by
`registry-sdk-v*` / `registry-cli-v*` tags (and `workflow_dispatch` with a
`publish_mode` input: `stage` default, `direct` explicit opt-out).

## One-time bootstrap (first publish per package)

Trusted publishers can only be configured for a package that **exists**, so
the first version of each package must be published by a maintainer, with the
exact artifact inspected first. Per package, from a fresh worktree at the
commit to publish:

```bash
git worktree add /tmp/signet-publish origin/main
cd /tmp/signet-publish/client/registry-sdk     # or client/registry-cli
npm config get registry    # must be https://registry.npmjs.org/
npm whoami                 # @signet-registry maintainer, 2FA on
# Auth: `npm login --auth-type=web` (browser 2FA). With an auth-and-writes
# account, `npm publish` prompts for a one-time password from the
# authenticator app. Never use a committed/echoed token.
npm ci --ignore-scripts    # lockfile-exact; dependency scripts do not run
npm run build              # build from the reviewed source
npm pack --ignore-scripts  # artifact == exactly what you inspected
tar -tzf signet-registry-sdk-0.1.1.tgz | sort
npm publish ./signet-registry-sdk-0.1.1.tgz --access public --ignore-scripts
# Verify the registry serves your artifact. Compare the *uncompressed*
# tarball content: gzip bytes are not reproducible across packing runtimes
# (Node's bundled zlib compresses differently per Node version).
curl -sL "$(npm view @signet-registry/sdk@0.1.1 dist.tarball)" -o published.tgz
cmp <(gzip -dc published.tgz) <(gzip -dc signet-registry-sdk-0.1.1.tgz)
git worktree remove /tmp/signet-publish
```

The first published versions are `@signet-registry/sdk@0.1.1` and
`@signet-registry/operator@0.1.3`.

Then configure the trusted publishers (run once, after the package exists):

```bash
scripts/configure-npm-trusted-publishing.sh                # stage-only (default)
scripts/configure-npm-trusted-publishing.sh --allow-direct # also allow direct publish
```

or manually on npmjs.com (package -> Settings -> Trusted publishing ->
GitHub Actions):

- Organization or user: `therandomsecurityguy`
- Repository: `signet`
- Workflow filename: `publish-registry-sdk.yml` / `publish-registry-cli.yml`
- Environment name: *(blank — the workflows do not use a GitHub environment)*
- Allowed actions: **"Allow npm stage publish"** (the default posture).
  Check "Allow npm publish" only if you want the workflows' explicit
  `direct` dispatch mode to work.

A fresh configuration must complete its first OIDC publish **within 2 days**
or it expires. After the first OIDC publish is verified, set each package's
Publishing access to "Require two-factor authentication and disallow tokens".

## Staged publishing (default posture)

The publish workflows **stage by default**: tag pushes (and `workflow_dispatch`
without `publish_mode: direct`) run `npm stage publish --access public
--provenance`. The version lands on the registry **staged, not public** —
consumers cannot see or install it. A maintainer's 2FA approval is what
publishes it:

```bash
npm login                              # maintainer account, 2FA enabled
npm stage list @signet-registry/sdk    # find the staged version + stage-id
npm stage download <stage-id>          # inspect the EXACT tarball CI built
npm stage approve <stage-id>           # 2FA prompt; publishes it as staged
# or: npm stage reject <stage-id>      # discard a bad stage
```

Why: the OIDC trust token can only stage (`--allow-stage-publish`), so a
compromised CI pipeline can upload arbitrary bytes but cannot make them
public without a human proof-of-presence. The approval step is also the
natural tarball-inspection point — `npm stage download` gives you the exact
artifact to compare against a local rebuild before approving.

Notes:
- Staged versions occupy the same version index as published ones: you
  cannot re-stage or publish a version that is already staged. Reject first.
- Provenance attestations are attached at staging time and survive approval.
- The workflows' job summary prints the approval commands after each stage.
- `publish_mode: direct` on `workflow_dispatch` is the explicit opt-out;
  it requires the trusted publisher to allow `npm publish` and skips the
  human gate. Use it only for deliberate, reviewed direct publishes.
- After approval, run the provenance gate:
  `scripts/verify-npm-provenance.sh <sdk-version> <operator-version>`.

## Steady-state release (automated via release-please)

Client releases are driven by **release-please** alongside the main release
(`.release-please-config.json`, packages `client/registry-sdk` and
`client/registry-cli`; **one combined release PR** covers the root, SDK, and
CLI (`separate-pull-requests` is off), and `bootstrap-sha` keeps the first
client release PR from sweeping in pre-automation history):

1. Merge normal PRs with conventional commits (`fix(registry-sdk): …`,
   `feat(registry-cli): …`). Pre-1.0 per the shared config,
   `bump-patch-for-minor-pre-major` bumps patch for features and
   `bump-minor-pre-major` bumps minor for breaking changes.
2. release-please opens/updates the combined release PR (root + `registry-sdk`
   + `registry-cli` bumps with changelogs; version in `package.json` +
   lockfile) on the weekly schedule or an explicit `prepare_release` dispatch
   — pushes to `main` never open or churn it. Merge it when the batch is worth
   releasing.
3. The merge makes release-please create the component tags (`vX.Y.Z` root,
   `registry-sdk-vx.y.z`, `registry-cli-vx.y.z`) and GitHub releases. Those are
   App-authored (RELEASE_APP secrets), so the tag push triggers
   `publish-registry-sdk.yml` / `publish-registry-cli.yml` — OIDC **staging**.
4. **Approve the staged versions** (maintainer, 2FA): `npm stage list <pkg>`,
   `npm stage download <stage-id>` to inspect, `npm stage approve <stage-id>`.
   Until approved, the version is not public.
5. Verify the registry got the exact build: rebuild + pack from the tagged
   commit, download the published tarball
   (`npm view <pkg>@<version> dist.tarball`), and compare the
   **uncompressed** tarball content —
   `cmp <(gzip -dc published.tgz) <(gzip -dc local-pack.tgz)`. Tarball-byte
   `dist.integrity` equality is only reproducible when the packing runtimes
   (Node/zlib) match, so compare content, not gzip bytes. (The staged tarball
   from `npm stage download` is the same artifact — inspecting it before
   approval moves this check ahead of the publish.)

Fallback (release-please unavailable): bump the version in
`client/registry-sdk/package.json` / `client/registry-cli/package.json`,
merge, tag the merged commit matching the version, and push the tag:

```bash
git tag registry-sdk-v0.1.2
git push origin registry-sdk-v0.1.2
```

The version in `package.json` must match the tag: the workflow publishes
whatever `npm publish` finds, and npm rejects re-publishing an existing
version (re-running a `workflow_dispatch` without a bump fails safely).

## Troubleshooting

- `ENEEDAUTH` / `Unable to authenticate`: the workflow filename configured on
  npmjs.com does not match exactly (case-sensitive, includes `.yml`), or the
  workflow job lost `id-token: write`.
- `E422 … Unsupported GitHub Actions source repository visibility`: npm
  refuses provenance from non-public source repos. The repository is public
  now; if this ever recurs (e.g. a fork or a visibility change), the publish
  fails safely — restore public visibility or temporarily set
  `NPM_CONFIG_PROVENANCE=false` (and note the missing attestation).
- `E404 … PUT https://registry.npmjs.org/@signet-registry%2f<name>` during an
  OIDC publish/stage: the package's trusted-publisher configuration is missing,
  mismatched, or expired — a fresh configuration expires if its first OIDC
  publish does not land within 2 days (and first publishes are
  maintainer-performed, see One-time bootstrap). An expired entry cannot be
  re-armed; delete it and create a new one (workflow filename must match
  exactly, "Allow npm stage publish" checked), then re-run the publish
  workflow on the tag:
  `gh workflow run publish-registry-cli.yml --ref registry-cli-vX.Y.Z`.
- Publish "succeeds" (`+ <pkg>@<version>`) but `npm view <pkg>@<version>`
  says `version not found`: **expected under the default staged posture** —
  the version is staged until a maintainer approves it (`npm stage list
  <pkg>`, `npm stage approve <stage-id>`). If you did NOT intend staging
  (a `direct` dispatch), the trusted publisher's Allowed actions are
  stage-only and plain `npm publish` staged silently; approve or reject the
  stage, then either keep the staged posture or add "Allow npm publish" to
  the configuration.
- `npm stage approve` fails with a version conflict: a staged version
  occupies the version index. Reject the existing stage
  (`npm stage reject <stage-id>`) before re-staging the same version.
- After a failed publish, re-running is safe via `workflow_dispatch` on the
  commit whose `package.json` holds the unpublished version — no new tag
  needed.
- Do not create npm tokens for these packages; if one exists, revoke it
  (npmjs.com -> Access tokens) once trusted publishing is confirmed.
