## Docs Index

These docs are the human-readable overview layer for **Signet**.

### Start here
- quick value and killer-app roadmap: `quick-value-roadmap.md`
- governance model: `governance-model.md`
- recommended first-user demo path: `recommended-demo-path.md`
- **adopting Signet (deployed): `adoption.md`**
- artifact storage and S3 prep: `artifact-storage.md`
- Tessera explainer and local dev plan: `tessera.md`
- Fuseki query pack: `fuseki-query-pack.md`
- graph UI plan: `graph-ui-plan.md`
- local operator guide: `local-development.md`
- local demo without AWS/Docker: `local-demo.md`
- recorded demo video (terminal + web console, 92s; chapters + regeneration: `demo/README.md`): `demo/signet-demo.mp4`
- service boundaries and topology: `service-map.md`
- registry graph + CAS model: `registry-model.md`
- WORM artifact storage (S3 Object Lock): `runbooks/worm-artifacts.md`
- API reference: `api-reference.md`
- SHACL-AF execution boundary (in-process vs sidecar): `shacl-af-in-process-design.md`
- SHACL node-expression compatibility matrix and `sh:js` decision: `shacl-node-expression-compatibility.md`
- MCP onboarding: `mcp-onboarding.md`
- MCP data access (golden path): `mcp-data-access.md`
- process skills (the content pipeline): `process-skills.md`
- intent-driven workflows (the "SDK v3" killer app spec): `intent-driven-workflows.md`
- connector expansion (Pinot / Kafka / Kinesis — delivered): `connector-expansion.md`
- bounded message sampling (`data.peek`, delivered slices 1–3; design record): `data-peek-design.md`
- beta trustability (readiness battery, certification recipe, safe-to-use surfaces): `beta-trustability.md`
- beta v1 scope and readiness: `beta-v1-readiness.md`
- supply-chain security model (publish → resolve → execute → operate, PQC posture): `supply-chain-model.md`
- signed webhook revocation delivery (subscriptions, HMAC verification, durable retries/replay): `webhook-delivery.md`
- opt-in TUF-style root/targets metadata (threshold roles, optional snapshot/timestamp chain and mirrors role, consistent-snapshot layout, bounded delegations, pinned bootstrap, immutable versions, bounded staged updater with immutable generations and python-tuf interop fixtures, python-tuf and go-tuf standard-profile external-updater conformance fixture, external-updater compatibility posture, literal multi-segment layout target paths, external signer seam with bounded online timestamp renewal and schedulers): `tuf-metadata.md`, `tuf-staged-updater-design.md`, `tuf-signer-custody.md`
- cross-backend persistent validation packs (time-aware/reclamation, TUF metadata/client-state, governance/certification, and transparency/witness): `backend-validation-pack.md`
- PQC-native signatures decision record: `pqc-native-design.md`
- verification conformance corpus: `../security/verification-vectors/README.md`
- policy template library (incl. the recommended `pqc-required` gate): `policy-templates/README.md`

### Runbooks
- deploy (two-repo rule, release verification): `runbooks/deploy.md`
- client npm releases (staged publishing + maintainer approval): `runbooks/npm-release.md`
- secret rotation (incl. registry signing-key rotation policy): `runbooks/secret-rotation.md`
- TUF timestamp signer custody and key rotation: `runbooks/tuf-timestamp-rotation.md`
- keyless CI publishing: `runbooks/keyless-publishing.md`
- Cloudflare-native deploy: `runbooks/cloudflare-deploy.md`
- demo reseed: `runbooks/demo-reseed.md`
- on-call / alerting / restore drill / WORM / migration / sidecar degraded mode: `runbooks/`

### Canonical architecture shortcut
- internal core: `service/registry`
- management plane: `service/api`
- AI-facing plane: `service/mcp`
- human-facing thin UI: `service/webapp/knowledge-manager`

### Best order for a new human
1. `quick-value-roadmap.md`
2. `governance-model.md`
3. `recommended-demo-path.md`
4. `local-development.md`
5. `service-map.md`
6. `registry-model.md`

### Best order for a new agent
1. root `README.md`
2. root `AGENTS.md`
3. `service/api/AGENTS.md`
4. `infra/AGENTS.md`
5. this docs folder

### What these docs do not replace
- service entrypoint READMEs for hands-on usage
