# syntax=docker/dockerfile:1
# Production image for the Signet knowledge-manager webapp
# (service/webapp/knowledge-manager). Build context is the repo root.

FROM node:26-bookworm-slim@sha256:c54438ba7af5c051f986abcbd084d07111a0c442343f3c27941806a4dddcb57c AS build

WORKDIR /workspace

# Install dependencies for the webapp.
# sqlite3 npm prebuilds target newer glibc than bookworm (2.36) and fail
# to dlopen at runtime; compile it against this image's toolchain instead.
RUN apt-get update \
  && apt-get install -y --no-install-recommends python3 make g++ \
  && rm -rf /var/lib/apt/lists/*
ENV npm_config_build_from_source=true

COPY service/webapp/knowledge-manager/package*.json service/webapp/knowledge-manager/
RUN cd service/webapp/knowledge-manager && npm ci

# Copy source. The webapp does not import the registry core directly.
COPY service/webapp/knowledge-manager service/webapp/knowledge-manager

# Build with the full tree (tsc lives in devDependencies), then prune the
# dev dependencies so the runtime image carries only the production tree.
# Everything the running server reads from node_modules — picocss and
# cytoscape client assets included — is declared in `dependencies`, so the
# prune cannot remove a module the app actually uses.
RUN cd service/webapp/knowledge-manager && npm run build && npm prune --omit=dev


FROM node:26-bookworm-slim@sha256:c54438ba7af5c051f986abcbd084d07111a0c442343f3c27941806a4dddcb57c

ENV NODE_ENV=production
WORKDIR /workspace

# Copy built output and runtime dependencies.
COPY --from=build /workspace/service/webapp/knowledge-manager/dist service/webapp/knowledge-manager/dist
COPY --from=build /workspace/service/webapp/knowledge-manager/node_modules service/webapp/knowledge-manager/node_modules
COPY --from=build /workspace/service/webapp/knowledge-manager/package*.json service/webapp/knowledge-manager/

RUN groupadd -r -g 10001 signet && useradd -r -u 10001 -g signet signet && chown -R signet:signet /workspace
USER signet

WORKDIR /workspace/service/webapp/knowledge-manager
EXPOSE 3200

CMD ["npm", "start"]
