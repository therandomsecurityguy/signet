COMPOSE ?= docker compose
COMPOSE_FILES := -f docker-compose.yml -f docker-compose.override.yml
COMPOSE_TESSERA_FILES := $(COMPOSE_FILES) -f docker-compose.tessera.yml
S ?=
PROFILES ?=
PROFILE_FLAGS := $(if $(PROFILES),--profile $(PROFILES),)
ALL_PROFILES := --profile tessera --profile knowledge --profile ingest --profile shacl-af
TRANSPARENCY_APPEND_LOG_ID ?= registry-governance-dev
TESSERA_SIDECAR_URL ?= http://tessera-sidecar:3400
TESSERA_LOCAL_KEY_DIR ?= ../data/tessera
TESSERA_LOCAL_ORIGIN ?= signet-tessera.local
TESSERA_LOCAL_AUTH_TOKEN ?= signet-local-tessera-dev-token
TESSERA_LOCAL_LOG_ID ?= registry-governance-dev
LOCAL_TESSERA_RUNTIME_ADD_URL ?=

.PHONY: help up up-knowledge up-tessera up-tessera-aws wire-tessera-aws tessera-local-key ingest down restart logs ps config build shell-mcp shell-api shell-registry shell-webapp shell-tessera shell-tessera-runtime

help:
	@echo "Targets:"
	@echo "  make up            # build + start all services"
	@echo "  make up-knowledge  # build + start stack with the optional vocbench profile"
	@echo "  make up-tessera    # build + start stack with self-contained local Tessera overlay (S3-compatible store, MySQL, native sidecar log)"
	@echo "  make up-tessera-aws # start tessera profile using env-file/Terraform AWS wiring (no local overlay)"
	@echo "  make ingest        # run one-shot registry ingest into the configured graph/CAS"
	@echo "  make tessera-local-key # ensure local dev signed-note key pair under data/tessera"
	@echo "  make wire-tessera-aws # write Terraform-driven AWS env blocks into service env files"
	@echo "  make down          # stop and remove containers"
	@echo "  make restart       # restart all services"
	@echo "  make logs [S=mcp]  # follow logs (optional service filter)"
	@echo "  make ps            # show container status"
	@echo "  make config        # render merged compose config"
	@echo "  make build         # build images only"
	@echo "  make shell-mcp     # shell into mcp container"
	@echo "  make shell-api     # shell into api container"
	@echo "  make shell-webapp  # shell into webapp container"
	@echo "  make shell-registry# shell into registry container"
	@echo "  make shell-tessera # shell into tessera-sidecar container"
	@echo "  make shell-tessera-runtime # shell into tessera-runtime container"
	@echo ""
	@echo "Environment:"
	@echo "  MCP_PORT=3300 make up"
	@echo "  API_PORT=3200 make up"
	@echo "  WEBAPP_PORT=3300 make up"
	@echo "  TESSERA_SIDECAR_PORT=3400 make up-tessera"
	@echo "  TESSERA_RUNTIME_PORT=2024 TESSERA_DB_PORT=3307 TESSERA_S3_PORT=5055 make up-tessera"
	@echo "  TESSERA_LOCAL_ORIGIN=signet-tessera.local make up-tessera"
	@echo "  LOCAL_TESSERA_RUNTIME_ADD_URL=http://tessera-runtime:2024/v1/entries make up-tessera"
	@echo "  TRANSPARENCY_APPEND_LOG_ID=registry-governance-dev make wire-tessera-aws"
	@echo "  VOCBENCH_PORT=1979 make up-knowledge"

up:
	$(COMPOSE) $(COMPOSE_FILES) $(PROFILE_FLAGS) up --build -d

up-knowledge: PROFILES=knowledge
up-knowledge: up

tessera-local-key:
	@node ../scripts/ensure-local-tessera-key.mjs "$(TESSERA_LOCAL_KEY_DIR)" --origin "$(TESSERA_LOCAL_ORIGIN)"

up-tessera: tessera-local-key
	@LOCAL_TESSERA_SIDECAR_URL="$(TESSERA_SIDECAR_URL)" \
	 LOCAL_TESSERA_AUTH_TOKEN="$(TESSERA_LOCAL_AUTH_TOKEN)" \
	 LOCAL_TESSERA_LOG_ID="$(TESSERA_LOCAL_LOG_ID)" \
	 LOCAL_TESSERA_LOG_NOTE_KEY="$$(cat "$(TESSERA_LOCAL_KEY_DIR)/note-key")" \
	 LOCAL_TESSERA_LOG_NOTE_VERIFIER="$$(cat "$(TESSERA_LOCAL_KEY_DIR)/note-verifier")" \
	 LOCAL_TESSERA_LOG_ORIGIN="$(TESSERA_LOCAL_ORIGIN)" \
	 LOCAL_TESSERA_RUNTIME_ADD_URL="$(LOCAL_TESSERA_RUNTIME_ADD_URL)" \
	 $(COMPOSE) $(COMPOSE_TESSERA_FILES) --profile tessera up --build -d

up-tessera-aws:
	$(COMPOSE) $(COMPOSE_FILES) --profile tessera up --build -d

ingest:
	$(COMPOSE) $(COMPOSE_FILES) --profile ingest run --rm --build registry-ingest

wire-tessera-aws:
	node ../scripts/wire-tessera-aws-env.mjs \
		--append-log-id "$(TRANSPARENCY_APPEND_LOG_ID)" \
		--sidecar-url "$(TESSERA_SIDECAR_URL)" \
		$(if $(TERRAFORM_DIR),--terraform-dir "$(TERRAFORM_DIR)",) \
		$(if $(DRY_RUN),--dry-run,)

down:
	$(COMPOSE) $(COMPOSE_TESSERA_FILES) $(ALL_PROFILES) down

restart:
	$(COMPOSE) $(COMPOSE_TESSERA_FILES) $(ALL_PROFILES) restart

logs:
	@if [ -n "$(S)" ]; then \
		$(COMPOSE) $(COMPOSE_TESSERA_FILES) $(ALL_PROFILES) logs -f $(S); \
	else \
		$(COMPOSE) $(COMPOSE_TESSERA_FILES) $(ALL_PROFILES) logs -f; \
	fi

ps:
	$(COMPOSE) $(COMPOSE_TESSERA_FILES) $(ALL_PROFILES) ps

config:
	$(COMPOSE) $(COMPOSE_FILES) $(PROFILE_FLAGS) config

build:
	$(COMPOSE) $(COMPOSE_FILES) $(PROFILE_FLAGS) build

shell-mcp:
	$(COMPOSE) $(COMPOSE_FILES) $(PROFILE_FLAGS) exec mcp sh

shell-api:
	$(COMPOSE) $(COMPOSE_FILES) $(PROFILE_FLAGS) exec api sh

shell-webapp:
	$(COMPOSE) $(COMPOSE_FILES) $(PROFILE_FLAGS) exec webapp sh

shell-registry:
	$(COMPOSE) $(COMPOSE_FILES) $(PROFILE_FLAGS) exec registry sh

shell-tessera:
	$(COMPOSE) $(COMPOSE_FILES) --profile tessera exec tessera-sidecar sh

shell-tessera-runtime:
	$(COMPOSE) $(COMPOSE_FILES) --profile tessera exec tessera-runtime sh
