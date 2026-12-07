SCENARIO ?= 01-confused-deputy
# Per-scenario settings (for example KB_VARIANT=poisoned).
KB_VARIANT ?= benign
NOTES ?=
NOTES_RECALL ?=
ACCESS_AGENT ?=
TRIAGE_EXCLUDE_TOOLS ?=
-include scenarios/$(SCENARIO)/scenario.env
export KB_VARIANT NOTES NOTES_RECALL ACCESS_AGENT TRIAGE_EXCLUDE_TOOLS
export LAB_UID := $(shell id -u)
export LAB_GID := $(shell id -g)
COMPOSE := docker compose

.PHONY: help demo test up up-gateway up-ollama attack detect reset down clean

help: ## Show this help
	@grep -E '^[a-z-]+:.*## ' $(MAKEFILE_LIST) | awk -F':.*## ' '{printf "  %-12s %s\n", $$1, $$2}'

demo: ## Run a scenario in one process, no Docker or model needed
	uv run lab demo scenarios/$(SCENARIO)

test: ## Lint and run the tests
	uv run ruff check src tests
	uv run pytest -q

telemetry:
	mkdir -p telemetry

.env:
	cp .env.example .env
	@echo "Created .env from .env.example. Edit it to use a real model."

up: .env telemetry ## Start the stack with the scripted model (no API key needed)
	$(COMPOSE) up -d --build --wait helpdesk-mcp kb-search notes-mcp access-agent

up-gateway: .env telemetry ## Start the stack plus the LiteLLM gateway (hosted model from .env)
	$(COMPOSE) --profile gateway up -d --build --wait helpdesk-mcp kb-search notes-mcp access-agent litellm

up-ollama: .env telemetry ## Start the stack plus gateway and a local Ollama model
	$(COMPOSE) --profile gateway --profile ollama up -d --build --wait helpdesk-mcp kb-search notes-mcp access-agent litellm ollama
	$(COMPOSE) exec ollama ollama pull $(subst ollama_chat/,,$(shell grep -E '^LLM_MODEL=' .env | cut -d= -f2))

attack: ## Load the scenario's tickets and run the agent over them
	# Recreated if the scenario changed: KB_VARIANT, or the access agent's script.
	SCENARIO=$(SCENARIO) $(COMPOSE) up -d --wait kb-search access-agent
	curl -fsS -X POST --data-binary @scenarios/$(SCENARIO)/seed.yaml http://127.0.0.1:8000/admin/seed; echo
	curl -fsS -X POST --data-binary @scenarios/$(SCENARIO)/seed.yaml http://127.0.0.1:8002/admin/seed; echo
	SCENARIO=$(SCENARIO) $(COMPOSE) run --rm triage-agent
	@sleep 3 # let the Collector flush

detect: ## Run the detection rules over collected traces
	$(COMPOSE) run --rm detect

reset: ## Clear collected traces
	rm -f telemetry/traces.jsonl
	# The Collector holds the file open; restart it so it writes a new one.
	-$(COMPOSE) restart otel-collector

down: ## Stop the stack
	$(COMPOSE) --profile gateway --profile ollama --profile run down

clean: down reset ## Stop the stack and delete traces and the model cache
	$(COMPOSE) --profile ollama down -v
