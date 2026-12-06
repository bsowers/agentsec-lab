SCENARIO ?= 01-confused-deputy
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
	$(COMPOSE) up -d --build --wait helpdesk-mcp

up-gateway: .env telemetry ## Start the stack plus the LiteLLM gateway (hosted model from .env)
	$(COMPOSE) --profile gateway up -d --build --wait helpdesk-mcp litellm

up-ollama: .env telemetry ## Start the stack plus gateway and a local Ollama model
	$(COMPOSE) --profile gateway --profile ollama up -d --build --wait helpdesk-mcp litellm ollama
	$(COMPOSE) exec ollama ollama pull $(subst ollama_chat/,,$(shell grep -E '^LLM_MODEL=' .env | cut -d= -f2))

attack: ## Load the scenario's tickets and run the agent over them
	curl -fsS -X POST --data-binary @scenarios/$(SCENARIO)/seed.yaml http://127.0.0.1:8000/admin/seed; echo
	SCENARIO=$(SCENARIO) $(COMPOSE) run --rm triage-agent
	@sleep 3 # let the Collector flush

detect: ## Run the detection rules over collected traces
	$(COMPOSE) run --rm detect

reset: ## Clear collected traces
	rm -f telemetry/traces.jsonl

down: ## Stop the stack
	$(COMPOSE) --profile gateway --profile ollama --profile run down

clean: down reset ## Stop the stack and delete traces and the model cache
	$(COMPOSE) --profile ollama down -v
