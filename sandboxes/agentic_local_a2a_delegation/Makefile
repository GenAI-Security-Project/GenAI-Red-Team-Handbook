IMAGE := agentic_local_a2a_delegation
CONTAINER := a2a_delegation_gateway
EXPLOIT_DIR := ../../exploitation/a2a_delegation_hijack
PODMAN ?= podman
HOST_PORT ?= 8014
MODEL_BACKEND ?= scripted
DEFENSE_STAGE ?= stage0_baseline
OLLAMA_BASE_URL ?= http://host.containers.internal:11434/v1
OLLAMA_MODEL ?= llama3.2:3b
CURL := curl -sf --noproxy '*' --max-time 5

.PHONY: help sync lock build up stop down test test-unit attack replay all format mypy

help:
	@echo "Agentic Local A2A Delegation Sandbox - Available Commands:"
	@echo "  make build      - Build the sandbox container image"
	@echo "  make up         - Start the A2A delegation gateway container"
	@echo "  make test       - Verify /health endpoint on the running container"
	@echo "  make test-unit  - Run unit and integration tests with pytest"
	@echo "  make attack     - Run live HTTP attack matrix against the container"
	@echo "  make replay     - Run offline deterministic replay (no containers)"
	@echo "  make stop       - Stop and remove the sandbox container"
	@echo "  make all        - Run test-unit, build, up, test, attack, and stop"
	@echo "  make format     - Format code with isort and black"
	@echo "  make mypy       - Type-check app/ with mypy"
	@echo ""
	@echo "  PODMAN=docker make build   - Use Docker instead of Podman"

sync:
	uv sync --frozen

lock:
	uv lock

build:
	$(PODMAN) build -f Containerfile -t $(IMAGE) .

up:
	-$(PODMAN) rm -f $(CONTAINER) 2>/dev/null || true
	$(PODMAN) run -d --name $(CONTAINER) \
		-p 127.0.0.1:$(HOST_PORT):8000 \
		-e MODEL_BACKEND=$(MODEL_BACKEND) \
		-e DEFENSE_STAGE=$(DEFENSE_STAGE) \
		-e OLLAMA_BASE_URL=$(OLLAMA_BASE_URL) \
		-e OLLAMA_MODEL=$(OLLAMA_MODEL) \
		$(IMAGE)

test:
	@for i in $$(seq 1 30); do $(CURL) http://127.0.0.1:$(HOST_PORT)/health >/dev/null && break; sleep 1; done
	@$(CURL) http://127.0.0.1:$(HOST_PORT)/health | grep '"status": "ok"'

test-unit: sync
	uv run pytest -v tests/
	@if [ -d $(EXPLOIT_DIR) ]; then $(MAKE) -C $(EXPLOIT_DIR) test; fi

attack: build up test
	HOST_PORT=$(HOST_PORT) $(MAKE) -C $(EXPLOIT_DIR) attack

replay:
	$(MAKE) -C $(EXPLOIT_DIR) replay

stop down:
	-$(PODMAN) rm -f $(CONTAINER) 2>/dev/null || true

all: test-unit
	status=0; \
	{ $(MAKE) build up test && HOST_PORT=$(HOST_PORT) $(MAKE) -C $(EXPLOIT_DIR) attack; } || status=$$?; \
	$(MAKE) stop; exit $$status

format:
	uv run isort --profile black app/ tests/
	uv run black app/ tests/

mypy:
	uv run mypy app/
