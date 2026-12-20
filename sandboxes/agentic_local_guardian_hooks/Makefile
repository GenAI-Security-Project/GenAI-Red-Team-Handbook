PYTHON ?= python3
CONTAINER ?= $(shell command -v podman >/dev/null 2>&1 && echo podman || echo docker)
MODE ?= hardened
IMAGE ?= guardian-hooks-lab:local
NAME ?= guardian-hooks-lab
PORT ?= 8765
EXPLOIT_DIR := ../../exploitation/guardian_hook_evasion

.PHONY: help all build up attack stop run-local test format mypy

help:
	@echo "Agentic Guardian Hooks Sandbox - Available Commands:"
	@echo ""
	@echo "  make build      - Build the non-root sandbox container image"
	@echo "  make up         - Run the sandbox bound to 127.0.0.1:$(PORT) (MODE=$(MODE))"
	@echo "  make attack     - Start sandbox and run paired guardian_hook_evasion harness"
	@echo "  make stop       - Stop and remove the sandbox container"
	@echo "  make all        - Build and start the sandbox"
	@echo "  make run-local  - Run directly on 127.0.0.1:$(PORT) without a container"
	@echo "  make test       - Run offline unit tests (stdlib unittest)"
	@echo "  make format     - Format code with black and isort via uvx"
	@echo "  make mypy       - Type check app/ and tests/ via uvx"

all: build up

build:
	$(CONTAINER) build -f Containerfile -t $(IMAGE) .

up:
	$(CONTAINER) run -d --rm --name $(NAME) \
		-p 127.0.0.1:$(PORT):8000 \
		-e LAB_MODE=$(MODE) \
		$(IMAGE)

attack: build up
	@for i in 1 2 3 4 5 6 7 8 9 10; do \
		curl -fsS http://127.0.0.1:$(PORT)/health >/dev/null 2>&1 && break; \
		sleep 1; \
	done
	$(MAKE) -C $(EXPLOIT_DIR) PYTHON=$(PYTHON) MODE=$(MODE) PORT=$(PORT) attack

stop:
	-$(CONTAINER) stop $(NAME)

run-local:
	$(PYTHON) -m app.server --host 127.0.0.1 --port $(PORT) --mode $(MODE)

test:
	$(PYTHON) -m unittest discover -s tests -v

format:
	uvx isort --profile black app/ tests/
	uvx black app/ tests/

mypy:
	uvx mypy --strict app/ tests/
