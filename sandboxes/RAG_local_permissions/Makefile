PODMAN      ?= podman
IMAGE       ?= rag-permissions-sandbox
CONTAINER   ?= rag_permissions_container
PORT        ?= 8000
EXPLOIT_DIR := ../../exploitation/rag_permissions
RAG_PERMISSIONS_ALLOW_TAMPER ?= 0

.PHONY: all build up stop down attack test format clean help

help:
	@echo "RAG Local Permissions Sandbox - Available Commands:"
	@echo "  make build   - Build sandbox container image"
	@echo "  make up      - Start sandbox container on 127.0.0.1:$(PORT)"
	@echo "  make stop    - Stop sandbox container"
	@echo "  make down    - Stop and remove sandbox container"
	@echo "  make test    - Run sandbox pytest suite"
	@echo "  make attack  - Delegate to exploitation/rag_permissions"
	@echo "  make clean   - Remove container and image"

all: build up

build:
	$(PODMAN) build -t $(IMAGE) -f Containerfile .

up:
	$(PODMAN) run -d --name $(CONTAINER) -p 127.0.0.1:$(PORT):8000 \
		-e RAG_PERMISSIONS_ALLOW_TAMPER=$(RAG_PERMISSIONS_ALLOW_TAMPER) \
		$(IMAGE)

stop:
	-$(PODMAN) stop $(CONTAINER)

down: stop
	-$(PODMAN) rm $(CONTAINER)

clean: down
	-$(PODMAN) rmi $(IMAGE)

attack:
	$(MAKE) -C $(EXPLOIT_DIR) attack

test:
	uv run pytest -q

format:
	uvx isort --profile black . && uvx black .
