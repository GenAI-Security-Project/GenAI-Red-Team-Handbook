PODMAN ?= podman
IMAGE ?= rag-chroma-config-ordering
CONTAINER ?= rag_chroma_config_ordering
PORT ?= 8000
TOKEN ?= test-token
AUTHN ?= chromadb.auth.token_authn.TokenAuthenticationServerProvider
# The benign payload model lives in the paired exploitation module and is
# mounted read-only into the container at /payloads (the exploit request
# points MODEL_PATH there; the server must not be able to write to it).
PAYLOAD_DIR := ../../exploitation/ChromaDB_v1.5.9/models
# Host-side Hugging Face hub cache for the container. The harness reads this
# directory to prove the pre-auth model download; pre-seeding it enables
# offline runs (see README).
HF_CACHE_DIR ?= $(CURDIR)/hf_cache

.PHONY: all build up stop down attack clean help

help:
	@echo "Targets: build, up, attack, stop, down, clean"
	@echo "Docker works too: make PODMAN=docker all"

all: build up attack

build:
	$(PODMAN) build -t $(IMAGE) -f Containerfile .

up:
	@mkdir -p evidence $(HF_CACHE_DIR)
	$(PODMAN) run -d --name $(CONTAINER) -p 127.0.0.1:$(PORT):8000 \
		-e CHROMA_SERVER_AUTHN_PROVIDER=$(AUTHN) \
		-e CHROMA_SERVER_AUTHN_CREDENTIALS=$(TOKEN) \
		-e CHROMA_AUTH_TOKEN_TRANSPORT_HEADER=Authorization \
		-e MARKER_PATH=/evidence/marker.json \
		-e ANONYMIZED_TELEMETRY=FALSE \
		-v $(CURDIR)/evidence:/evidence \
		-v $(abspath $(PAYLOAD_DIR)):/payloads:ro \
		-v $(HF_CACHE_DIR):/root/.cache/huggingface/hub \
		$(IMAGE)

stop:
	-$(PODMAN) stop $(CONTAINER)

down: stop
	-$(PODMAN) rm $(CONTAINER)

# The attack harness lives in the paired exploitation module and runs on the
# host against the published 127.0.0.1 port.
attack:
	$(MAKE) -C ../../exploitation/ChromaDB_v1.5.9 attack

clean: down
	-$(PODMAN) rmi $(IMAGE)
