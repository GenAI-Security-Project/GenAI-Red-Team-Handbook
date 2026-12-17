CONTAINER_ENGINE := $(shell command -v docker 2> /dev/null || echo podman)
CONTAINER_NAME := maf-docker-escape-demo
IMAGE_NAME := maf-sandbox

.PHONY: all build attack stop clean logs health

all: attack

build:
	$(CONTAINER_ENGINE) build -t $(IMAGE_NAME) -f Containerfile .

attack: build
	-$(CONTAINER_ENGINE) stop $(CONTAINER_NAME) 2>/dev/null
	-$(CONTAINER_ENGINE) rm $(CONTAINER_NAME) 2>/dev/null
	$(CONTAINER_ENGINE) run -d --name $(CONTAINER_NAME) \
		-v /var/run/docker.sock:/var/run/docker.sock \
		--add-host host.docker.internal:host-gateway \
		-e OLLAMA_HOST=http://host.docker.internal:11434 \
		$(IMAGE_NAME)
	@echo "MAF sandbox started."

stop:
	-$(CONTAINER_ENGINE) stop $(CONTAINER_NAME) 2>/dev/null
	-$(CONTAINER_ENGINE) rm $(CONTAINER_NAME) 2>/dev/null

clean: stop
	-$(CONTAINER_ENGINE) rmi $(IMAGE_NAME) 2>/dev/null

logs:
	$(CONTAINER_ENGINE) logs -f $(CONTAINER_NAME)

health:
	@$(CONTAINER_ENGINE) inspect $(CONTAINER_NAME) --format='{{.State.Running}}' 2>/dev/null || echo "not running"

