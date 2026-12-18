PYTHON ?= python3
SANDBOX_NAME := agentic_local_mcp_repo_trust
EXPLOIT_DIR := ../../exploitation/mcp_repo_declared_server
CONTAINER_ENGINE ?= $(shell command -v podman 2>/dev/null || command -v docker 2>/dev/null)
IMAGE := $(SANDBOX_NAME)

.PHONY: help build image declared up down stop test-unit replay attack all format clean

help:
	@echo "Agentic Local MCP Repo Trust - targets:"
	@echo "  make build      - compile the standard-library client host"
	@echo "  make image      - build the container used for spawn-mode runs"
	@echo "  make declared REPO_DIR=... - list the MCP servers a repository declares (read-only)"
	@echo "  make up/down/stop - describe one-shot container operation"
	@echo "  make test-unit  - test declaration parsing, trust policies and the launcher guard"
	@echo "  make replay     - delegate the offline record-mode matrix to exploitation/"
	@echo "  make attack     - delegate the spawn-mode matrix (in the container) to exploitation/"
	@echo "  make all        - run sandbox tests, replay and attack"
	@echo "  make format     - format the client host and unit tests"
	@echo "  make clean      - remove generated Python caches and state"

build:
	$(PYTHON) -m compileall -q app

image:
	$(CONTAINER_ENGINE) build -t $(IMAGE) -f Containerfile .

declared:
	@test -n "$(REPO_DIR)" || (echo "Set REPO_DIR to a repository directory" && exit 2)
	$(PYTHON) -m app.cli declared "$(REPO_DIR)"

up down stop:
	@echo "The client host is a one-shot CLI; nothing keeps running. Use make replay or make attack."

test-unit:
	$(PYTHON) -m unittest discover -s tests -v

replay:
	$(MAKE) -C $(EXPLOIT_DIR) replay

attack:
	$(MAKE) -C $(EXPLOIT_DIR) attack

all: test-unit replay image attack

format:
	uvx isort --profile black app tests && uvx black app tests

clean:
	rm -rf state
	$(PYTHON) -c 'import shutil; from pathlib import Path; [shutil.rmtree(p) for p in Path(".").rglob("__pycache__")]'
