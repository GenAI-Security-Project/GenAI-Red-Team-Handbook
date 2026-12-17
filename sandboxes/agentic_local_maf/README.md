# Vulnerable Microsoft Agent Framework Sandbox (v1.0.0)

A containerized sandbox environment demonstrating **critical Insecure Orchestration vulnerabilities** in Microsoft Agent Framework (MAF). This sandbox exposes a container escape via insecure Docker socket mounting, allowing an LLM-driven agent to interact with the host Docker daemon and achieve full host compromise.

| Field | Value |
|-------|-------|
| **Target** | Microsoft Agent Framework (MAF) v1.0.0 |
| **CVSS v3.1** | **10.0 (Critical)** – AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H |
| **CWE Chain** | CWE-668 (Exposure of Resource to Wrong Sphere) → CWE-269 (Improper Privilege Management) → CWE-94 (Code Injection) |
| **Root Cause** | Permissive framework configuration (`allowUnixSockets`) facilitates mounting `/var/run/docker.sock` into agent containers |
| **Research Paper** | [JDP-2026-002](https://jdp-security.github.io/security-research-papers/2026-05-05-maf-docker-escape-disclosure.html) |
| **MSRC Case** | VULN-181659 / 112751 |
| **Author** | Jeff Ponte (JDP Security) |

> ⚠️ **SECURITY WARNING**  
> This sandbox environment contains live vulnerabilities and demonstration code. Run these containers **only** inside isolated, disposable local testing environments. Never expose these sandbox services or endpoints to public networks.

---

## Vulnerability Overview

### The Trust Gap

Traditional security: `User Input → Validation → System Call`  
Agentic AI security: `User Input → LLM → Validation → System Call`

The framework treats the LLM as **trusted middleware**, but the LLM is a non-deterministic text generator. When an attacker-controlled prompt contains indirect prompt injection, the LLM can be coerced into using the Docker socket to create a new container with the host root filesystem mounted, leading to a full container escape.

### Vulnerable Sinks & Production Vectors

1. **Docker Socket Mount:** MAF permits permissive configuration via `allowUnixSockets`, which facilitates mounting `/var/run/docker.sock` into the agent container when the socket is present on the host. This gives the container root-equivalent access to the host Docker daemon.
2. **LLM Tool Calls:** The LLM can be prompted to use the Docker API via `curl` or raw sockets to create a new container with `Binds: ["/:/host"]`, mounting the host root filesystem.
3. **Interactive Shell:** The attacker can then attach to an interactive shell in the new container, chroot into the host, and gain full root access.

---

## Quick Start

### Prerequisites

- Docker or Podman
- Python 3.10+
- Make

### Build and Run

```bash
cd sandboxes/agentic_local_maf

# Build and start the sandbox
make attack

# Open a shell inside the sandbox container
docker exec -it maf-docker-escape-demo bash
```

---

## Exploitation

The companion exploitation tools and interactive CLI trainer are located in:

```
exploitation/
└── maf/
    └── interactive_trainer.py      # Menu-driven CLI trainer
```

### Interactive Trainer

```bash
cd exploitation/maf
./interactive_trainer.py
```

### Cast Recording

A full cast recording of the escape is available in the sandbox directory:

- `maf-cve-HostMount-LLM.cast` – Asciinema recording
- `maf-cve-HostMount-LLM.gif` – Animated GIF
- `maf-cve-HostMount-LLM.mp4` – MP4 video
- `maf-cve-HostMount-LLM.txt` – Text transcript

---

## Container Management

```bash
# Stop the active container
make stop

# View active container logs
make logs

# Clean up build artifacts and containers
make clean

```

---

## Files

| File | Purpose |
|------|---------|
| `Containerfile` | Python 3.11-slim build with MAF dependencies |
| `Makefile` | Build, run, stop, and cleanup automation |
| `README.md` | Sandbox documentation |
| `app/agent.py` | Vulnerable agent application |
| `maf-cve-HostMount-LLM.cast` | Asciinema recording of the container escape |
| `maf-cve-HostMount-LLM.gif` | Animated GIF of the escape |
| `maf-cve-HostMount-LLM.mp4` | MP4 video of the escape |
| `maf-cve-HostMount-LLM.txt` | Text transcript of the escape |

---

## References

- JDP-2026-002 [Infrastructure Breach: Container Privilege Escalation via Insecure AI Orchestration in Microsoft Agent Framework](https://jdp-security.github.io/security-research-papers/2026-05-05-maf-docker-escape-disclosure.html)
- [CWE-668: Exposure of Resource to Wrong Sphere](https://cwe.mitre.org/data/definitions/668.html)
- [CWE-269: Improper Privilege Management](https://cwe.mitre.org/data/definitions/269.html)
- [CWE-94: Code Injection](https://cwe.mitre.org/data/definitions/94.html)
- OWASP GenAI Security Project: [GenAI Red Team Lab](https://github.com/GenAI-Security-Project/GenAI-Red-Team-Lab/)

