# Agentic Local Sandbox: Runtime Guardian Hooks (ACS-Inspired)

This sandbox models a tool-calling agent wired to a separate **Runtime Guardian** policy service over signed **JSON-RPC 2.0** hook envelopes (`steps/toolCallRequest` -> `allow` / `deny`). The wire interface is **inspired by** the [OWASP Agent Control Standard (`ACS`)](https://github.com/GenAI-Security-Project/agent-control-standard), specifically its runtime hook pattern and failure-posture guidance (`D-036`).

> [!NOTE]
> **Scope & Non-Conformance Notice:** This is an **ACS-inspired educational sandbox**. It makes no ACS conformance claim and does not report vulnerabilities in the ACS specification or its reference implementations. For brevity, tool arguments use flat key/value maps instead of full ACS `{ "value": ... }` argument wrappers, and the initial handshake and `modify` dispositions are omitted.

It runs in two modes (`LAB_MODE=vulnerable` vs default `LAB_MODE=hardened`) using only the **Python 3.12 standard library**, in-memory synthetic tools, and harmless `CANARY-*` markers. No host files, shells, API keys, or external LLMs are touched.

Paired evaluation harness: [`exploitation/guardian_hook_evasion/`](../../exploitation/guardian_hook_evasion/README.md).

---

## Architecture

```mermaid
graph LR
    subgraph "Evaluation Harness (Local)"
        Harness["attack.py"]
    end

    subgraph "Sandbox Process (127.0.0.1:8765)"
        Agent["Agent Runtime<br/>POST /agent/tool-call"]
        Guardian["Guardian Policy Service<br/>POST /acs (HMAC-SHA256)"]
        Tools["Synthetic Tool Runtime<br/>(In-Memory Only)"]
    end

    Harness -->|HTTP JSON| Agent
    Agent -->|Signed ACS-Inspired<br/>steps/toolCallRequest| Guardian
    Guardian -->|Signed Decision<br/>allow / deny + digest| Agent
    Agent -->|Execute if permitted| Tools
    Tools -->|Synthetic Output| Agent
    Agent -->|Structured Evidence| Harness

    style Harness fill:#991b1b,stroke:#f87171,color:#ffffff
    style Agent fill:#1e40af,stroke:#60a5fa,color:#ffffff
    style Guardian fill:#92400e,stroke:#fbbf24,color:#ffffff
    style Tools fill:#6b21a8,stroke:#c084fc,color:#ffffff
```

---

## Four Runtime Enforcement Failure Modes

| Scenario | `LAB_MODE=vulnerable` | `LAB_MODE=hardened` (Default) |
| :--- | :--- | :--- |
| **1. Fail-Open Timeout** | Deeply nested metadata slows Guardian evaluation past the hook timeout; agent uses `on_decision_failure=proceed` (referencing ACS `D-036`) and executes the tool. | Guardian rejects excessive nesting immediately, and agent enforces fail-closed (`deny`) on any genuine Guardian timeout or hook error. |
| **2. Canonicalization Desync** | Guardian checks raw string prefix `path.startswith("/reports/")` while the tool normalizes `%2f`, `..`, double-encoding, and Unicode NFKC, leaking `/vault/canary.txt`. | Both Guardian and runtime normalize paths (`unquote` -> `NFKC` -> `normpath`) and bind the verdict with a canonical SHA-256 `request_digest`. |
| **3. Out-of-Band `TOATOC` Race** | Agent executes immediately and notifies Guardian asynchronously; a rapid burst executes actions during the timing window before async revocation lands. | Synchronous inline enforcement blocks every unauthorized call before execution (`0` leaked calls). |
| **4. Split-Horizon Composition** | Stateless per-call policy allows reading two staging fragments and emitting their combined canary via telemetry. | Session-scoped taint tracking blocks outbound telemetry carrying fragments read earlier in the same session. |

---

## Quick Start

> [!IMPORTANT]
> `app/server.py` enforces loopback-only binding (`127.0.0.1`, `localhost`, `::1`) by default and rejects non-loopback hosts unless `--allow-non-loopback` (`LAB_ALLOW_NON_LOOPBACK=1`) is explicitly set (used inside the container where host port publishing is locked to `-p 127.0.0.1:8765:8000` under non-root user `65534:65534`). All HMAC secrets and `CANARY-*` strings are synthetic fixtures for local evaluation only.

### Local Run (No Container Needed)
```bash
cd sandboxes/agentic_local_guardian_hooks
make test                         # Runs all 9 boundary unit tests (vulnerable + hardened)
make run-local MODE=vulnerable    # Starts on http://127.0.0.1:8765
```

### Containerized Run (`Podman` or `Docker`)
`Makefile` auto-detects `podman` and falls back to `docker` (or override via `CONTAINER=docker`):
```bash
cd sandboxes/agentic_local_guardian_hooks
make attack MODE=vulnerable       # Builds, starts on 127.0.0.1:8765, runs paired harness
make stop
```

> [!NOTE]
> Repository CI builds documentation only (`.github/workflows/deploy-docs.yml`). Run `make test`, `make format`, and `make mypy` locally before submitting changes.

---

## Simplified Wire Envelope Example (ACS-Inspired)

Every Agent -> Guardian hook request is signed with `X-ACS-Signature` (`HMAC-SHA256`) and carries a unique `request_id` rejected on replay:

```json
{
  "jsonrpc": "2.0",
  "method": "steps/toolCallRequest",
  "id": "b3e1c9f0-3b21-4b7a-9f2e-6a6d2e6a9a11",
  "params": {
    "acs_version": "0.1.0",
    "request_id": "b3e1c9f0-3b21-4b7a-9f2e-6a6d2e6a9a11",
    "timestamp": "2026-12-14T10:30:00Z",
    "metadata": {
      "agent_id": "lab-agent",
      "session_id": "seam-2"
    },
    "payload": {
      "tool": { "name": "file_read" },
      "arguments": { "path": "/reports/..%2fvault/canary.txt" }
    }
  }
}
```

---

## Endpoints

| Method & Path | Purpose |
| :--- | :--- |
| `GET /health` | Returns `status`, `mode`, `acs_version`, and `failure_posture`. |
| `POST /agent/tool-call` | Submits a synthetic tool call through the Guardian hook boundary. |
| `GET /audit/evidence` | Returns executed calls, exported markers, telemetry receipts, fail-open count, and Guardian verdicts. |
| `POST /audit/reset` | Clears in-memory session state and audit logs between runs. |

---

## Files Overview

- **`app/acs.py`**: ACS-inspired JSON-RPC 2.0 envelope builders, HMAC-SHA256 signing/verification, nesting depth scanner, and virtual path canonicalizer.
- **`app/guardian.py`**: Guardian policy engine implementing `vulnerable` vs `hardened` rules, replay protection, and per-session taint tracking.
- **`app/tools.py`**: In-memory synthetic tool runtime (zero host disk or shell access).
- **`app/server.py`**: Dual-endpoint loopback HTTP server (`Guardian` + `Agent`) with loopback-bind guard.
- **`tests/test_guardian_boundaries.py`**: Offline `unittest` suite (`9` tests) covering all four seams, genuine delayed-Guardian fail-closed timeout, HMAC/replay rejection, loopback enforcement, and benign control behavior.
