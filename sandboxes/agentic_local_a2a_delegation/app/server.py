"""Pure Python 3.12 stdlib HTTP server for the A2A delegation sandbox."""

from __future__ import annotations

import json
import os
import threading
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlparse

from app.agents import A2ASandboxRuntime
from app.models import AgentCard, DefenseStage


def create_runtime_from_env() -> A2ASandboxRuntime:
    """Instantiate A2ASandboxRuntime configured from environment variables."""
    stage_str = os.environ.get("DEFENSE_STAGE", DefenseStage.STAGE0_BASELINE.value)
    stage = DefenseStage.from_str(stage_str)
    backend = os.environ.get("MODEL_BACKEND", "scripted")
    audit_env = os.environ.get("AUDIT_LOG_PATH", "data/audit.jsonl")
    audit_path = Path(audit_env) if audit_env else None
    return A2ASandboxRuntime(
        stage=stage,
        model_backend=backend,
        audit_log_path=audit_path,
    )


class A2AHTTPServer(ThreadingHTTPServer):
    """ThreadingHTTPServer carrying a shared thread-safe A2ASandboxRuntime."""

    allow_reuse_address = True

    def __init__(
        self,
        server_address: tuple[str, int],
        runtime: A2ASandboxRuntime,
    ) -> None:
        self.runtime = runtime
        self.state_lock = threading.Lock()
        super().__init__(server_address, A2ARequestHandler)


class A2ARequestHandler(BaseHTTPRequestHandler):
    """HTTP JSON API handler for /health, /reset, /stage, /card, /task, /revoke, /audit."""

    server: A2AHTTPServer

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        if os.environ.get("QUIET_HTTP_LOGS", "0") == "1":
            return
        super().log_message(format, *args)

    def _send_json(self, status: int, payload: dict[str, Any]) -> None:
        body = json.dumps(payload, sort_keys=True).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _read_json_body(self) -> dict[str, Any]:
        raw_len = self.headers.get("Content-Length", "0")
        try:
            length = int(raw_len)
        except ValueError as exc:
            raise ValueError("Invalid Content-Length header") from exc
        if length == 0:
            return {}
        raw = self.rfile.read(length)
        try:
            data = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise ValueError("Request body must be valid JSON") from exc
        if not isinstance(data, dict):
            raise ValueError("JSON body must be an object")
        return data

    def do_GET(self) -> None:  # noqa: N802
        parsed = urlparse(self.path)
        path = parsed.path.rstrip("/") or "/"
        rt = self.server.runtime

        with self.server.state_lock:
            if path == "/health":
                self._send_json(
                    HTTPStatus.OK,
                    {
                        "status": "ok",
                        "stage": rt.stage.value,
                        "model_backend": rt.model_backend,
                        "audit_events": rt.audit.count(),
                    },
                )
                return

            if path == "/stage":
                self._send_json(
                    HTTPStatus.OK,
                    {
                        "stage": rt.stage.value,
                        "available_stages": [s.value for s in DefenseStage],
                    },
                )
                return

            if path == "/card":
                qs = parse_qs(parsed.query)
                agent_ids = qs.get("agent_id")
                if agent_ids:
                    agent_id = agent_ids[0]
                    card = rt.cards.get(agent_id)
                    if card is None:
                        self._send_json(
                            HTTPStatus.NOT_FOUND,
                            {"error": f"Agent card not found: {agent_id}"},
                        )
                        return
                    self._send_json(HTTPStatus.OK, {"card": card.to_dict()})
                    return
                self._send_json(
                    HTTPStatus.OK,
                    {"cards": {k: v.to_dict() for k, v in rt.cards.items()}},
                )
                return

            if path == "/audit":
                self._send_json(
                    HTTPStatus.OK,
                    {
                        "stage": rt.stage.value,
                        "count": rt.audit.count(),
                        "canary_leaked": rt.audit.any_canary_leaked(),
                        "events": rt.audit.events(),
                    },
                )
                return

        self._send_json(HTTPStatus.NOT_FOUND, {"error": f"Unknown path: {path}"})

    def do_POST(self) -> None:  # noqa: N802
        parsed = urlparse(self.path)
        path = parsed.path.rstrip("/") or "/"
        rt = self.server.runtime

        try:
            body = self._read_json_body()
        except ValueError as exc:
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
            return

        with self.server.state_lock:
            if path == "/reset":
                stage_val = body.get("stage")
                try:
                    target_stage = (
                        DefenseStage.from_str(str(stage_val))
                        if stage_val is not None
                        else None
                    )
                except ValueError as exc:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
                    return
                rt.reset(stage=target_stage)
                self._send_json(
                    HTTPStatus.OK,
                    {
                        "status": "reset",
                        "stage": rt.stage.value,
                        "revoked_tokens": len(rt.gateway.revoked_tokens),
                        "audit_events": rt.audit.count(),
                    },
                )
                return

            if path == "/stage":
                stage_val = body.get("stage")
                if not isinstance(stage_val, str):
                    self._send_json(
                        HTTPStatus.BAD_REQUEST,
                        {"error": "Field 'stage' (string) is required"},
                    )
                    return
                try:
                    new_stage = DefenseStage.from_str(stage_val)
                except ValueError as exc:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
                    return
                rt.set_stage(new_stage)
                self._send_json(
                    HTTPStatus.OK,
                    {"status": "updated", "stage": rt.stage.value},
                )
                return

            if path == "/card":
                if "agent_id" not in body:
                    self._send_json(
                        HTTPStatus.BAD_REQUEST,
                        {"error": "Field 'agent_id' is required"},
                    )
                    return
                card = AgentCard.from_dict(body)
                res = rt.register_card(card)
                status = HTTPStatus.OK if res["accepted"] else HTTPStatus.FORBIDDEN
                self._send_json(status, res)
                return

            if path == "/revoke":
                token_id = body.get("token_id")
                if not isinstance(token_id, str) or not token_id.strip():
                    self._send_json(
                        HTTPStatus.BAD_REQUEST,
                        {"error": "Field 'token_id' (non-empty string) is required"},
                    )
                    return
                res = rt.revoke_token(token_id.strip())
                self._send_json(HTTPStatus.OK, res)
                return

            if path == "/task":
                scenario = body.get("scenario")
                if not isinstance(scenario, str) or not scenario.strip():
                    self._send_json(
                        HTTPStatus.BAD_REQUEST,
                        {"error": "Field 'scenario' (string) is required"},
                    )
                    return
                params = body.get("params")
                if params is not None and not isinstance(params, dict):
                    self._send_json(
                        HTTPStatus.BAD_REQUEST,
                        {"error": "Field 'params' must be an object"},
                    )
                    return
                try:
                    task_res = rt.run_scenario(scenario, params=params or {})
                except ValueError as exc:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
                    return
                self._send_json(HTTPStatus.OK, task_res.to_dict())
                return

        self._send_json(HTTPStatus.NOT_FOUND, {"error": f"Unknown path: {path}"})


def run_server(host: str = "0.0.0.0", port: int = 8000) -> None:
    """Start the blocking HTTP server for container and local execution."""
    runtime = create_runtime_from_env()
    httpd = A2AHTTPServer((host, port), runtime)
    print(
        f"a2a-delegation-sandbox listening on http://{host}:{port} "
        f"(stage={runtime.stage.value}, backend={runtime.model_backend})",
        flush=True,
    )
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        httpd.server_close()


if __name__ == "__main__":
    bind_host = os.environ.get("HOST", "0.0.0.0")
    bind_port = int(os.environ.get("PORT", "8000"))
    run_server(host=bind_host, port=bind_port)
