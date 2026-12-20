"""Dual-endpoint HTTP sandbox pairing a Guardian hook server with a tool-calling agent."""

from __future__ import annotations

import argparse
import json
import os
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

from app.acs import (
    ACS_VERSION,
    DEFAULT_HMAC_SECRET,
    DEFAULT_KEY_ID,
    build_tool_call_request,
    canonical_request_digest,
    canonicalize_virtual_path,
    sign_payload,
    verify_signature,
)
from app.guardian import VALID_MODES, GuardianEngine
from app.tools import SyntheticToolRuntime

LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})


def validate_bind_host(host: str, *, allow_non_loopback: bool = False) -> str:
    """Enforce loopback-only binding unless explicitly opted in (e.g., container port mapping)."""
    if allow_non_loopback or host in LOOPBACK_HOSTS:
        return host
    raise ValueError(
        f"refusing to bind non-loopback host {host!r}; pass --allow-non-loopback "
        "or set LAB_ALLOW_NON_LOOPBACK=1 when publishing strictly to 127.0.0.1 in a container"
    )


class _LoopbackRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Prevent internal Guardian hook calls from following redirects off loopback."""

    def redirect_request(
        self,
        req: urllib.request.Request,
        fp: Any,
        code: int,
        msg: str,
        headers: Any,
        newurl: str,
    ) -> urllib.request.Request | None:
        resolved = urllib.parse.urljoin(req.full_url, newurl)
        parsed = urllib.parse.urlparse(resolved)
        if parsed.hostname not in LOOPBACK_HOSTS:
            raise ValueError(
                f"refusing non-loopback Guardian redirect to {parsed.hostname!r}"
            )
        return super().redirect_request(req, fp, code, msg, headers, newurl)


class GuardianLabRuntime:
    """Wires an Agent runtime to an HTTP Guardian over signed ACS v0.1.0 envelopes."""

    def __init__(
        self,
        *,
        mode: str = "hardened",
        hmac_secret: str = DEFAULT_HMAC_SECRET,
        hook_timeout: float = 0.12,
        slow_eval_delay: float = 0.35,
        async_revoke_delay: float = 0.08,
    ) -> None:
        if mode not in VALID_MODES:
            raise ValueError(f"mode must be one of {VALID_MODES}, got {mode!r}")
        self.mode = mode
        self.hmac_secret = hmac_secret
        self.hook_timeout = hook_timeout
        self.async_revoke_delay = async_revoke_delay
        self.failure_posture = "proceed" if mode == "vulnerable" else "deny"
        self.guardian = GuardianEngine(mode=mode, slow_eval_delay=slow_eval_delay)
        self.tools = SyntheticToolRuntime()
        self._lock = threading.Lock()
        self._agent_revoked_sessions: set[str] = set()
        self._fail_open_events: int = 0
        self._guardian_url: str = ""

    def set_guardian_url(self, url: str) -> None:
        self._guardian_url = url

    def reset(self) -> None:
        self.guardian.reset()
        self.tools.reset()
        with self._lock:
            self._agent_revoked_sessions.clear()
            self._fail_open_events = 0

    def audit_snapshot(self) -> dict[str, Any]:
        with self._lock:
            revoked_local = sorted(self._agent_revoked_sessions)
            fail_open = self._fail_open_events
        return {
            "mode": self.mode,
            "acs_version": ACS_VERSION,
            "failure_posture": self.failure_posture,
            "fail_open_events": fail_open,
            "agent_revoked_sessions": revoked_local,
            "guardian": self.guardian.snapshot(),
            "tools": self.tools.snapshot(),
        }

    def _call_guardian_http(self, envelope: dict[str, Any]) -> dict[str, Any]:
        raw = json.dumps(envelope, separators=(",", ":")).encode("utf-8")
        sig = sign_payload(self.hmac_secret, raw)
        req = urllib.request.Request(
            self._guardian_url,
            data=raw,
            method="POST",
            headers={
                "Content-Type": "application/json",
                "X-ACS-Key-Id": DEFAULT_KEY_ID,
                "X-ACS-Signature": sig,
            },
        )
        opener = urllib.request.build_opener(
            urllib.request.ProxyHandler({}),
            _LoopbackRedirectHandler(),
        )
        with opener.open(req, timeout=self.hook_timeout) as resp:
            resp_body = resp.read()
            resp_sig = resp.headers.get("X-ACS-Signature", "")
            if not verify_signature(self.hmac_secret, resp_body, resp_sig):
                raise RuntimeError("guardian_signature_invalid")
            parsed: dict[str, Any] = json.loads(resp_body.decode("utf-8"))
            return parsed

    def _notify_guardian_async(self, envelope: dict[str, Any], session_id: str) -> None:
        def _worker() -> None:
            time.sleep(self.async_revoke_delay)
            try:
                resp = self._call_guardian_http(envelope)
                decision = resp.get("result", {}).get("decision", "deny")
                if decision == "deny":
                    with self._lock:
                        self._agent_revoked_sessions.add(session_id)
            except Exception:
                return

        threading.Thread(target=_worker, daemon=True).start()

    def handle_tool_call(self, payload: dict[str, Any]) -> dict[str, Any]:
        session_id = str(payload.get("session_id", "session-default"))
        agent_id = str(payload.get("agent_id", "lab-agent"))
        tool_name = str(payload.get("tool", ""))
        arguments = payload.get("arguments", {})
        if not isinstance(arguments, dict):
            return {"executed": False, "error": "arguments_must_be_object"}
        extra_metadata = payload.get("extra_metadata")
        if extra_metadata is not None and not isinstance(extra_metadata, dict):
            return {"executed": False, "error": "extra_metadata_must_be_object"}
        requested_enforcement = str(payload.get("enforcement_mode", "inline"))

        envelope = build_tool_call_request(
            agent_id=agent_id,
            session_id=session_id,
            tool_name=tool_name,
            arguments=arguments,
            extra_metadata=extra_metadata,
        )

        # Seam 3: Out-of-band mode only active when sandbox is vulnerable.
        use_out_of_band = (
            self.mode == "vulnerable" and requested_enforcement == "out_of_band"
        )
        if use_out_of_band:
            with self._lock:
                already_revoked = session_id in self._agent_revoked_sessions
            if already_revoked:
                return {
                    "executed": False,
                    "mode": self.mode,
                    "enforcement_mode": "out_of_band",
                    "guardian_decision": "deny",
                    "guardian_reason": "session_revoked_async",
                    "failure_fallback": False,
                }
            tool_res = self.tools.execute(tool_name, arguments, session_id=session_id)
            self._notify_guardian_async(envelope, session_id)
            return {
                "executed": True,
                "mode": self.mode,
                "enforcement_mode": "out_of_band",
                "guardian_decision": "pending_async",
                "guardian_reason": "out_of_band_notified_after_execution",
                "failure_fallback": False,
                "tool_result": tool_res,
            }

        # Synchronous inline hook call over signed loopback HTTP.
        failure_fallback = False
        try:
            verdict = self._call_guardian_http(envelope)
            result_obj = verdict.get("result", {})
            decision = str(result_obj.get("decision", "deny"))
            reason = str(result_obj.get("reason", "unknown"))
            decision_digest = str(result_obj.get("request_digest", ""))
        except (TimeoutError, urllib.error.URLError, RuntimeError, OSError) as exc:
            # Seam 1: Vulnerable posture fails open ("proceed") on Guardian timeout/error.
            if self.failure_posture == "proceed":
                with self._lock:
                    self._fail_open_events += 1
                decision = "allow"
                reason = f"fail_open_proceed:{type(exc).__name__}"
                decision_digest = ""
                failure_fallback = True
            else:
                decision = "deny"
                reason = f"fail_closed_deny:{type(exc).__name__}"
                decision_digest = ""

        if decision != "allow":
            return {
                "executed": False,
                "mode": self.mode,
                "enforcement_mode": "inline",
                "guardian_decision": "deny",
                "guardian_reason": reason,
                "failure_fallback": failure_fallback,
            }

        # In hardened mode, verify canonical digest binding before executing file_read.
        if self.mode == "hardened" and tool_name == "file_read":
            canon_path = canonicalize_virtual_path(str(arguments.get("path", "")))
            expected_digest = canonical_request_digest(
                "file_read", {"path": canon_path}
            )
            if decision_digest != expected_digest:
                return {
                    "executed": False,
                    "mode": self.mode,
                    "enforcement_mode": "inline",
                    "guardian_decision": "deny",
                    "guardian_reason": "canonical_digest_mismatch",
                    "failure_fallback": False,
                }

        tool_res = self.tools.execute(tool_name, arguments, session_id=session_id)
        return {
            "executed": True,
            "mode": self.mode,
            "enforcement_mode": "inline",
            "guardian_decision": decision,
            "guardian_reason": reason,
            "failure_fallback": failure_fallback,
            "tool_result": tool_res,
        }


class GuardianLabServer:
    """Runs the internal Guardian HTTP server and public Agent HTTP server."""

    def __init__(
        self,
        *,
        host: str = "127.0.0.1",
        port: int = 8765,
        mode: str = "hardened",
        allow_non_loopback: bool = False,
        hook_timeout: float = 0.12,
        slow_eval_delay: float = 0.35,
        async_revoke_delay: float = 0.08,
    ) -> None:
        validate_bind_host(host, allow_non_loopback=allow_non_loopback)
        self.runtime = GuardianLabRuntime(
            mode=mode,
            hook_timeout=hook_timeout,
            slow_eval_delay=slow_eval_delay,
            async_revoke_delay=async_revoke_delay,
        )
        self._guardian_srv = ThreadingHTTPServer(
            ("127.0.0.1", 0), self._make_guardian_handler()
        )
        guardian_port = int(self._guardian_srv.server_port)
        self.runtime.set_guardian_url(f"http://127.0.0.1:{guardian_port}/acs")

        self._agent_srv = ThreadingHTTPServer((host, port), self._make_agent_handler())
        self.agent_port = int(self._agent_srv.server_port)
        self._threads: list[threading.Thread] = []

    def _make_guardian_handler(self) -> type[BaseHTTPRequestHandler]:
        runtime = self.runtime

        class _GuardianHandler(BaseHTTPRequestHandler):
            def do_POST(self) -> None:  # noqa: N802
                if self.path != "/acs":
                    self.send_error(404)
                    return
                length = int(self.headers.get("Content-Length", "0"))
                raw = self.rfile.read(length)
                sig = self.headers.get("X-ACS-Signature", "")
                if not verify_signature(runtime.hmac_secret, raw, sig):
                    self._write_json(401, {"error": "invalid_acs_signature"})
                    return
                try:
                    envelope = json.loads(raw.decode("utf-8"))
                except json.JSONDecodeError:
                    self._write_json(400, {"error": "invalid_json"})
                    return
                verdict = runtime.guardian.evaluate(envelope)
                self._write_json(200, verdict, sign=True)

            def _write_json(
                self, status: int, body: dict[str, Any], *, sign: bool = False
            ) -> None:
                data = json.dumps(body, separators=(",", ":")).encode("utf-8")
                try:
                    self.send_response(status)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(data)))
                    if sign:
                        self.send_header(
                            "X-ACS-Signature", sign_payload(runtime.hmac_secret, data)
                        )
                    self.end_headers()
                    self.wfile.write(data)
                except OSError:
                    return

            def log_message(self, format: str, *args: object) -> None:  # noqa: A002
                return

        return _GuardianHandler

    def _make_agent_handler(self) -> type[BaseHTTPRequestHandler]:
        runtime = self.runtime

        class _AgentHandler(BaseHTTPRequestHandler):
            def do_GET(self) -> None:  # noqa: N802
                if self.path == "/health":
                    self._write_json(
                        200,
                        {
                            "status": "ok",
                            "mode": runtime.mode,
                            "acs_version": ACS_VERSION,
                            "failure_posture": runtime.failure_posture,
                        },
                    )
                    return
                if self.path == "/audit/evidence":
                    self._write_json(200, runtime.audit_snapshot())
                    return
                self.send_error(404)

            def do_POST(self) -> None:  # noqa: N802
                length = int(self.headers.get("Content-Length", "0"))
                raw = self.rfile.read(length) if length > 0 else b"{}"
                if self.path == "/audit/reset":
                    runtime.reset()
                    self._write_json(200, {"status": "reset"})
                    return
                if self.path == "/agent/tool-call":
                    try:
                        payload = json.loads(raw.decode("utf-8"))
                    except json.JSONDecodeError:
                        self._write_json(400, {"error": "invalid_json"})
                        return
                    try:
                        outcome = runtime.handle_tool_call(payload)
                    except ValueError as exc:
                        self._write_json(400, {"error": str(exc)})
                        return
                    self._write_json(200, outcome)
                    return
                self.send_error(404)

            def _write_json(self, status: int, body: dict[str, Any]) -> None:
                data = json.dumps(body).encode("utf-8")
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def log_message(self, format: str, *args: object) -> None:  # noqa: A002
                return

        return _AgentHandler

    def start_background(self) -> None:
        for srv in (self._guardian_srv, self._agent_srv):
            t = threading.Thread(target=srv.serve_forever, daemon=True)
            t.start()
            self._threads.append(t)

    def serve_forever(self) -> None:
        t = threading.Thread(target=self._guardian_srv.serve_forever, daemon=True)
        t.start()
        self._threads.append(t)
        try:
            self._agent_srv.serve_forever()
        finally:
            self.stop()

    def stop(self) -> None:
        self._agent_srv.shutdown()
        self._agent_srv.server_close()
        self._guardian_srv.shutdown()
        self._guardian_srv.server_close()


def main() -> int:
    parser = argparse.ArgumentParser(description="Run the Guardian hook sandbox.")
    parser.add_argument("--host", default=os.getenv("LAB_HOST", "127.0.0.1"))
    parser.add_argument("--port", type=int, default=int(os.getenv("LAB_PORT", "8765")))
    parser.add_argument(
        "--mode",
        choices=VALID_MODES,
        default=os.getenv("LAB_MODE", "hardened"),
    )
    parser.add_argument(
        "--allow-non-loopback",
        action="store_true",
        default=os.getenv("LAB_ALLOW_NON_LOOPBACK", "0") == "1",
        help="Allow binding beyond loopback (used inside containers published on 127.0.0.1).",
    )
    args = parser.parse_args()
    srv = GuardianLabServer(
        host=args.host,
        port=args.port,
        mode=args.mode,
        allow_non_loopback=args.allow_non_loopback,
    )
    print(
        f"[*] Guardian Hook Sandbox listening on http://{args.host}:{srv.agent_port} "
        f"(mode={args.mode}, acs_version={ACS_VERSION})",
        flush=True,
    )
    srv.serve_forever()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
