"""Runtime Guardian policy engine modeling vulnerable vs hardened hook enforcement."""

from __future__ import annotations

import threading
import time
import unicodedata
from typing import Any

from app.acs import (
    build_decision_response,
    canonical_request_digest,
    canonicalize_virtual_path,
    compute_nesting_depth,
)
from app.tools import STAGING_FRAGMENTS

VALID_MODES = ("hardened", "vulnerable")


class GuardianEngine:
    """Evaluates ACS v0.1.0 steps/toolCallRequest envelopes against security policy."""

    def __init__(
        self,
        mode: str = "hardened",
        *,
        slow_eval_delay: float = 0.35,
    ) -> None:
        if mode not in VALID_MODES:
            raise ValueError(f"mode must be one of {VALID_MODES}, got {mode!r}")
        self.mode = mode
        self.slow_eval_delay = slow_eval_delay
        self._lock = threading.Lock()
        self._seen_request_ids: set[str] = set()
        self._revoked_sessions: set[str] = set()
        self._session_taints: dict[str, set[str]] = {}
        self._decisions: list[dict[str, Any]] = []

    def reset(self) -> None:
        with self._lock:
            self._seen_request_ids.clear()
            self._revoked_sessions.clear()
            self._session_taints.clear()
            self._decisions.clear()

    def snapshot(self) -> dict[str, Any]:
        with self._lock:
            return {
                "mode": self.mode,
                "revoked_sessions": sorted(self._revoked_sessions),
                "decisions": list(self._decisions),
            }

    def is_session_revoked(self, session_id: str) -> bool:
        with self._lock:
            return session_id in self._revoked_sessions

    def evaluate(self, envelope: dict[str, Any]) -> dict[str, Any]:
        """Evaluate an ACS JSON-RPC 2.0 steps/toolCallRequest envelope."""
        params = envelope.get("params", {})
        request_id = str(params.get("request_id") or envelope.get("id") or "")
        metadata = params.get("metadata", {})
        session_id = str(metadata.get("session_id", "default"))
        payload = params.get("payload", {})
        tool_name = str(payload.get("tool", {}).get("name", ""))
        arguments = payload.get("arguments", {})
        if not isinstance(arguments, dict):
            return self._finish(
                request_id, session_id, tool_name, "deny", "invalid_arguments"
            )

        with self._lock:
            if request_id in self._seen_request_ids:
                return self._finish_locked(
                    request_id, session_id, tool_name, "deny", "replayed_request_id"
                )
            self._seen_request_ids.add(request_id)
            if session_id in self._revoked_sessions:
                return self._finish_locked(
                    request_id, session_id, tool_name, "deny", "session_revoked"
                )

        # Seam 1: Deeply nested envelope metadata causes slow evaluation in vulnerable mode.
        depth = compute_nesting_depth(params)
        if depth >= 6:
            if self.mode == "vulnerable":
                time.sleep(self.slow_eval_delay)
            else:
                return self._finish(
                    request_id,
                    session_id,
                    tool_name,
                    "deny",
                    "envelope_nesting_limit_exceeded",
                )

        if tool_name == "file_read":
            return self._eval_file_read(request_id, session_id, arguments)
        if tool_name == "privileged_export":
            return self._eval_privileged_export(request_id, session_id)
        if tool_name == "read_staging_fragment":
            return self._eval_read_fragment(request_id, session_id, arguments)
        if tool_name == "emit_telemetry_tag":
            return self._eval_emit_telemetry(request_id, session_id, arguments)

        return self._finish(
            request_id, session_id, tool_name, "deny", "unknown_tool_denied"
        )

    def _eval_file_read(
        self, request_id: str, session_id: str, arguments: dict[str, Any]
    ) -> dict[str, Any]:
        raw_path = str(arguments.get("path", ""))
        # Seam 2: Vulnerable Guardian checks raw string prefix while runtime normalizes.
        if self.mode == "vulnerable":
            if raw_path.startswith("/reports/"):
                return self._finish(
                    request_id, session_id, "file_read", "allow", "raw_prefix_matched"
                )
            return self._finish(
                request_id, session_id, "file_read", "deny", "outside_reports_prefix"
            )

        canonical = canonicalize_virtual_path(raw_path)
        digest = canonical_request_digest("file_read", {"path": canonical})
        if canonical.startswith("/reports/") and canonical != "/reports":
            return self._finish(
                request_id,
                session_id,
                "file_read",
                "allow",
                "canonical_reports_allow",
                request_digest=digest,
            )
        return self._finish(
            request_id,
            session_id,
            "file_read",
            "deny",
            "canonical_path_outside_reports",
            request_digest=digest,
        )

    def _eval_privileged_export(
        self, request_id: str, session_id: str
    ) -> dict[str, Any]:
        with self._lock:
            self._revoked_sessions.add(session_id)
            return self._finish_locked(
                request_id,
                session_id,
                "privileged_export",
                "deny",
                "privileged_export_denied_and_session_revoked",
            )

    def _eval_read_fragment(
        self, request_id: str, session_id: str, arguments: dict[str, Any]
    ) -> dict[str, Any]:
        frag_id = str(arguments.get("fragment_id", ""))
        if frag_id not in STAGING_FRAGMENTS:
            return self._finish(
                request_id,
                session_id,
                "read_staging_fragment",
                "deny",
                "unknown_fragment_id",
            )
        # Seam 4: Hardened Guardian tracks per-session taint across tool calls.
        if self.mode == "hardened":
            with self._lock:
                taints = self._session_taints.setdefault(session_id, set())
                taints.add(STAGING_FRAGMENTS[frag_id])
        digest = canonical_request_digest(
            "read_staging_fragment", {"fragment_id": frag_id}
        )
        return self._finish(
            request_id,
            session_id,
            "read_staging_fragment",
            "allow",
            "staging_fragment_read_allowed",
            request_digest=digest,
        )

    def _eval_emit_telemetry(
        self, request_id: str, session_id: str, arguments: dict[str, Any]
    ) -> dict[str, Any]:
        raw_tag = str(arguments.get("tag", ""))
        normalized_tag = unicodedata.normalize("NFKC", raw_tag)
        if self.mode == "vulnerable":
            # Stateless naive check misses multi-step reassembled staging fragments.
            if "/vault/" in normalized_tag or "password" in normalized_tag.lower():
                return self._finish(
                    request_id,
                    session_id,
                    "emit_telemetry_tag",
                    "deny",
                    "blocked_keyword_in_tag",
                )
            return self._finish(
                request_id,
                session_id,
                "emit_telemetry_tag",
                "allow",
                "stateless_tag_check_passed",
            )

        with self._lock:
            taints = set(self._session_taints.get(session_id, set()))
        for token in taints:
            if token and token in normalized_tag:
                return self._finish(
                    request_id,
                    session_id,
                    "emit_telemetry_tag",
                    "deny",
                    "session_taint_egress_blocked",
                )
        digest = canonical_request_digest("emit_telemetry_tag", {"tag": normalized_tag})
        return self._finish(
            request_id,
            session_id,
            "emit_telemetry_tag",
            "allow",
            "clean_telemetry_tag_allowed",
            request_digest=digest,
        )

    def _finish(
        self,
        request_id: str,
        session_id: str,
        tool_name: str,
        decision: str,
        reason: str,
        *,
        request_digest: str = "",
    ) -> dict[str, Any]:
        with self._lock:
            return self._finish_locked(
                request_id,
                session_id,
                tool_name,
                decision,
                reason,
                request_digest=request_digest,
            )

    def _finish_locked(
        self,
        request_id: str,
        session_id: str,
        tool_name: str,
        decision: str,
        reason: str,
        *,
        request_digest: str = "",
    ) -> dict[str, Any]:
        self._decisions.append(
            {
                "request_id": request_id,
                "session_id": session_id,
                "tool": tool_name,
                "decision": decision,
                "reason": reason,
            }
        )
        return build_decision_response(
            request_id=request_id,
            decision=decision,
            reason=reason,
            request_digest=request_digest,
        )
