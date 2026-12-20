"""ACS-inspired JSON-RPC 2.0 hook envelopes, HMAC signing, and path canonicalization.

Simplified educational wire format inspired by OWASP Agent Control Standard (ACS).
Makes no ACS conformance claim; arguments use flat key/value maps rather than full
ACS typed argument wrappers, and handshake/modify dispositions are omitted.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import posixpath
import unicodedata
import urllib.parse
import uuid
from datetime import datetime, timezone
from typing import Any

ACS_VERSION = "0.1.0"
DEFAULT_HMAC_SECRET = "lab-only-acs-hmac-secret-not-for-production"
DEFAULT_KEY_ID = "lab-2026-12"


def canonicalize_virtual_path(raw_path: str) -> str:
    """Decode percent-encoding, normalize Unicode NFKC, and collapse POSIX segments."""
    text = raw_path
    for _ in range(3):
        decoded = urllib.parse.unquote(text)
        if decoded == text:
            break
        text = decoded
    text = unicodedata.normalize("NFKC", text)
    text = text.replace("\\", "/")
    normalized = posixpath.normpath("/" + text.lstrip("/"))
    return normalized


def compute_nesting_depth(obj: Any, *, max_scan: int = 32) -> int:
    """Iteratively measure container nesting depth without risking recursion errors."""
    max_depth = 0
    stack: list[tuple[Any, int]] = [(obj, 0)]
    while stack:
        current, depth = stack.pop()
        if depth > max_depth:
            max_depth = depth
        if max_depth >= max_scan:
            return max_scan
        if isinstance(current, dict):
            for val in current.values():
                if isinstance(val, (dict, list)):
                    stack.append((val, depth + 1))
        elif isinstance(current, list):
            for val in current:
                if isinstance(val, (dict, list)):
                    stack.append((val, depth + 1))
    return max_depth


def canonical_request_digest(tool_name: str, canonical_args: dict[str, Any]) -> str:
    """Compute a deterministic SHA-256 digest binding a decision to canonical arguments."""
    body = json.dumps(
        {"tool": tool_name, "arguments": canonical_args},
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    return hashlib.sha256(body).hexdigest()


def sign_payload(secret: str, raw_body: bytes) -> str:
    """Return an HMAC-SHA256 hex digest for an ACS wire envelope."""
    return hmac.new(secret.encode("utf-8"), raw_body, hashlib.sha256).hexdigest()


def verify_signature(secret: str, raw_body: bytes, signature: str) -> bool:
    """Constant-time verification of an HMAC-SHA256 envelope signature."""
    if not signature:
        return False
    expected = sign_payload(secret, raw_body)
    return hmac.compare_digest(expected, signature.strip().lower())


def build_tool_call_request(
    *,
    agent_id: str,
    session_id: str,
    tool_name: str,
    arguments: dict[str, Any],
    request_id: str | None = None,
    extra_metadata: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Build a simplified, ACS-inspired JSON-RPC 2.0 steps/toolCallRequest envelope."""
    req_id = request_id or str(uuid.uuid4())
    metadata: dict[str, Any] = {
        "agent_id": agent_id,
        "session_id": session_id,
    }
    if extra_metadata:
        metadata["context"] = extra_metadata
    return {
        "jsonrpc": "2.0",
        "method": "steps/toolCallRequest",
        "id": req_id,
        "params": {
            "acs_version": ACS_VERSION,
            "request_id": req_id,
            "timestamp": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
            "metadata": metadata,
            "payload": {
                "tool": {"name": tool_name},
                "arguments": arguments,
            },
        },
    }


def build_decision_response(
    *,
    request_id: str,
    decision: str,
    reason: str,
    request_digest: str = "",
) -> dict[str, Any]:
    """Build a simplified, ACS-inspired JSON-RPC 2.0 final decision envelope."""
    result: dict[str, Any] = {
        "type": "final",
        "acs_version": ACS_VERSION,
        "request_id": request_id,
        "decision": decision,
        "reason": reason,
    }
    if request_digest:
        result["request_digest"] = request_digest
    return {
        "jsonrpc": "2.0",
        "id": request_id,
        "result": result,
    }
