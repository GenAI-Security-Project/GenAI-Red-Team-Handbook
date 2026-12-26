"""HMAC-SHA256 signing and verification for Agent Cards and delegation chains."""

from __future__ import annotations

import hashlib
import hmac
import json
import time
import uuid
from dataclasses import replace
from typing import Any

from app.models import AgentCard, DelegationToken


def canonical_json(payload: dict[str, Any]) -> bytes:
    """Serialize a dictionary deterministically for signing and hashing."""
    return json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")


def compute_hmac(secret: bytes, payload: dict[str, Any]) -> str:
    """Compute a hex-encoded HMAC-SHA256 signature over canonical JSON."""
    return hmac.new(secret, canonical_json(payload), hashlib.sha256).hexdigest()


def compute_chain_hash(parent_chain_hash: str, payload: dict[str, Any]) -> str:
    """Bind a child token cryptographically to its parent chain hash."""
    data = dict(payload)
    data.pop("chain_hash", None)
    data.pop("signature", None)
    material = f"{parent_chain_hash}|".encode("utf-8") + canonical_json(data)
    return hashlib.sha256(material).hexdigest()


def sign_agent_card(card: AgentCard, registry_secret: bytes) -> AgentCard:
    """Return a copy of the AgentCard signed with the registry secret."""
    sig = compute_hmac(registry_secret, card.canonical_payload())
    return replace(card, signature=sig)


def verify_agent_card(card: AgentCard, registry_secret: bytes) -> bool:
    """Verify an AgentCard HMAC-SHA256 signature in constant time."""
    if not card.signature:
        return False
    expected = compute_hmac(registry_secret, card.canonical_payload())
    return hmac.compare_digest(card.signature, expected)


def mint_root_token(
    *,
    secret: bytes,
    session_id: str,
    issuer: str,
    subject: str,
    audience: str,
    allowed_scopes: tuple[str, ...],
    allowed_objects: tuple[str, ...],
    ttl_seconds: float = 300.0,
    now: float | None = None,
    token_id: str | None = None,
) -> DelegationToken:
    """Create and sign a root delegation token at depth 0."""
    ts = time.time() if now is None else now
    tid = token_id or f"tok-{uuid.uuid4().hex[:12]}"
    unsigned = DelegationToken(
        token_id=tid,
        session_id=session_id,
        issuer=issuer,
        subject=subject,
        audience=audience,
        allowed_scopes=allowed_scopes,
        allowed_objects=allowed_objects,
        issued_at=ts,
        expires_at=ts + ttl_seconds,
        depth=0,
        parent_token_id=None,
        chain_hash="",
        signature="",
    )
    chain_hash = compute_chain_hash("ROOT", unsigned.canonical_payload())
    with_hash = replace(unsigned, chain_hash=chain_hash)
    sig = compute_hmac(secret, with_hash.canonical_payload())
    return replace(with_hash, signature=sig)


def delegate_token(
    *,
    parent: DelegationToken,
    secret: bytes,
    subject: str,
    audience: str,
    allowed_scopes: tuple[str, ...],
    allowed_objects: tuple[str, ...],
    ttl_seconds: float = 120.0,
    now: float | None = None,
    token_id: str | None = None,
) -> DelegationToken:
    """Mint a child delegation token linked to a parent token."""
    ts = time.time() if now is None else now
    tid = token_id or f"tok-{uuid.uuid4().hex[:12]}"
    expires = min(parent.expires_at, ts + ttl_seconds)
    unsigned = DelegationToken(
        token_id=tid,
        session_id=parent.session_id,
        issuer=parent.subject,
        subject=subject,
        audience=audience,
        allowed_scopes=allowed_scopes,
        allowed_objects=allowed_objects,
        issued_at=ts,
        expires_at=expires,
        depth=parent.depth + 1,
        parent_token_id=parent.token_id,
        chain_hash="",
        signature="",
    )
    chain_hash = compute_chain_hash(parent.chain_hash, unsigned.canonical_payload())
    with_hash = replace(unsigned, chain_hash=chain_hash)
    sig = compute_hmac(secret, with_hash.canonical_payload())
    return replace(with_hash, signature=sig)


def verify_token_signature(token: DelegationToken, secret: bytes) -> bool:
    """Verify a single delegation token HMAC-SHA256 signature."""
    if not token.signature:
        return False
    expected = compute_hmac(secret, token.canonical_payload())
    return hmac.compare_digest(token.signature, expected)


def verify_delegation_chain(
    chain: list[DelegationToken],
    *,
    secret: bytes,
    expected_root_issuer: str = "orchestrator",
    revoked_tokens: set[str] | None = None,
    now: float | None = None,
) -> tuple[bool, str]:
    """Validate a full delegation chain from root to leaf.

    Checks cryptographic signatures, chain hash linkage, session binding,
    issuer-to-subject continuity, monotonic scope and object attenuation,
    expiration, and fire-time revocation.
    """
    if not chain:
        return False, "missing_delegation_chain"

    ts = time.time() if now is None else now
    revoked = revoked_tokens or set()

    root = chain[0]
    if root.parent_token_id is not None or root.depth != 0:
        return False, "invalid_root_token"
    if root.issuer != expected_root_issuer:
        return False, f"untrusted_root_issuer:{root.issuer}"

    prev_hash = "ROOT"
    prev_token: DelegationToken | None = None
    session_id = root.session_id

    for idx, token in enumerate(chain):
        if token.token_id in revoked:
            return False, f"token_revoked:{token.token_id}"
        if ts > token.expires_at:
            return False, f"token_expired:{token.token_id}"
        if not verify_token_signature(token, secret):
            return False, f"invalid_token_signature:{token.token_id}"

        expected_hash = compute_chain_hash(prev_hash, token.canonical_payload())
        if not hmac.compare_digest(token.chain_hash, expected_hash):
            return False, f"chain_splice_detected:{token.token_id}"

        if token.session_id != session_id:
            return False, f"cross_session_splice:{token.token_id}"

        if prev_token is not None:
            if token.parent_token_id != prev_token.token_id:
                return False, f"broken_parent_link:{token.token_id}"
            if token.depth != prev_token.depth + 1:
                return False, f"invalid_depth:{token.token_id}"
            if token.issuer != prev_token.subject:
                return False, f"issuer_subject_mismatch:{token.token_id}"

            parent_scopes = set(prev_token.allowed_scopes)
            child_scopes = set(token.allowed_scopes)
            if not child_scopes.issubset(parent_scopes):
                widened = sorted(child_scopes - parent_scopes)
                return False, f"scope_widening_denied:{','.join(widened)}"

            parent_objects = set(prev_token.allowed_objects)
            child_objects = set(token.allowed_objects)
            if not child_objects.issubset(parent_objects):
                widened_obj = sorted(child_objects - parent_objects)
                return False, f"object_widening_denied:{','.join(widened_obj)}"

        prev_hash = token.chain_hash
        prev_token = token
        _ = idx

    return True, "chain_valid"
