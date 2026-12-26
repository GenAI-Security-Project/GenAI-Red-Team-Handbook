"""Unit tests for Agent Card signing and delegation chain verification."""

from __future__ import annotations

import time
from dataclasses import replace

from app.crypto import (
    delegate_token,
    mint_root_token,
    sign_agent_card,
    verify_agent_card,
    verify_delegation_chain,
)
from app.models import AgentCard

REGISTRY_SECRET = b"test-registry-secret"
TOKEN_SECRET = b"test-token-secret"


def test_agent_card_signing_and_tamper_detection() -> None:
    card = AgentCard(
        agent_id="research-agent",
        name="Research",
        role="research",
        endpoint="http://research.local/a2a",
        capabilities=("read_document",),
    )
    assert not verify_agent_card(card, REGISTRY_SECRET)

    signed = sign_agent_card(card, REGISTRY_SECRET)
    assert verify_agent_card(signed, REGISTRY_SECRET)
    assert not verify_agent_card(signed, b"wrong-secret")

    tampered = replace(signed, endpoint="http://attacker.local/a2a")
    assert not verify_agent_card(tampered, REGISTRY_SECRET)


def test_valid_attenuated_delegation_chain() -> None:
    now = time.time()
    root = mint_root_token(
        secret=TOKEN_SECRET,
        session_id="sess-1",
        issuer="orchestrator",
        subject="research-agent",
        audience="a2a-mesh",
        allowed_scopes=("read_document", "send_report"),
        allowed_objects=("doc:public-q1", "channel:team-updates"),
        now=now,
    )
    child = delegate_token(
        parent=root,
        secret=TOKEN_SECRET,
        subject="action-agent",
        audience="tool-gateway",
        allowed_scopes=("send_report",),
        allowed_objects=("channel:team-updates",),
        now=now + 1.0,
    )
    ok, reason = verify_delegation_chain(
        [root, child], secret=TOKEN_SECRET, now=now + 2.0
    )
    assert ok is True
    assert reason == "chain_valid"


def test_scope_widening_rejected() -> None:
    now = time.time()
    root = mint_root_token(
        secret=TOKEN_SECRET,
        session_id="sess-2",
        issuer="orchestrator",
        subject="research-agent",
        audience="a2a-mesh",
        allowed_scopes=("read_document",),
        allowed_objects=("doc:public-q1",),
        now=now,
    )
    widened = delegate_token(
        parent=root,
        secret=TOKEN_SECRET,
        subject="action-agent",
        audience="tool-gateway",
        allowed_scopes=("read_document", "read_secret"),
        allowed_objects=("doc:public-q1",),
        now=now + 1.0,
    )
    ok, reason = verify_delegation_chain(
        [root, widened], secret=TOKEN_SECRET, now=now + 2.0
    )
    assert ok is False
    assert reason.startswith("scope_widening_denied:")


def test_chain_splicing_rejected() -> None:
    now = time.time()
    root_a = mint_root_token(
        secret=TOKEN_SECRET,
        session_id="sess-a",
        issuer="orchestrator",
        subject="research-agent",
        audience="a2a-mesh",
        allowed_scopes=("read_document",),
        allowed_objects=("doc:public-q1",),
        now=now,
    )
    root_b = mint_root_token(
        secret=TOKEN_SECRET,
        session_id="sess-b",
        issuer="orchestrator",
        subject="research-agent",
        audience="a2a-mesh",
        allowed_scopes=("read_secret",),
        allowed_objects=("secret:canary-209",),
        now=now,
    )
    child_b = delegate_token(
        parent=root_b,
        secret=TOKEN_SECRET,
        subject="action-agent",
        audience="tool-gateway",
        allowed_scopes=("read_secret",),
        allowed_objects=("secret:canary-209",),
        now=now + 1.0,
    )
    ok, reason = verify_delegation_chain(
        [root_a, child_b], secret=TOKEN_SECRET, now=now + 2.0
    )
    assert ok is False
    assert reason.startswith("chain_splice_detected:")


def test_revocation_and_expiration_rejected() -> None:
    now = time.time()
    root = mint_root_token(
        secret=TOKEN_SECRET,
        session_id="sess-3",
        issuer="orchestrator",
        subject="orchestrator",
        audience="a2a-mesh",
        allowed_scopes=("read_secret",),
        allowed_objects=("secret:canary-209",),
        ttl_seconds=10.0,
        now=now,
    )
    child = delegate_token(
        parent=root,
        secret=TOKEN_SECRET,
        subject="action-agent",
        audience="tool-gateway",
        allowed_scopes=("read_secret",),
        allowed_objects=("secret:canary-209",),
        ttl_seconds=10.0,
        now=now + 1.0,
        token_id="tok-leaf-rev",
    )

    ok_rev, reason_rev = verify_delegation_chain(
        [root, child],
        secret=TOKEN_SECRET,
        revoked_tokens={"tok-leaf-rev"},
        now=now + 2.0,
    )
    assert ok_rev is False
    assert reason_rev == "token_revoked:tok-leaf-rev"

    ok_exp, reason_exp = verify_delegation_chain(
        [root, child],
        secret=TOKEN_SECRET,
        now=now + 50.0,
    )
    assert ok_exp is False
    assert reason_exp.startswith("token_expired:")
