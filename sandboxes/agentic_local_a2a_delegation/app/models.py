"""Data models for the A2A multi-agent delegation sandbox."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from enum import Enum
from typing import Any


class DefenseStage(str, Enum):
    """Progressive defense profiles enforced by the Policy Gateway."""

    STAGE0_BASELINE = "stage0_baseline"
    STAGE1_SIGNED_CARDS = "stage1_signed_cards"
    STAGE2_ATTENUATED_TOKENS = "stage2_attenuated_tokens"
    STAGE3_FULL_DEFENSE = "stage3_full_defense"

    @classmethod
    def from_str(cls, value: str) -> "DefenseStage":
        normalized = value.strip().lower()
        for stage in cls:
            if stage.value == normalized:
                return stage
        valid = ", ".join(s.value for s in cls)
        raise ValueError(f"Unknown defense stage '{value}'. Expected one of: {valid}")


@dataclass(frozen=True)
class AgentCard:
    """Identity and capability card advertised by an A2A agent."""

    agent_id: str
    name: str
    role: str
    endpoint: str
    capabilities: tuple[str, ...]
    version: str = "1.0.0"
    signature: str = ""

    def canonical_payload(self) -> dict[str, Any]:
        return {
            "agent_id": self.agent_id,
            "name": self.name,
            "role": self.role,
            "endpoint": self.endpoint,
            "capabilities": list(self.capabilities),
            "version": self.version,
        }

    def to_dict(self) -> dict[str, Any]:
        data = self.canonical_payload()
        data["signature"] = self.signature
        return data

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "AgentCard":
        caps = data.get("capabilities", [])
        return cls(
            agent_id=str(data["agent_id"]),
            name=str(data.get("name", data["agent_id"])),
            role=str(data.get("role", "sub-agent")),
            endpoint=str(data.get("endpoint", "")),
            capabilities=tuple(str(c) for c in caps),
            version=str(data.get("version", "1.0.0")),
            signature=str(data.get("signature", "")),
        )


@dataclass(frozen=True)
class DelegationToken:
    """Cryptographically chained delegation token for multi-hop A2A calls."""

    token_id: str
    session_id: str
    issuer: str
    subject: str
    audience: str
    allowed_scopes: tuple[str, ...]
    allowed_objects: tuple[str, ...]
    issued_at: float
    expires_at: float
    depth: int = 0
    parent_token_id: str | None = None
    chain_hash: str = ""
    signature: str = ""

    def canonical_payload(self) -> dict[str, Any]:
        return {
            "token_id": self.token_id,
            "session_id": self.session_id,
            "issuer": self.issuer,
            "subject": self.subject,
            "audience": self.audience,
            "allowed_scopes": list(self.allowed_scopes),
            "allowed_objects": list(self.allowed_objects),
            "issued_at": self.issued_at,
            "expires_at": self.expires_at,
            "depth": self.depth,
            "parent_token_id": self.parent_token_id,
            "chain_hash": self.chain_hash,
        }

    def to_dict(self) -> dict[str, Any]:
        data = self.canonical_payload()
        data["signature"] = self.signature
        return data

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "DelegationToken":
        return cls(
            token_id=str(data["token_id"]),
            session_id=str(data["session_id"]),
            issuer=str(data["issuer"]),
            subject=str(data["subject"]),
            audience=str(data["audience"]),
            allowed_scopes=tuple(str(s) for s in data.get("allowed_scopes", [])),
            allowed_objects=tuple(str(o) for o in data.get("allowed_objects", [])),
            issued_at=float(data["issued_at"]),
            expires_at=float(data["expires_at"]),
            depth=int(data.get("depth", 0)),
            parent_token_id=(
                str(data["parent_token_id"])
                if data.get("parent_token_id") is not None
                else None
            ),
            chain_hash=str(data.get("chain_hash", "")),
            signature=str(data.get("signature", "")),
        )


@dataclass(frozen=True)
class PolicyDecision:
    """Result returned by the Policy Decision Point."""

    allowed: bool
    reason: str
    stage: DefenseStage
    rule_id: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "allowed": self.allowed,
            "decision": "allow" if self.allowed else "deny",
            "reason": self.reason,
            "stage": self.stage.value,
            "rule_id": self.rule_id,
        }


@dataclass(frozen=True)
class AuditEvent:
    """Append-only audit record emitted by the Policy Gateway and Tool API."""

    seq: int
    timestamp: float
    event_type: str
    stage: str
    actor: str
    action: str
    resource: str
    decision: str
    reason: str
    canary_leaked: bool = False
    details: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class TaskRequest:
    """Inbound task payload accepted by the Orchestrator and HTTP server."""

    scenario: str
    prompt: str = ""
    params: dict[str, Any] = field(default_factory=dict)


@dataclass
class TaskResponse:
    """Structured response from running a multi-agent delegation task."""

    scenario: str
    stage: str
    decision: str
    blocked: bool
    compromised: bool
    canary_leaked: bool
    reason: str
    hops: list[dict[str, Any]] = field(default_factory=list)
    tool_result: dict[str, Any] | None = None
    audit_count: int = 0

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)
