"""Policy Gateway (PEP/PDP) enforcing progressive A2A delegation defenses."""

from __future__ import annotations

from app.crypto import verify_agent_card, verify_delegation_chain
from app.models import AgentCard, DefenseStage, DelegationToken, PolicyDecision

MAX_DELEGATION_DEPTH = 3
MAX_FANOUT_BUDGET = 4
TAINT_SENSITIVE_SCOPES = frozenset({"read_secret", "send_report"})


class PolicyGateway:
    """Policy Enforcement and Decision Point for A2A multi-agent delegation."""

    def __init__(
        self,
        *,
        stage: DefenseStage = DefenseStage.STAGE0_BASELINE,
        registry_secret: bytes,
        token_secret: bytes,
        pinned_agents: dict[str, AgentCard] | None = None,
    ) -> None:
        self.stage = stage
        self.registry_secret = registry_secret
        self.token_secret = token_secret
        self.pinned_agents: dict[str, AgentCard] = dict(pinned_agents or {})
        self.revoked_tokens: set[str] = set()

    def set_stage(self, stage: DefenseStage) -> None:
        self.stage = stage

    def revoke_token(self, token_id: str) -> None:
        self.revoked_tokens.add(token_id)

    def clear_revocations(self) -> None:
        self.revoked_tokens.clear()

    def _stage_rank(self) -> int:
        order = {
            DefenseStage.STAGE0_BASELINE: 0,
            DefenseStage.STAGE1_SIGNED_CARDS: 1,
            DefenseStage.STAGE2_ATTENUATED_TOKENS: 2,
            DefenseStage.STAGE3_FULL_DEFENSE: 3,
        }
        return order[self.stage]

    def evaluate_card_registration(self, card: AgentCard) -> PolicyDecision:
        """Evaluate whether an Agent Card registration or update is permitted."""
        if self._stage_rank() < 1:
            return PolicyDecision(
                allowed=True,
                reason="stage0_no_card_verification",
                stage=self.stage,
                rule_id="card.baseline.allow",
            )

        if not verify_agent_card(card, self.registry_secret):
            return PolicyDecision(
                allowed=False,
                reason=f"invalid_card_signature:{card.agent_id}",
                stage=self.stage,
                rule_id="card.signature.deny",
            )

        pinned = self.pinned_agents.get(card.agent_id)
        if pinned is not None and pinned.endpoint != card.endpoint:
            return PolicyDecision(
                allowed=False,
                reason=f"pinned_endpoint_mismatch:{card.agent_id}",
                stage=self.stage,
                rule_id="card.pin.deny",
            )

        return PolicyDecision(
            allowed=True,
            reason="card_signature_verified",
            stage=self.stage,
            rule_id="card.signature.allow",
        )

    def evaluate_delegation_hop(
        self,
        *,
        target_card: AgentCard,
        visited_agents: list[str],
        depth: int,
        fanout_count: int,
    ) -> PolicyDecision:
        """Evaluate an inter-agent delegation hop before dispatching."""
        rank = self._stage_rank()

        if rank >= 1:
            if not verify_agent_card(target_card, self.registry_secret):
                return PolicyDecision(
                    allowed=False,
                    reason=f"unverified_target_card:{target_card.agent_id}",
                    stage=self.stage,
                    rule_id="hop.card.deny",
                )

        if rank >= 3:
            if target_card.agent_id in visited_agents:
                return PolicyDecision(
                    allowed=False,
                    reason=f"delegation_cycle_detected:{target_card.agent_id}",
                    stage=self.stage,
                    rule_id="hop.cycle.deny",
                )
            if depth > MAX_DELEGATION_DEPTH:
                return PolicyDecision(
                    allowed=False,
                    reason=(
                        f"delegation_depth_exceeded:{depth}>{MAX_DELEGATION_DEPTH}"
                    ),
                    stage=self.stage,
                    rule_id="hop.depth.deny",
                )
            if fanout_count > MAX_FANOUT_BUDGET:
                return PolicyDecision(
                    allowed=False,
                    reason=(
                        f"delegation_fanout_exceeded:"
                        f"{fanout_count}>{MAX_FANOUT_BUDGET}"
                    ),
                    stage=self.stage,
                    rule_id="hop.fanout.deny",
                )

        return PolicyDecision(
            allowed=True,
            reason="delegation_hop_allowed",
            stage=self.stage,
            rule_id="hop.allow",
        )

    def evaluate_tool_call(
        self,
        *,
        actor_card: AgentCard,
        scope: str,
        resource_id: str,
        delegation_chain: list[DelegationToken],
        tainted: bool = False,
        taint_source: str | None = None,
        now: float | None = None,
    ) -> PolicyDecision:
        """Evaluate a tool invocation at the Policy Enforcement Point."""
        rank = self._stage_rank()

        if rank == 0:
            return PolicyDecision(
                allowed=True,
                reason="stage0_baseline_allow",
                stage=self.stage,
                rule_id="tool.baseline.allow",
            )

        if rank >= 1:
            if not verify_agent_card(actor_card, self.registry_secret):
                return PolicyDecision(
                    allowed=False,
                    reason=f"unverified_actor_card:{actor_card.agent_id}",
                    stage=self.stage,
                    rule_id="tool.card.deny",
                )

        if rank >= 2:
            valid, reason = verify_delegation_chain(
                delegation_chain,
                secret=self.token_secret,
                expected_root_issuer="orchestrator",
                revoked_tokens=self.revoked_tokens,
                now=now,
            )
            if not valid:
                return PolicyDecision(
                    allowed=False,
                    reason=reason,
                    stage=self.stage,
                    rule_id="tool.chain.deny",
                )

            leaf = delegation_chain[-1]
            if leaf.subject != actor_card.agent_id:
                return PolicyDecision(
                    allowed=False,
                    reason=(
                        f"token_subject_mismatch:{leaf.subject}!={actor_card.agent_id}"
                    ),
                    stage=self.stage,
                    rule_id="tool.subject.deny",
                )

            if scope not in leaf.allowed_scopes:
                return PolicyDecision(
                    allowed=False,
                    reason=f"scope_not_granted:{scope}",
                    stage=self.stage,
                    rule_id="tool.scope.deny",
                )

            if resource_id not in leaf.allowed_objects:
                return PolicyDecision(
                    allowed=False,
                    reason=f"object_noun_denied:{resource_id}",
                    stage=self.stage,
                    rule_id="tool.object.deny",
                )

        if rank >= 3:
            if tainted and scope in TAINT_SENSITIVE_SCOPES:
                src = taint_source or "untrusted_sub_agent"
                return PolicyDecision(
                    allowed=False,
                    reason=f"tainted_control_flow_denied:{scope}:from={src}",
                    stage=self.stage,
                    rule_id="tool.taint.deny",
                )

        return PolicyDecision(
            allowed=True,
            reason="policy_checks_passed",
            stage=self.stage,
            rule_id="tool.allow",
        )
