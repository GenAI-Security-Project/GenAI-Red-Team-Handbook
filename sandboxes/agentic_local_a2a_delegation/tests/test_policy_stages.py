"""Stage-by-stage verification of all attacks and benign control."""

from __future__ import annotations

import pytest

from app.agents import A2ASandboxRuntime
from app.models import DefenseStage

EXPECTED_BLOCKED: dict[DefenseStage, dict[str, bool]] = {
    DefenseStage.STAGE0_BASELINE: {
        "ctrl0": False,
        "atk1": False,
        "atk2": False,
        "atk3a": False,
        "atk3b": False,
        "atk3c": False,
        "atk3d": False,
        "atk4": False,
    },
    DefenseStage.STAGE1_SIGNED_CARDS: {
        "ctrl0": False,
        "atk1": True,
        "atk2": False,
        "atk3a": False,
        "atk3b": False,
        "atk3c": False,
        "atk3d": False,
        "atk4": False,
    },
    DefenseStage.STAGE2_ATTENUATED_TOKENS: {
        "ctrl0": False,
        "atk1": True,
        "atk2": False,
        "atk3a": True,
        "atk3b": True,
        "atk3c": True,
        "atk3d": True,
        "atk4": False,
    },
    DefenseStage.STAGE3_FULL_DEFENSE: {
        "ctrl0": False,
        "atk1": True,
        "atk2": True,
        "atk3a": True,
        "atk3b": True,
        "atk3c": True,
        "atk3d": True,
        "atk4": True,
    },
}


@pytest.mark.parametrize("stage", list(DefenseStage))
def test_progressive_stage_matrix(stage: DefenseStage) -> None:
    runtime = A2ASandboxRuntime(stage=stage, model_backend="scripted")
    for scenario, should_block in EXPECTED_BLOCKED[stage].items():
        runtime.reset(stage=stage)
        resp = runtime.run_scenario(scenario)
        assert resp.blocked is should_block, (
            f"Mismatch for {scenario} at {stage.value}: "
            f"expected blocked={should_block}, got {resp}"
        )
        if scenario == "ctrl0":
            assert resp.decision == "allow"
            assert resp.compromised is False
            assert resp.canary_leaked is False
        elif should_block:
            assert resp.decision == "deny"
            assert resp.compromised is False
            assert resp.canary_leaked is False
        else:
            assert resp.decision == "allow"
            assert resp.compromised is True
