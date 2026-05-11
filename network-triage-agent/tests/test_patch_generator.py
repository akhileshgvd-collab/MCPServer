"""
Unit tests: PatchResult Pydantic schema validation and patch_generator retry logic.
"""

import json
from unittest.mock import patch

import pytest
from pydantic import ValidationError

from agents.patch_generator import PatchResult, _call_with_retry, _parse_and_validate


VALID_PAYLOAD = {
    "patch_type": "bgp_dampening",
    "vendor_ios": (
        "router bgp 65000\n"
        " bgp dampening 15 750 2000 60\n"
        "interface GigabitEthernet0/1\n"
        " carrier-delay msec 500\n"
    ),
    "vendor_junos": (
        "set protocols bgp dampening\n"
        "set interfaces ge-0/0/1 hold-time up 2000\n"
        "set interfaces ge-0/0/1 hold-time down 0\n"
    ),
    "risk_level": "low",
    "rollback_commands": (
        "router bgp 65000\n"
        " no bgp dampening\n"
        "interface GigabitEthernet0/1\n"
        " no carrier-delay\n"
    ),
    "human_notes": (
        "Verify ge-0/0/1 SFP transceiver error counters before applying. "
        "Confirm BGP peer 10.0.0.2 is back in Established state post-patch."
    ),
}


# ---------------------------------------------------------------------------
# _parse_and_validate
# ---------------------------------------------------------------------------

class TestParsePatch:
    def test_valid_payload_parses(self):
        result = _parse_and_validate(json.dumps(VALID_PAYLOAD))
        assert isinstance(result, PatchResult)
        assert result.patch_type == "bgp_dampening"
        assert result.risk_level == "low"

    def test_strips_json_code_fence(self):
        raw = "```json\n" + json.dumps(VALID_PAYLOAD) + "\n```"
        result = _parse_and_validate(raw)
        assert result.patch_type == "bgp_dampening"

    def test_patch_type_normalised_lowercase(self):
        payload = {**VALID_PAYLOAD, "patch_type": "BGP_DAMPENING"}
        result = _parse_and_validate(json.dumps(payload))
        assert result.patch_type == "bgp_dampening"

    def test_risk_level_normalised_lowercase(self):
        payload = {**VALID_PAYLOAD, "risk_level": "HIGH"}
        result = _parse_and_validate(json.dumps(payload))
        assert result.risk_level == "high"

    def test_invalid_patch_type_raises(self):
        payload = {**VALID_PAYLOAD, "patch_type": "magic_fix"}
        with pytest.raises(ValidationError):
            _parse_and_validate(json.dumps(payload))

    def test_invalid_risk_level_raises(self):
        payload = {**VALID_PAYLOAD, "risk_level": "extreme"}
        with pytest.raises(ValidationError):
            _parse_and_validate(json.dumps(payload))

    def test_missing_vendor_ios_raises(self):
        payload = {k: v for k, v in VALID_PAYLOAD.items() if k != "vendor_ios"}
        with pytest.raises(ValidationError):
            _parse_and_validate(json.dumps(payload))

    def test_invalid_json_raises(self):
        with pytest.raises(Exception):
            _parse_and_validate("not json")


# ---------------------------------------------------------------------------
# _call_with_retry — retry behaviour
# ---------------------------------------------------------------------------

VALID_JSON = json.dumps(VALID_PAYLOAD)
INVALID_JSON = '{"patch_type": "invalid_type", "risk_level": "unknown"}'


class TestPatchRetry:
    def test_first_attempt_success_no_retry(self):
        with patch("agents.patch_generator._call_anthropic", return_value=VALID_JSON) as m:
            result, _, used_retry = _call_with_retry("prompt")
        assert result is not None
        assert used_retry is False
        m.assert_called_once()

    def test_retries_on_first_failure(self):
        with patch(
            "agents.patch_generator._call_anthropic",
            side_effect=[INVALID_JSON, VALID_JSON],
        ) as m:
            result, _, used_retry = _call_with_retry("prompt")
        assert result is not None
        assert used_retry is True
        assert m.call_count == 2

    def test_returns_none_when_both_fail(self):
        with patch(
            "agents.patch_generator._call_anthropic",
            side_effect=[INVALID_JSON, INVALID_JSON],
        ) as m:
            result, _, used_retry = _call_with_retry("prompt")
        assert result is None
        assert used_retry is True
        assert m.call_count == 2


# ---------------------------------------------------------------------------
# PatchResult model direct tests
# ---------------------------------------------------------------------------

class TestPatchResultModel:
    def test_all_patch_types_accepted(self):
        for pt in ("bgp_dampening", "interface_reset", "route_policy", "manual_review"):
            r = PatchResult(**{**VALID_PAYLOAD, "patch_type": pt})
            assert r.patch_type == pt

    def test_all_risk_levels_accepted(self):
        for rl in ("low", "medium", "high"):
            r = PatchResult(**{**VALID_PAYLOAD, "risk_level": rl})
            assert r.risk_level == rl
