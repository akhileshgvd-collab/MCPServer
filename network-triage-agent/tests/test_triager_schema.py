"""
Unit tests: triager always returns a response that validates against the
TriageResult Pydantic schema, regardless of the raw LLM text.
"""

import json
import pytest
from pydantic import ValidationError

from agents.triager import TriageResult, _parse_and_validate


VALID_PAYLOAD = {
    "root_cause": "BGP hold timer expired due to CPU exhaustion from route churn",
    "severity": "critical",
    "affected_devices": ["router-core-01", "router-core-02"],
    "affected_neighbors": ["10.0.0.1", "10.0.0.2", "10.0.0.3"],
    "recommendation": (
        "1. Increase BGP hold timer to 90s.\n"
        "2. Enable route dampening.\n"
        "3. Add memory to router-core-01."
    ),
    "confidence": 0.92,
    "technical_details": (
        "CPU reached 98% due to mass route withdrawals causing BGP scanner "
        "to starve the keepalive process. Memory exhaustion followed."
    ),
}


# ---------------------------------------------------------------------------
# _parse_and_validate
# ---------------------------------------------------------------------------

class TestParseAndValidate:
    def test_valid_json_parses_correctly(self):
        raw = json.dumps(VALID_PAYLOAD)
        result = _parse_and_validate(raw)
        assert isinstance(result, TriageResult)
        assert result.severity == "critical"
        assert result.confidence == pytest.approx(0.92)

    def test_strips_markdown_code_fence(self):
        raw = "```json\n" + json.dumps(VALID_PAYLOAD) + "\n```"
        result = _parse_and_validate(raw)
        assert result.root_cause == VALID_PAYLOAD["root_cause"]

    def test_strips_bare_code_fence(self):
        raw = "```\n" + json.dumps(VALID_PAYLOAD) + "\n```"
        result = _parse_and_validate(raw)
        assert result.severity == "critical"

    def test_severity_normalised_to_lowercase(self):
        payload = {**VALID_PAYLOAD, "severity": "HIGH"}
        result = _parse_and_validate(json.dumps(payload))
        assert result.severity == "high"

    def test_invalid_severity_raises(self):
        payload = {**VALID_PAYLOAD, "severity": "catastrophic"}
        with pytest.raises(ValidationError):
            _parse_and_validate(json.dumps(payload))

    def test_confidence_below_zero_raises(self):
        payload = {**VALID_PAYLOAD, "confidence": -0.1}
        with pytest.raises(ValidationError):
            _parse_and_validate(json.dumps(payload))

    def test_confidence_above_one_raises(self):
        payload = {**VALID_PAYLOAD, "confidence": 1.1}
        with pytest.raises(ValidationError):
            _parse_and_validate(json.dumps(payload))

    def test_missing_root_cause_raises(self):
        payload = {k: v for k, v in VALID_PAYLOAD.items() if k != "root_cause"}
        with pytest.raises(ValidationError):
            _parse_and_validate(json.dumps(payload))

    def test_invalid_json_raises(self):
        with pytest.raises(Exception):
            _parse_and_validate("this is not json")

    def test_affected_devices_is_list(self):
        result = _parse_and_validate(json.dumps(VALID_PAYLOAD))
        assert isinstance(result.affected_devices, list)

    def test_affected_neighbors_is_list(self):
        result = _parse_and_validate(json.dumps(VALID_PAYLOAD))
        assert isinstance(result.affected_neighbors, list)


# ---------------------------------------------------------------------------
# TriageResult model direct validation
# ---------------------------------------------------------------------------

class TestTriageResultModel:
    def test_all_severities_accepted(self):
        for sev in ("critical", "high", "medium", "low"):
            r = TriageResult(**{**VALID_PAYLOAD, "severity": sev})
            assert r.severity == sev

    def test_confidence_boundary_values(self):
        r0 = TriageResult(**{**VALID_PAYLOAD, "confidence": 0.0})
        r1 = TriageResult(**{**VALID_PAYLOAD, "confidence": 1.0})
        assert r0.confidence == 0.0
        assert r1.confidence == 1.0

    def test_empty_device_list_is_valid(self):
        r = TriageResult(**{**VALID_PAYLOAD, "affected_devices": []})
        assert r.affected_devices == []
