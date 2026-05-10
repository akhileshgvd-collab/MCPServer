"""
Unit tests: triager always returns a response that validates against the
TriageResult Pydantic schema, regardless of raw LLM text quirks.
"""

import json
import pytest
from pydantic import ValidationError

from agents.triager import TriageResult, _parse_and_validate


VALID_PAYLOAD = {
    "affected_interface": "ge-0/0/1",
    "affected_peer": "10.0.0.2",
    "confidence": 0.95,
    "severity": "high",
    "root_cause": "ge-0/0/1 is flapping due to a faulty SFP transceiver, causing BGP hold-timer expiry with peer 10.0.0.2",
    "recommended_action": "Replace the SFP transceiver in ge-0/0/1 and increase the BGP hold timer to 90s as a short-term mitigation",
    "raw_evidence": [
        "May 10 14:21:15 router01 kernel: IFNET_IFF: ge-0/0/1 link state changed to down",
        "May 10 14:23:02 router01 rpd[12345]: BGP_HOLD_TIMER_EXPIRED: peer 10.0.0.2 (AS 65002) hold timer expired after 30s",
        "May 10 14:24:02 router01 rpd[12345]: BGP_ROUTE_FLAP: ge-0/0/1 has flapped 8 times in 180s",
    ],
}


# ---------------------------------------------------------------------------
# _parse_and_validate
# ---------------------------------------------------------------------------

class TestParseAndValidate:
    def test_valid_json_parses(self):
        result = _parse_and_validate(json.dumps(VALID_PAYLOAD))
        assert isinstance(result, TriageResult)
        assert result.affected_interface == "ge-0/0/1"
        assert result.affected_peer == "10.0.0.2"

    def test_strips_json_code_fence(self):
        raw = "```json\n" + json.dumps(VALID_PAYLOAD) + "\n```"
        result = _parse_and_validate(raw)
        assert result.severity == "high"

    def test_strips_bare_code_fence(self):
        raw = "```\n" + json.dumps(VALID_PAYLOAD) + "\n```"
        result = _parse_and_validate(raw)
        assert result.confidence == pytest.approx(0.95)

    def test_severity_normalised_to_lowercase(self):
        payload = {**VALID_PAYLOAD, "severity": "HIGH"}
        result = _parse_and_validate(json.dumps(payload))
        assert result.severity == "high"

    def test_confidence_as_string_is_coerced(self):
        payload = {**VALID_PAYLOAD, "confidence": "0.87"}
        result = _parse_and_validate(json.dumps(payload))
        assert result.confidence == pytest.approx(0.87)

    def test_null_affected_peer_is_accepted(self):
        payload = {**VALID_PAYLOAD, "affected_peer": None}
        result = _parse_and_validate(json.dumps(payload))
        assert result.affected_peer is None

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

    def test_missing_affected_interface_raises(self):
        payload = {k: v for k, v in VALID_PAYLOAD.items() if k != "affected_interface"}
        with pytest.raises(ValidationError):
            _parse_and_validate(json.dumps(payload))

    def test_missing_root_cause_raises(self):
        payload = {k: v for k, v in VALID_PAYLOAD.items() if k != "root_cause"}
        with pytest.raises(ValidationError):
            _parse_and_validate(json.dumps(payload))

    def test_invalid_json_raises(self):
        with pytest.raises(Exception):
            _parse_and_validate("not json at all")

    def test_raw_evidence_is_list(self):
        result = _parse_and_validate(json.dumps(VALID_PAYLOAD))
        assert isinstance(result.raw_evidence, list)
        assert len(result.raw_evidence) == 3


# ---------------------------------------------------------------------------
# TriageResult model direct tests
# ---------------------------------------------------------------------------

class TestTriageResultModel:
    def test_all_severities_accepted(self):
        for sev in ("critical", "high", "medium", "low"):
            r = TriageResult(**{**VALID_PAYLOAD, "severity": sev})
            assert r.severity == sev

    def test_confidence_boundary_zero(self):
        r = TriageResult(**{**VALID_PAYLOAD, "confidence": 0.0})
        assert r.confidence == 0.0

    def test_confidence_boundary_one(self):
        r = TriageResult(**{**VALID_PAYLOAD, "confidence": 1.0})
        assert r.confidence == 1.0

    def test_empty_evidence_list_is_valid(self):
        r = TriageResult(**{**VALID_PAYLOAD, "raw_evidence": []})
        assert r.raw_evidence == []

    def test_missing_peer_defaults_to_none(self):
        payload = {k: v for k, v in VALID_PAYLOAD.items() if k != "affected_peer"}
        r = TriageResult(**payload)
        assert r.affected_peer is None
