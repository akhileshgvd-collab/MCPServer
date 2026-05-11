"""
Unit tests: triager Pydantic validation, retry logic, and triage_results persistence.
"""

import json
import sqlite3
from unittest.mock import MagicMock, call, patch

import pytest
from pydantic import ValidationError

from agents.triager import TriageResult, _call_with_retry, _parse_and_validate


VALID_PAYLOAD = {
    "affected_interface": "ge-0/0/1",
    "affected_peer": "10.0.0.2",
    "confidence": 0.95,
    "severity": "high",
    "root_cause": "ge-0/0/1 is flapping due to a faulty SFP, causing BGP hold-timer expiry with peer 10.0.0.2",
    "recommended_action": "Replace the SFP on ge-0/0/1 and raise the BGP hold timer to 90s as interim mitigation",
    "raw_evidence": [
        "May 10 14:21:15 router01 kernel: IFNET_IFF: ge-0/0/1 link state changed to down",
        "May 10 14:23:02 router01 rpd[12345]: BGP_HOLD_TIMER_EXPIRED: peer 10.0.0.2 hold timer expired",
        "May 10 14:24:02 router01 rpd[12345]: BGP_ROUTE_FLAP: ge-0/0/1 has flapped 8 times in 180s",
    ],
}


# ---------------------------------------------------------------------------
# _parse_and_validate — schema correctness
# ---------------------------------------------------------------------------

class TestParseAndValidate:
    def test_valid_json_parses(self):
        result = _parse_and_validate(json.dumps(VALID_PAYLOAD))
        assert isinstance(result, TriageResult)
        assert result.affected_interface == "ge-0/0/1"
        assert result.affected_peer == "10.0.0.2"

    def test_strips_json_code_fence(self):
        raw = "```json\n" + json.dumps(VALID_PAYLOAD) + "\n```"
        assert _parse_and_validate(raw).severity == "high"

    def test_strips_bare_code_fence(self):
        raw = "```\n" + json.dumps(VALID_PAYLOAD) + "\n```"
        assert _parse_and_validate(raw).confidence == pytest.approx(0.95)

    def test_severity_normalised_lowercase(self):
        payload = {**VALID_PAYLOAD, "severity": "HIGH"}
        assert _parse_and_validate(json.dumps(payload)).severity == "high"

    def test_confidence_as_string_coerced(self):
        payload = {**VALID_PAYLOAD, "confidence": "0.87"}
        assert _parse_and_validate(json.dumps(payload)).confidence == pytest.approx(0.87)

    def test_null_affected_peer_accepted(self):
        payload = {**VALID_PAYLOAD, "affected_peer": None}
        assert _parse_and_validate(json.dumps(payload)).affected_peer is None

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

    def test_invalid_json_raises(self):
        with pytest.raises(Exception):
            _parse_and_validate("not json at all")

    def test_raw_evidence_is_list_of_three(self):
        result = _parse_and_validate(json.dumps(VALID_PAYLOAD))
        assert isinstance(result.raw_evidence, list)
        assert len(result.raw_evidence) == 3

    def test_empty_evidence_valid(self):
        payload = {**VALID_PAYLOAD, "raw_evidence": []}
        result = _parse_and_validate(json.dumps(payload))
        assert result.raw_evidence == []


# ---------------------------------------------------------------------------
# _call_with_retry — retry logic
# ---------------------------------------------------------------------------

VALID_JSON = json.dumps(VALID_PAYLOAD)
INVALID_JSON = '{"severity": "bad_value", "confidence": 99}'


class TestCallWithRetry:
    def test_succeeds_first_attempt_no_retry(self):
        with patch("agents.triager._call_anthropic", return_value=VALID_JSON) as mock_call:
            result, raw, used_retry = _call_with_retry("logs")
        assert result is not None
        assert result.affected_interface == "ge-0/0/1"
        assert used_retry is False
        mock_call.assert_called_once()

    def test_retries_on_first_failure_succeeds(self):
        with patch(
            "agents.triager._call_anthropic",
            side_effect=[INVALID_JSON, VALID_JSON],
        ) as mock_call:
            result, raw, used_retry = _call_with_retry("logs")
        assert result is not None
        assert used_retry is True
        assert mock_call.call_count == 2

    def test_returns_none_when_both_attempts_fail(self):
        with patch(
            "agents.triager._call_anthropic",
            side_effect=[INVALID_JSON, INVALID_JSON],
        ) as mock_call:
            result, raw, used_retry = _call_with_retry("logs")
        assert result is None
        assert used_retry is True
        assert mock_call.call_count == 2

    def test_raw_response_from_retry_is_returned(self):
        with patch(
            "agents.triager._call_anthropic",
            side_effect=[INVALID_JSON, VALID_JSON],
        ):
            _, raw, _ = _call_with_retry("logs")
        assert raw == VALID_JSON  # the second (successful) response


# ---------------------------------------------------------------------------
# TriageResult model direct tests
# ---------------------------------------------------------------------------

class TestTriageResultModel:
    def test_all_severities_accepted(self):
        for sev in ("critical", "high", "medium", "low"):
            r = TriageResult(**{**VALID_PAYLOAD, "severity": sev})
            assert r.severity == sev

    def test_confidence_boundaries(self):
        assert TriageResult(**{**VALID_PAYLOAD, "confidence": 0.0}).confidence == 0.0
        assert TriageResult(**{**VALID_PAYLOAD, "confidence": 1.0}).confidence == 1.0

    def test_missing_peer_defaults_none(self):
        payload = {k: v for k, v in VALID_PAYLOAD.items() if k != "affected_peer"}
        assert TriageResult(**payload).affected_peer is None
