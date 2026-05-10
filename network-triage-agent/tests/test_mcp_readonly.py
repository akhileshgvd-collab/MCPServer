"""
Unit tests: MCP server enforces read-only by default.
  - read_config works without any token
  - write_config is rejected with no token, expired token, or tampered token
  - write_config succeeds with a valid signed token
  - path traversal is blocked
"""

import hashlib
import hmac
import time
from unittest.mock import patch

import pytest

from mcp_server.server import (
    MCP_WRITE_SECRET,
    call_tool,
    generate_write_token,
    verify_write_token,
)


SECRET = "test-secret-do-not-use"


# ---------------------------------------------------------------------------
# Token verification unit tests
# ---------------------------------------------------------------------------

class TestVerifyWriteToken:
    def test_valid_token_is_accepted(self):
        token = generate_write_token(secret=SECRET, ttl=3600)
        assert verify_write_token(token, secret=SECRET) is True

    def test_expired_token_is_rejected(self):
        expires_at = int(time.time()) - 1
        payload = f"write_config:{expires_at}"
        sig = hmac.new(SECRET.encode(), payload.encode(), hashlib.sha256).hexdigest()
        token = f"{expires_at}:{sig}"
        assert verify_write_token(token, secret=SECRET) is False

    def test_tampered_signature_is_rejected(self):
        token = generate_write_token(secret=SECRET)
        parts = token.split(":", 1)
        assert verify_write_token(f"{parts[0]}:deadbeef00", secret=SECRET) is False

    def test_wrong_secret_is_rejected(self):
        token = generate_write_token(secret=SECRET)
        assert verify_write_token(token, secret="wrong-secret") is False

    def test_empty_token_is_rejected(self):
        assert verify_write_token("", secret=SECRET) is False

    def test_malformed_no_colon_is_rejected(self):
        assert verify_write_token("notavalidtoken", secret=SECRET) is False

    def test_malformed_non_integer_expiry_is_rejected(self):
        assert verify_write_token("notanint:abc123", secret=SECRET) is False


# ---------------------------------------------------------------------------
# Tool-level tests (async)
# ---------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_read_config_no_token_required(tmp_path):
    """read_config must succeed without any token."""
    with patch("mcp_server.server.CONFIGS_DIR", tmp_path):
        result = await call_tool("read_config", {"device": "router-core-01"})
    assert result
    assert "router-core-01" in result[0].text


@pytest.mark.asyncio
async def test_read_config_returns_file_when_present(tmp_path):
    """read_config returns the file contents when the config exists."""
    (tmp_path / "router01.cfg").write_text("hostname router01\n")
    with patch("mcp_server.server.CONFIGS_DIR", tmp_path):
        result = await call_tool("read_config", {"device": "router01"})
    assert "hostname router01" in result[0].text


@pytest.mark.asyncio
async def test_write_config_rejected_without_token(tmp_path):
    """write_config must raise ValueError when no token is provided."""
    with patch("mcp_server.server.CONFIGS_DIR", tmp_path):
        with pytest.raises(ValueError, match="Unauthorized"):
            await call_tool(
                "write_config",
                {"device": "router01", "content": "bad", "token": ""},
            )


@pytest.mark.asyncio
async def test_write_config_rejected_with_expired_token(tmp_path):
    """write_config must raise ValueError for an expired token."""
    expires_at = int(time.time()) - 1
    payload = f"write_config:{expires_at}"
    sig = hmac.new(MCP_WRITE_SECRET.encode(), payload.encode(), hashlib.sha256).hexdigest()
    expired_token = f"{expires_at}:{sig}"
    with patch("mcp_server.server.CONFIGS_DIR", tmp_path):
        with pytest.raises(ValueError, match="Unauthorized"):
            await call_tool(
                "write_config",
                {"device": "router01", "content": "bad", "token": expired_token},
            )


@pytest.mark.asyncio
async def test_write_config_rejected_with_tampered_token(tmp_path):
    """write_config must raise ValueError for a tampered token."""
    token = generate_write_token(secret=MCP_WRITE_SECRET)
    parts = token.split(":", 1)
    tampered = f"{parts[0]}:deadbeef"
    with patch("mcp_server.server.CONFIGS_DIR", tmp_path):
        with pytest.raises(ValueError, match="Unauthorized"):
            await call_tool(
                "write_config",
                {"device": "router01", "content": "bad", "token": tampered},
            )


@pytest.mark.asyncio
async def test_write_config_accepted_with_valid_token(tmp_path):
    """write_config writes the file when a valid token is supplied."""
    token = generate_write_token(secret=MCP_WRITE_SECRET, ttl=60)
    content = "hostname router01\nset interfaces ge-0/0/1 hold-time up 2000 down 0\n"
    with patch("mcp_server.server.CONFIGS_DIR", tmp_path):
        result = await call_tool(
            "write_config",
            {"device": "router01", "content": content, "token": token},
        )
    assert "written" in result[0].text.lower()
    assert (tmp_path / "router01.cfg").read_text() == content


@pytest.mark.asyncio
async def test_write_config_path_traversal_blocked(tmp_path):
    """write_config must block directory traversal in the device name."""
    token = generate_write_token(secret=MCP_WRITE_SECRET, ttl=60)
    with patch("mcp_server.server.CONFIGS_DIR", tmp_path):
        with pytest.raises(Exception):
            await call_tool(
                "write_config",
                {"device": "../../../etc/passwd", "content": "evil", "token": token},
            )
