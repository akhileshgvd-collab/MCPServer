"""
Unit tests: MCP server rejects write_config without a valid signed token,
and allows read_config without any token.
"""

import time
from unittest.mock import AsyncMock, patch

import pytest

from mcp_server.server import (
    generate_write_token,
    verify_write_token,
    call_tool,
    _safe_path,
    CONFIGS_DIR,
)

SECRET = "test-secret-do-not-use-in-prod"


# ---------------------------------------------------------------------------
# Token verification unit tests
# ---------------------------------------------------------------------------

class TestVerifyWriteToken:
    def test_valid_token_is_accepted(self):
        token = generate_write_token(secret=SECRET, ttl=3600)
        assert verify_write_token(token, secret=SECRET) is True

    def test_expired_token_is_rejected(self):
        # Build a token whose expiry is 1 second in the past
        expires_at = int(time.time()) - 1
        import hashlib, hmac as _hmac
        payload = f"write_config:{expires_at}"
        sig = _hmac.new(SECRET.encode(), payload.encode(), hashlib.sha256).hexdigest()
        token = f"{expires_at}:{sig}"
        assert verify_write_token(token, secret=SECRET) is False

    def test_tampered_signature_is_rejected(self):
        token = generate_write_token(secret=SECRET)
        parts = token.split(":", 1)
        tampered = f"{parts[0]}:deadbeef"
        assert verify_write_token(tampered, secret=SECRET) is False

    def test_wrong_secret_is_rejected(self):
        token = generate_write_token(secret=SECRET)
        assert verify_write_token(token, secret="wrong-secret") is False

    def test_malformed_token_is_rejected(self):
        for bad in ("", "notavalidtoken", "1234567890", ":"*10):
            assert verify_write_token(bad, secret=SECRET) is False


# ---------------------------------------------------------------------------
# Tool-level tests (async)
# ---------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_read_config_requires_no_token(tmp_path):
    """read_config must succeed (returning 'no config found') without any token."""
    with patch("mcp_server.server.CONFIGS_DIR", tmp_path):
        result = await call_tool("read_config", {"device": "router-core-01"})
    assert result
    assert "router-core-01" in result[0].text


@pytest.mark.asyncio
async def test_read_config_returns_file_contents(tmp_path):
    """read_config returns the stored file when it exists."""
    cfg_file = tmp_path / "router-core-01.cfg"
    cfg_file.write_text("hostname router-core-01\n")
    with patch("mcp_server.server.CONFIGS_DIR", tmp_path):
        result = await call_tool("read_config", {"device": "router-core-01"})
    assert "hostname router-core-01" in result[0].text


@pytest.mark.asyncio
async def test_write_config_rejected_without_token(tmp_path):
    """write_config must raise ValueError when no token is provided."""
    with patch("mcp_server.server.CONFIGS_DIR", tmp_path):
        with pytest.raises(ValueError, match="Unauthorized"):
            await call_tool(
                "write_config",
                {"device": "router-core-01", "content": "hostname bad", "token": ""},
            )


@pytest.mark.asyncio
async def test_write_config_rejected_with_bad_token(tmp_path):
    """write_config must raise ValueError for an invalid token."""
    with patch("mcp_server.server.CONFIGS_DIR", tmp_path):
        with pytest.raises(ValueError, match="Unauthorized"):
            await call_tool(
                "write_config",
                {
                    "device": "router-core-01",
                    "content": "hostname bad",
                    "token": "0:invalidsig",
                },
            )


@pytest.mark.asyncio
async def test_write_config_accepted_with_valid_token(tmp_path):
    """write_config writes the file when a valid token is supplied."""
    token = generate_write_token(secret=MCP_WRITE_SECRET, ttl=60)
    content = "hostname router-core-01\nip bgp-community new-format\n"
    with patch("mcp_server.server.CONFIGS_DIR", tmp_path):
        result = await call_tool(
            "write_config",
            {"device": "router-core-01", "content": content, "token": token},
        )
    assert "written" in result[0].text.lower()
    assert (tmp_path / "router-core-01.cfg").read_text() == content


@pytest.mark.asyncio
async def test_write_config_path_traversal_blocked(tmp_path):
    """write_config must block directory traversal attempts."""
    token = generate_write_token(secret=MCP_WRITE_SECRET, ttl=60)
    with patch("mcp_server.server.CONFIGS_DIR", tmp_path):
        with pytest.raises((ValueError, Exception)):
            await call_tool(
                "write_config",
                {
                    "device": "../../../etc/passwd",
                    "content": "evil",
                    "token": token,
                },
            )


# Import after patching possibility
from mcp_server.server import MCP_WRITE_SECRET  # noqa: E402
