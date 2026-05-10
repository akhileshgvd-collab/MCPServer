"""
MCP server exposing two tools:

  read_config  – read a router's config file from configs/  (no auth required)
  write_config – overwrite a config file (requires a valid HMAC-signed token)

Token generation (CLI):
    python mcp_server/server.py gen-token

Run as an MCP server (stdio transport, used by Claude Desktop / Claude Code):
    python mcp_server/server.py

Security model
--------------
* All file access is restricted to the CONFIGS_DIR sandbox.
* Write requires a time-limited HMAC-SHA256 token signed with MCP_WRITE_SECRET.
* Tokens expire after TOKEN_TTL_SECONDS (default 3600).
"""

import hashlib
import hmac
import os
import sys
import time
from pathlib import Path
from typing import Any

from mcp.server import Server
from mcp.server.stdio import stdio_server
from mcp import types

CONFIGS_DIR = Path(os.getenv("CONFIGS_DIR", "configs"))
MCP_WRITE_SECRET = os.getenv("MCP_WRITE_SECRET", "change-me-before-production")
TOKEN_TTL_SECONDS = int(os.getenv("TOKEN_TTL_SECONDS", "3600"))

server = Server("network-triage-mcp")


# ---------------------------------------------------------------------------
# Token helpers
# ---------------------------------------------------------------------------

def generate_write_token(
    secret: str = MCP_WRITE_SECRET,
    ttl: int = TOKEN_TTL_SECONDS,
) -> str:
    """Return a signed token valid for *ttl* seconds."""
    expires_at = int(time.time()) + ttl
    payload = f"write_config:{expires_at}"
    sig = hmac.new(secret.encode(), payload.encode(), hashlib.sha256).hexdigest()
    return f"{expires_at}:{sig}"


def verify_write_token(token: str, secret: str = MCP_WRITE_SECRET) -> bool:
    """Return True iff the token is structurally valid, unexpired, and correctly signed."""
    try:
        parts = token.split(":", 1)
        if len(parts) != 2:
            return False
        expires_at, provided_sig = int(parts[0]), parts[1]
        if time.time() > expires_at:
            return False
        payload = f"write_config:{expires_at}"
        expected_sig = hmac.new(
            secret.encode(), payload.encode(), hashlib.sha256
        ).hexdigest()
        return hmac.compare_digest(expected_sig, provided_sig)
    except Exception:
        return False


# ---------------------------------------------------------------------------
# Path sandbox helper
# ---------------------------------------------------------------------------

def _safe_path(device: str) -> Path:
    """Resolve and validate that the target path stays inside CONFIGS_DIR."""
    CONFIGS_DIR.mkdir(parents=True, exist_ok=True)
    target = (CONFIGS_DIR / f"{device}.cfg").resolve()
    if not str(target).startswith(str(CONFIGS_DIR.resolve())):
        raise ValueError(f"Path traversal detected for device {device!r}")
    return target


# ---------------------------------------------------------------------------
# MCP tool definitions
# ---------------------------------------------------------------------------

@server.list_tools()
async def list_tools() -> list[types.Tool]:
    return [
        types.Tool(
            name="read_config",
            description=(
                "Read the stored configuration for a network device. "
                "No authentication required (read-only)."
            ),
            inputSchema={
                "type": "object",
                "properties": {
                    "device": {
                        "type": "string",
                        "description": "Device hostname (e.g. 'router-core-01')",
                    }
                },
                "required": ["device"],
            },
        ),
        types.Tool(
            name="write_config",
            description=(
                "Overwrite the stored configuration for a network device. "
                "Requires a valid signed write token (see gen-token)."
            ),
            inputSchema={
                "type": "object",
                "properties": {
                    "device": {
                        "type": "string",
                        "description": "Device hostname",
                    },
                    "content": {
                        "type": "string",
                        "description": "Full configuration text to write",
                    },
                    "token": {
                        "type": "string",
                        "description": "HMAC-signed write token from gen-token",
                    },
                },
                "required": ["device", "content", "token"],
            },
        ),
    ]


@server.call_tool()
async def call_tool(
    name: str, arguments: dict[str, Any]
) -> list[types.TextContent]:

    if name == "read_config":
        device = arguments["device"]
        path = _safe_path(device)
        if not path.exists():
            text = f"No config found for device '{device}' (path: {path})"
        else:
            text = path.read_text()
        return [types.TextContent(type="text", text=text)]

    if name == "write_config":
        token = arguments.get("token", "")
        if not verify_write_token(token):
            # Raise so the MCP client sees a tool-error, not a crash
            raise ValueError(
                "Unauthorized: write_config requires a valid signed token. "
                "Generate one with: python mcp_server/server.py gen-token"
            )
        device = arguments["device"]
        content = arguments["content"]
        path = _safe_path(device)
        path.write_text(content)
        return [
            types.TextContent(
                type="text",
                text=f"Config for '{device}' written to {path} ({len(content)} bytes)",
            )
        ]

    raise ValueError(f"Unknown tool: {name!r}")


# ---------------------------------------------------------------------------
# CLI entry points
# ---------------------------------------------------------------------------

def _cmd_gen_token() -> None:
    token = generate_write_token()
    expires = int(token.split(":")[0])
    exp_str = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(expires))
    print(f"Token  : {token}")
    print(f"Expires: {exp_str}")


async def _run_server() -> None:
    async with stdio_server() as (read_stream, write_stream):
        await server.run(
            read_stream,
            write_stream,
            server.create_initialization_options(),
        )


if __name__ == "__main__":
    import asyncio

    if len(sys.argv) > 1 and sys.argv[1] == "gen-token":
        _cmd_gen_token()
    else:
        asyncio.run(_run_server())
