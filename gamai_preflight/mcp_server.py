"""Minimal MCP (Model Context Protocol) server for gamai-preflight.

Speaks JSON-RPC 2.0 over stdio, so any MCP client (Claude Desktop, Cursor,
OpenCode, Glama) can run the preflight gate without an SDK.

Tools:
  preflight_text  — prompt-injection verdict for one inbound string (gamai-guard)
  preflight_log   — agent-like client verdict for one access log (gamai-tripwire)

Protocol: https://modelcontextprotocol.io/specification (2025-06-18 core,
stdio transport). No third-party dependencies.
"""
from __future__ import annotations

import json
import sys
from typing import Any, Dict

from . import core

SERVER_NAME = "gamai-preflight"
SERVER_VERSION = "0.1.0"
PROTOCOL = "2025-06-18"

TOOLS = [
    {
        "name": "preflight_text",
        "description": (
            "Score inbound text for prompt injection with gamai-guard (lexical + optional "
            "embedding cascade). Returns allow/review/block plus the guard rule that fired, "
            "under 10 ms and with no LLM call."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "text": {"type": "string", "description": "the inbound prompt or tool output"},
                "embed_url": {"type": "string",
                              "description": "guard worker URL to enable the semantic layer"},
            },
            "required": ["text"],
        },
    },
    {
        "name": "preflight_log",
        "description": (
            "Score an access log for agent-like inbound behaviour with gamai-tripwire "
            "(canaries, spec-derived paths, tool switching, key probing) for one file. "
            "Returns allow/review/block, the worst level and per-rule evidence."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "log": {"type": "string", "description": "path to a combined/JSON access log"},
                "window": {"type": "integer", "description": "seconds to judge", "default": 600},
                "now": {"type": "string",
                        "description": "file (default), wall, or an epoch",
                        "default": "file"},
                "registry": {"type": "string", "description": "canary registry path"},
            },
            "required": ["log"],
        },
    },
]


def call_tool(name: str, args: Dict[str, Any]) -> Dict[str, Any]:
    if name == "preflight_text":
        text = args.get("text")
        if not isinstance(text, str):
            raise ValueError("text must be a string")
        return core.scan_text(text, embed_url=args.get("embed_url") or None)
    if name == "preflight_log":
        log = args.get("log")
        if not isinstance(log, str) or not log:
            raise ValueError("log must be a path")
        return core.scan_log(log,
                             window=int(args.get("window") or 600),
                             now=args.get("now") or "file",
                             registry=args.get("registry") or None)
    raise ValueError("unknown tool: %s" % name)


def _reply(msg_id: Any, result: Any) -> None:
    sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": msg_id, "result": result}) + "\n")
    sys.stdout.flush()


def _error(msg_id: Any, code: int, message: str) -> None:
    sys.stdout.write(json.dumps(
        {"jsonrpc": "2.0", "id": msg_id, "error": {"code": code, "message": message}}) + "\n")
    sys.stdout.flush()


def handle(msg: Dict[str, Any]) -> None:
    method = msg.get("method")
    msg_id = msg.get("id")
    params = msg.get("params") or {}

    if method == "initialize":
        _reply(msg_id, {
            "protocolVersion": PROTOCOL,
            "capabilities": {"tools": {"listChanged": False}},
            "serverInfo": {"name": SERVER_NAME, "version": SERVER_VERSION},
        })
        return
    if method in ("notifications/initialized", "notifications/cancelled"):
        return
    if method == "ping":
        _reply(msg_id, {})
        return
    if method == "tools/list":
        _reply(msg_id, {"tools": TOOLS})
        return
    if method == "tools/call":
        name = params.get("name")
        args = params.get("arguments") or {}
        try:
            result = call_tool(str(name), args if isinstance(args, dict) else {})
            if isinstance(result, dict):
                _reply(msg_id, {"content": [{"type": "text",
                                             "text": json.dumps(result, ensure_ascii=False)}],
                                "structuredContent": result,
                                "isError": False})
            else:
                _reply(msg_id, {"content": [{"type": "text", "text": str(result)}],
                                "isError": False})
        except Exception as exc:  # noqa: BLE001 - surface the error to the client
            _reply(msg_id, {"content": [{"type": "text", "text": "error: %s" % exc}],
                            "isError": True})
        return
    if msg_id is not None:
        _error(msg_id, -32601, "method not found: %s" % method)


def main() -> int:
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        try:
            msg = json.loads(line)
        except Exception:
            continue
        if isinstance(msg, list):
            for m in msg:
                handle(m)
        else:
            handle(msg)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
