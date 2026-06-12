# AX: MCP | SUM: zero-dependency stdio MCP server exposing smart_read/smart_grep/smart_glob over a workspace | SIG: v1
"""Minimal MCP (Model Context Protocol) stdio server for smart-read.

Zero dependencies — plain JSON-RPC 2.0 over stdin/stdout.

Usage (Claude Code .mcp.json):
  {
    "mcpServers": {
      "smart-read": {
        "command": "python3",
        "args": ["/path/to/smart-read/mcp_server.py", "/path/to/workspace"]
      }
    }
  }
"""
from __future__ import annotations
import json
import sys

from smart_io import SmartIO

TOOLS = [
    {"name": "smart_read",
     "description": ("Read a workspace file. Large files return a structural outline "
                     "(~1% of full-file cost). focus='name' for one function/class, "
                     "lines='N-M' for a range, raw=true for full content. Secret values "
                     "in .env/key/credential files are redacted automatically."),
     "inputSchema": {"type": "object", "properties": {
         "path": {"type": "string"},
         "focus": {"type": "string"},
         "lines": {"type": "string"},
         "raw": {"type": "boolean"}},
         "required": ["path"]}},
    {"name": "smart_grep",
     "description": ("Regex search across workspace files. Large result sets return a "
                     "file:count summary (~1% of raw grep cost) plus AX headers for "
                     "matched files. raw=true for all matches. include='*.py' to filter."),
     "inputSchema": {"type": "object", "properties": {
         "pattern": {"type": "string"},
         "path": {"type": "string"},
         "include": {"type": "string"},
         "raw": {"type": "boolean"}},
         "required": ["pattern"]}},
    {"name": "smart_glob",
     "description": ("List workspace files matching a glob pattern. Long lists return "
                     "per-directory counts. raw=true for all paths."),
     "inputSchema": {"type": "object", "properties": {
         "pattern": {"type": "string"},
         "raw": {"type": "boolean"}},
         "required": ["pattern"]}},
]


def _dispatch(io: SmartIO, name: str, args: dict) -> str:
    try:
        if name == "smart_read":
            return io.read(args["path"], focus=args.get("focus"),
                           lines=args.get("lines"), raw=bool(args.get("raw")))
        if name == "smart_grep":
            return io.grep(args["pattern"], path=args.get("path", "."),
                           include=args.get("include"), raw=bool(args.get("raw")))
        if name == "smart_glob":
            return io.glob(args["pattern"], raw=bool(args.get("raw")))
        return f"error: unknown tool {name}"
    except (ValueError, KeyError) as e:
        return f"error: {e}"


def main() -> None:
    ws = sys.argv[1] if len(sys.argv) > 1 else "."
    io = SmartIO(ws)
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        try:
            req = json.loads(line)
        except json.JSONDecodeError:
            continue
        rid = req.get("id")
        method = req.get("method", "")
        if method == "initialize":
            result = {"protocolVersion": req.get("params", {}).get("protocolVersion", "2024-11-05"),
                      "capabilities": {"tools": {}},
                      "serverInfo": {"name": "smart-read", "version": "1.0.0"}}
        elif method == "tools/list":
            result = {"tools": TOOLS}
        elif method == "tools/call":
            p = req.get("params", {})
            text = _dispatch(io, p.get("name", ""), p.get("arguments", {}) or {})
            result = {"content": [{"type": "text", "text": text}],
                      "isError": text.startswith("error:")}
        elif method.startswith("notifications/"):
            continue
        elif rid is None:
            continue
        else:
            sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": rid,
                                         "error": {"code": -32601, "message": f"method not found: {method}"}}) + "\n")
            sys.stdout.flush()
            continue
        if rid is not None:
            sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": rid, "result": result}) + "\n")
            sys.stdout.flush()


if __name__ == "__main__":
    main()
