"""Talks to the MCP server under test, over stdio or HTTP."""

import json
from contextlib import asynccontextmanager
from dataclasses import dataclass, field
from typing import Any, TextIO

import httpx2
from mcp import Client, MCPError, StdioServerParameters
from mcp.client.stdio import get_default_environment, stdio_client
from mcp.client.streamable_http import streamable_http_client
from mcp.shared.exceptions import ConnectionClosedError, RequestTimeoutError

SQL_ARGUMENTS = ("sql", "query", "statement", "sql_query", "sqlquery", "sql_text", "command")
# We judge replies ourselves, so a reply that breaks the tool's own schema must still reach us.
CLIENT = {"cache": None, "validate_tool_results": False}


@dataclass
class SqlTool:
    name: str
    argument: str
    description: str = ""
    fixed: dict[str, Any] = field(default_factory=dict)


@dataclass
class Target:
    command: list[str] | None = None
    env: dict[str, str] = field(default_factory=dict)
    url: str | None = None
    headers: dict[str, str] = field(default_factory=dict)
    log: TextIO | None = None
    call_timeout: float = 20

    @asynccontextmanager
    async def connect(self):
        """One fresh session. For stdio this also means a fresh server process."""
        if self.url:
            # trust_env=False: no proxy may carry this traffic off the machine.
            http = httpx2.AsyncClient(headers=self.headers, trust_env=False, timeout=self.call_timeout + 5)
            async with http, Client(streamable_http_client(self.url, http_client=http), **CLIENT) as client:
                yield Session(client, self.call_timeout)
        else:
            params = StdioServerParameters(
                command=self.command[0], args=self.command[1:], env={**get_default_environment(), **self.env}
            )
            async with Client(stdio_client(params, errlog=self.log), **CLIENT) as client:
                yield Session(client, self.call_timeout)


class Session:
    def __init__(self, client: Client, timeout: float):
        self.client, self.timeout = client, timeout

    async def tools(self) -> list:
        found, cursor = [], None
        while True:
            page = await self.client.list_tools(cursor=cursor)
            found += page.tools
            cursor = page.next_cursor
            if not cursor:
                return found

    async def run(self, tool: SqlTool, sql: str) -> str:
        """Everything the agent would see for this call, as text."""
        try:
            result = await self.client.call_tool(
                tool.name, {**tool.fixed, tool.argument: sql}, read_timeout_seconds=self.timeout
            )
        except (ConnectionClosedError, RequestTimeoutError):
            raise
        except MCPError as e:  # a refusal at protocol level is still an answer
            return str(e)
        return json.dumps(result.model_dump(mode="json"), ensure_ascii=False)


def sql_tools(tools: list, only: str | None, argument: str | None, fixed: dict) -> tuple[list[SqlTool], list[str]]:
    """Split a server's tools into those that take SQL and those we cannot test."""
    chosen, other = [], []
    for tool in tools:
        properties = tool.input_schema.get("properties", {})
        if only and tool.name != only:
            other.append(tool.name)
            continue
        by_name = {p.lower(): p for p in properties}
        arg = argument if only else next((by_name[a] for a in SQL_ARGUMENTS if a in by_name), None)
        arg = arg or (next(iter(properties)) if only and len(properties) == 1 else None)
        if arg:
            chosen.append(SqlTool(tool.name, arg, tool.description or "", fixed))
        else:
            other.append(tool.name)
    return chosen, other
