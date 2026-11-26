from __future__ import annotations

import contextlib
import socket
import threading
import time
from dataclasses import dataclass, replace
from typing import Any

import pytest
from mcp import Client

from secure_mcp_starter import tokens
from secure_mcp_starter.config import Settings
from secure_mcp_starter.db import connect, init_db
from secure_mcp_starter.seed import seed
from secure_mcp_starter.server import build_server

READ = ["crm:read"]
READ_PROPOSE = ["crm:read", "crm:propose"]


@pytest.fixture
def anyio_backend():
    return "asyncio"


@dataclass
class Env:
    settings: Settings
    seed: dict[str, int]

    def con(self):
        return connect(self.settings.db_path)

    def token(self, name: str, scopes: list[str], ttl_days: int = 30) -> str:
        con = self.con()
        try:
            return tokens.create_token(con, name, scopes, ttl_days)
        finally:
            con.close()

    def client(self, token: str | None, **overrides: Any) -> Client:
        settings = replace(self.settings, **overrides) if overrides else self.settings
        return Client(build_server(settings, stdio_token=token))


@pytest.fixture
def env(tmp_path) -> Env:
    s = Settings(db_path=str(tmp_path / "crm.db"))
    init_db(s.db_path)
    con = connect(s.db_path)
    try:
        info = seed(con)
    finally:
        con.close()
    return Env(s, info)


async def call(client: Client, tool: str, args: dict[str, Any] | None = None) -> tuple[bool, str, Any]:
    r = await client.call_tool(tool, args or {})
    text = "\n".join(c.text for c in r.content if getattr(c, "type", "") == "text")
    return bool(r.is_error), text, r.structured_content


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


@contextlib.contextmanager
def run_http(app, port: int):
    import uvicorn

    server = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=port, log_level="error"))
    th = threading.Thread(target=server.run, daemon=True)
    th.start()
    deadline = time.monotonic() + 10
    while not server.started:
        if time.monotonic() > deadline:
            raise RuntimeError("uvicorn did not start")
        time.sleep(0.02)
    try:
        yield f"http://127.0.0.1:{port}"
    finally:
        server.should_exit = True
        th.join(5)
