"""Transport helpers that hide the Unix-socket vs TCP difference."""

from __future__ import annotations

import asyncio
import os
import sys
from typing import Awaitable, Callable, Tuple

from .protocol import parse_endpoint

ClientConnectedCb = Callable[[asyncio.StreamReader, asyncio.StreamWriter], Awaitable[None]]

# One IPC message is a single newline-delimited JSON line, and a `read_session`
# response can serialize a whole session's cases into that one line. asyncio's
# default StreamReader line limit is only 64 KiB, past which readline() raises an
# uncaught ValueError that drops the connection. Give it generous headroom so
# large log views don't flap the link (retention caps total log size anyway).
STREAM_LIMIT = 64 * 1024 * 1024  # 64 MiB


async def start_server(endpoint: str, on_client: ClientConnectedCb) -> asyncio.AbstractServer:
    kind, addr = parse_endpoint(endpoint)
    if kind == "unix":
        if sys.platform == "win32":
            raise RuntimeError("unix-socket IPC is not available on Windows; use tcp:HOST:PORT")
        os.makedirs(os.path.dirname(addr), exist_ok=True)
        if os.path.exists(addr):
            os.unlink(addr)
        return await asyncio.start_unix_server(on_client, path=addr, limit=STREAM_LIMIT)
    host, port = addr
    return await asyncio.start_server(on_client, host=host, port=port, limit=STREAM_LIMIT)


async def open_connection(endpoint: str) -> Tuple[asyncio.StreamReader, asyncio.StreamWriter]:
    kind, addr = parse_endpoint(endpoint)
    if kind == "unix":
        if sys.platform == "win32":
            raise RuntimeError("unix-socket IPC is not available on Windows; use tcp:HOST:PORT")
        return await asyncio.open_unix_connection(path=addr, limit=STREAM_LIMIT)
    host, port = addr
    return await asyncio.open_connection(host=host, port=port, limit=STREAM_LIMIT)
