"""IPC client used by the web process to talk to usbd.

One persistent connection: `call()` issues a request and awaits the matching
response; event messages are delivered to registered callbacks as they arrive.
"""

from __future__ import annotations

import asyncio
import json
import logging
from typing import Any, Awaitable, Callable, Dict, List, Optional

from . import protocol
from .net import open_connection

log = logging.getLogger("usbfuzzer.ipc.client")

EventCb = Callable[[dict], Awaitable[None]]


class IpcError(RuntimeError):
    pass


class IpcClient:
    def __init__(self, endpoint: str):
        self._endpoint = endpoint
        self._reader: Optional[asyncio.StreamReader] = None
        self._writer: Optional[asyncio.StreamWriter] = None
        self._reader_task: Optional[asyncio.Task] = None
        self._next_id = 0
        self._pending: Dict[int, asyncio.Future] = {}
        self._event_cbs: List[EventCb] = []
        self._connected = False

    @property
    def connected(self) -> bool:
        return self._connected

    def on_event(self, cb: EventCb) -> None:
        self._event_cbs.append(cb)

    async def connect(self) -> None:
        self._reader, self._writer = await open_connection(self._endpoint)
        self._connected = True
        self._reader_task = asyncio.ensure_future(self._read_loop())

    async def close(self) -> None:
        self._connected = False
        if self._reader_task:
            self._reader_task.cancel()
        if self._writer:
            try:
                self._writer.close()
            except RuntimeError:
                pass

    async def call(self, method: str, params: Optional[dict] = None, timeout: float = 10.0) -> Any:
        if not self._connected or self._writer is None:
            raise IpcError("not connected")
        self._next_id += 1
        req_id = self._next_id
        fut: asyncio.Future = asyncio.get_event_loop().create_future()
        self._pending[req_id] = fut
        self._writer.write(protocol.make_request(req_id, method, params))
        await self._writer.drain()
        try:
            resp = await asyncio.wait_for(fut, timeout)
        finally:
            self._pending.pop(req_id, None)
        if not resp.get("ok"):
            raise IpcError(resp.get("error") or "unknown error")
        return resp.get("result")

    async def _read_loop(self) -> None:
        assert self._reader is not None
        try:
            async for raw in self._reader:
                try:
                    msg = json.loads(raw.decode("utf-8"))
                except ValueError:
                    continue
                kind = msg.get("kind")
                if kind == protocol.KIND_RESP:
                    fut = self._pending.get(msg.get("id"))
                    if fut and not fut.done():
                        fut.set_result(msg)
                elif kind == protocol.KIND_EVENT:
                    event = msg.get("event") or {}
                    for cb in list(self._event_cbs):
                        try:
                            await cb(event)
                        except Exception:  # noqa: BLE001
                            log.exception("event callback failed")
        except asyncio.CancelledError:
            pass
        except (ConnectionError, asyncio.IncompleteReadError, ValueError):
            # ValueError = a line over net.STREAM_LIMIT; drop + reconnect cleanly
            # rather than let it escape uncaught (the reconnect loop re-dials).
            pass
        finally:
            self._connected = False
            for fut in self._pending.values():
                if not fut.done():
                    fut.set_exception(IpcError("connection closed"))
