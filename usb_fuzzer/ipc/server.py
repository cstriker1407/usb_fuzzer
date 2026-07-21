"""IPC server: exposes a SessionManager over the wire and fans events out.

usbd wires ``manager.emit = server.emit`` so every state change and case is
pushed to all connected clients (there is normally just one: the web process).
The server is the single place that translates wire requests into manager calls;
the manager itself stays transport-agnostic.
"""

from __future__ import annotations

import asyncio
import logging
from typing import Optional, Set

from ..common.models import (
    ConflictError,
    EmulationParams,
    Event,
    EventType,
    FuzzParams,
)
from ..usbd.logger import SessionLogger
from ..usbd.session import SessionManager
from . import protocol
from .net import start_server

log = logging.getLogger("usbfuzzer.ipc")


class IpcServer:
    def __init__(self, logger: SessionLogger):
        self._logger = logger
        self.manager: Optional[SessionManager] = None  # wired by the daemon
        self._writers: Set[asyncio.StreamWriter] = set()
        self._server: Optional[asyncio.AbstractServer] = None
        # emit() (from the fuzz task) and _on_line() (from each connection's
        # handler task) both write+drain the same writer. Concurrent drain() on
        # one writer while the transport is paused (backpressure) trips asyncio's
        # `assert waiter is None`. Serialize all sends through this lock.
        self._write_lock = asyncio.Lock()

    async def _send(self, writer: asyncio.StreamWriter, data: bytes) -> bool:
        async with self._write_lock:
            try:
                writer.write(data)
                await writer.drain()
                return True
            except (ConnectionError, RuntimeError, OSError):
                self._writers.discard(writer)
                return False

    # -- event fan-out (given to SessionManager as its emit) -------------- #
    async def emit(self, event: Event) -> None:
        data = protocol.make_event(event.to_dict())
        for w in list(self._writers):
            await self._send(w, data)

    # -- lifecycle -------------------------------------------------------- #
    async def serve(self, endpoint: str) -> asyncio.AbstractServer:
        self._server = await start_server(endpoint, self._handle_client)
        log.info("IPC server listening on %s", endpoint)
        return self._server

    async def close(self) -> None:
        if self._server is not None:
            self._server.close()
            # Close every client connection so their handler coroutines unblock;
            # otherwise Server.wait_closed() (3.12+) waits on them forever and
            # systemd SIGKILLs us after the stop timeout.
            for w in list(self._writers):
                try:
                    w.close()
                except (RuntimeError, OSError):
                    pass
            self._writers.clear()
            try:
                await asyncio.wait_for(self._server.wait_closed(), timeout=2.0)
            except (asyncio.TimeoutError, Exception):  # noqa: BLE001
                pass

    # -- per-connection --------------------------------------------------- #
    async def _handle_client(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        self._writers.add(writer)
        try:
            # Push a fresh status snapshot so a new client syncs immediately.
            if self.manager is not None:
                await self._send(
                    writer,
                    protocol.make_event(
                        Event(EventType.STATUS, self.manager.status().to_dict()).to_dict()
                    ),
                )
            async for raw in reader:
                await self._on_line(raw, writer)
        except (ConnectionError, asyncio.IncompleteReadError, ValueError):
            # ValueError = an over-limit line (see net.STREAM_LIMIT); drop this
            # connection cleanly rather than crash the handler.
            pass
        finally:
            self._writers.discard(writer)
            try:
                writer.close()
            except RuntimeError:
                pass

    async def _on_line(self, raw: bytes, writer: asyncio.StreamWriter) -> None:
        import json

        try:
            msg = json.loads(raw.decode("utf-8"))
        except ValueError:
            return
        if msg.get("kind") != protocol.KIND_REQ:
            return
        req_id = msg.get("id")
        method = msg.get("method", "")
        params = msg.get("params") or {}
        try:
            result = await self._dispatch(method, params)
            resp = protocol.make_response(req_id, True, result=result)
        except ConflictError as exc:
            resp = protocol.make_response(req_id, False, error=f"conflict: {exc}")
        except Exception as exc:  # noqa: BLE001 - report any handler error to caller
            log.exception("IPC method %s failed", method)
            resp = protocol.make_response(req_id, False, error=f"{type(exc).__name__}: {exc}")
        await self._send(writer, resp)

    def _engines_info(self) -> dict:
        from ..common.models import EMULATION_DEVICES

        mgr = self.manager
        emulation = mgr is not None and mgr._emulation_engine is not None  # noqa: SLF001
        return {
            "fuzz_engines": [k.value for k in mgr._fuzz_engines] if mgr else [],  # noqa: SLF001
            "emulation": emulation,
            "emulation_devices": list(EMULATION_DEVICES) if emulation else [],
        }

    async def _dispatch(self, method: str, params: dict):
        mgr = self.manager
        if mgr is None:
            raise RuntimeError("manager not wired")

        if method == "get_status":
            return mgr.status().to_dict()
        if method == "engines":
            return self._engines_info()
        if method == "sysinfo":
            from ..common import sysinfo

            return sysinfo.gather(self._logger.base_dir, self._engines_info())
        if method == "start_fuzz":
            session = await mgr.start_fuzz(
                FuzzParams.from_dict(params.get("params", params)),
                operator=params.get("operator", ""),
            )
            return session.to_dict()
        if method == "start_emulation":
            session = await mgr.start_emulation(
                EmulationParams.from_dict(params.get("params", params)),
                operator=params.get("operator", ""),
            )
            return session.to_dict()
        if method == "replay_case":
            session = await mgr.start_replay(
                params["sid"], int(params["index"]), operator=params.get("operator", "")
            )
            return session.to_dict()
        if method == "stop":
            await mgr.stop()
            return {}
        if method == "list_sessions":
            return [s.to_dict() for s in self._logger.list_sessions()]
        if method == "read_session":
            sid = params["sid"]
            meta = self._logger.read_session(sid)
            return {
                "meta": meta.to_dict() if meta else None,
                "cases": self._logger.read_cases(
                    sid,
                    only_anomaly=bool(params.get("only_anomaly", False)),
                    limit=params.get("limit"),
                ),
            }
        if method == "read_cases":
            return self._logger.read_cases(
                params["sid"],
                only_anomaly=bool(params.get("only_anomaly", False)),
                limit=params.get("limit"),
            )
        if method == "delete_session":
            return {"deleted": self._logger.delete_session(params["sid"])}
        if method == "clear_sessions":
            return {"cleared": self._logger.clear_all()}
        raise ValueError(f"unknown method: {method}")
