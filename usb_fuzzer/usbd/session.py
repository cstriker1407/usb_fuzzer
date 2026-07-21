"""SessionManager — the state machine and single serialization point.

Owns the (conceptually single) UDC. Enforces mutual exclusion: at most one of
{emulation, fuzzing} runs at a time; the other cannot start until the current
session returns to IDLE. This is the authority for state; the web layer only
reflects it.

The manager is transport-agnostic: it publishes events through an injected
async `emit(Event)` callback (the IPC/event bus in production, a list collector
in tests) and persists cases through an injected SessionLogger.
"""

from __future__ import annotations

import asyncio
import time
from typing import Awaitable, Callable, Dict, Optional

from ..common.models import (
    ConflictError,
    EmulationParams,
    Event,
    EventType,
    EngineKind,
    FuzzParams,
    Mode,
    SessionInfo,
    Status,
)
from .engines.base import EmulationEngine, FuzzEngine
from .logger import SessionLogger, disk_free_pct

EmitFn = Callable[[Event], Awaitable[None]]


class SessionManager:
    def __init__(
        self,
        logger: SessionLogger,
        emit: EmitFn,
        fuzz_engines: Dict[EngineKind, FuzzEngine],
        emulation_engine: EmulationEngine,
    ):
        self._logger = logger
        self._emit = emit
        self._fuzz_engines = fuzz_engines
        self._emulation_engine = emulation_engine

        self._status = Status()
        self._session: Optional[SessionInfo] = None
        self._task: Optional[asyncio.Task] = None
        self._stop_flag = False
        self._lock = asyncio.Lock()
        self._idle = asyncio.Event()
        self._idle.set()

    # -- introspection ---------------------------------------------------- #
    def status(self) -> Status:
        self._status.sd_free_pct = disk_free_pct(self._logger.base_dir)
        return self._status

    @property
    def busy(self) -> bool:
        return self._status.mode != Mode.IDLE

    async def wait_until_idle(self) -> None:
        """Block until no session is running (used by tests and shutdown)."""
        await self._idle.wait()

    # -- start: fuzzing --------------------------------------------------- #
    async def start_fuzz(self, params: FuzzParams, operator: str = "") -> SessionInfo:
        async with self._lock:
            self._ensure_idle()
            engine = self._fuzz_engines.get(params.engine)
            if engine is None:
                raise ValueError(f"unknown fuzz engine: {params.engine.value}")
            session = self._logger.new_session(
                mode=Mode.FUZZING,
                label=params.target.value,
                engine=params.engine.value,
                params=params.to_dict(),
                operator=operator,
            )
            self._begin(session, engine.run(params, self._should_stop), operator)
            return session

    # -- start: emulation ------------------------------------------------- #
    async def start_emulation(
        self, params: EmulationParams, operator: str = ""
    ) -> SessionInfo:
        async with self._lock:
            self._ensure_idle()
            if self._emulation_engine is None:
                raise ValueError("emulation engine not available on this host")
            session = self._logger.new_session(
                mode=Mode.EMULATING,
                label=params.device_type.value,
                engine=params.device_type.value,
                params=params.to_dict(),
                operator=operator,
            )
            self._begin(
                session, self._emulation_engine.run(params, self._should_stop), operator
            )
            return session

    # -- replay ----------------------------------------------------------- #
    async def start_replay(self, sid: str, index: int, operator: str = "") -> SessionInfo:
        """Reproduce one recorded fuzz case as a new single-case session."""
        async with self._lock:
            self._ensure_idle()
            meta = self._logger.read_session(sid)
            if meta is None:
                raise ValueError(f"no such session: {sid}")
            if meta.mode != Mode.FUZZING:
                raise ValueError("only fuzzing sessions can be replayed")
            params = FuzzParams.from_dict(meta.params)
            engine = self._fuzz_engines.get(params.engine)
            if engine is None:
                raise ValueError(f"engine not available: {params.engine.value}")
            session = self._logger.new_session(
                mode=Mode.FUZZING,
                label=f"replay#{index}",
                engine=params.engine.value,
                params={**meta.params, "replay_of": sid, "replay_index": index},
                operator=operator,
            )
            self._begin(session, engine.replay(params, index, self._should_stop), operator)
            return session

    # -- stop ------------------------------------------------------------- #
    async def stop(self) -> None:
        self._stop_flag = True
        task = self._task
        if task is not None:
            await task

    async def shutdown(self) -> None:
        await self.stop()

    # -- internals -------------------------------------------------------- #
    def _ensure_idle(self) -> None:
        if self.busy:
            raise ConflictError(
                f"busy: {self._status.mode.value} session {self._status.active_session}"
            )

    def _should_stop(self) -> bool:
        return self._stop_flag

    def _begin(self, session: SessionInfo, case_iter, operator: str) -> None:
        self._session = session
        self._stop_flag = False
        self._idle.clear()
        self._status = Status(
            mode=session.mode,
            udc_bound=True,
            dut_connected=self._status.dut_connected,
            active_session=session.id,
            engine=session.engine,
            label=session.label,
            last_operator=operator or self._status.last_operator,
        )
        self._task = asyncio.ensure_future(self._run(session, case_iter))

    async def _run(self, session: SessionInfo, case_iter) -> None:
        status = "done"
        try:
            await self._emit(Event(EventType.SESSION_START, session.to_dict()))
            await self._emit_status()
            async for case in case_iter:
                self._logger.write_case(session, case)
                session.case_count += 1
                self._status.cases_sent = session.case_count
                if case.is_anomaly:
                    session.anomaly_count += 1
                    self._status.anomalies = session.anomaly_count
                await self._emit(
                    Event(EventType.CASE, {"session": session.id, **case.to_dict()})
                )
                if self._stop_flag:
                    break
            # The engine may also break on its own should_stop() poll, ending
            # the loop normally; classify by the stop flag either way.
            if self._stop_flag:
                status = "stopped"
        except asyncio.CancelledError:
            status = "stopped"
            raise
        except Exception as exc:  # noqa: BLE001 - surface any engine error
            status = "error"
            await self._emit(
                Event(EventType.LOG, {"level": "error", "msg": f"{type(exc).__name__}: {exc}"})
            )
        finally:
            await self._finish(session, status)

    async def _finish(self, session: SessionInfo, status: str) -> None:
        session.status = status
        session.ended_at = time.time()
        try:
            self._logger.close_session(session)
            await self._emit(Event(EventType.SESSION_END, session.to_dict()))
        except Exception as exc:  # noqa: BLE001
            # A logging/emit failure here must NEVER leave the manager stuck
            # non-IDLE — that would ConflictError every future start and hang
            # wait_until_idle()/shutdown(). Surface it, then reset below anyway.
            await self._safe_emit(
                Event(EventType.LOG, {"level": "error", "msg": f"finish: {type(exc).__name__}: {exc}"})
            )
        finally:
            # Return to idle unconditionally, preserving last-known DUT + operator.
            self._status = Status(
                mode=Mode.IDLE,
                dut_connected=self._status.dut_connected,
                last_operator=self._status.last_operator,
            )
            self._session = None
            self._task = None
            self._idle.set()
            self._status.sd_free_pct = disk_free_pct(self._logger.base_dir)
            await self._safe_emit(Event(EventType.STATUS, self._status.to_dict()))

    async def _safe_emit(self, event: Event) -> None:
        """Emit that swallows errors — used on the teardown path so a failing
        event bus (e.g. a dropped web client) can't wedge the state machine."""
        try:
            await self._emit(event)
        except Exception:  # noqa: BLE001
            pass

    async def _emit_status(self) -> None:
        self._status.sd_free_pct = disk_free_pct(self._logger.base_dir)
        await self._emit(Event(EventType.STATUS, self._status.to_dict()))
