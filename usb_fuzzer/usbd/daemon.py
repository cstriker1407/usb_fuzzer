"""usbd — the privileged USB daemon.

Owns the UDC, runs the engines, and exposes the SessionManager over IPC. In
production this runs as root (raw-gadget / configfs need it); the web process
connects to it over the IPC socket. The raw-gadget (fuzz) and configfs (8-class
emulation) engines are registered behind a Linux + hardware availability check,
so non-Linux / no-UDC hosts simply register nothing (there is no Mock fallback).
"""

from __future__ import annotations

import argparse
import asyncio
import logging
import signal
from typing import Dict, Optional, Tuple

from ..common.config import Config
from ..common.models import EngineKind
from ..ipc.server import IpcServer
from .engines.base import EmulationEngine, FuzzEngine
from .logger import SessionLogger
from .session import SessionManager

log = logging.getLogger("usbfuzzer.usbd")


def build_engines() -> Tuple[Dict[EngineKind, FuzzEngine], Optional[EmulationEngine]]:
    """Assemble the real hardware engines available on this host.

    Engines register only when their kernel interfaces are present (raw-gadget /
    configfs + a UDC), i.e. on a real Pi in peripheral mode. On a host without
    that hardware the maps are empty and the UI reports the engine as
    unavailable — there is no Mock fallback.
    """
    fuzz_engines: Dict[EngineKind, FuzzEngine] = {}
    emulation: Optional[EmulationEngine] = None

    try:
        from .hw import raw_gadget as rg

        if rg.is_available():
            from .engines.raw_gadget_engine import RawGadgetEngine

            fuzz_engines[EngineKind.RAW_GADGET] = RawGadgetEngine()
            log.info("raw-gadget available: RawGadgetEngine registered")
        else:
            log.warning("raw-gadget not available (no /dev/raw-gadget or UDC)")
    except Exception:  # noqa: BLE001
        log.exception("failed to register RawGadgetEngine")

    try:
        from .hw import configfs_hid as cf

        if cf.is_available():
            from .engines.configfs_emulation import ConfigfsEmulationEngine

            emulation = ConfigfsEmulationEngine()
            log.info("configfs available: ConfigfsEmulationEngine registered")
        else:
            log.warning("configfs gadget not available")
    except Exception:  # noqa: BLE001
        log.exception("failed to register ConfigfsEmulationEngine")

    return fuzz_engines, emulation


async def build(config: Config) -> Tuple[IpcServer, SessionManager, SessionLogger]:
    logger = SessionLogger(
        config.log_dir,
        max_sessions=config.max_sessions or None,
        max_log_bytes=config.max_log_bytes or None,
    )
    server = IpcServer(logger)
    fuzz_engines, emulation = build_engines()
    manager = SessionManager(logger, server.emit, fuzz_engines, emulation)
    server.manager = manager
    return server, manager, logger


async def run(config: Config) -> None:
    server, manager, _ = await build(config)
    await server.serve(config.ipc_endpoint)

    stop = asyncio.Event()
    loop = asyncio.get_event_loop()
    for sig in (getattr(signal, "SIGTERM", None), getattr(signal, "SIGINT", None)):
        if sig is not None:
            try:
                loop.add_signal_handler(sig, stop.set)
            except NotImplementedError:  # Windows dev host
                pass
    log.info("usbd ready (ipc=%s, logs=%s)", config.ipc_endpoint, config.log_dir)
    try:
        await stop.wait()
    finally:
        await manager.shutdown()
        await server.close()


def main() -> None:
    parser = argparse.ArgumentParser(description="usbd — USB fuzzing daemon")
    parser.add_argument("--log-level", default="INFO")
    args = parser.parse_args()
    logging.basicConfig(
        level=getattr(logging, args.log_level.upper(), logging.INFO),
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
    )
    config = Config.load()
    try:
        asyncio.run(run(config))
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
