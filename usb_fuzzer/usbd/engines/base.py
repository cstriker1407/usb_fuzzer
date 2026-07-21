"""Engine abstractions.

An engine is an async generator of :class:`Case` objects. The SessionManager
drives it, logs each case, and publishes events. Engines never touch the
SessionManager, the logger, or the IPC layer — they only produce cases. This
keeps the hardware-specific code (raw-gadget, configfs) small and swappable,
and lets MockEngine stand in for hardware in tests and pre-hardware dev.

`should_stop` is a zero-arg callable the engine must poll between cases so a
stop request takes effect promptly.
"""

from __future__ import annotations

import abc
import dataclasses
from typing import AsyncIterator, Callable

from ...common.models import Case, EmulationParams, FuzzParams


class FuzzEngine(abc.ABC):
    kind: str = "abstract"

    @abc.abstractmethod
    async def run(
        self, params: FuzzParams, should_stop: Callable[[], bool]
    ) -> AsyncIterator[Case]:
        """Yield one Case per fuzz iteration until exhausted or stopped."""
        raise NotImplementedError
        if False:  # pragma: no cover - makes this an async generator
            yield  # type: ignore[unreachable]

    async def replay(
        self, params: FuzzParams, index: int, should_stop: Callable[[], bool]
    ) -> AsyncIterator[Case]:
        """Reproduce and re-execute the single case at `index`.

        Default implementation re-runs the deterministic stream and yields only
        the case at `index` (fine for Mock). Hardware engines override this to
        regenerate just that case's payload and send it once, without replaying
        every prior case against the DUT.
        """
        p = dataclasses.replace(params, interval_ms=0)
        i = 0
        async for c in self.run(p, should_stop):
            if i == index:
                c.detail = ("replay: " + c.detail).strip()
                yield c
                return
            i += 1

    async def available(self) -> bool:
        """Whether this engine can run on the current host (hardware present)."""
        return True


class EmulationEngine(abc.ABC):
    @abc.abstractmethod
    async def run(
        self, params: EmulationParams, should_stop: Callable[[], bool]
    ) -> AsyncIterator[Case]:
        """Yield one Case per emulation action (e.g. keystroke) until done."""
        raise NotImplementedError
        if False:  # pragma: no cover - makes this an async generator
            yield  # type: ignore[unreachable]

    async def available(self) -> bool:
        return True
