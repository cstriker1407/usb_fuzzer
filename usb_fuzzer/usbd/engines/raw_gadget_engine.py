"""RawGadgetEngine — real descriptor / control-transfer fuzzing via raw-gadget.

HARDWARE engine (v1.0). Mutation decisions come from the pure ``fuzz.mutator``;
this engine drives the raw-gadget USB I/O per case and classifies the outcome.

Execution model (important): raw-gadget's ``USB_RAW_IOCTL_EVENT_FETCH`` is a
*blocking* ioctl. On the Pi dwc2 controller its fd cannot be polled — ``select``
always reports readable and ``O_NONBLOCK`` is rejected — so the only way to bound
the wait (to detect a hung/absent host) is a ``SIGALRM``, which only fires on a
process's main thread. We therefore run the serve loop in a dedicated
**subprocess** (``rawgadget_worker``): SIGALRM bounds each case there, results
stream back over stdout, and the parent kills the subprocess to stop. This keeps
a blocking/hung enumeration from ever wedging usbd, and makes the no-host case
degrade cleanly to per-case ``no_response`` timeouts.

``available()`` is False unless /dev/raw-gadget and a UDC are both present, so
the daemon only registers this engine on a real Pi; the dev host uses Mock.
"""

from __future__ import annotations

import asyncio
import errno
import json
import random
import signal
import sys
import time
from typing import AsyncIterator, Callable, Iterator, Optional, Tuple

from ...common.models import Case, CaseResult, EngineKind, FuzzParams, FuzzTarget
from ..fuzz.mutator import ControlTransferMutator, DescriptorMutator
from ..hw import raw_gadget as rg
from ..usb import descriptors as D
from .base import FuzzEngine

WORKER_MODULE = "usb_fuzzer.usbd.hw.rawgadget_worker"


class _RawTimeout(Exception):
    """Raised from the SIGALRM handler to unblock a stuck event_fetch."""


def _on_alarm(signum, frame):  # pragma: no cover - signal path
    raise _RawTimeout()


# Install once, in whatever main thread imports us (usbd or the worker process).
if hasattr(signal, "SIGALRM"):
    try:
        signal.signal(signal.SIGALRM, _on_alarm)
    except (ValueError, OSError):  # not main thread / unsupported
        pass


def _default_udc() -> str:
    udcs = rg.list_udcs()
    return udcs[0] if udcs else "dummy_udc.0"


class RawGadgetEngine(FuzzEngine):
    kind = EngineKind.RAW_GADGET.value

    def __init__(self, driver: Optional[str] = None, device: Optional[str] = None,
                 speed: int = rg.USB_SPEED_HIGH, per_case_timeout: float = 1.5):
        self._device = device or _default_udc()
        # On dwc2 the driver name equals the UDC device name, not "dwc2".
        self._driver = driver or rg.udc_driver_name(self._device)
        self._speed = speed
        self._timeout = per_case_timeout

    async def available(self) -> bool:
        return rg.is_available()

    # -- async (parent) side: drive the worker subprocess ----------------- #
    async def run(self, params: FuzzParams, should_stop: Callable[[], bool]) -> AsyncIterator[Case]:
        async for case in self._stream(params, None, should_stop):
            yield case

    async def replay(self, params: FuzzParams, index: int, should_stop: Callable[[], bool]) -> AsyncIterator[Case]:
        async for case in self._stream(params, index, should_stop):
            yield case

    async def _stream(self, params: FuzzParams, replay_index: Optional[int],
                      should_stop: Callable[[], bool]) -> AsyncIterator[Case]:
        payload = {
            "device": self._device,
            "driver": self._driver,
            "speed": self._speed,
            "timeout": self._timeout,
            "params": params.to_dict(),
            "replay_index": replay_index,
        }
        proc = await asyncio.create_subprocess_exec(
            sys.executable, "-m", WORKER_MODULE,
            stdin=asyncio.subprocess.PIPE,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.DEVNULL,
        )
        try:
            proc.stdin.write((json.dumps(payload) + "\n").encode())
            await proc.stdin.drain()
            proc.stdin.close()
            while not should_stop():
                try:
                    line = await asyncio.wait_for(proc.stdout.readline(), timeout=0.5)
                except asyncio.TimeoutError:
                    continue  # re-check should_stop()
                if not line:
                    break
                try:
                    obj = json.loads(line)
                except ValueError:
                    continue
                yield Case(
                    index=int(obj["index"]),
                    data_hex=obj.get("data_hex", ""),
                    result=CaseResult(obj.get("result", "error")),
                    detail=obj.get("detail", ""),
                )
                if params.interval_ms:
                    await asyncio.sleep(params.interval_ms / 1000.0)
        finally:
            await self._terminate(proc)

    @staticmethod
    async def _terminate(proc) -> None:
        if proc.returncode is not None:
            return
        try:
            proc.terminate()
            await asyncio.wait_for(proc.wait(), timeout=2.0)
        except (asyncio.TimeoutError, ProcessLookupError):
            try:
                proc.kill()
                await proc.wait()
            except ProcessLookupError:
                pass

    # -- sync (worker) side: generate + serve each case ------------------- #
    _RANDOM_CLASSES = ("keyboard", "mouse", "mass_storage", "generic")

    def _plan_for(self, params: FuzzParams, i: int) -> Tuple[FuzzTarget, object]:
        """Deterministically resolve (target, baseline) for case `i`.

        Handles the "random" fuzz target and "random" device class by picking
        per-case from a seeded RNG keyed on (seed, i), so a given case — and
        thus replay of it — is always reproducible.
        """
        target = params.target
        dc = params.device_class
        # An imported real-device profile overrides the built-in baseline.
        imported = getattr(params, "imported_descriptor", "") or ""
        if target == FuzzTarget.RANDOM or (not imported and dc in (None, "", "random")):
            r = random.Random((params.seed * 1000003) ^ (i * 2654435761))
            if target == FuzzTarget.RANDOM:
                target = r.choice([FuzzTarget.DESCRIPTOR, FuzzTarget.CONTROL_TRANSFER])
            if not imported and dc in (None, "", "random"):
                dc = r.choice(self._RANDOM_CLASSES)
        if imported:
            try:
                base = D.descriptor_set_from_bytes(bytes.fromhex(imported))
            except (ValueError, TypeError):
                base = D.baseline_for(dc)
        else:
            base = D.baseline_for(dc)
        return target, base

    def iter_serve(self, params: FuzzParams, replay_index: Optional[int] = None
                   ) -> Iterator[Tuple[int, str, CaseResult, str]]:
        """Runs IN the worker subprocess (main thread) so SIGALRM can fire.

        Cases are generated per-index (mutation_at/plan_at) rather than from a
        running iterator, so every case is independent and reproducible — the
        O(i) regeneration cost is negligible next to ~1.5s of USB I/O per case.
        """
        # Recon: one bind, stream each DUT control request as a case (no fuzzing).
        if params.target == FuzzTarget.RECON and replay_index is None:
            _, base = self._plan_for(params, 0)
            yield from self._serve_recon(base)
            return
        gap = max(params.interval_ms / 1000.0, 0.08)  # let the UDC release between binds
        indices = [replay_index] if replay_index is not None else range(max(0, params.iterations))
        for i in indices:
            target, base = self._plan_for(params, i)
            if target == FuzzTarget.CONTROL_TRANSFER:
                plan = ControlTransferMutator(params.seed, params.intensity).plan_at(i)
                result, detail = self._serve_control(plan)
                yield i, plan.data.hex(), result, f"[{plan.kind}] {detail}"
            else:
                mut = DescriptorMutator(params.seed, params.intensity, base).mutation_at(i)
                result, detail = self._serve_descriptor(mut)
                yield i, mut.primary_hex, result, f"[{mut.kind}] {detail}"
            time.sleep(gap)

    # -- blocking per-case serve (SIGALRM-bounded; worker main thread) ---- #
    def _arm(self) -> None:
        if hasattr(signal, "setitimer"):
            signal.setitimer(signal.ITIMER_REAL, self._timeout)

    def _disarm(self) -> None:
        if hasattr(signal, "setitimer"):
            try:
                signal.setitimer(signal.ITIMER_REAL, 0)
            except (ValueError, OSError):
                pass

    def _disarm_safe(self) -> None:
        """_disarm that swallows a SIGALRM landing exactly during the disarm (a
        spurious _RawTimeout at the timeout boundary). The itimer is one-shot, so
        once it has fired there is nothing left to re-fire."""
        try:
            self._disarm()
        except _RawTimeout:
            pass

    def _open_run(self, g) -> None:
        """open + init + run + vbus, retrying transient EBUSY (UDC not yet
        released from the previous case's rebind). Raises the last error."""
        last = None
        for attempt in range(4):
            try:
                g.open()
                g.init(self._driver, self._device, self._speed)
                g.run()
                g.vbus_draw(100)
                return
            except OSError as exc:
                last = exc
                g.close()
                if getattr(exc, "errno", None) == errno.EBUSY and attempt < 3:
                    time.sleep(0.06)
                    continue
                raise
        if last:
            raise last

    @staticmethod
    def _classify_oserror(exc) -> Tuple["CaseResult", str]:
        # EBUSY = the raw-gadget couldn't bind the UDC (no DUT attached, or the
        # UDC is contended) — a LOCAL error, not a stall reported by the DUT.
        if getattr(exc, "errno", None) == errno.EBUSY:
            return CaseResult.ERROR, "本地: UDC 忙（未接 DUT 或重绑过快），非 DUT 反馈"
        return CaseResult.STALL, str(exc)

    def _descriptor_for(self, mut, dtype: int, index: int) -> bytes:
        if dtype == rg.USB_DT_DEVICE:
            return mut.device
        if dtype == rg.USB_DT_CONFIG:
            return mut.config
        if dtype == rg.USB_DT_STRING:
            return mut.strings[index] if index < len(mut.strings) else b""
        return mut.device

    def _ep0_serve(self, responder: Callable) -> Tuple[CaseResult, str]:
        """Bind + arm + run the EP0 event loop, delegating each control request to
        ``responder(g, req)``. The responder answers the request and returns either
        None (keep serving) or a final ``(CaseResult, detail)``. Timeouts and
        local/DUT errors are classified centrally. Shared by the descriptor and
        control-transfer serve paths (recon keeps its own streaming loop)."""
        g = rg.RawGadget()
        result, detail = CaseResult.NO_RESPONSE, "timeout"
        try:
            self._open_run(g)
            self._arm()
            while True:
                etype, data = g.event_fetch()  # blocks; SIGALRM -> _RawTimeout
                if etype != rg.USB_RAW_EVENT_CONTROL:
                    continue
                outcome = responder(g, rg.CtrlRequest(data))
                if outcome is not None:
                    result, detail = outcome
                    break
        except _RawTimeout:
            result, detail = CaseResult.NO_RESPONSE, "timeout"
        except OSError as exc:
            result, detail = self._classify_oserror(exc)
        except Exception as exc:  # noqa: BLE001
            result, detail = CaseResult.ERROR, str(exc)
        finally:
            self._disarm_safe()
            g.close()
        return result, detail

    @staticmethod
    def _ack_or_read(g, req) -> None:
        """Default handling for a request we don't specifically answer: ack an IN
        with a ZLP, or drain+ack an OUT."""
        if req.is_in:
            g.ep0_write(b"")
        else:
            try:
                g.ep0_read()
            except OSError:
                pass
            g.ep0_write(b"")

    def _serve_descriptor(self, mut) -> Tuple[CaseResult, str]:
        def responder(g, req):
            if req.bRequest == rg.USB_REQ_GET_DESCRIPTOR and req.is_in:
                dtype, index = (req.wValue >> 8) & 0xFF, req.wValue & 0xFF
                blob = self._descriptor_for(mut, dtype, index)
                g.ep0_write(blob[: req.wLength] if req.wLength else blob)
            elif req.bRequest == rg.USB_REQ_SET_CONFIGURATION:
                g.ep0_write(b"")
                return CaseResult.OK, "configured"
            else:
                self._ack_or_read(g, req)
            return None

        return self._ep0_serve(responder)

    # -- host-class reconnaissance ("scan"): present a valid device, record what
    #    the DUT asks for. raw-gadget lets us see the raw EP0 requests configfs
    #    would hide; each request becomes a Case, plus a final summary. --------- #
    _STD_REQ = {0: "GET_STATUS", 1: "CLEAR_FEATURE", 3: "SET_FEATURE", 5: "SET_ADDRESS",
                6: "GET_DESCRIPTOR", 7: "SET_DESCRIPTOR", 8: "GET_CONFIGURATION",
                9: "SET_CONFIGURATION", 10: "GET_INTERFACE", 11: "SET_INTERFACE", 12: "SYNCH_FRAME"}
    _DESC_TYPE = {1: "device", 2: "config", 3: "string", 4: "interface", 5: "endpoint",
                  6: "device_qualifier", 7: "other_speed_config", 0x0F: "BOS",
                  0x21: "HID", 0x22: "HID_report"}
    _HID_REQ = {0x01: "GET_REPORT", 0x02: "GET_IDLE", 0x03: "GET_PROTOCOL",
                0x09: "SET_REPORT", 0x0A: "SET_IDLE", 0x0B: "SET_PROTOCOL"}

    @classmethod
    def _describe_request(cls, req) -> Tuple[str, str]:
        """Human description + category tag for a control request."""
        rtype = (req.bRequestType >> 5) & 0x03
        if rtype == 0:  # standard
            if req.bRequest == rg.USB_REQ_GET_DESCRIPTOR:
                dt, di = (req.wValue >> 8) & 0xFF, req.wValue & 0xFF
                name = cls._DESC_TYPE.get(dt, f"0x{dt:02x}")
                extra = f"#{di}" if (dt == 0x03 or di) else ""
                return f"GET_DESCRIPTOR {name}{(' ' + extra) if extra else ''} (wLength={req.wLength})", "desc"
            if req.bRequest == 5:
                return f"SET_ADDRESS {req.wValue}", "addr"
            if req.bRequest == 9:
                return f"SET_CONFIGURATION {req.wValue}", "setcfg"
            return cls._STD_REQ.get(req.bRequest, f"标准#0x{req.bRequest:02x}"), "std"
        if rtype == 1:  # class
            hid = cls._HID_REQ.get(req.bRequest)
            return f"类请求 0x{req.bRequest:02x}" + (f" ({hid})" if hid else ""), "class"
        if rtype == 2:  # vendor
            return f"厂商请求 0x{req.bRequest:02x}", "vendor"
        return f"保留请求 0x{req.bRequest:02x}", "other"

    def _answer_recon(self, g, req, base) -> None:
        """Answer a request validly so enumeration proceeds (base is a DescriptorSet)."""
        if req.bRequest == rg.USB_REQ_GET_DESCRIPTOR and req.is_in:
            dt, di = (req.wValue >> 8) & 0xFF, req.wValue & 0xFF
            blob = self._descriptor_for(base, dt, di)
            g.ep0_write(blob[: req.wLength] if req.wLength else blob)
        elif req.bRequest == rg.USB_REQ_SET_CONFIGURATION:
            g.ep0_write(b"")
        elif req.is_in:
            g.ep0_write(b"")
        else:
            try:
                g.ep0_read()
            except OSError:
                pass
            g.ep0_write(b"")

    def _serve_recon(self, base) -> Iterator[Tuple[int, str, CaseResult, str]]:
        g = rg.RawGadget()
        idx, idle = 0, 0
        tally: dict = {}
        got_device = configured = False
        try:
            self._open_run(g)
            while True:
                self._arm()
                timed_out = False
                req = None
                try:
                    etype, data = g.event_fetch()
                    if etype == rg.USB_RAW_EVENT_CONTROL:
                        req = rg.CtrlRequest(data)
                        try:
                            # Kept under the SAME armed timer so a host that aborts
                            # between SETUP and our response can't block ep0_write
                            # forever (event_fetch and the answer share one budget).
                            self._answer_recon(g, req, base)
                        except OSError:
                            pass
                except _RawTimeout:
                    timed_out = True
                finally:
                    self._disarm_safe()  # swallow a SIGALRM landing during disarm

                if timed_out:
                    idle += 1
                    # Stop if nothing ever arrived (no DUT), or after a few quiet
                    # rounds — kept serving past SET_CONFIGURATION so trailing
                    # class requests (HID SET_IDLE/GET_REPORT) are captured too.
                    if idx == 0 or idle >= 3:
                        break
                    continue
                if req is None:  # non-control event (e.g. connect); keep waiting
                    continue
                idle = 0
                desc, cat = self._describe_request(req)
                tally[cat] = tally.get(cat, 0) + 1
                if req.bRequest == rg.USB_REQ_GET_DESCRIPTOR:
                    got_device = True
                if req.bRequest == rg.USB_REQ_SET_CONFIGURATION:
                    configured = True
                yield idx, data.hex(), CaseResult.OK, desc
                idx += 1
                if idx > 128:  # safety cap
                    break
        except OSError as exc:
            r, d = self._classify_oserror(exc)
            yield idx, "", r, d
            idx += 1
        except Exception as exc:  # noqa: BLE001
            yield idx, "", CaseResult.ERROR, str(exc)
            idx += 1
        finally:
            self._disarm_safe()
            g.close()
        yield idx, "", CaseResult.OK, self._recon_summary(tally, got_device, configured)

    @staticmethod
    def _recon_summary(tally: dict, got_device: bool, configured: bool) -> str:
        if not tally:
            return "侦察结束：未收到任何请求（未接 DUT，或 DUT 未尝试枚举该设备）"
        order = [("desc", "取描述符"), ("addr", "设址"), ("setcfg", "设配置"),
                 ("std", "其它标准"), ("class", "类请求"), ("vendor", "厂商请求"), ("other", "其它")]
        parts = [f"{label}×{tally[k]}" for k, label in order if tally.get(k)]
        verdict = "完成枚举(设了配置)" if configured else ("部分枚举" if got_device else "仅握手")
        return f"侦察结束：{verdict}；DUT 请求 — " + "、".join(parts)
    def _serve_control(self, plan) -> Tuple[CaseResult, str]:
        base = D.keyboard_descriptor_set()
        state = {"injected": False}

        def responder(g, req):
            if req.bRequest == rg.USB_REQ_GET_DESCRIPTOR and req.is_in and not state["injected"]:
                state["injected"] = True
                if plan.action == "stall":
                    g.ep0_stall()
                elif plan.action == "zero_length":
                    g.ep0_write(b"")
                elif plan.action in ("send_overlong", "garbage"):
                    g.ep0_write(plan.data)
                elif plan.action == "send_short":
                    g.ep0_write(plan.data[:2])
                else:
                    g.ep0_write(base.device[: req.wLength] if req.wLength else base.device)
                # keep serving; outcome is decided when the host proceeds
                # (SET_CONFIGURATION -> "injected") or times out ("timeout").
                return None
            if req.bRequest == rg.USB_REQ_GET_DESCRIPTOR and req.is_in:
                dtype = (req.wValue >> 8) & 0xFF
                blob = base.device if dtype == rg.USB_DT_DEVICE else base.config
                g.ep0_write(blob[: req.wLength] if req.wLength else blob)
            elif req.bRequest == rg.USB_REQ_SET_CONFIGURATION:
                g.ep0_write(b"")
                return CaseResult.OK, ("injected" if state["injected"] else "configured")
            else:
                self._ack_or_read(g, req)
            return None

        return self._ep0_serve(responder)
