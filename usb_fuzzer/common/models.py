"""Shared data models and enums.

Everything that crosses a process boundary (usbd <-> web) or gets persisted to
disk (JSONL logs) is defined here with an explicit, stable dict representation.
The JSON shapes are documented in TECHNICAL.md and are the contract other tools
read, so keep `to_dict` / `from_dict` stable and versioned.
"""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Optional


# --------------------------------------------------------------------------- #
# Enums
# --------------------------------------------------------------------------- #
class Mode(str, Enum):
    """The single global mode of the USB device controller (UDC)."""

    IDLE = "idle"
    EMULATING = "emulating"
    FUZZING = "fuzzing"


class EngineKind(str, Enum):
    """Which fuzzing engine backs a session."""

    RAW_GADGET = "raw_gadget"  # Linux raw-gadget (real hardware)
    UMAP2 = "umap2"            # umap2 / Facedancer class-aware (real hardware)


class FuzzTarget(str, Enum):
    """What part of the protocol a fuzz session mutates."""

    DESCRIPTOR = "descriptor"
    CONTROL_TRANSFER = "control_transfer"
    RANDOM = "random"  # pick descriptor/control per case (fully random)
    RECON = "recon"    # present a valid device, record what the DUT requests


class DeviceType(str, Enum):
    """Emulated USB device classes."""

    KEYBOARD = "keyboard"
    MOUSE = "mouse"
    CONSUMER = "consumer"        # media keys (volume/play/…)
    GAMEPAD = "gamepad"
    MASS_STORAGE = "mass_storage"
    SERIAL = "serial"            # CDC ACM
    ETHERNET = "ethernet"        # CDC ECM
    MIDI = "midi"
    COMPOSITE = "composite"
    UVC = "uvc"


# Device types the ConfigfsEmulationEngine can currently drive (UI populates
# from this when emulation is available).
# "uvc" is implemented and its descriptors now validate (found the real bug: the
# config->function symlink was missing; also needs the Misc/IAD device class).
# It reaches uvc_function_bind, but dwc2 udc_start then fails with -19 for the
# UVC isochronous endpoint on this kernel — a separate deeper issue (likely isoc
# endpoint allocation / needs bulk mode). Parked until that is resolved.
EMULATION_DEVICES = [
    "keyboard", "mouse", "consumer", "gamepad",
    "mass_storage", "serial", "ethernet", "midi",
]


class CaseResult(str, Enum):
    """Observed outcome of a single test case as seen from the fuzzer side."""

    OK = "ok"                    # enumerated / accepted normally
    NO_RESPONSE = "no_response"  # host did not answer (possible hang)
    STALL = "stall"              # endpoint stalled / protocol error
    DISCONNECT = "disconnect"    # bus dropped / re-enumeration
    ERROR = "error"              # local/engine error


# Results that count as an anomaly worth surfacing/filtering.
ANOMALY_RESULTS = frozenset(
    {CaseResult.NO_RESPONSE, CaseResult.STALL, CaseResult.DISCONNECT, CaseResult.ERROR}
)


class EventType(str, Enum):
    """Events published usbd -> web (fan-out to browsers over WebSocket)."""

    STATUS = "status"                # a Status snapshot
    CASE = "case"                    # one test case executed
    LOG = "log"                      # free-form log line
    SESSION_START = "session_start"  # a SessionInfo just started
    SESSION_END = "session_end"      # a SessionInfo finished


SessionStatus = ("running", "done", "stopped", "error")


# --------------------------------------------------------------------------- #
# Parameters
# --------------------------------------------------------------------------- #
@dataclass
class FuzzParams:
    engine: EngineKind = EngineKind.RAW_GADGET
    target: FuzzTarget = FuzzTarget.RANDOM
    seed: int = 0
    iterations: int = 1000
    interval_ms: int = 10
    intensity: int = 2  # 1..3, higher = more/stronger mutations
    device_class: Optional[str] = None  # which device baseline to fuzz; "random" = any
    # Hex of a real device's raw device+config descriptors (from "capture->fuzz").
    # When set, it is the fuzz baseline instead of the built-in device_class one.
    imported_descriptor: str = ""

    def to_dict(self) -> dict:
        return {
            "engine": self.engine.value,
            "target": self.target.value,
            "seed": self.seed,
            "iterations": self.iterations,
            "interval_ms": self.interval_ms,
            "intensity": self.intensity,
            "device_class": self.device_class,
            "imported_descriptor": self.imported_descriptor,
        }

    @staticmethod
    def _coerce_seed(v) -> int:
        """Accept a numeric or free-text seed; hash non-numeric text to an int."""
        try:
            return int(v)
        except (TypeError, ValueError):
            import zlib

            return zlib.crc32(str(v).encode("utf-8"))

    @staticmethod
    def from_dict(d: dict) -> "FuzzParams":
        d = d or {}
        return FuzzParams(
            engine=EngineKind(d.get("engine", "raw_gadget")),
            target=FuzzTarget(d.get("target", "random")),
            seed=FuzzParams._coerce_seed(d.get("seed", 0)),
            iterations=int(d.get("iterations", 1000)),
            interval_ms=int(d.get("interval_ms", 10)),
            intensity=int(d.get("intensity", 2)),
            device_class=d.get("device_class"),
            imported_descriptor=d.get("imported_descriptor", "") or "",
        )


@dataclass
class EmulationParams:
    device_type: DeviceType = DeviceType.KEYBOARD
    options: dict = field(default_factory=dict)  # per-device options (e.g. keyboard text)

    def to_dict(self) -> dict:
        return {"device_type": self.device_type.value, "options": dict(self.options)}

    @staticmethod
    def from_dict(d: dict) -> "EmulationParams":
        d = d or {}
        return EmulationParams(
            device_type=DeviceType(d.get("device_type", "keyboard")),
            options=dict(d.get("options", {})),
        )


# --------------------------------------------------------------------------- #
# Runtime objects
# --------------------------------------------------------------------------- #
@dataclass
class Case:
    """One executed test case (fuzz iteration or emulation action)."""

    index: int
    data_hex: str
    result: CaseResult = CaseResult.OK
    detail: str = ""
    ts: float = field(default_factory=time.time)

    @property
    def is_anomaly(self) -> bool:
        return self.result in ANOMALY_RESULTS

    def to_dict(self) -> dict:
        return {
            "index": self.index,
            "ts": round(self.ts, 6),
            "data_hex": self.data_hex,
            "result": self.result.value,
            "detail": self.detail,
        }

    @staticmethod
    def from_dict(d: dict) -> "Case":
        return Case(
            index=int(d["index"]),
            data_hex=d.get("data_hex", ""),
            result=CaseResult(d.get("result", "ok")),
            detail=d.get("detail", ""),
            ts=float(d.get("ts", 0.0)),
        )


@dataclass
class SessionInfo:
    """Metadata for one run; persisted as meta.json alongside cases.jsonl."""

    id: str
    mode: Mode
    label: str          # e.g. "descriptor" (fuzz target) or "keyboard" (device)
    engine: str         # engine kind or device type as a string
    params: dict
    started_at: float
    ended_at: Optional[float] = None
    case_count: int = 0
    anomaly_count: int = 0
    status: str = "running"
    operator: str = ""
    seq: int = 0  # monotonic display number ("#37")

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "seq": self.seq,
            "mode": self.mode.value,
            "label": self.label,
            "engine": self.engine,
            "params": self.params,
            "started_at": round(self.started_at, 6),
            "ended_at": round(self.ended_at, 6) if self.ended_at else None,
            "case_count": self.case_count,
            "anomaly_count": self.anomaly_count,
            "status": self.status,
            "operator": self.operator,
        }

    @staticmethod
    def from_dict(d: dict) -> "SessionInfo":
        return SessionInfo(
            id=d["id"],
            mode=Mode(d.get("mode", "idle")),
            label=d.get("label", ""),
            engine=d.get("engine", ""),
            params=d.get("params", {}),
            started_at=float(d.get("started_at", 0.0)),
            ended_at=(float(d["ended_at"]) if d.get("ended_at") else None),
            case_count=int(d.get("case_count", 0)),
            anomaly_count=int(d.get("anomaly_count", 0)),
            status=d.get("status", "running"),
            operator=d.get("operator", ""),
            seq=int(d.get("seq", 0)),
        )


@dataclass
class Status:
    """A snapshot of the daemon state; the authority lives in usbd."""

    mode: Mode = Mode.IDLE
    udc_bound: bool = False
    dut_connected: bool = False
    active_session: Optional[str] = None
    cases_sent: int = 0
    anomalies: int = 0
    sd_free_pct: Optional[int] = None
    last_operator: str = ""
    engine: str = ""
    label: str = ""

    def to_dict(self) -> dict:
        return {
            "mode": self.mode.value,
            "udc_bound": self.udc_bound,
            "dut_connected": self.dut_connected,
            "active_session": self.active_session,
            "cases_sent": self.cases_sent,
            "anomalies": self.anomalies,
            "sd_free_pct": self.sd_free_pct,
            "last_operator": self.last_operator,
            "engine": self.engine,
            "label": self.label,
        }


@dataclass
class Event:
    """A published event (usbd -> web -> browsers)."""

    type: EventType
    payload: dict
    ts: float = field(default_factory=time.time)

    def to_dict(self) -> dict:
        return {"type": self.type.value, "ts": round(self.ts, 6), "payload": self.payload}


class ConflictError(RuntimeError):
    """Raised when a UDC operation is requested while another mode is active."""
