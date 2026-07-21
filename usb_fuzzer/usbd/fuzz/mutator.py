"""Fuzz mutation strategies (pure, no hardware).

This is the "brains" of the fuzzer and is deliberately hardware-independent: it
takes a valid baseline and a seed, and produces a deterministic stream of
mutated descriptor sets (for descriptor fuzzing) or control-transfer response
plans (for control-transfer fuzzing). The raw-gadget engine only performs the
resulting I/O; all mutation decisions live here and are unit tested.

Determinism: one RNG seeded once; the same (seed, intensity, n) always yields the
same sequence, so any crash is reproducible by replaying the seed and index.
"""

from __future__ import annotations

import random
from dataclasses import dataclass, field
from typing import Callable, Iterator, List

from ..usb import descriptors as D


# --------------------------------------------------------------------------- #
# Descriptor fuzzing
# --------------------------------------------------------------------------- #
@dataclass
class DescriptorMutation:
    kind: str
    detail: str
    device: bytes
    config: bytes
    strings: List[bytes]
    primary_hex: str  # the bytes that were corrupted (what to log/replay)


def _set(buf: bytes, offset: int, value: int, width: int = 1) -> bytes:
    b = bytearray(buf)
    for i in range(width):
        if offset + i < len(b):
            b[offset + i] = (value >> (8 * i)) & 0xFF
    return bytes(b)


def _flip_bytes(rng: random.Random, buf: bytes, count: int) -> bytes:
    b = bytearray(buf)
    if not b:
        return bytes(b)
    for _ in range(count):
        i = rng.randrange(len(b))
        b[i] ^= 1 << rng.randrange(8)
    return bytes(b)


def _m_device_blength(rng, s: D.DescriptorSet, intensity):
    val = rng.choice([0, 1, 8, 64, 255])
    dev = _set(s.device, 0, val)
    return DescriptorMutation("device.bLength", f"bLength={val}", dev, s.config, s.strings, dev.hex())


def _m_device_maxpacket(rng, s: D.DescriptorSet, intensity):
    val = rng.choice([0, 1, 3, 7, 255])
    dev = _set(s.device, 7, val)
    return DescriptorMutation("device.bMaxPacketSize0", f"={val}", dev, s.config, s.strings, dev.hex())


def _m_device_numconfigs(rng, s: D.DescriptorSet, intensity):
    val = rng.choice([0, 5, 200, 255])
    dev = _set(s.device, 17, val)
    return DescriptorMutation("device.bNumConfigurations", f"={val}", dev, s.config, s.strings, dev.hex())


def _m_device_desctype(rng, s: D.DescriptorSet, intensity):
    val = rng.choice([0x00, 0x02, 0x22, 0xFF])
    dev = _set(s.device, 1, val)
    return DescriptorMutation("device.bDescriptorType", f"={val:#x}", dev, s.config, s.strings, dev.hex())


def _m_config_totallen_large(rng, s: D.DescriptorSet, intensity):
    val = rng.choice([0x00FF, 0x0FFF, 0xFFFF])
    cfg = _set(s.config, 2, val, width=2)
    return DescriptorMutation("config.wTotalLength+", f"={val:#x}", s.device, cfg, s.strings, cfg.hex())


def _m_config_totallen_small(rng, s: D.DescriptorSet, intensity):
    val = rng.choice([0, 1, 4])
    cfg = _set(s.config, 2, val, width=2)
    return DescriptorMutation("config.wTotalLength-", f"={val}", s.device, cfg, s.strings, cfg.hex())


def _m_config_numinterfaces(rng, s: D.DescriptorSet, intensity):
    val = rng.choice([0, 16, 255])
    cfg = _set(s.config, 4, val)
    return DescriptorMutation("config.bNumInterfaces", f"={val}", s.device, cfg, s.strings, cfg.hex())


def _m_config_truncate(rng, s: D.DescriptorSet, intensity):
    n = rng.randint(1, max(1, len(s.config) - 1))
    cfg = s.config[:n]
    return DescriptorMutation("config.truncate", f"len={n}", s.device, cfg, s.strings, cfg.hex())


def _m_string_overlong(rng, s: D.DescriptorSet, intensity):
    strings = list(s.strings)
    idx = rng.randint(1, len(strings) - 1) if len(strings) > 1 else 0
    long_text = "A" * (0x40 * max(1, intensity))
    bad = D.string_descriptor(long_text)
    bad = _set(bad, 0, rng.choice([0xFE, 0x02, len(bad)]))  # also lie about bLength sometimes
    strings[idx] = bad
    return DescriptorMutation("string.overlong", f"idx={idx} len={len(bad)}", s.device, s.config, strings, bad.hex())


def _m_random_flip(rng, s: D.DescriptorSet, intensity):
    target = rng.choice(["device", "config"])
    count = rng.randint(1, 2 * intensity)
    if target == "device":
        dev = _flip_bytes(rng, s.device, count)
        return DescriptorMutation("device.bitflip", f"n={count}", dev, s.config, s.strings, dev.hex())
    cfg = _flip_bytes(rng, s.config, count)
    return DescriptorMutation("config.bitflip", f"n={count}", s.device, cfg, s.strings, cfg.hex())


def _m_config_bmattributes(rng, s: D.DescriptorSet, intensity):
    val = rng.choice([0x00, 0x40, 0x80, 0xFF])  # bit7 must be 1, bits0-4 reserved 0
    cfg = _set(s.config, 7, val)
    return DescriptorMutation("config.bmAttributes", f"={val:#x}", s.device, cfg, s.strings, cfg.hex())


def _m_config_bmaxpower(rng, s: D.DescriptorSet, intensity):
    val = rng.choice([0x00, 0xFA, 0xFF])  # in 2mA units; 0xFF = 510mA (over-spec)
    cfg = _set(s.config, 8, val)
    return DescriptorMutation("config.bMaxPower", f"={val * 2}mA", s.device, cfg, s.strings, cfg.hex())


def _m_device_vidpid(rng, s: D.DescriptorSet, intensity):
    dev = _set(s.device, 8, rng.getrandbits(16), width=2)   # idVendor
    dev = _set(dev, 10, rng.getrandbits(16), width=2)       # idProduct
    return DescriptorMutation("device.vidpid", "随机 VID/PID", dev, s.config, s.strings, dev.hex())


# The original strategy pool — used at intensity 1/2 so those seeds reproduce
# byte-for-byte across versions (a single rng.choice + one strategy call per step,
# exactly as before).
_DESCRIPTOR_STRATEGIES: List[Callable] = [
    _m_device_blength,
    _m_device_maxpacket,
    _m_device_numconfigs,
    _m_device_desctype,
    _m_config_totallen_large,
    _m_config_totallen_small,
    _m_config_numinterfaces,
    _m_config_truncate,
    _m_string_overlong,
    _m_random_flip,
]

# High intensity broadens the pool AND composes two passes per case (combined
# malformations single mutations miss). Kept separate so low/mid stay stable.
_HIGH_STRATEGIES: List[Callable] = _DESCRIPTOR_STRATEGIES + [
    _m_config_bmattributes,
    _m_config_bmaxpower,
    _m_device_vidpid,
]


class DescriptorMutator:
    def __init__(self, seed: int, intensity: int = 2, base: D.DescriptorSet = None):
        self._seed = seed
        self._rng = random.Random(seed)
        self._intensity = max(1, min(3, intensity))
        self._base = base or D.keyboard_descriptor_set()

    def _step(self, rng: random.Random) -> DescriptorMutation:
        # Intensity 1/2: one strategy from the original pool (unchanged, so those
        # seeds stay reproducible). Intensity 3: two composed passes from the wider
        # pool, each mutating the result of the previous — compound malformations.
        pool, passes = (_HIGH_STRATEGIES, 2) if self._intensity >= 3 else (_DESCRIPTOR_STRATEGIES, 1)
        cur = self._base
        kinds: List[str] = []
        details: List[str] = []
        primary = ""
        for _ in range(passes):
            m = rng.choice(pool)(rng, cur, self._intensity)
            cur = D.DescriptorSet(m.device, m.config, m.strings)
            kinds.append(m.kind)
            details.append(m.detail)
            primary = m.primary_hex
        if passes == 1:
            return DescriptorMutation(kinds[0], details[0], cur.device, cur.config, cur.strings, primary)
        return DescriptorMutation(" & ".join(kinds), "; ".join(details), cur.device, cur.config, cur.strings, primary)

    def iter_mutations(self, n: int) -> Iterator[DescriptorMutation]:
        for _ in range(max(0, n)):
            yield self._step(self._rng)

    def mutation_at(self, index: int) -> DescriptorMutation:
        """Reproduce the mutation at `index` from scratch (for replay)."""
        rng = random.Random(self._seed)
        mut = None
        for _ in range(index + 1):
            mut = self._step(rng)
        return mut


# --------------------------------------------------------------------------- #
# Control-transfer fuzzing
# --------------------------------------------------------------------------- #
@dataclass
class ControlPlan:
    kind: str
    detail: str
    action: str          # send | send_overlong | send_short | zero_length | garbage | stall
    data: bytes = b""


def _c_overlong(rng, intensity):
    n = rng.randint(0x100, 0x400 * intensity)
    return ControlPlan("overlong", f"{n} bytes", "send_overlong", bytes(rng.getrandbits(8) for _ in range(min(n, 4096))))


def _c_short(rng, intensity):
    n = rng.randint(0, 3)
    return ControlPlan("short", f"{n} bytes", "send_short", bytes(rng.getrandbits(8) for _ in range(n)))


def _c_zero(rng, intensity):
    return ControlPlan("zero_length", "0 bytes", "zero_length", b"")


def _c_garbage(rng, intensity):
    n = rng.randint(8, 64)
    return ControlPlan("garbage", f"{n} random", "garbage", bytes(rng.getrandbits(8) for _ in range(n)))


def _c_stall(rng, intensity):
    return ControlPlan("stall", "stall EP0", "stall", b"")


_CONTROL_STRATEGIES: List[Callable] = [_c_overlong, _c_short, _c_zero, _c_garbage, _c_stall]


class ControlTransferMutator:
    def __init__(self, seed: int, intensity: int = 2):
        self._seed = seed
        self._rng = random.Random(seed)
        self._intensity = max(1, min(3, intensity))

    def _step(self, rng: random.Random) -> ControlPlan:
        strat = rng.choice(_CONTROL_STRATEGIES)
        return strat(rng, self._intensity)

    def iter_plans(self, n: int) -> Iterator[ControlPlan]:
        for _ in range(max(0, n)):
            yield self._step(self._rng)

    def plan_at(self, index: int) -> ControlPlan:
        """Reproduce the plan at `index` from scratch (for replay)."""
        rng = random.Random(self._seed)
        plan = None
        for _ in range(index + 1):
            plan = self._step(rng)
        return plan
