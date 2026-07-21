"""HID boot-protocol report encoding (pure, no hardware).

Turns text into the 8-byte keyboard reports a host expects, and builds mouse
movement reports. Used by the configfs emulation engine; kept separate and pure
so the keycode mapping is unit tested without a Pi.

Keyboard boot report layout (8 bytes):
    [0] modifier bitmap, [1] reserved, [2..7] up to six key usage codes.
"""

from __future__ import annotations

import random as _random
import struct
from typing import List, Optional, Tuple

MOD_LSHIFT = 0x02

# ASCII -> HID usage id for the unshifted US layout.
_BASE = {}
for _i, _ch in enumerate("abcdefghijklmnopqrstuvwxyz"):
    _BASE[_ch] = 0x04 + _i
for _i, _ch in enumerate("1234567890"):
    _BASE[_ch] = 0x1E + _i
_BASE[" "] = 0x2C
_BASE["\n"] = 0x28  # Enter
_BASE["\t"] = 0x2B

_UNSHIFTED_SYMBOLS = {
    "-": 0x2D, "=": 0x2E, "[": 0x2F, "]": 0x30, "\\": 0x31, ";": 0x33,
    "'": 0x34, "`": 0x35, ",": 0x36, ".": 0x37, "/": 0x38,
}
# shifted char -> the unshifted char sharing its physical key
_SHIFT_SYMBOLS = {
    "!": "1", "@": "2", "#": "3", "$": "4", "%": "5", "^": "6", "&": "7",
    "*": "8", "(": "9", ")": "0", "_": "-", "+": "=", "{": "[", "}": "]",
    "|": "\\", ":": ";", '"': "'", "<": ",", ">": ".", "?": "/", "~": "`",
}


def char_to_keycode(ch: str) -> Optional[Tuple[int, int]]:
    """Return (modifier, usage_id) for a character, or None if unmapped."""
    if ch in _BASE:
        return (0, _BASE[ch])
    if ch.isupper() and ch.lower() in _BASE:
        return (MOD_LSHIFT, _BASE[ch.lower()])
    if ch in _UNSHIFTED_SYMBOLS:
        return (0, _UNSHIFTED_SYMBOLS[ch])
    if ch in _SHIFT_SYMBOLS:
        base = _SHIFT_SYMBOLS[ch]
        code = _BASE.get(base, _UNSHIFTED_SYMBOLS.get(base))
        if code is not None:
            return (MOD_LSHIFT, code)
    return None


def keyboard_report(modifier: int, keycode: int) -> bytes:
    return bytes([modifier & 0xFF, 0x00, keycode & 0xFF, 0, 0, 0, 0, 0])


KEY_RELEASE = bytes(8)


def text_to_reports(text: str) -> List[bytes]:
    """Each mappable char -> a key-down report followed by a key-up report."""
    reports: List[bytes] = []
    for ch in text:
        kc = char_to_keycode(ch)
        if kc is None:
            continue
        modifier, code = kc
        reports.append(keyboard_report(modifier, code))
        reports.append(KEY_RELEASE)
    return reports


def _clamp_i8(v: int) -> int:
    return max(-127, min(127, int(v)))


def mouse_report(dx: int, dy: int, buttons: int = 0, wheel: int = 0) -> bytes:
    """4-byte mouse report: buttons, signed dx, signed dy, signed wheel."""
    return struct.pack(
        "<Bbbb", buttons & 0xFF, _clamp_i8(dx), _clamp_i8(dy), _clamp_i8(wheel)
    )


# -- consumer control (media keys) ----------------------------------------- #
CONSUMER_USAGES = {
    "play_pause": 0x00CD,
    "next": 0x00B5,
    "prev": 0x00B6,
    "stop": 0x00B7,
    "mute": 0x00E2,
    "volume_up": 0x00E9,
    "volume_down": 0x00EA,
}
CONSUMER_RELEASE = b"\x00\x00"


def consumer_report(usage: int) -> bytes:
    """2-byte consumer-control report: one little-endian 16-bit usage id."""
    return struct.pack("<H", usage & 0xFFFF)


def consumer_key_reports(name: str) -> List[bytes]:
    """A media key press+release pair for a usage name (e.g. 'volume_up')."""
    usage = CONSUMER_USAGES.get(name)
    if usage is None:
        return []
    return [consumer_report(usage), CONSUMER_RELEASE]


# -- gamepad --------------------------------------------------------------- #
def gamepad_report(buttons: int = 0, x: int = 0, y: int = 0) -> bytes:
    """3-byte gamepad report: button bitmap, signed X, signed Y."""
    return struct.pack("<Bbb", buttons & 0xFF, _clamp_i8(x), _clamp_i8(y))


# -- random "monkey" report streams ---------------------------------------- #
# Each returns a ready-to-send list of reports so the emulation engine can just
# iterate. A seedable rng keeps runs reproducible when the caller wants it.

_KB_PRINTABLE = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789 .,!?\n"


def random_keyboard_reports(count: int, rng=_random) -> List[bytes]:
    """`count` random printable keystrokes (each a down+up pair)."""
    reports: List[bytes] = []
    for _ in range(max(0, int(count))):
        kc = char_to_keycode(rng.choice(_KB_PRINTABLE))
        if kc is None:
            continue
        modifier, code = kc
        reports.append(keyboard_report(modifier, code))
        reports.append(KEY_RELEASE)
    return reports


def random_mouse_reports(count: int, rng=_random) -> List[bytes]:
    """`count` random mouse actions: mostly moves, some clicks, some scrolls."""
    reports: List[bytes] = []
    for _ in range(max(0, int(count))):
        roll = rng.random()
        if roll < 0.6:  # move
            reports.append(mouse_report(rng.randint(-40, 40), rng.randint(-40, 40)))
        elif roll < 0.82:  # click L/R/M
            btn = rng.choice([0x01, 0x02, 0x04])
            reports.append(mouse_report(0, 0, btn))
            reports.append(mouse_report(0, 0, 0))
        else:  # scroll
            reports.append(mouse_report(0, 0, 0, rng.choice([-3, -1, 1, 3])))
    return reports


def random_consumer_reports(count: int, rng=_random) -> List[bytes]:
    """`count` random media-key presses."""
    names = list(CONSUMER_USAGES)
    reports: List[bytes] = []
    for _ in range(max(0, int(count))):
        reports.extend(consumer_key_reports(rng.choice(names)))
    return reports


def random_gamepad_reports(count: int, rng=_random) -> List[bytes]:
    """`count` random gamepad states (each followed by a neutral release)."""
    reports: List[bytes] = []
    for _ in range(max(0, int(count))):
        reports.append(
            gamepad_report(rng.randint(0, 255), rng.randint(-127, 127), rng.randint(-127, 127))
        )
        reports.append(gamepad_report(0, 0, 0))
    return reports


def random_serial_payloads(count: int, rng=_random) -> List[bytes]:
    """`count` lines of random printable bytes, each CRLF-terminated."""
    out: List[bytes] = []
    for _ in range(max(0, int(count))):
        n = rng.randint(4, 24)
        out.append(bytes(rng.randint(0x20, 0x7E) for _ in range(n)) + b"\r\n")
    return out
