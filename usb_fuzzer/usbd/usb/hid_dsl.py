"""A tiny HID report-descriptor DSL (pure, no hardware).

HID report descriptors are otherwise written as opaque ``bytes([0x05, 0x01, …])``
arrays that are painful to read and easy to miscount (see the mouse-wheel field
that had to be hand-added). These helpers emit the exact bytes of HID *short
items* so a descriptor reads as structured primitives — USAGE_PAGE / COLLECTION /
INPUT(...) — while staying byte-for-byte compatible with the raw arrays.

Item encoding (HID 1.11 §6.2.2.2): a short item is one prefix byte
``(bTag<<4)|(bType<<2)|bSize`` followed by ``bSize`` data bytes, where bSize's
0/1/2/3 mean 0/1/2/4 data bytes. bType: 0=Main, 1=Global, 2=Local.
"""

from __future__ import annotations

# -- low-level item builder ------------------------------------------------- #
_SIZE_CODE = {0: 0, 1: 1, 2: 2, 4: 3}


def _item(tag: int, typ: int, data: bytes = b"") -> bytes:
    return bytes([(tag << 4) | (typ << 2) | _SIZE_CODE[len(data)]]) + data


def _val(v: int, signed: bool = False) -> bytes:
    """Encode an item's data little-endian with minimal width (1/2/4 bytes).

    Signed items (LOGICAL/PHYSICAL MINIMUM/MAXIMUM) are sized by *signed* range so
    a value like 200 doesn't collapse to a single 0xC8 byte the host reads as -56;
    unsigned items (usages, report size/count, flags) pack 0..255 in one byte.
    Both rules leave every current baseline byte-for-byte identical."""
    if signed:
        width = 1 if -128 <= v <= 127 else (2 if -32768 <= v <= 32767 else 4)
    else:
        width = 1 if 0 <= v <= 0xFF else (2 if 0 <= v <= 0xFFFF else 4)
    return (v & ((1 << (8 * width)) - 1)).to_bytes(width, "little")


# -- Global items (bType=1) ------------------------------------------------- #
def USAGE_PAGE(v: int) -> bytes:      return _item(0x0, 1, _val(v))
def LOGICAL_MIN(v: int) -> bytes:     return _item(0x1, 1, _val(v, signed=True))
def LOGICAL_MAX(v: int) -> bytes:     return _item(0x2, 1, _val(v, signed=True))
def REPORT_SIZE(v: int) -> bytes:     return _item(0x7, 1, _val(v))
def REPORT_COUNT(v: int) -> bytes:    return _item(0x9, 1, _val(v))


# -- Local items (bType=2) -------------------------------------------------- #
def USAGE(v: int) -> bytes:           return _item(0x0, 2, _val(v))
def USAGE_MIN(v: int) -> bytes:       return _item(0x1, 2, _val(v))
def USAGE_MAX(v: int) -> bytes:       return _item(0x2, 2, _val(v))


# -- Main items (bType=0) --------------------------------------------------- #
# Collection kinds
PHYSICAL = 0x00
APPLICATION = 0x01


def COLLECTION(kind: int) -> bytes:   return _item(0xA, 0, _val(kind))
def END_COLLECTION() -> bytes:        return _item(0xC, 0)


def _io_flags(constant, variable, relative, wrap, nonlinear,
              no_preferred, null_state, volatile) -> int:
    return ((constant << 0) | (variable << 1) | (relative << 2) | (wrap << 3)
            | (nonlinear << 4) | (no_preferred << 5) | (null_state << 6) | (volatile << 7))


def INPUT(*, constant=False, variable=False, relative=False, wrap=False,
          nonlinear=False, no_preferred=False, null_state=False, volatile=False) -> bytes:
    return _item(0x8, 0, _val(_io_flags(constant, variable, relative, wrap,
                                        nonlinear, no_preferred, null_state, volatile)))


def OUTPUT(*, constant=False, variable=False, relative=False, wrap=False,
           nonlinear=False, no_preferred=False, null_state=False, volatile=False) -> bytes:
    return _item(0x9, 0, _val(_io_flags(constant, variable, relative, wrap,
                                        nonlinear, no_preferred, null_state, volatile)))


def report_descriptor(*items: bytes) -> bytes:
    """Concatenate DSL items into a complete report descriptor."""
    return b"".join(items)
