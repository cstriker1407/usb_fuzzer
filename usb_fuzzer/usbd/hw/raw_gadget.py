"""Linux raw-gadget binding (HARDWARE — not unit tested on the dev host).

Thin ctypes/ioctl wrapper over /dev/raw-gadget (Andrey Konovalov's raw-gadget
module: https://github.com/xairy/raw-gadget), plus a helper that serves one
enumeration attempt with a caller-supplied descriptor provider. The pure fuzzing
decisions live in ``usb_fuzzer.usbd.fuzz.mutator``; this module only performs the
resulting USB I/O.

Written against the raw-gadget UAPI (linux/usb/raw_gadget.h) and validated on a
Pi Zero 2 W (see TECHNICAL.md §12 for bring-up + pitfalls). It is import-guarded:
``is_available()`` is False unless running on Linux with /dev/raw-gadget present,
so it never registers on a dev host.

References: USB 2.0 §9.4 (standard requests), raw-gadget examples keyboard.c.
"""

from __future__ import annotations

import os
import struct
import sys
from typing import Callable, List, Optional, Tuple

RAW_GADGET_DEV = "/dev/raw-gadget"
UDC_CLASS = "/sys/class/udc"
UDC_NAME_LENGTH_MAX = 128

# enum usb_device_speed
USB_SPEED_FULL = 2
USB_SPEED_HIGH = 3

# raw-gadget event types
USB_RAW_EVENT_INVALID = 0
USB_RAW_EVENT_CONNECT = 1
USB_RAW_EVENT_CONTROL = 2

# usb_ctrlrequest.bRequestType direction
USB_DIR_OUT = 0x00
USB_DIR_IN = 0x80

# standard requests
USB_REQ_GET_DESCRIPTOR = 0x06
USB_REQ_SET_CONFIGURATION = 0x09
USB_REQ_SET_ADDRESS = 0x05

# descriptor types in wValue high byte
USB_DT_DEVICE = 0x01
USB_DT_CONFIG = 0x02
USB_DT_STRING = 0x03


def list_udcs() -> list:
    """Names of available USB device controllers (e.g. ['20980000.usb'])."""
    try:
        return sorted(os.listdir(UDC_CLASS))
    except OSError:
        return []


def udc_driver_name(device: str) -> str:
    """The UDC's driver name (USB_UDC_NAME in uevent), falling back to `device`.

    On the Raspberry Pi dwc2 controller this is the device name itself
    (e.g. "3f980000.usb"), NOT the literal string "dwc2" — and raw-gadget's
    USB_RAW_IOCTL_INIT requires the correct name or gadget bind fails with
    ENODEV. See raw-gadget docs/setup_raspberry-pi.md.
    """
    try:
        with open(os.path.join(UDC_CLASS, device, "uevent"), encoding="ascii") as f:
            for line in f:
                if line.startswith("USB_UDC_NAME="):
                    return line.strip().split("=", 1)[1]
    except OSError:
        pass
    return device


def is_available() -> bool:
    """True only when raw-gadget AND a bindable UDC are both present.

    Requiring a UDC means the engine registers only when it can actually bind
    (i.e. after dwc2 is in peripheral mode), not merely when the module loaded.
    """
    return (
        sys.platform.startswith("linux")
        and os.path.exists(RAW_GADGET_DEV)
        and len(list_udcs()) > 0
    )


# --- ioctl number construction (asm-generic/ioctl.h) ----------------------- #
_IOC_NRBITS = 8
_IOC_TYPEBITS = 8
_IOC_SIZEBITS = 14
_IOC_NRSHIFT = 0
_IOC_TYPESHIFT = _IOC_NRSHIFT + _IOC_NRBITS
_IOC_SIZESHIFT = _IOC_TYPESHIFT + _IOC_TYPEBITS
_IOC_DIRSHIFT = _IOC_SIZESHIFT + _IOC_SIZEBITS
_IOC_NONE, _IOC_WRITE, _IOC_READ = 0, 1, 2


def _IOC(direction: int, typ: str, nr: int, size: int) -> int:
    return (
        (direction << _IOC_DIRSHIFT)
        | (ord(typ) << _IOC_TYPESHIFT)
        | (nr << _IOC_NRSHIFT)
        | (size << _IOC_SIZESHIFT)
    )


def _IO(typ, nr):
    return _IOC(_IOC_NONE, typ, nr, 0)


def _IOW(typ, nr, size):
    return _IOC(_IOC_WRITE, typ, nr, size)


def _IOR(typ, nr, size):
    return _IOC(_IOC_READ, typ, nr, size)


def _IOWR(typ, nr, size):
    return _IOC(_IOC_READ | _IOC_WRITE, typ, nr, size)


# struct sizes for the ioctl encoding
_SIZEOF_INIT = UDC_NAME_LENGTH_MAX * 2 + 1      # driver[128] + device[128] + speed
_SIZEOF_EVENT = 8                                # type u32 + length u32 (+ data[])
_SIZEOF_EP_IO = 8                                # ep u16 + flags u16 + length u32 (+ data[])

USB_RAW_IOCTL_INIT = _IOW("U", 0, _SIZEOF_INIT)
USB_RAW_IOCTL_RUN = _IO("U", 1)
USB_RAW_IOCTL_EVENT_FETCH = _IOR("U", 2, _SIZEOF_EVENT)
USB_RAW_IOCTL_EP0_WRITE = _IOW("U", 3, _SIZEOF_EP_IO)
USB_RAW_IOCTL_EP0_READ = _IOWR("U", 4, _SIZEOF_EP_IO)
USB_RAW_IOCTL_CONFIGURE = _IO("U", 9)
USB_RAW_IOCTL_VBUS_DRAW = _IOW("U", 10, 4)
USB_RAW_IOCTL_EP0_STALL = _IO("U", 12)

# generous buffer for control data
_EP_IO_BUF = 4096
_EVENT_BUF = 8 + 8  # header + usb_ctrlrequest (8 bytes)


class CtrlRequest:
    __slots__ = ("bRequestType", "bRequest", "wValue", "wIndex", "wLength")

    def __init__(self, raw: bytes):
        (self.bRequestType, self.bRequest, self.wValue, self.wIndex, self.wLength) = struct.unpack(
            "<BBHHH", raw[:8]
        )

    @property
    def is_in(self) -> bool:
        return bool(self.bRequestType & USB_DIR_IN)


class RawGadget:
    """Owns the /dev/raw-gadget fd for one gadget lifetime."""

    def __init__(self):
        self._fd: Optional[int] = None

    def open(self) -> None:
        self._fd = os.open(RAW_GADGET_DEV, os.O_RDWR)

    def close(self) -> None:
        if self._fd is not None:
            try:
                os.close(self._fd)
            finally:
                self._fd = None

    def init(self, driver: str = "dwc2", device: str = "20980000.usb", speed: int = USB_SPEED_HIGH) -> None:
        import fcntl

        buf = bytearray(_SIZEOF_INIT)
        d = driver.encode()[: UDC_NAME_LENGTH_MAX - 1]
        v = device.encode()[: UDC_NAME_LENGTH_MAX - 1]
        buf[0 : len(d)] = d
        buf[UDC_NAME_LENGTH_MAX : UDC_NAME_LENGTH_MAX + len(v)] = v
        buf[UDC_NAME_LENGTH_MAX * 2] = speed
        fcntl.ioctl(self._fd, USB_RAW_IOCTL_INIT, bytes(buf))

    def run(self) -> None:
        import fcntl

        fcntl.ioctl(self._fd, USB_RAW_IOCTL_RUN, 0)

    def event_fetch(self) -> Tuple[int, bytes]:
        import fcntl

        buf = bytearray(_EVENT_BUF)
        struct.pack_into("<II", buf, 0, 0, 8)  # type=0, length=8 (max data we accept)
        fcntl.ioctl(self._fd, USB_RAW_IOCTL_EVENT_FETCH, buf)
        etype, length = struct.unpack_from("<II", buf, 0)
        data = bytes(buf[8 : 8 + length])
        return etype, data

    def ep0_read(self) -> bytes:
        """Read an OUT control-transfer data stage."""
        import fcntl

        buf = bytearray(8 + _EP_IO_BUF)
        struct.pack_into("<HHI", buf, 0, 0, 0, _EP_IO_BUF)
        fcntl.ioctl(self._fd, USB_RAW_IOCTL_EP0_READ, buf)
        length = struct.unpack_from("<I", buf, 4)[0]
        return bytes(buf[8 : 8 + length])

    def ep0_write(self, data: bytes) -> None:
        import fcntl

        payload = data[:_EP_IO_BUF]
        buf = bytearray(8 + len(payload))
        struct.pack_into("<HHI", buf, 0, 0, 0, len(payload))
        buf[8:] = payload
        # Pass the mutable bytearray (not bytes): fcntl.ioctl caps a read-only
        # arg at 1024 bytes ("ioctl string arg too long"); a mutable buffer is
        # used in place with no such limit, so overlong fuzz payloads work.
        fcntl.ioctl(self._fd, USB_RAW_IOCTL_EP0_WRITE, buf, True)

    def ep0_stall(self) -> None:
        import fcntl

        fcntl.ioctl(self._fd, USB_RAW_IOCTL_EP0_STALL, 0)

    def vbus_draw(self, milliamps: int = 100) -> None:
        import fcntl

        fcntl.ioctl(self._fd, USB_RAW_IOCTL_VBUS_DRAW, struct.pack("<I", milliamps // 2))
