"""configfs USB gadget (HARDWARE).

Brings up emulated USB devices via the Linux USB gadget ConfigFS API:
HID (keyboard / mouse / consumer / gamepad), mass storage, CDC ACM serial,
CDC ECM ethernet and MIDI. HID reports come from the pure ``usb.hid_reports``
module. The HID path is verified on the Pi; the others follow the standard
configfs layout.

Layout created under /sys/kernel/config/usb_gadget/<name>/. ``is_available()``
requires Linux + configfs + a UDC, so it never activates on a dev host.
"""

from __future__ import annotations

import os
import select
import sys
import time
from typing import Optional

from ..usb import descriptors as D

GADGET_ROOT = "/sys/kernel/config/usb_gadget"
UDC_CLASS = "/sys/class/udc"


def is_available() -> bool:
    return (
        sys.platform.startswith("linux")
        and os.path.isdir(GADGET_ROOT)
        and os.path.isdir(UDC_CLASS)
        and bool(os.listdir(UDC_CLASS))
    )


def _write(path: str, data) -> None:
    mode = "wb" if isinstance(data, (bytes, bytearray)) else "w"
    with open(path, mode) as f:
        f.write(data)


def _first_udc() -> str:
    return sorted(os.listdir(UDC_CLASS))[0]


def _unlink_symlinks(path: str) -> None:
    """Recursively remove every symlink under `path` (not the dirs)."""
    try:
        names = os.listdir(path)
    except OSError:
        return
    for name in names:
        p = os.path.join(path, name)
        if os.path.islink(p):
            try:
                os.unlink(p)
            except OSError:
                pass
        elif os.path.isdir(p):
            _unlink_symlinks(p)


def _rm_recursive(path: str) -> None:
    """Unlink symlinks and rmdir directories bottom-up (for simple subtrees)."""
    try:
        entries = os.listdir(path)
    except OSError:
        return
    for name in entries:
        p = os.path.join(path, name)
        if os.path.islink(p):
            try:
                os.unlink(p)
            except OSError:
                pass
        elif os.path.isdir(p):
            _rm_recursive(p)
    try:
        os.rmdir(path)
    except OSError:
        pass


def _purge_gadget(root: str) -> None:
    """Force-remove any existing gadget at `root` (idempotent clean slate).

    Robust against complex functions like UVC whose kernel default groups
    (control/class, streaming/color_matching, …) cannot be rmdir'd directly:
    unlink every symlink, rmdir user-created dirs bottom-up over a few passes,
    then rmdir each function directly (which cascades its default groups).
    A leftover bound gadget otherwise pins the UDC and breaks all later binds.
    """
    if not os.path.isdir(root):
        return
    try:
        _write(os.path.join(root, "UDC"), "")
    except OSError:
        pass
    _unlink_symlinks(root)
    funcs = os.path.join(root, "functions")
    if os.path.isdir(funcs):
        for _ in range(5):  # peel user dirs (frames -> formats -> headers ...)
            for dirpath, _dirs, _files in os.walk(funcs, topdown=False):
                if dirpath == funcs:
                    continue
                try:
                    os.rmdir(dirpath)
                except OSError:
                    pass
        for fn in os.listdir(funcs):  # rmdir the function itself (cascades defaults)
            try:
                os.rmdir(os.path.join(funcs, fn))
            except OSError:
                pass
    _rm_recursive(os.path.join(root, "configs", "c.1"))
    _rm_recursive(os.path.join(root, "strings", "0x409"))
    try:
        os.rmdir(root)
    except OSError:
        pass


class ConfigfsHidGadget:
    """One gadget lifetime: build a function -> bind UDC -> act -> teardown."""

    def __init__(self, name: str = "usbfuzzer"):
        self.name = name
        self.root = os.path.join(GADGET_ROOT, name)
        self.func_name: Optional[str] = None  # e.g. "hid.usb0"
        self.hidg_path: Optional[str] = None
        self.tty_path: Optional[str] = None
        self._fd: Optional[int] = None
        self._poll: Optional[select.poll] = None

    # -- shared skeleton -------------------------------------------------- #
    def _skeleton(self, product: str) -> str:
        g = self.root
        _purge_gadget(g)  # start from a clean slate (drop any stale gadget)
        os.makedirs(g, exist_ok=True)
        _write(os.path.join(g, "idVendor"), "0x1d6b")
        _write(os.path.join(g, "idProduct"), "0x0104")
        _write(os.path.join(g, "bcdDevice"), "0x0100")
        _write(os.path.join(g, "bcdUSB"), "0x0200")
        s = os.path.join(g, "strings", "0x409")
        os.makedirs(s, exist_ok=True)
        _write(os.path.join(s, "manufacturer"), "USB Fuzzer Lab")
        _write(os.path.join(s, "product"), product)
        _write(os.path.join(s, "serialnumber"), "0001")
        c = os.path.join(g, "configs", "c.1")
        os.makedirs(os.path.join(c, "strings", "0x409"), exist_ok=True)
        _write(os.path.join(c, "strings", "0x409", "configuration"), "cfg")
        _write(os.path.join(c, "MaxPower"), "100")
        return g

    def _make_func(self, func_name: str) -> str:
        func = os.path.join(self.root, "functions", func_name)
        os.makedirs(func, exist_ok=True)
        return func

    def _link_and_bind(self, func_dir: str, func_name: str) -> None:
        link = os.path.join(self.root, "configs", "c.1", func_name)
        if not os.path.islink(link):
            os.symlink(func_dir, link)
        self.func_name = func_name
        _write(os.path.join(self.root, "UDC"), _first_udc())
        self._wait_configured()

    def _wait_configured(self, timeout: float = 3.0) -> bool:
        state_path = os.path.join(UDC_CLASS, _first_udc(), "state")
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            try:
                if open(state_path, encoding="ascii").read().strip() == "configured":
                    time.sleep(0.2)  # let the host's class driver finish binding
                    return True
            except OSError:
                pass
            time.sleep(0.05)
        return False

    # -- HID -------------------------------------------------------------- #
    def _setup_hid(self, protocol: int, subclass: int, report_desc: bytes,
                   report_length: int, product: str) -> str:
        self._skeleton(product)
        func = self._make_func("hid.usb0")
        _write(os.path.join(func, "protocol"), str(protocol))
        _write(os.path.join(func, "subclass"), str(subclass))
        _write(os.path.join(func, "report_length"), str(report_length))
        _write(os.path.join(func, "report_desc"), bytes(report_desc))
        self._link_and_bind(func, "hid.usb0")
        self.hidg_path = "/dev/hidg0"
        # Non-blocking: a hidg write() otherwise blocks until the host FETCHES
        # the report. Devices the OS doesn't continuously poll (e.g. a gamepad,
        # read only when an app opens it) would then hang the write forever. We
        # poll POLLOUT with a timeout before each write instead.
        self._fd = os.open(self.hidg_path, os.O_RDWR | os.O_NONBLOCK)
        self._poll = select.poll()
        self._poll.register(self._fd, select.POLLOUT)
        return self.hidg_path

    def setup_keyboard(self) -> str:
        return self._setup_hid(1, 1, D.HID_REPORT_DESC_KEYBOARD, 8, "Fuzz Keyboard")

    def setup_mouse(self) -> str:
        return self._setup_hid(2, 1, D.HID_REPORT_DESC_MOUSE, 4, "Fuzz Mouse")

    def setup_consumer(self) -> str:
        return self._setup_hid(0, 0, D.HID_REPORT_DESC_CONSUMER, 2, "Fuzz Media")

    def setup_gamepad(self) -> str:
        return self._setup_hid(0, 0, D.HID_REPORT_DESC_GAMEPAD, 3, "Fuzz Gamepad")

    def write_report(self, report: bytes, timeout_ms: int = 1000) -> None:
        """Send one HID report, waiting (bounded) for the endpoint to be free.

        Raises TimeoutError if the host does not fetch within `timeout_ms`
        (i.e. it isn't polling this device) so the caller can stop cleanly
        instead of blocking usbd forever.
        """
        if self._fd is None or self._poll is None:
            raise RuntimeError("gadget not set up for HID")
        events = self._poll.poll(timeout_ms)
        if not events:
            raise TimeoutError("host is not polling the HID endpoint")
        _, flag = events[0]
        if flag & (select.POLLERR | select.POLLHUP | select.POLLNVAL):
            raise OSError("HID endpoint error/hangup")
        try:
            os.write(self._fd, report)
        except BlockingIOError as exc:
            raise TimeoutError("HID endpoint busy") from exc

    # -- mass storage ----------------------------------------------------- #
    def setup_mass_storage(self, image_path: str, ro: bool = False, cdrom: bool = False) -> None:
        self._skeleton("Fuzz Storage")
        func = self._make_func("mass_storage.usb0")
        lun = os.path.join(func, "lun.0")
        for attr, val in (("removable", "1"), ("cdrom", "1" if cdrom else "0"),
                          ("ro", "1" if (ro or cdrom) else "0")):
            try:
                _write(os.path.join(lun, attr), val)
            except OSError:
                pass
        _write(os.path.join(lun, "file"), image_path)
        self._link_and_bind(func, "mass_storage.usb0")

    # -- serial (CDC ACM) ------------------------------------------------- #
    def setup_serial(self) -> str:
        self._skeleton("Fuzz Serial")
        func = self._make_func("acm.usb0")
        self._link_and_bind(func, "acm.usb0")
        self.tty_path = "/dev/ttyGS0"
        return self.tty_path

    def write_serial(self, data: bytes) -> None:
        if not self.tty_path:
            raise RuntimeError("gadget not set up for serial")
        fd = os.open(self.tty_path, os.O_RDWR | os.O_NOCTTY)
        try:
            os.write(fd, data)
        finally:
            os.close(fd)

    # -- ethernet (CDC ECM) ----------------------------------------------- #
    def setup_ethernet(self) -> None:
        self._skeleton("Fuzz Ethernet")
        func = self._make_func("ecm.usb0")
        self._link_and_bind(func, "ecm.usb0")

    # -- MIDI ------------------------------------------------------------- #
    def setup_midi(self) -> None:
        self._skeleton("Fuzz MIDI")
        func = self._make_func("midi.usb0")
        self._link_and_bind(func, "midi.usb0")

    # -- UVC webcam ------------------------------------------------------- #
    @staticmethod
    def _ln(target: str, link: str) -> None:
        if not os.path.lexists(link):
            os.symlink(target, link)

    def setup_uvc(self) -> None:
        """Present a UVC webcam (YUYV 640x360). A userspace streamer
        (uvc-gadget) must then feed frames; the kernel serves the descriptors."""
        self._skeleton("Fuzz Camera")
        # UVC groups its control+streaming interfaces with an Interface
        # Association Descriptor, which requires the Misc/IAD device class —
        # without it dwc2 udc_start fails with -19.
        for attr, val in (("bDeviceClass", "0xEF"), ("bDeviceSubClass", "0x02"), ("bDeviceProtocol", "0x01")):
            try:
                _write(os.path.join(self.root, attr), val)
            except OSError:
                pass
        func = self._make_func("uvc.usb0")
        try:
            _write(os.path.join(func, "streaming_maxpacket"), "2048")
        except OSError:
            pass
        # control: link the header INSIDE class/fs, named "h". NOTE: the Pi dwc2
        # is High-Speed only — adding SuperSpeed (ss) class descriptors makes the
        # gadget bind fail with -EINVAL, so we link fs (+ hs for streaming) only.
        os.makedirs(os.path.join(func, "control", "header", "h"), exist_ok=True)
        ch = os.path.join(func, "control", "header", "h")
        self._ln(ch, os.path.join(func, "control", "class", "fs", "h"))
        # streaming: uncompressed (YUY2) 640x360 @ 10fps — matches the proven
        # peterbay/uvc-gadget framebuffer setup; the streamer generates a YUYV
        # test pattern internally (no image file needed).
        w, h = 640, 360
        ufmt = os.path.join(func, "streaming", "uncompressed", "u")
        frame = os.path.join(ufmt, "360p")
        os.makedirs(frame, exist_ok=True)
        _write(os.path.join(frame, "wWidth"), str(w))
        _write(os.path.join(frame, "wHeight"), str(h))
        _write(os.path.join(frame, "dwMaxVideoFrameBufferSize"), str(w * h * 2))
        _write(os.path.join(frame, "dwDefaultFrameInterval"), "1000000")
        _write(os.path.join(frame, "dwMinBitRate"), str(w * h * 80))
        _write(os.path.join(frame, "dwMaxBitRate"), str(w * h * 160))
        _write(os.path.join(frame, "dwFrameInterval"), "1000000\n")
        # streaming header links the format, and each class/<speed>/h links header
        sh = os.path.join(func, "streaming", "header", "h")
        os.makedirs(sh, exist_ok=True)
        self._ln(ufmt, os.path.join(sh, "u"))
        for spd in ("fs", "hs"):  # HS-only controller — no SuperSpeed (ss)
            self._ln(sh, os.path.join(func, "streaming", "class", spd, "h"))
        # Link the function into the config, then bind WITHOUT the configured-wait
        # (the host enumerates from these descriptors immediately; the streamer
        # only needs to run before an app opens the camera).
        self.func_name = "uvc.usb0"
        self._ln(func, os.path.join(self.root, "configs", "c.1", "uvc.usb0"))
        _write(os.path.join(self.root, "UDC"), _first_udc())

    # -- teardown --------------------------------------------------------- #
    def teardown(self) -> None:
        if self._fd is not None:
            try:
                os.close(self._fd)
            except OSError:
                pass
            self._fd = None
        _purge_gadget(self.root)
