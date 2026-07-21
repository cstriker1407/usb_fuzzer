"""USB descriptor construction (pure, no hardware).

Builds a valid baseline device — a HID boot keyboard — that the raw-gadget
engine presents to the host and that the fuzz mutators corrupt. All functions
return raw ``bytes`` exactly as they go on the wire, so they are fully unit
testable without a Pi.

References: USB 2.0 spec §9.5-9.6, HID 1.11 §6.2, §E.6.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass
from typing import Optional

from . import hid_dsl as H

# Descriptor type constants (bDescriptorType)
DT_DEVICE = 0x01
DT_CONFIG = 0x02
DT_STRING = 0x03
DT_INTERFACE = 0x04
DT_ENDPOINT = 0x05
DT_HID = 0x21
DT_HID_REPORT = 0x22

# Class codes
CLASS_HID = 0x03
HID_SUBCLASS_BOOT = 0x01
HID_PROTOCOL_KEYBOARD = 0x01
HID_PROTOCOL_MOUSE = 0x02


@dataclass
class DeviceDescriptor:
    bLength: int = 18
    bDescriptorType: int = DT_DEVICE
    bcdUSB: int = 0x0200
    bDeviceClass: int = 0x00
    bDeviceSubClass: int = 0x00
    bDeviceProtocol: int = 0x00
    bMaxPacketSize0: int = 64
    idVendor: int = 0x1D6B  # Linux Foundation
    idProduct: int = 0x0104
    bcdDevice: int = 0x0100
    iManufacturer: int = 1
    iProduct: int = 2
    iSerialNumber: int = 3
    bNumConfigurations: int = 1

    def pack(self) -> bytes:
        return struct.pack(
            "<BBHBBBBHHHBBBB",
            self.bLength & 0xFF,
            self.bDescriptorType & 0xFF,
            self.bcdUSB & 0xFFFF,
            self.bDeviceClass & 0xFF,
            self.bDeviceSubClass & 0xFF,
            self.bDeviceProtocol & 0xFF,
            self.bMaxPacketSize0 & 0xFF,
            self.idVendor & 0xFFFF,
            self.idProduct & 0xFFFF,
            self.bcdDevice & 0xFFFF,
            self.iManufacturer & 0xFF,
            self.iProduct & 0xFF,
            self.iSerialNumber & 0xFF,
            self.bNumConfigurations & 0xFF,
        )


# HID report descriptors, built from the readable DSL (usb.hid_dsl). Byte-for-byte
# identical to the former hand-written arrays (there is a unit assert for this),
# but structured so fields are obvious and hard to miscount.

# Standard HID boot keyboard (HID 1.11 Appendix E.6): 8-byte report.
HID_REPORT_DESC_KEYBOARD = H.report_descriptor(
    H.USAGE_PAGE(0x01), H.USAGE(0x06), H.COLLECTION(H.APPLICATION),  # Generic Desktop / Keyboard
    H.USAGE_PAGE(0x07),                                             # Key Codes
    H.USAGE_MIN(0xE0), H.USAGE_MAX(0xE7),                           # modifier keys (LCtrl..RMeta)
    H.LOGICAL_MIN(0), H.LOGICAL_MAX(1), H.REPORT_SIZE(1), H.REPORT_COUNT(8),
    H.INPUT(variable=True),                                         # 8 modifier bits
    H.REPORT_COUNT(1), H.REPORT_SIZE(8), H.INPUT(constant=True),    # reserved byte
    H.REPORT_COUNT(6), H.REPORT_SIZE(8), H.LOGICAL_MIN(0), H.LOGICAL_MAX(0x65),
    H.USAGE_PAGE(0x07), H.USAGE_MIN(0), H.USAGE_MAX(0x65),
    H.INPUT(),                                                      # 6 key array
    H.END_COLLECTION(),
)

# Mouse with wheel: 4-byte report [buttons, dx, dy, wheel].
HID_REPORT_DESC_MOUSE = H.report_descriptor(
    H.USAGE_PAGE(0x01), H.USAGE(0x02), H.COLLECTION(H.APPLICATION),  # Generic Desktop / Mouse
    H.USAGE(0x01), H.COLLECTION(H.PHYSICAL),                        # Pointer
    H.USAGE_PAGE(0x09), H.USAGE_MIN(0x01), H.USAGE_MAX(0x03),       # 3 buttons
    H.LOGICAL_MIN(0), H.LOGICAL_MAX(1), H.REPORT_COUNT(3), H.REPORT_SIZE(1),
    H.INPUT(variable=True),
    H.REPORT_COUNT(1), H.REPORT_SIZE(5), H.INPUT(constant=True),    # 5-bit padding
    H.USAGE_PAGE(0x01), H.USAGE(0x30), H.USAGE(0x31), H.USAGE(0x38),  # X, Y, Wheel
    H.LOGICAL_MIN(-127), H.LOGICAL_MAX(127), H.REPORT_SIZE(8), H.REPORT_COUNT(3),
    H.INPUT(variable=True, relative=True),
    H.END_COLLECTION(), H.END_COLLECTION(),
)

# Consumer control (media keys): 2-byte report carrying one 16-bit usage id.
HID_REPORT_DESC_CONSUMER = H.report_descriptor(
    H.USAGE_PAGE(0x0C), H.USAGE(0x01), H.COLLECTION(H.APPLICATION),  # Consumer / Consumer Control
    H.LOGICAL_MIN(0), H.LOGICAL_MAX(0x03FF),
    H.USAGE_MIN(0), H.USAGE_MAX(0x03FF),
    H.REPORT_SIZE(16), H.REPORT_COUNT(1), H.INPUT(),
    H.END_COLLECTION(),
)

# Gamepad: 3-byte report [8 buttons, X, Y].
HID_REPORT_DESC_GAMEPAD = H.report_descriptor(
    H.USAGE_PAGE(0x01), H.USAGE(0x05), H.COLLECTION(H.APPLICATION),  # Generic Desktop / Game Pad
    H.USAGE_PAGE(0x09), H.USAGE_MIN(0x01), H.USAGE_MAX(0x08),       # 8 buttons
    H.LOGICAL_MIN(0), H.LOGICAL_MAX(1), H.REPORT_SIZE(1), H.REPORT_COUNT(8),
    H.INPUT(variable=True),
    H.USAGE_PAGE(0x01), H.USAGE(0x30), H.USAGE(0x31),               # X, Y
    H.LOGICAL_MIN(-127), H.LOGICAL_MAX(127), H.REPORT_SIZE(8), H.REPORT_COUNT(2),
    H.INPUT(variable=True),
    H.END_COLLECTION(),
)


def config_descriptor(report_desc_len: int, protocol: int = HID_PROTOCOL_KEYBOARD) -> bytes:
    """Config + Interface + HID + Endpoint, with a correct wTotalLength."""
    interface = struct.pack(
        "<BBBBBBBBB",
        9, DT_INTERFACE,
        0,  # bInterfaceNumber
        0,  # bAlternateSetting
        1,  # bNumEndpoints
        CLASS_HID, HID_SUBCLASS_BOOT, protocol,
        0,  # iInterface
    )
    hid = struct.pack(
        "<BBHBBBH",
        9, DT_HID,
        0x0111,  # bcdHID 1.11
        0x00,    # bCountryCode
        1,       # bNumDescriptors
        DT_HID_REPORT,
        report_desc_len,
    )
    endpoint = struct.pack(
        "<BBBBHB",
        7, DT_ENDPOINT,
        0x81,  # IN endpoint 1
        0x03,  # interrupt
        8,     # wMaxPacketSize
        10,    # bInterval
    )
    total = 9 + len(interface) + len(hid) + len(endpoint)
    config = struct.pack(
        "<BBHBBBBB",
        9, DT_CONFIG,
        total,  # wTotalLength
        1,      # bNumInterfaces
        1,      # bConfigurationValue
        0,      # iConfiguration
        0xA0,   # bmAttributes (bus powered, remote wakeup)
        50,     # bMaxPower (100 mA)
    )
    return config + interface + hid + endpoint


def string_descriptor(text: str) -> bytes:
    """A UNICODE (UTF-16LE) string descriptor.

    bLength is a single byte, so it is masked to the low 8 bits; for very long
    (fuzz) strings the descriptor therefore naturally under-reports its length,
    which is itself a realistic malformed case.
    """
    body = text.encode("utf-16-le")
    return bytes([(len(body) + 2) & 0xFF, DT_STRING]) + body


def language_descriptor(lang_id: int = 0x0409) -> bytes:
    """String index 0: supported language IDs (default US English)."""
    return struct.pack("<BBH", 4, DT_STRING, lang_id)


@dataclass
class DescriptorSet:
    """A complete, coherent set of descriptors for one device."""

    device: bytes
    config: bytes
    strings: list  # index 0 = language descriptor, then iManufacturer, iProduct, ...


def _strings(product: str, serial: str) -> list:
    return [
        language_descriptor(),
        string_descriptor("USB Fuzzer Lab"),
        string_descriptor(product),
        string_descriptor(serial),
    ]


def keyboard_descriptor_set() -> DescriptorSet:
    dev = DeviceDescriptor(bDeviceClass=0, idProduct=0x0104).pack()
    cfg = config_descriptor(len(HID_REPORT_DESC_KEYBOARD), HID_PROTOCOL_KEYBOARD)
    return DescriptorSet(dev, cfg, _strings("Fuzz Keyboard", "0001"))


def mouse_descriptor_set() -> DescriptorSet:
    dev = DeviceDescriptor(bDeviceClass=0, idProduct=0x0105).pack()
    cfg = config_descriptor(len(HID_REPORT_DESC_MOUSE), HID_PROTOCOL_MOUSE)
    return DescriptorSet(dev, cfg, _strings("Fuzz Mouse", "0004"))


def mass_storage_config() -> bytes:
    """Config + Interface(class 08 SCSI/BBB) + two bulk endpoints."""
    interface = struct.pack(
        "<BBBBBBBBB", 9, DT_INTERFACE, 0, 0, 2, 0x08, 0x06, 0x50, 0
    )
    ep_in = struct.pack("<BBBBHB", 7, DT_ENDPOINT, 0x81, 0x02, 64, 0)   # bulk IN
    ep_out = struct.pack("<BBBBHB", 7, DT_ENDPOINT, 0x02, 0x02, 64, 0)  # bulk OUT
    total = 9 + len(interface) + len(ep_in) + len(ep_out)
    config = struct.pack("<BBHBBBBB", 9, DT_CONFIG, total, 1, 1, 0, 0x80, 50)
    return config + interface + ep_in + ep_out


def mass_storage_descriptor_set() -> DescriptorSet:
    dev = DeviceDescriptor(bDeviceClass=0, idProduct=0x0200).pack()
    return DescriptorSet(dev, mass_storage_config(), _strings("Fuzz Mass Storage", "0002"))


def generic_config() -> bytes:
    """Config + one vendor-specific interface + one interrupt endpoint."""
    interface = struct.pack(
        "<BBBBBBBBB", 9, DT_INTERFACE, 0, 0, 1, 0xFF, 0xFF, 0xFF, 0
    )
    ep = struct.pack("<BBBBHB", 7, DT_ENDPOINT, 0x81, 0x03, 8, 10)
    total = 9 + len(interface) + len(ep)
    config = struct.pack("<BBHBBBBB", 9, DT_CONFIG, total, 1, 1, 0, 0x80, 50)
    return config + interface + ep


def generic_descriptor_set() -> DescriptorSet:
    dev = DeviceDescriptor(bDeviceClass=0xFF, idProduct=0x00FF).pack()
    return DescriptorSet(dev, generic_config(), _strings("Fuzz Generic", "0003"))


# device-class name -> baseline builder, for choosing what to fuzz
BASELINES = {
    "keyboard": keyboard_descriptor_set,
    "mouse": mouse_descriptor_set,
    "mass_storage": mass_storage_descriptor_set,
    "generic": generic_descriptor_set,
}


def baseline_for(name: Optional[str]) -> DescriptorSet:
    return BASELINES.get(name or "keyboard", keyboard_descriptor_set)()


# --------------------------------------------------------------------------- #
# Parsing a real device's descriptors (for "capture -> fuzz")
#
# Input is the raw device+config descriptor blob exactly as Linux exposes it at
# /sys/bus/usb/devices/<dev>/descriptors : an 18-byte device descriptor followed
# by each configuration's full blob (config + interface/endpoint/class descrip-
# tors, wTotalLength bytes). We parse it for a UI summary AND turn it into a
# DescriptorSet the existing DescriptorMutator can fuzz — so importing a real
# device reuses the whole descriptor-fuzz path unchanged.
# --------------------------------------------------------------------------- #
_USB_CLASS_NAMES = {
    0x00: "(见接口)", 0x01: "Audio", 0x02: "CDC 通信", 0x03: "HID",
    0x05: "Physical", 0x06: "Image", 0x07: "Printer", 0x08: "Mass Storage",
    0x09: "Hub", 0x0A: "CDC Data", 0x0B: "Smart Card", 0x0D: "Content Security",
    0x0E: "Video", 0x0F: "Healthcare", 0xDC: "Diagnostic", 0xE0: "Wireless",
    0xEF: "Misc/复合", 0xFE: "App-Specific", 0xFF: "Vendor",
}
_EP_TYPE_NAMES = {0: "control", 1: "isochronous", 2: "bulk", 3: "interrupt"}


def usb_class_name(code: int) -> str:
    return _USB_CLASS_NAMES.get(code, f"0x{code:02X}")


def _walk_config(blob: bytes) -> dict:
    """Walk one configuration blob into interfaces/endpoints (best effort; guards
    against malformed lengths so a truncated/garbage blob can't loop forever)."""
    out = {
        "num_interfaces": blob[4] if len(blob) >= 5 else 0,
        "total_length": (blob[2] | (blob[3] << 8)) if len(blob) >= 4 else 0,
        "interfaces": [],
    }
    n = len(blob)
    i = blob[0] if (n and 2 <= blob[0] <= n) else 9  # skip the config header
    cur = None
    while i + 2 <= n:
        blen, btype = blob[i], blob[i + 1]
        if blen < 2 or i + blen > n:
            break
        if btype == DT_INTERFACE and i + 9 <= n:
            cur = {
                "number": blob[i + 2], "alt": blob[i + 3], "num_endpoints": blob[i + 4],
                "class": blob[i + 5], "subclass": blob[i + 6], "protocol": blob[i + 7],
                "class_name": usb_class_name(blob[i + 5]), "endpoints": [],
            }
            out["interfaces"].append(cur)
        elif btype == DT_ENDPOINT and i + 4 <= n and cur is not None:
            cur["endpoints"].append({
                "address": blob[i + 2],
                "type": _EP_TYPE_NAMES.get(blob[i + 3] & 0x03, "?"),
            })
        i += blen
    return out


def parse_descriptors(blob: bytes) -> dict:
    """Parse a raw device+config descriptor blob into a human-readable summary."""
    blob = bytes(blob)
    if len(blob) < 18 or blob[1] != DT_DEVICE:
        raise ValueError("不是有效的设备描述符（前 18 字节应为 device descriptor）")
    dev = blob[:18]
    summary = {
        "bcd_usb": dev[2] | (dev[3] << 8),
        "device_class": dev[4], "device_subclass": dev[5], "device_protocol": dev[6],
        "device_class_name": usb_class_name(dev[4]),
        "vendor_id": dev[8] | (dev[9] << 8),
        "product_id": dev[10] | (dev[11] << 8),
        "device_version": dev[12] | (dev[13] << 8),
        "num_configurations": dev[17],
        "configs": [],
    }
    i = 18
    while i + 4 <= len(blob) and blob[i + 1] == DT_CONFIG:
        wtot = blob[i + 2] | (blob[i + 3] << 8)
        cfg = blob[i:i + wtot] if (wtot and i + wtot <= len(blob)) else blob[i:]
        summary["configs"].append(_walk_config(cfg))
        if not wtot:
            break
        i += wtot
    # Guess the "headline" class: device class, or the first interface's class
    # when the device defers to its interfaces (class 0x00) or is a IAD composite.
    guess = summary["device_class"]
    ifaces = summary["configs"][0]["interfaces"] if summary["configs"] else []
    if guess in (0x00, 0xEF) and ifaces:
        guess = ifaces[0]["class"]
    summary["class_guess"] = usb_class_name(guess)
    return summary


def descriptor_set_from_bytes(blob: bytes) -> DescriptorSet:
    """Build a DescriptorSet (device + first config + placeholder strings) from a
    raw device+config descriptor blob, for use as a fuzz baseline."""
    blob = bytes(blob)
    if len(blob) < 18 or blob[1] != DT_DEVICE:
        raise ValueError("不是有效的设备描述符")
    device = blob[:18]
    config = b""
    if len(blob) >= 22 and blob[19] == DT_CONFIG:
        wtot = blob[20] | (blob[21] << 8)
        config = blob[18:18 + wtot] if (wtot and 18 + wtot <= len(blob)) else blob[18:]
    if not config:  # no usable config present; fall back to a minimal valid one
        config = generic_config()
    # Real string indices are unknown here; supply placeholders so string
    # descriptor requests during enumeration have something to return.
    strings = [
        language_descriptor(),
        string_descriptor("USB Fuzzer"),
        string_descriptor("Imported Device"),
        string_descriptor("0001"),
    ]
    return DescriptorSet(device, config, strings)
