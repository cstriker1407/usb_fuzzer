"""System / device diagnostics for the 系统信息 page.

Linux-focused but host-safe (missing files just yield None), so it also returns
something sensible on a dev machine.
"""

from __future__ import annotations

import os
import platform
import shutil
import socket
import subprocess
import sys
from typing import List, Optional


def _read(path: str) -> Optional[str]:
    try:
        with open(path, encoding="ascii") as f:
            return f.read().strip()
    except OSError:
        return None


def _nmcli(args: List[str], timeout: float = 4.0) -> Optional[str]:
    """Run nmcli read-only; None if nmcli is absent (e.g. dev host) or it fails."""
    exe = shutil.which("nmcli")
    if not exe:
        return None
    try:
        r = subprocess.run([exe, *args], capture_output=True, text=True, timeout=timeout)
        return r.stdout if r.returncode == 0 else None
    except (OSError, subprocess.SubprocessError):
        return None


def _wifi_iface() -> str:
    """The Wi-Fi device NetworkManager reports, else the conventional wlan0."""
    out = _nmcli(["-t", "-f", "DEVICE,TYPE", "dev", "status"])
    if out:
        for line in out.splitlines():
            dev, _, typ = line.partition(":")
            if typ == "wifi":
                return dev
    return "wlan0"


def network_info() -> dict:
    """Current Wi-Fi / hotspot state + MAC for the 系统信息 page. Host-safe:
    without nmcli it still returns the MAC and mode 'unknown'."""
    iface = _wifi_iface()
    info = {
        "iface": iface,
        "mac": _read(f"/sys/class/net/{iface}/address"),
        "mode": "unknown",   # client | ap | disconnected | unknown
        "ssid": None,
        "ip": None,
        "connected": False,
    }
    show = _nmcli(["-t", "-f", "GENERAL.CONNECTION,IP4.ADDRESS", "dev", "show", iface])
    conn = None
    if show is not None:
        for line in show.splitlines():
            key, _, val = line.partition(":")
            if key == "GENERAL.CONNECTION":
                conn = val or None
            elif key.startswith("IP4.ADDRESS") and val and not info["ip"]:
                info["ip"] = val.split("/")[0]
        if conn and conn != "--":
            info["connected"] = True
            det = _nmcli(["-t", "-f", "802-11-wireless.mode,802-11-wireless.ssid", "con", "show", conn])
            for line in (det or "").splitlines():
                key, _, val = line.partition(":")
                if key.endswith(".mode"):
                    info["mode"] = "ap" if val == "ap" else ("client" if val else info["mode"])
                elif key.endswith(".ssid"):
                    info["ssid"] = val or None
        else:
            info["mode"] = "disconnected"
    return info


def udc_info() -> dict:
    base = "/sys/class/udc"
    try:
        names = sorted(os.listdir(base))
    except OSError:
        names = []
    if not names:
        return {"name": None, "state": None, "driver": None}
    name = names[0]
    return {
        "name": name,
        "state": _read(os.path.join(base, name, "state")),
        "driver": (_read(os.path.join(base, name, "uevent")) or "").split("USB_UDC_NAME=")[-1].splitlines()[0] or None,
    }


def mem_info() -> dict:
    total = available = None
    try:
        with open("/proc/meminfo", encoding="ascii") as f:
            for line in f:
                key, _, val = line.partition(":")
                if key == "MemTotal":
                    total = int(val.split()[0]) * 1024
                elif key == "MemAvailable":
                    available = int(val.split()[0]) * 1024
    except OSError:
        pass
    return {"total": total, "available": available}


def uptime_seconds() -> Optional[float]:
    v = _read("/proc/uptime")
    if v:
        try:
            return float(v.split()[0])
        except ValueError:
            pass
    return None


def gather(log_dir: str, engines: dict) -> dict:
    try:
        du = shutil.disk_usage(log_dir)
        disk = {"total": du.total, "free": du.free, "free_pct": int(du.free * 100 / du.total)}
    except OSError:
        disk = None
    udc = udc_info()
    return {
        "hostname": socket.gethostname(),
        "platform": platform.platform(),
        "kernel": platform.release(),
        "python": sys.version.split()[0],
        "udc": udc,
        "dut_state": udc["state"],  # 'configured' means a host has enumerated us
        "raw_gadget": os.path.exists("/dev/raw-gadget"),
        "engines": engines,
        "network": network_info(),
        "disk": disk,
        "mem": mem_info(),
        "uptime_sec": uptime_seconds(),
    }
