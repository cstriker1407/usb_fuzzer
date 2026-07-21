"""ConfigfsEmulationEngine — real USB device emulation via ConfigFS.

Dispatches by device type: HID (keyboard/mouse/consumer/gamepad) sends reports;
serial writes bytes to /dev/ttyGS0; mass storage / ethernet / MIDI present the
device and stay up until stopped. Report/So encoding is pure (``usb.hid_reports``);
this engine builds the gadget, drives it, and tears down.

``available()`` is False unless configfs + a UDC are present.
"""

from __future__ import annotations

import asyncio
import os
import random
import select
import shutil
import subprocess
import time
import zlib
from typing import AsyncIterator, Callable, List

from ...common.models import Case, CaseResult, DeviceType, EmulationParams
from ..hw import configfs_hid as cf
from ..usb import hid_reports as H
from .base import EmulationEngine


class ConfigfsEmulationEngine(EmulationEngine):
    async def available(self) -> bool:
        return cf.is_available()

    async def run(self, params: EmulationParams, should_stop: Callable[[], bool]) -> AsyncIterator[Case]:
        loop = asyncio.get_event_loop()
        opts = params.options or {}
        interval = int(opts.get("interval_ms", 50))
        dt = params.device_type
        gadget = cf.ConfigfsHidGadget()
        try:
            if dt == DeviceType.KEYBOARD:
                await loop.run_in_executor(None, gadget.setup_keyboard)
                if str(opts.get("mode", "text")) == "random":
                    reports = H.random_keyboard_reports(int(opts.get("count", 20)), self._rng(opts))
                else:
                    reports = H.text_to_reports(str(opts.get("text", "")))
                async for c in self._play(gadget, reports, interval, should_stop):
                    yield c
            elif dt == DeviceType.MOUSE:
                await loop.run_in_executor(None, gadget.setup_mouse)
                if str(opts.get("mode", "directed")) == "random":
                    reports = H.random_mouse_reports(int(opts.get("count", 20)), self._rng(opts))
                else:
                    reports = [
                        H.mouse_report(int(opts.get("dx", 5)), int(opts.get("dy", 0)))
                        for _ in range(int(opts.get("count", 10)))
                    ]
                async for c in self._play(gadget, reports, interval, should_stop):
                    yield c
            elif dt == DeviceType.CONSUMER:
                await loop.run_in_executor(None, gadget.setup_consumer)
                if str(opts.get("mode", "single")) == "random":
                    reports = H.random_consumer_reports(int(opts.get("count", 10)), self._rng(opts))
                else:
                    keys = opts.get("keys") or [opts.get("key", "play_pause")]
                    reports = []
                    for k in keys:
                        reports += H.consumer_key_reports(str(k))
                async for c in self._play(gadget, reports, interval, should_stop):
                    yield c
            elif dt == DeviceType.GAMEPAD:
                await loop.run_in_executor(None, gadget.setup_gamepad)
                if str(opts.get("mode", "sequence")) == "random":
                    reports = H.random_gamepad_reports(int(opts.get("count", 10)), self._rng(opts))
                else:
                    reports = self._gamepad_reports(opts)
                async for c in self._play(gadget, reports, interval, should_stop):
                    yield c
            elif dt == DeviceType.SERIAL:
                await loop.run_in_executor(None, gadget.setup_serial)
                async for c in self._serial(gadget, opts, should_stop):
                    yield c
            elif dt == DeviceType.MASS_STORAGE:
                img = await loop.run_in_executor(None, self._ensure_image, opts)
                mode = str(opts.get("mode", "rw"))
                ro, cdrom = mode == "ro", mode == "cdrom"
                await loop.run_in_executor(None, lambda: gadget.setup_mass_storage(img, ro, cdrom))
                fname = self._image_file_label(opts)
                rw_hint = {"rw": "可读写（DUT 的写入会保存进镜像）", "ro": "只读（DUT 无法写入）",
                           "cdrom": "光盘只读"}.get(mode, mode)
                async for c in self._present(should_stop, f"U盘已挂载: {os.path.basename(img)} [{rw_hint}]，内含可拷出文件「{fname}」"):
                    yield c
            elif dt == DeviceType.ETHERNET:
                await loop.run_in_executor(None, gadget.setup_ethernet)
                ip = str(opts.get("ip", "192.168.7.1/24"))
                dhcp = str(opts.get("dhcp", "yes")) == "yes"
                detail, proc = await loop.run_in_executor(None, self._net_up, ip, dhcp)
                try:
                    async for c in self._present(should_stop, detail):
                        yield c
                finally:
                    await loop.run_in_executor(None, self._net_down, proc)
            elif dt == DeviceType.MIDI:
                await loop.run_in_executor(None, gadget.setup_midi)
                async for c in self._midi(opts, should_stop):
                    yield c
            elif dt == DeviceType.UVC:
                import glob
                before = set(glob.glob("/dev/video*"))
                await loop.run_in_executor(None, gadget.setup_uvc)
                dev = await loop.run_in_executor(None, self._find_new_video, before)
                if not dev:
                    yield Case(0, "", CaseResult.ERROR, "未找到 UVC 视频节点（/dev/videoN）")
                    return
                proc = await loop.run_in_executor(None, self._uvc_stream, dev, opts)
                try:
                    async for c in self._present(should_stop, f"摄像头已呈现并推流 (YUYV 640x360, {dev})；DUT 打开相机应看到彩条"):
                        yield c
                finally:
                    await loop.run_in_executor(None, self._kill_proc, proc)
            else:
                raise ValueError(f"unsupported emulation device: {dt.value}")
        finally:
            await loop.run_in_executor(None, gadget.teardown)

    # -- helpers ---------------------------------------------------------- #
    @staticmethod
    def _rng(opts) -> random.Random:
        """Seeded RNG so a given seed reproduces the same random stream; a
        blank seed falls back to system entropy. Non-numeric seeds are hashed."""
        seed = opts.get("seed")
        if seed in (None, ""):
            return random.Random()
        try:
            return random.Random(int(seed))
        except (TypeError, ValueError):
            return random.Random(zlib.crc32(str(seed).encode("utf-8")))

    async def _play(self, gadget, reports, interval, should_stop) -> AsyncIterator[Case]:
        loop = asyncio.get_event_loop()
        for i, report in enumerate(reports):
            if should_stop():
                break
            try:
                await loop.run_in_executor(None, gadget.write_report, report)
            except TimeoutError:
                yield Case(index=i, data_hex=report.hex(), result=CaseResult.NO_RESPONSE,
                           detail="主机未轮询该端点（可能需在 DUT 上打开对应程序读取），已停止")
                break
            except OSError as exc:
                yield Case(index=i, data_hex=report.hex(), result=CaseResult.ERROR, detail=str(exc))
                continue
            yield Case(index=i, data_hex=report.hex(), result=CaseResult.OK, detail="")
            if interval:
                await asyncio.sleep(interval / 1000.0)

    async def _serial(self, gadget, opts, should_stop) -> AsyncIterator[Case]:
        """Write text (or random bytes) to /dev/ttyGS0, then read/echo the DUT."""
        loop = asyncio.get_event_loop()
        echo = str(opts.get("echo", "no")) == "yes"
        if str(opts.get("mode", "text")) == "random":
            payloads = H.random_serial_payloads(int(opts.get("count", 10)), self._rng(opts))
            label = "随机字节"
        else:
            data = str(opts.get("text", "hello from USB Fuzzer\n")).encode("utf-8", "replace")
            payloads = [data] * max(1, int(opts.get("repeat", 1)))
            label = "文本"
        fd = await loop.run_in_executor(
            None, os.open, gadget.tty_path, os.O_RDWR | os.O_NONBLOCK | os.O_NOCTTY
        )
        idx = 0
        try:
            total = len(payloads)
            for r, data in enumerate(payloads):
                if should_stop():
                    break
                try:
                    await loop.run_in_executor(None, os.write, fd, data)
                    yield Case(idx, data.hex(), CaseResult.OK, f"→ 发送{label} {r + 1}/{total} ({len(data)}B)")
                except OSError as exc:
                    yield Case(idx, data.hex(), CaseResult.ERROR, str(exc))
                idx += 1
                await asyncio.sleep(0.3)
            while not should_stop():  # read back what the DUT writes to the port
                chunk = await loop.run_in_executor(None, self._read_nonblock, fd)
                if chunk:
                    yield Case(idx, chunk.hex(), CaseResult.OK, f"← 收到 {len(chunk)}B: {chunk[:40]!r}")
                    idx += 1
                    if echo:
                        try:
                            await loop.run_in_executor(None, os.write, fd, chunk)
                        except OSError:
                            pass
                await asyncio.sleep(0.2)
        finally:
            await loop.run_in_executor(None, os.close, fd)

    @staticmethod
    def _read_nonblock(fd: int) -> bytes:
        r, _, _ = select.select([fd], [], [], 0)
        if not r:
            return b""
        try:
            return os.read(fd, 4096)
        except OSError:
            return b""

    async def _midi(self, opts, should_stop) -> AsyncIterator[Case]:
        """Send a looping C-major scale to the host (best effort, needs amidi)."""
        loop = asyncio.get_event_loop()
        port = await loop.run_in_executor(None, self._find_midi_port)
        if not port:
            yield Case(0, "", CaseResult.OK,
                       "MIDI 已呈现；未找到 amidi 端口。用 `amidi -l`/MIDI-OX 查看设备")
            while not should_stop():
                await asyncio.sleep(0.3)
            return
        notes = [0x3C, 0x3E, 0x40, 0x41, 0x43, 0x45, 0x47, 0x48]
        i = 0
        while not should_stop():
            n = notes[i % len(notes)]
            await loop.run_in_executor(None, self._amidi_send, port, f"90 {n:02X} 7F")
            yield Case(i, f"90{n:02x}7f", CaseResult.OK, f"♪ note on {n} (port {port})")
            await asyncio.sleep(0.35)
            await loop.run_in_executor(None, self._amidi_send, port, f"80 {n:02X} 00")
            i += 1
            await asyncio.sleep(0.15)

    @staticmethod
    def _find_midi_port():
        try:
            out = subprocess.run(["amidi", "-l"], capture_output=True, text=True, timeout=5).stdout
        except (OSError, subprocess.SubprocessError):
            return None
        for line in out.splitlines():
            parts = line.split()
            if len(parts) >= 2 and parts[1].startswith("hw:"):
                return parts[1]
        return None

    @staticmethod
    def _amidi_send(port, hexstr):
        try:
            subprocess.run(["amidi", "-p", port, "-S", hexstr], capture_output=True, timeout=5)
        except (OSError, subprocess.SubprocessError):
            pass

    # -- ethernet "rogue network" ----------------------------------------- #
    @staticmethod
    def _net_up(ip: str, dhcp: bool):
        """Bring up usb0 with an IP and optionally hand the DUT an address via
        dnsmasq. Returns (detail, dnsmasq_proc_or_None)."""
        for _ in range(40):  # usb0 appears once the gadget binds
            if os.path.exists("/sys/class/net/usb0"):
                break
            time.sleep(0.1)
        if not os.path.exists("/sys/class/net/usb0"):
            return ("usb0 未出现（ECM 未就绪）", None)
        subprocess.run(["ip", "addr", "flush", "dev", "usb0"], capture_output=True)
        subprocess.run(["ip", "addr", "add", ip, "dev", "usb0"], capture_output=True)
        subprocess.run(["ip", "link", "set", "usb0", "up"], capture_output=True)
        gw = ip.split("/")[0]
        detail = f"usb0 = {ip}"
        proc = None
        if dhcp and shutil.which("dnsmasq"):
            net3 = ".".join(gw.split(".")[:3])
            proc = subprocess.Popen(
                ["dnsmasq", "--keep-in-foreground", "--interface=usb0", "--bind-interfaces",
                 "--except-interface=lo", f"--dhcp-range={net3}.10,{net3}.100,12h",
                 f"--dhcp-option=3,{gw}", f"--dhcp-option=6,{gw}"],
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            )
            detail += f"，DHCP 已开（{net3}.10-100）—— DUT 应自动联网"
        elif dhcp:
            detail += "，dnsmasq 未安装（DUT 需手动设静态 IP）"
        return (detail, proc)

    @staticmethod
    def _net_down(proc) -> None:
        ConfigfsEmulationEngine._kill_proc(proc)
        subprocess.run(["ip", "addr", "flush", "dev", "usb0"], capture_output=True)

    @staticmethod
    def _kill_proc(proc) -> None:
        if proc is None:
            return
        try:
            proc.terminate()
            proc.wait(timeout=3)
        except (subprocess.SubprocessError, OSError):
            try:
                proc.kill()
            except OSError:
                pass

    # -- UVC webcam ------------------------------------------------------- #
    UVC_GADGET_BIN = "/opt/usbfuzzer/bin/uvc-gadget"

    @staticmethod
    def _find_new_video(before) -> str:
        import glob
        for _ in range(40):
            new = set(glob.glob("/dev/video*")) - before
            if new:
                return sorted(new)[0]
            time.sleep(0.1)
        return ""

    @staticmethod
    def _uvc_stream(dev, opts):
        # -f 0 = YUYV: the streamer generates a test pattern internally (no image;
        # -d = no real capture device). -r 0 = 640x360.
        args = [ConfigfsEmulationEngine.UVC_GADGET_BIN, "-d", "-f", "0", "-r", "0", "-u", dev]
        return subprocess.Popen(args, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    async def _present(self, should_stop, msg: str) -> AsyncIterator[Case]:
        """Passive device: present it and hold until stopped."""
        yield Case(index=0, data_hex="", result=CaseResult.OK, detail=msg)
        while not should_stop():
            await asyncio.sleep(0.3)

    @staticmethod
    def _gamepad_reports(opts) -> List[bytes]:
        reports: List[bytes] = []
        for b in range(int(opts.get("buttons", 4))):
            reports.append(H.gamepad_report(buttons=1 << b))
            reports.append(H.gamepad_report(0))
        for _ in range(int(opts.get("count", 6))):
            reports.append(H.gamepad_report(0, int(opts.get("dx", 20)), 0))
        reports.append(H.gamepad_report(0))
        return reports

    @staticmethod
    def _image_file_label(opts) -> str:
        up = opts.get("upload_path")
        if up:
            return str(opts.get("file_name") or os.path.basename(up))
        return str(opts.get("file_name", "README.txt"))

    @staticmethod
    def _ensure_image(opts) -> str:
        size_mb = max(1, int(opts.get("size_mb", 16)))
        # Name the image by size so changing the size actually takes effect
        # (a stale image of a different size would otherwise be reused).
        path = opts.get("image") or f"/var/lib/usbfuzzer/storage_{size_mb}mb.img"
        want = size_mb * 1024 * 1024
        created = not os.path.exists(path) or os.path.getsize(path) != want
        if created:
            os.makedirs(os.path.dirname(path), exist_ok=True)
            with open(path, "wb") as f:
                f.truncate(want)
            try:  # format FAT if the tool is present; otherwise present raw
                subprocess.run(["mkfs.vfat", path], check=False, capture_output=True)
            except OSError:
                pass
        # (Re)place the payload whenever the image was just made OR the user
        # supplied a new upload / custom text — so a fresh upload takes effect
        # even on a cached same-size image.
        if created or opts.get("upload_path") or opts.get("file_content"):
            ConfigfsEmulationEngine._put_file_in_image(path, opts)
        return path

    @staticmethod
    def _put_file_in_image(path, opts) -> None:
        """Loop-mount the FAT image and drop a file the DUT can copy: an uploaded
        file if given, otherwise custom text or a default README."""
        upload = opts.get("upload_path")
        mnt = "/tmp/usbfuzzer_mnt"
        try:
            os.makedirs(mnt, exist_ok=True)
            r = subprocess.run(["mount", "-o", "loop", path, mnt], capture_output=True, timeout=10)
            if r.returncode != 0:
                return
            try:
                if upload and os.path.exists(upload):
                    name = os.path.basename(str(opts.get("file_name") or os.path.basename(upload)))
                    shutil.copyfile(upload, os.path.join(mnt, name))
                else:
                    name = str(opts.get("file_name", "README.txt"))
                    content = str(opts.get(
                        "file_content",
                        "This file is served by USB Fuzzer.\r\n"
                        "Copying it off the drive confirms mass-storage emulation works.\r\n",
                    ))
                    with open(os.path.join(mnt, name), "w", encoding="utf-8", newline="") as f:
                        f.write(content)
            finally:
                subprocess.run(["umount", mnt], capture_output=True, timeout=10)
        except (OSError, subprocess.SubprocessError):
            pass
