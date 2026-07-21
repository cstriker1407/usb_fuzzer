"""Runtime configuration and default paths.

Paths default to a Linux/Pi layout but can be overridden with environment
variables so the whole stack also runs on a dev host (Windows/macOS) with a
local working directory.
"""

from __future__ import annotations

import os
import sys
import tempfile
from dataclasses import dataclass


def _default_state_dir() -> str:
    env = os.environ.get("USBFUZZER_STATE_DIR")
    if env:
        return env
    if sys.platform.startswith("linux"):
        return "/var/lib/usbfuzzer"
    # dev host: keep everything under a local folder
    return os.path.join(tempfile.gettempdir(), "usbfuzzer")


def _default_ipc() -> str:
    """IPC endpoint. Unix domain socket on Linux, TCP loopback elsewhere.

    Format:
      unix:/path/to.sock        -> AF_UNIX (Linux/macOS)
      tcp:127.0.0.1:PORT        -> AF_INET loopback (Windows dev, or forced)
    """

    env = os.environ.get("USBFUZZER_IPC")
    if env:
        return env
    if sys.platform.startswith("linux") or sys.platform == "darwin":
        return "unix:/run/usbfuzzer/usbd.sock"
    return "tcp:127.0.0.1:10011"


@dataclass
class Config:
    state_dir: str
    log_dir: str
    ipc_endpoint: str
    web_host: str
    web_port: int
    max_sessions: int = 0       # 0 = unlimited
    max_log_bytes: int = 0      # 0 = unlimited

    @staticmethod
    def load() -> "Config":
        state = _default_state_dir()
        return Config(
            state_dir=state,
            log_dir=os.environ.get("USBFUZZER_LOG_DIR", os.path.join(state, "sessions")),
            ipc_endpoint=_default_ipc(),
            web_host=os.environ.get("USBFUZZER_WEB_HOST", "0.0.0.0"),
            web_port=int(os.environ.get("USBFUZZER_WEB_PORT", "10001")),
            # Retention caps to avoid filling the SD card. 0 = unlimited.
            max_sessions=int(os.environ.get("USBFUZZER_MAX_SESSIONS", "500")),
            max_log_bytes=int(os.environ.get("USBFUZZER_MAX_LOG_BYTES", str(512 * 1024 * 1024))),
        )
