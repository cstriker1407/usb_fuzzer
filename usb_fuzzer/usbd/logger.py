"""Per-session JSONL logger.

Layout on disk (under Config.log_dir)::

    <session-id>/
        meta.json      # SessionInfo snapshot (rewritten at start and close)
        cases.jsonl    # one Case dict per line, appended live

Each case line is flushed immediately so a crash of the DUT *or* the daemon
still leaves the triggering case on disk — the reproducibility guarantee. The
file handle is kept open for the session's lifetime to avoid per-case open cost
at high fuzzing rates.
"""

from __future__ import annotations

import json
import os
import random
import shutil
import time
from datetime import datetime
from typing import Dict, List, Optional, TextIO

from ..common.models import Case, Mode, SessionInfo


def disk_free_pct(path: str) -> Optional[int]:
    """Percent of free space on the filesystem holding `path`, or None."""
    try:
        usage = shutil.disk_usage(path)
        if usage.total <= 0:
            return None
        return int(usage.free * 100 / usage.total)
    except OSError:
        return None


class SessionLogger:
    def __init__(
        self,
        base_dir: str,
        max_sessions: Optional[int] = None,
        max_log_bytes: Optional[int] = None,
    ):
        self.base_dir = base_dir
        self.max_sessions = max_sessions
        self.max_log_bytes = max_log_bytes
        os.makedirs(base_dir, exist_ok=True)
        self._open: Dict[str, TextIO] = {}

    # -- lifecycle -------------------------------------------------------- #
    def new_session(
        self, mode: Mode, label: str, engine: str, params: dict, operator: str = ""
    ) -> SessionInfo:
        sid = datetime.now().strftime("%Y-%m-%d_%H-%M-%S") + f"_{random.randint(0, 0xFFFF):04x}"
        session = SessionInfo(
            id=sid,
            mode=mode,
            label=label,
            engine=engine,
            params=params,
            started_at=time.time(),
            operator=operator,
            seq=self._next_seq(),
        )
        os.makedirs(self._dir(sid), exist_ok=True)
        self._write_meta(session)
        self._open[sid] = open(
            os.path.join(self._dir(sid), "cases.jsonl"), "a", encoding="utf-8"
        )
        self.enforce_retention()
        return session

    def write_case(self, session: SessionInfo, case: Case) -> None:
        f = self._open.get(session.id)
        if f is None:  # session already closed; append defensively
            with open(
                os.path.join(self._dir(session.id), "cases.jsonl"), "a", encoding="utf-8"
            ) as fh:
                fh.write(json.dumps(case.to_dict(), ensure_ascii=False) + "\n")
            return
        f.write(json.dumps(case.to_dict(), ensure_ascii=False) + "\n")
        f.flush()

    def close_session(self, session: SessionInfo) -> None:
        self._write_meta(session)
        f = self._open.pop(session.id, None)
        if f is not None:
            f.close()

    # -- reads ------------------------------------------------------------ #
    def list_sessions(self) -> List[SessionInfo]:
        out: List[SessionInfo] = []
        if not os.path.isdir(self.base_dir):
            return out
        for name in sorted(os.listdir(self.base_dir), reverse=True):
            meta = os.path.join(self.base_dir, name, "meta.json")
            if not os.path.isfile(meta):
                continue
            try:
                with open(meta, encoding="utf-8") as f:
                    out.append(SessionInfo.from_dict(json.load(f)))
            except (OSError, ValueError, KeyError):
                continue
        return out

    def read_session(self, sid: str) -> Optional[SessionInfo]:
        meta = os.path.join(self._dir(sid), "meta.json")
        if not os.path.isfile(meta):
            return None
        with open(meta, encoding="utf-8") as f:
            return SessionInfo.from_dict(json.load(f))

    def read_cases(
        self, sid: str, only_anomaly: bool = False, limit: Optional[int] = None
    ) -> List[dict]:
        path = os.path.join(self._dir(sid), "cases.jsonl")
        cases: List[dict] = []
        if not os.path.isfile(path):
            return cases
        with open(path, encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                try:
                    obj = json.loads(line)
                except ValueError:
                    continue
                if only_anomaly and obj.get("result") == "ok":
                    continue
                cases.append(obj)
                if limit and len(cases) >= limit:
                    break
        return cases

    def cases_path(self, sid: str) -> str:
        return os.path.join(self._dir(sid), "cases.jsonl")

    def clear_all(self) -> int:
        """Delete every closed session (keeps the currently-open one). Returns count."""
        count = 0
        if not os.path.isdir(self.base_dir):
            return 0
        for name in list(os.listdir(self.base_dir)):
            d = os.path.join(self.base_dir, name)
            if not os.path.isdir(d) or name in self._open:
                continue
            try:
                for f in os.listdir(d):
                    os.remove(os.path.join(d, f))
                os.rmdir(d)
                count += 1
            except OSError:
                pass
        # if nothing is left, restart the friendly numbering from #1
        if not self.list_sessions() and not self._open:
            try:
                os.remove(os.path.join(self.base_dir, ".seq"))
            except OSError:
                pass
        return count

    def delete_session(self, sid: str) -> bool:
        # Never delete the currently-open (running) session: closing its live fd
        # and rmdir'ing its directory out from under the active task would make
        # close_session()/_write_meta() raise on session end and wedge the daemon
        # in a non-IDLE state forever. Refuse instead.
        if sid in self._open:
            return False
        d = self._dir(sid)
        if not os.path.isdir(d):
            return False
        for name in os.listdir(d):
            os.remove(os.path.join(d, name))
        os.rmdir(d)
        return True

    def enforce_retention(self) -> int:
        """Delete oldest closed sessions until under the configured caps.

        Caps: `max_sessions` (count) and `max_log_bytes` (total size). The
        currently-open (active) session is never deleted. Returns how many
        sessions were removed. No-op when both caps are unset.
        """
        if not self.max_sessions and not self.max_log_bytes:
            return 0
        entries: List[List] = []  # [name, size] oldest first (ids sort chronologically)
        for name in sorted(os.listdir(self.base_dir)):
            d = os.path.join(self.base_dir, name)
            if not os.path.isfile(os.path.join(d, "meta.json")):
                continue
            try:
                size = sum(os.path.getsize(os.path.join(d, f)) for f in os.listdir(d))
            except OSError:
                continue
            entries.append([name, size])

        total_count = len(entries)
        total_bytes = sum(s for _, s in entries)
        removed = 0
        for name, size in entries:
            over_count = bool(self.max_sessions) and total_count > self.max_sessions
            over_bytes = bool(self.max_log_bytes) and total_bytes > self.max_log_bytes
            if not (over_count or over_bytes):
                break
            if name in self._open:  # never delete the active session
                continue
            if self.delete_session(name):
                total_count -= 1
                total_bytes -= size
                removed += 1
        return removed

    # -- internals -------------------------------------------------------- #
    def _next_seq(self) -> int:
        """Monotonic per-install counter for a friendly session number."""
        p = os.path.join(self.base_dir, ".seq")
        try:
            with open(p, encoding="ascii") as f:
                n = int(f.read().strip() or "0")
        except (OSError, ValueError):
            n = 0
        n += 1
        try:
            with open(p, "w", encoding="ascii") as f:
                f.write(str(n))
        except OSError:
            pass
        return n

    def _dir(self, sid: str) -> str:
        return os.path.join(self.base_dir, sid)

    def _write_meta(self, session: SessionInfo) -> None:
        with open(
            os.path.join(self._dir(session.id), "meta.json"), "w", encoding="utf-8"
        ) as f:
            json.dump(session.to_dict(), f, ensure_ascii=False, indent=2)
