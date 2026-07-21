"""Subprocess worker for raw-gadget USB I/O.

Run as: ``python -m usb_fuzzer.usbd.hw.rawgadget_worker`` with a one-line JSON
payload on stdin:

    {"device": "3f980000.usb", "driver": "3f980000.usb", "speed": 3,
     "timeout": 1.5, "params": {<FuzzParams>}, "replay_index": null}

It generates and serves each case (SIGALRM bounds the blocking event_fetch in
this process's main thread) and writes one JSON line per case to stdout:

    {"index": 0, "data_hex": "...", "result": "ok|no_response|stall|...", "detail": "..."}

The parent kills this process to stop; because the raw-gadget event_fetch ioctl
cannot be interrupted any other way, process isolation is what makes stop and
hung-host detection reliable. See raw_gadget_engine for the rationale.
"""

from __future__ import annotations

import json
import sys

from ...common.models import FuzzParams
from ..engines.raw_gadget_engine import RawGadgetEngine


def main() -> None:
    payload = json.loads(sys.stdin.readline() or "{}")
    params = FuzzParams.from_dict(payload.get("params", {}))
    engine = RawGadgetEngine(
        driver=payload.get("driver"),
        device=payload.get("device"),
        speed=int(payload.get("speed", 3)),
        per_case_timeout=float(payload.get("timeout", 1.5)),
    )
    replay_index = payload.get("replay_index")
    for index, data_hex, result, detail in engine.iter_serve(params, replay_index):
        sys.stdout.write(json.dumps({
            "index": index,
            "data_hex": data_hex,
            "result": result.value,
            "detail": detail,
        }) + "\n")
        sys.stdout.flush()


if __name__ == "__main__":
    main()
