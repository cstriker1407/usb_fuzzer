"""IPC wire protocol between `web` and `usbd`.

Newline-delimited JSON over a stream (Unix domain socket on Linux, TCP loopback
on a dev host). A single connection multiplexes three message kinds so the web
process can issue commands and receive the live event stream over one link:

    request : {"kind": "req",  "id": <int>, "method": <str>, "params": <obj>}
    response: {"kind": "resp", "id": <int>, "ok": <bool>, "result": <obj>, "error": <str|null>}
    event   : {"kind": "event", "event": <Event.to_dict()>}

Events are pushed by usbd at any time and are not correlated to a request id.
"""

from __future__ import annotations

import json
from typing import Any, Optional, Tuple

KIND_REQ = "req"
KIND_RESP = "resp"
KIND_EVENT = "event"


def encode(obj: dict) -> bytes:
    return (json.dumps(obj, ensure_ascii=False) + "\n").encode("utf-8")


def make_request(req_id: int, method: str, params: Optional[dict] = None) -> bytes:
    return encode({"kind": KIND_REQ, "id": req_id, "method": method, "params": params or {}})


def make_response(req_id: int, ok: bool, result: Any = None, error: Optional[str] = None) -> bytes:
    return encode({"kind": KIND_RESP, "id": req_id, "ok": ok, "result": result, "error": error})


def make_event(event: dict) -> bytes:
    return encode({"kind": KIND_EVENT, "event": event})


def parse_endpoint(endpoint: str) -> Tuple[str, Any]:
    """Return ("unix", path) or ("tcp", (host, port))."""
    if endpoint.startswith("unix:"):
        return "unix", endpoint[len("unix:"):]
    if endpoint.startswith("tcp:"):
        rest = endpoint[len("tcp:"):]
        host, _, port = rest.rpartition(":")
        return "tcp", (host or "127.0.0.1", int(port))
    raise ValueError(f"bad IPC endpoint: {endpoint!r} (want unix:PATH or tcp:HOST:PORT)")
