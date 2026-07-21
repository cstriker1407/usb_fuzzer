"""FastAPI web layer.

Serves the responsive UI and a small REST API, and fans the usbd event stream
out to browsers over one WebSocket per client. It holds no USB state of its own:
every command is proxied to usbd over IPC, and usbd remains the single authority
(so multiple browsers stay consistent and a web restart never disturbs a run).
"""

from __future__ import annotations

import asyncio
import logging
import os
from contextlib import asynccontextmanager
from typing import Optional, Set

from fastapi import Body, FastAPI, HTTPException, Request, WebSocket, WebSocketDisconnect
from fastapi.responses import JSONResponse
from fastapi.staticfiles import StaticFiles

from ..common.config import Config
from ..ipc.client import IpcClient, IpcError

log = logging.getLogger("usbfuzzer.web")

STATIC_DIR = os.path.join(os.path.dirname(__file__), "static")
# Where uploaded mass-storage payloads land (usbd, also root, reads them back).
UPLOAD_DIR = os.environ.get("USBFUZZER_UPLOAD_DIR", "/var/lib/usbfuzzer/uploads")
# A parsed descriptor set is at most a few KB (config wTotalLength is a u16);
# cap generously so a hostile body can't OOM the 512MB Pi via request.body().
MAX_DESCRIPTOR_BYTES = 256 * 1024
MAX_UPLOAD_BYTES = 64 * 1024 * 1024


def _reject_if_too_large(request: "Request", max_bytes: int) -> None:
    """Reject an oversized body up front via Content-Length, before request.body()
    buffers it all into memory."""
    clen = request.headers.get("content-length")
    if clen and clen.isdigit() and int(clen) > max_bytes:
        raise HTTPException(status_code=413, detail=f"请求体过大（上限 {max_bytes // 1024}KB）")


class WsHub:
    """Tracks connected browser WebSockets and broadcasts events to all."""

    def __init__(self) -> None:
        self.active: Set[WebSocket] = set()

    async def connect(self, ws: WebSocket) -> None:
        await ws.accept()
        self.active.add(ws)

    def disconnect(self, ws: WebSocket) -> None:
        self.active.discard(ws)

    async def broadcast(self, message: dict) -> None:
        for ws in list(self.active):
            try:
                await ws.send_json(message)
            except (RuntimeError, WebSocketDisconnect):
                self.active.discard(ws)


def create_app(config: Optional[Config] = None) -> FastAPI:
    config = config or Config.load()
    hub = WsHub()
    client = IpcClient(config.ipc_endpoint)

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        async def forward(ev: dict) -> None:
            await hub.broadcast(ev)

        client.on_event(forward)
        stop = asyncio.Event()

        async def reconnect_loop():
            while not stop.is_set():
                if not client.connected:
                    try:
                        await client.connect()
                        log.info("connected to usbd at %s", config.ipc_endpoint)
                    except Exception as exc:  # noqa: BLE001 - usbd may be down
                        log.debug("usbd connect failed: %s", exc)
                try:
                    await asyncio.wait_for(stop.wait(), timeout=2.0)
                except asyncio.TimeoutError:
                    pass

        task = asyncio.ensure_future(reconnect_loop())
        yield
        stop.set()
        task.cancel()
        await client.close()

    app = FastAPI(title="USB Fuzzer", version="0.1.0", lifespan=lifespan)

    async def proxy(method: str, params: Optional[dict] = None):
        if not client.connected:
            raise HTTPException(status_code=503, detail="usbd not connected")
        try:
            return await client.call(method, params)
        except IpcError as exc:
            msg = str(exc)
            status = 409 if "conflict" in msg else 400
            raise HTTPException(status_code=status, detail=msg)

    # -- REST ------------------------------------------------------------- #
    @app.get("/api/status")
    async def get_status():
        return await proxy("get_status")

    @app.get("/api/engines")
    async def get_engines():
        return await proxy("engines")

    @app.get("/api/sysinfo")
    async def get_sysinfo():
        return await proxy("sysinfo")

    @app.post("/api/fuzz/start")
    async def start_fuzz(payload: dict = Body(default={})):
        return await proxy("start_fuzz", payload)

    @app.post("/api/emulation/start")
    async def start_emulation(payload: dict = Body(default={})):
        return await proxy("start_emulation", payload)

    @app.post("/api/upload")
    async def upload(request: Request, name: str = "upload.bin"):
        """Store a raw request body as a file the mass-storage emulation can put
        inside the virtual drive. Raw body (no multipart dep); ?name= is the
        original filename. Both web and usbd run as root, so usbd can read it."""
        _reject_if_too_large(request, MAX_UPLOAD_BYTES)
        data = await request.body()
        if not data:
            raise HTTPException(status_code=400, detail="空文件")
        if len(data) > MAX_UPLOAD_BYTES:
            raise HTTPException(status_code=413, detail="文件过大（上限 64MB）")
        safe = os.path.basename(name).replace("\\", "_").strip() or "upload.bin"
        try:
            os.makedirs(UPLOAD_DIR, exist_ok=True)
            path = os.path.join(UPLOAD_DIR, safe)
            with open(path, "wb") as f:
                f.write(data)
        except OSError as exc:
            raise HTTPException(status_code=500, detail=f"保存失败: {exc}")
        return {"path": path, "name": safe, "size": len(data)}

    @app.post("/api/descriptors/parse")
    async def parse_descriptors(request: Request):
        """Parse a raw device+config descriptor blob (e.g. from a real device's
        /sys/bus/usb/devices/<X>/descriptors) into a summary + normalized hex the
        UI carries into a fuzz session as the baseline ("capture->fuzz")."""
        _reject_if_too_large(request, MAX_DESCRIPTOR_BYTES)
        data = await request.body()
        if not data:
            raise HTTPException(status_code=400, detail="空数据")
        if len(data) > MAX_DESCRIPTOR_BYTES:
            raise HTTPException(status_code=413, detail="描述符过大（上限 256KB）")
        from ..usbd.usb import descriptors as D  # pure module, safe in web process
        try:
            summary = D.parse_descriptors(data)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=f"解析失败: {exc}")
        return {"ok": True, "hex": data.hex(), "size": len(data), "summary": summary}

    @app.post("/api/stop")
    async def stop():
        return await proxy("stop")

    @app.get("/api/sessions")
    async def list_sessions():
        return await proxy("list_sessions")

    @app.get("/api/sessions/{sid}")
    async def read_session(sid: str, only_anomaly: bool = False, limit: Optional[int] = None):
        return await proxy(
            "read_session", {"sid": sid, "only_anomaly": only_anomaly, "limit": limit}
        )

    @app.post("/api/sessions/{sid}/replay/{index}")
    async def replay_case(sid: str, index: int, payload: dict = Body(default={})):
        return await proxy(
            "replay_case", {"sid": sid, "index": index, "operator": payload.get("operator", "")}
        )

    @app.post("/api/sessions/clear")
    async def clear_sessions():
        return await proxy("clear_sessions")

    @app.delete("/api/sessions/{sid}")
    async def delete_session(sid: str):
        return await proxy("delete_session", {"sid": sid})

    @app.get("/api/health")
    async def health():
        return JSONResponse({"ok": True, "usbd_connected": client.connected})

    # -- WebSocket -------------------------------------------------------- #
    @app.websocket("/ws")
    async def ws_endpoint(websocket: WebSocket):
        await hub.connect(websocket)
        try:
            if client.connected:
                try:
                    status = await client.call("get_status")
                    await websocket.send_json(
                        {"type": "status", "ts": 0, "payload": status}
                    )
                except IpcError:
                    pass
            while True:
                await websocket.receive_text()  # inbound ignored; keeps socket open
        except WebSocketDisconnect:
            hub.disconnect(websocket)
        except RuntimeError:
            hub.disconnect(websocket)

    # -- static UI (mounted last so /api and /ws win) --------------------- #
    if os.path.isdir(STATIC_DIR):
        app.mount("/", StaticFiles(directory=STATIC_DIR, html=True), name="static")

    app.state.ipc_client = client
    app.state.ws_hub = hub
    return app


app = create_app()
