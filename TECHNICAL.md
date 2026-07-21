# USB Fuzzer — 技术参考 / Technical Reference

实现级别的细节与各组件间的契约。本文 + [README.md](README.md) 应能让新开发者（或另一个
AI 工具）精确理解并扩展本项目。请与代码保持同步。

运行目标：Python ≥ 3.10，Raspberry Pi OS Lite 64-bit（Debian Trixie）。**核心**包
（`common`、`usbd.session`、`usbd.logger`、engines、`ipc`）仅依赖标准库；**web** 层额外需要
FastAPI + uvicorn。

**目录（§1–12）**：1 设计原则 · 2 进程模型 · 3 IPC 协议 · 4 数据模型 · 5 状态机 · 6 引擎 ·
7 日志格式 · 8 Web API · 9 配置 · 10 测试与验证 · 11 实现状态与路线图 · 12 部署与上机联调。

---

## 1. 设计原则 / Design principles

1. **控制面 / 数据面分离**：web（Wi‑Fi）与 USB（`usbd`）是不同进程。USB 卡死绝不
   拖垮控制或日志。
2. **单 UDC 属主**：`usbd` 是唯一操作 USB 设备控制器的进程。互斥由状态机强制，而非
   约定。
3. **可插拔引擎**：fuzzing/模拟逻辑藏在小的 async 接口后，硬件后端（raw-gadget、
   configfs，未来 umap2）可替换。引擎按 `available()` 守卫注册，非 Linux/无 UDC 主机
   上不注册（UI 上报“不可用”），**无 Mock 回落**。
4. **纯逻辑与 I/O 分离**：变异、描述符构造、HID/随机报文编码是纯函数（`usb/`、`fuzz/`），
   不依赖树莓派即可在任意主机导入、直接调用与验证；只有真正的 USB I/O 需要硬件。
5. **可复现**：每条执行过的用例（原始字节 + 结果）立即 flush 落盘，并由确定性 seed
   索引；随机设备模拟也可传 seed 复现同一序列。

## 2. 进程模型与拓扑 / Process model & topology

```text
browsers ──HTTP/WS:10001──> web (FastAPI)  ──IPC──>  usbd (root)  ──UDC──> DUT
```

- **usbd**（`usb_fuzzer.usbd.daemon`）：构建 logger、engines 和 `SessionManager`，
  并通过 `IpcServer` 暴露它们。生产环境为 root。
- **web**（`usb_fuzzer.web.app`）：FastAPI。用一条持久 `IpcClient` 连 usbd；把 REST
  代理到 usbd，并把 usbd 的事件流广播给浏览器 WebSocket。自身不持有 USB 状态。

## 3. IPC 协议 / IPC protocol

传输：流上的换行分隔 JSON（newline-delimited JSON）。Endpoint 字符串：

- `unix:/run/usbfuzzer/usbd.sock` — Linux/macOS 默认
- `tcp:127.0.0.1:10011` — Windows 开发主机默认（也可通过 `USBFUZZER_IPC` 强制）

一条连接复用三种消息，使 web 能在一条链路上既发命令又收实时事件流：

```jsonc
// request  (web -> usbd)
{"kind": "req",  "id": 7, "method": "start_fuzz", "params": { ... }}
// response (usbd -> web)
{"kind": "resp", "id": 7, "ok": true, "result": { ... }, "error": null}
// event    (usbd -> web，非请求触发)
{"kind": "event", "event": { "type": "case", "ts": 1.0, "payload": { ... } }}
```

### 方法 / Methods

| Method            | Params                                 | Result                                                          |
|-------------------|----------------------------------------|-----------------------------------------------------------------|
| `get_status`      | (none)                                 | `Status`                                                        |
| `engines`         | (none)                                 | `{fuzz_engines:[str], emulation:bool, emulation_devices:[str]}` |
| `sysinfo`         | (none)                                 | 系统诊断（主机/内核/UDC/磁盘/内存…，见 /api/sysinfo）           |
| `start_fuzz`      | `{params: FuzzParams, operator?}`      | `SessionInfo`                                                   |
| `start_emulation` | `{params: EmulationParams, operator?}` | `SessionInfo`                                                   |
| `stop`            | (none)                                 | `{}`                                                            |
| `list_sessions`   | (none)                                 | `[SessionInfo]`                                                 |
| `read_session`    | `{sid, only_anomaly?, limit?}`         | `{meta: SessionInfo, cases: [Case]}`                            |
| `read_cases`      | `{sid, only_anomaly?, limit?}`         | `[Case]`                                                        |
| `delete_session`  | `{sid}`                                | `{deleted: bool}`                                               |
| `clear_sessions`  | (none)                                 | 删除所有已关闭会话（不动正在运行的）                            |
| `replay_case`     | `{sid, index, operator?}`              | `SessionInfo`（重发该条用例）                                   |

`ConflictError`（在另一模式运行时又启动一个模式）返回 `ok:false, error:"conflict: ..."`，
web 层将其映射为 HTTP 409。

## 4. 数据模型 / Data models

所有结构定义在 `usb_fuzzer/common/models.py`，带显式 `to_dict`/`from_dict`。枚举值为
小写字符串。

```jsonc
// FuzzParams  (seed 支持数字或字符串：非数字用 crc32 哈希成 int，仍可复现)
{"engine":"raw_gadget",
 "target":"descriptor|control_transfer|random|recon",  // recon=主机侦察，不变异
 "seed":int|string, "iterations":int, "interval_ms":int, "intensity":1|2|3,
 "device_class": null|"keyboard|mouse|mass_storage|generic|random|imported",
 "imported_descriptor": ""}  // capture→fuzz：真实设备 device+config 描述符的 hex，
                             // 置位时作为 fuzz 基线（device_class 记为 "imported"）

// EmulationParams  (8 类；options 因设备而异)
{"device_type":"keyboard|mouse|consumer|gamepad|mass_storage|serial|ethernet|midi",
 "options": { ... }}
//   keyboard : {mode:"text|random", text, count, interval_ms, seed?}
//   mouse    : {mode:"directed|random", count, dx, dy, interval_ms, seed?}
//   consumer : {mode:"single|random", key, count, interval_ms, seed?}
//   gamepad  : {mode:"sequence|random", buttons, count, interval_ms, seed?}
//   mass_storage: {size_mb, mode:"rw|ro|cdrom", upload_path?, file_name?}
//   serial   : {mode:"text|random", text, repeat, count, echo, seed?}
//   ethernet : {dhcp:"yes|no", ip}
//   (uvc 代码保留但暂停：dwc2 isoc udc_start -19)

// Case  (cases.jsonl 的一行)
{"index":int, "ts":float, "data_hex":string,
 "result":"ok|no_response|stall|disconnect|error", "detail":string}
//   Fuzz 中本地错误（如 UDC 忙 EBUSY）归类为 result:"error" 并在 detail 标注
//   “本地: …，非 DUT 反馈”，与 DUT 真实 stall 区分。

// SessionInfo  (meta.json)
{"id":string, "mode":"idle|emulating|fuzzing", "label":string, "engine":string,
 "params":object, "started_at":float, "ended_at":float|null,
 "case_count":int, "anomaly_count":int,
 "status":"running|done|stopped|error", "operator":string}

// Status
{"mode":..., "udc_bound":bool, "dut_connected":bool, "active_session":str|null,
 "cases_sent":int, "anomalies":int, "sd_free_pct":int|null,
 "last_operator":str, "engine":str, "label":str}

// Event
{"type":"status|case|log|session_start|session_end", "ts":float, "payload":object}
```

`result != "ok"` 即为**异常 / anomaly**（`ANOMALY_RESULTS`）。

## 5. 状态机 / State machine (SessionManager)

```text
IDLE --start_fuzz--> FUZZING --(done|stopped|error)--> IDLE
IDLE --start_emulation--> EMULATING --(done|stopped|error)--> IDLE
```

- 非 IDLE 时启动任何模式都会抛 `ConflictError`。
- `usbd` 是权威；`Status` 在启动和回到 IDLE 时发出。
- 引擎是 `Case` 的 async 迭代器；manager 记录每条用例、更新计数、发出 `case` 事件、
  并轮询停止标志。停止时把会话 `status` 置为 `stopped`、关闭日志、发 `session_end`、
  回到 IDLE。`wait_until_idle()` 会阻塞直到当前运行结束。

关键细节（已回归测试）：引擎可能在 manager 的发后检查之前，通过自身
`should_stop()` 轮询先结束循环，因此 manager 在循环**之后**按停止标志分类结果，而不
只依赖自己的 `break`。

## 6. 引擎 / Engines

**变异逻辑与 I/O 分离**，因此是纯的、可单测的：

- `usb_fuzzer/usbd/usb/descriptors.py` — 构造多种设备类合法基线（keyboard/mouse/
  mass_storage/generic）的 device/config/string 描述符；**解析真实设备描述符**
  （`parse_descriptors` → 摘要，`descriptor_set_from_bytes` → 可 fuzz 的 DescriptorSet）
  支撑 capture→fuzz。HID 报告描述符现由 `hid_dsl` 构造。
- `usb_fuzzer/usbd/usb/hid_dsl.py` — HID 报告描述符 DSL：`USAGE_PAGE/COLLECTION/
  INPUT(...)/REPORT_SIZE...` 短项构造器，发出与手写数组逐字节一致的字节。
- `usb_fuzzer/usbd/usb/hid_reports.py` — ASCII→HID 键码映射与报文编码（键盘/鼠标含滚轮/
  媒体键/手柄），以及 `random_{keyboard,mouse,consumer,gamepad}_reports` /
  `random_serial_payloads` 随机“猴子”流生成器（接受可 seed 的 rng 以复现）。
- `usb_fuzzer/usbd/fuzz/mutator.py` — `DescriptorMutator` 与 `ControlTransferMutator`：
  按 seed 确定性地产出畸形描述符集 / 控制响应计划。强度 1/2 单变异（老种子逐字节复现）、
  强度 3 从更宽策略池**复合 2 个 pass**。这是 fuzzer 的"大脑"。

引擎（均已真机验证；无 Mock）：

- `RawGadgetEngine` — 用变异器逐用例驱动 raw-gadget I/O；目标 descriptor / control_transfer /
  random / **recon**（主机侦察：`_serve_recon` 单次绑定、逐控制请求作为 Case 流式记录
  DUT 请求 + 汇总）。descriptor/control 的 EP0 事件循环抽成共享 `_ep0_serve(responder)`
  分发。子进程 + SIGALRM 每用例超时（阻塞式 `event_fetch` ioctl 无法 select）。逐用例重绑
  UDC，遇 EBUSY 重试（`_open_run`）并把本地错误与 DUT 结果区分（`_classify_oserror`）。
  `available()` ⇒ 存在 `/dev/raw-gadget` 且有可绑定 UDC。
- `ConfigfsEmulationEngine` — 经 ConfigFS 做 8 类设备；HID 报文来自 `hid_reports`，按
  `options.mode` 分派指定/随机模式；`_rng(opts)` 用种子构造可复现随机流。mass_storage
  可 loop-mount FAT 镜像放入上传文件（`_put_file_in_image`）。`available()` ⇒ 存在
  configfs 与 UDC。

硬件层在 `usb_fuzzer/usbd/hw/`（`raw_gadget.py` ioctl 绑定、`configfs_hid.py` gadget 组装）。
二者在任何平台都能干净导入，但只在 Linux 且内核接口存在时才**激活**；`build_engines()`
只在此时注册它们，因此开发主机不注册任何引擎（UI 上报不可用）。上机联调见 **§12**。

**注意**：HID 阻塞式 `os.write` 在主机不轮询端点时会挂起，`configfs_hid.write_report`
用 `O_NONBLOCK + poll(POLLOUT, timeout)` → `TimeoutError` → 记 `no_response` 并停止。
`raw_gadget.ep0_write` 用可变 bytearray 传 `fcntl.ioctl`（只读 bytes 有 1024 上限会报
“ioctl string arg too long”），使超长变异载荷可发送。

**新增其它引擎**（如 `Umap2Engine`）：实现 `run()` 产出 `Case`，在 `build_engines()` 里加
可用性守卫注册即可。其它层无需改动——manager、IPC、web 和 UI 都与引擎无关。

## 7. 日志格式 / Logging format

在 `Config.log_dir` 下（默认 `/var/lib/usbfuzzer/sessions`，或 `$USBFUZZER_LOG_DIR`）：

```text
<session-id>/
  meta.json      # SessionInfo，启动与关闭时重写
  cases.jsonl    # 每行一条 Case，实时追加并 flush
```

会话 id：`YYYY-MM-DD_HH-MM-SS_xxxx`（`xxxx` 为随机 16 位十六进制）。文件句柄在会话期间
保持打开，并逐条 flush，因此 DUT 或守护进程崩溃后，触发用例仍留在磁盘上。

**保留 / 轮转**：`SessionLogger.enforce_retention()` 在每次新建会话时运行，按
`max_sessions`（会话数）与 `max_log_bytes`（总字节）上限删除最旧的**已关闭**会话，正在
运行的会话绝不删除，避免写满 SD。`Status.sd_free_pct` 由 `disk_free_pct()` 实时计算。

## 8. Web API 与 WebSocket

- `/api/*` 下的 REST 镜像 IPC 方法（见 `usb_fuzzer/web/app.py`）：
  `GET /api/status`、`GET /api/engines`、`GET /api/sysinfo`、`POST /api/fuzz/start`、
  `POST /api/emulation/start`、`POST /api/stop`、`GET /api/sessions`、
  `GET /api/sessions/{sid}?only_anomaly=&limit=`、`DELETE /api/sessions/{sid}`、
  `POST /api/sessions/clear`、`POST /api/sessions/{sid}/replay/{index}`、`GET /api/health`。
- `POST /api/upload?name=<文件名>` — 原始 body（不依赖 python-multipart）保存上传文件到
  `USBFUZZER_UPLOAD_DIR`（默认 `/var/lib/usbfuzzer/uploads`），返回 `{path,name,size}`；
  上限 64MB。web 与 usbd 皆 root，usbd 起 mass_storage 时以 `upload_path` 读回并放入镜像。
- `POST /api/descriptors/parse` — 原始 body 是真实设备的 device+config 描述符（capture→fuzz），
  返回 `{ok, hex, size, summary}`（VID/PID、类猜测、接口/端点）；前端把 hex 作为
  `FuzzParams.imported_descriptor` 带入 fuzz 会话。
- 错误：usbd 未连 ⇒ 503；冲突 ⇒ 409；其它 IPC 错误 ⇒ 400；上传空/过大 ⇒ 400/413。
- `WS /ws`：连接时先收到一个 `status` 快照，随后每个 usbd 事件
  （`status|case|session_start|session_end|log`）以 `{type, ts, payload}` 送达。
  入站帧被忽略（仅保活）。
- 静态 UI 挂载在 `/`（在 API/WS 路由之后）。原生 HTML/CSS/JS，无构建步骤。

## 9. 配置（环境变量）/ Configuration

| Var                       | Default (Linux)                 | Purpose                    |
|---------------------------|---------------------------------|----------------------------|
| `USBFUZZER_STATE_DIR`     | `/var/lib/usbfuzzer`            | base state dir             |
| `USBFUZZER_LOG_DIR`       | `<state>/sessions`              | session logs               |
| `USBFUZZER_IPC`           | `unix:/run/usbfuzzer/usbd.sock` | IPC endpoint               |
| `USBFUZZER_WEB_HOST`      | `0.0.0.0`                       | web bind host              |
| `USBFUZZER_WEB_PORT`      | `10001`                         | web bind port              |
| `USBFUZZER_MAX_SESSIONS`  | `500`                           | 保留的最多会话数（0=不限） |
| `USBFUZZER_MAX_LOG_BYTES` | `536870912`                     | 日志总字节上限（0=不限）   |
| `USBFUZZER_UPLOAD_DIR`    | `/var/lib/usbfuzzer/uploads`    | U盘上传文件落地目录        |

非 Linux 主机上，默认切换为临时 state 目录和 `tcp:127.0.0.1:10011`（Windows 无 Unix
socket）。

## 10. 测试与验证 / Testing & verification

纯逻辑层不依赖硬件，可在任意主机直接调用验证（无需树莓派）：

- `usb/descriptors.py` — 描述符大小、wTotalLength、string/language、各设备基线。
- `usb/hid_reports.py` — 键码映射、text→reports、鼠标 4 字节含滚轮、随机流生成器。
- `fuzz/mutator.py` — 确定性（同 seed 同序列）、覆盖、真实变异；control-plan actions。
- `common/models.py` — dataclass/enum 往返、anomaly 标志、seed 强制转换。

硬件层（`hw/raw_gadget.py`、`hw/configfs_hid.py` 及两个引擎）在真机（Pi Zero 2 W）上
逐项验证：8 类设备枚举、随机模式、U盘上传+读写位、raw-gadget 描述符/控制传输变异、
ioctl 超长载荷、EBUSY 重绑。上机联调清单见 **§12**。

> 早期基于标准库的 `unittest` 套件已随架构演进移除；纯函数现按上表直接验证，硬件行为
> 以真机为准。

## 11. 实现状态 vs 路线图 / Implementation status

- **已完成并真机验证（v1.x）**：models、logger、状态机、IPC、usbd、web + Bootstrap UI
  （6 页 + 帮助/关于 + 上传）、`RawGadgetEngine`（描述符/控制传输/随机/**主机侦察**，
  本地错误分类，capture→fuzz，高强度复合变异）、`ConfigfsEmulationEngine`（8 类设备 +
  随机模式 + U盘上传）、HID 描述符 DSL、日志保留/轮转、用例回放、**开机自动联网/热点**
  （§12）、系统信息显示 WiFi/MAC、systemd 单元、provisioning。经一轮多智能体对抗式代码
  审查并修复 12 个确认缺陷（守护进程卡死、IPC 大消息、收尾竞态等）。
- **暂停 / Parked**：摄像头（UVC）——代码与 uvc-gadget 二进制保留，但 dwc2 在 kernel 6.18
  上拒绝启动 UVC 等时端点（udc_start -19），非本项目逻辑问题；后续可试 g_webcam 或 bulk 模式。
- **待做 / 路线图**：**带外崩溃监控与自动恢复**（UDC 状态 + 网络心跳 + 串口控制台抓 panic）、
  更多设备类、campaign / 语料管理、pi-gen 定制镜像。至于 umap2 / 现代 Facedancer——评估过，
  mainline 缺 Linux raw-gadget 后端、需自写才能上 Pi，而本项目 `raw_gadget` 已覆盖同一层，故
  暂不引入。范围始终聚焦 Zero 2 W 的 Fuzz + 设备模拟；Cynthion 抓包 / MITM 不在范围内。

## 12. 部署与上机联调 / Deployment & bring-up

`sudo bash scripts/provision.sh` 一键完成，已在真机（Pi Zero 2 W，Debian 13 Trixie，
kernel `6.18.34+rpt-rpi-v8`，Python 3.13，UDC `3f980000.usb`）验证。要点与踩过的坑：

1. **raw-gadget 内核模块**：内核 6.18 不带 `raw_gadget`，需编译 [xairy/raw-gadget](https://github.com/xairy/raw-gadget)。
   头文件用 `linux-headers-rpi-v8`（不是旧名 `raspberrypi-kernel-headers`）。**坑（国内）**：
   Pi 直连 github.com 常被打断——在能访问的机器上取源码再 SFTP 到 `RG_SRC`。
2. **dwc2 外设模式（关键坑）**：dwc2 内核内置，靠 overlay 激活。Trixie 的 config.txt 那行
   `dtoverlay=dwc2,...` 落在 `[cm5]` 段，对 Zero 2 W **不生效**——必须追加到末尾 `[all]` 段。
   provision.sh 已处理；改后需 `reboot`，起来 `ls /sys/class/udc` 应有 `3f980000.usb`。
3. **模块自加载**：`/etc/modules-load.d/usbfuzzer.conf` = `raw_gadget` + `libcomposite`。
4. **raw-gadget UDC 名（关键坑）**：`USB_RAW_IOCTL_INIT` 的 driver/device 名在 dwc2 上都等于
   UDC 设备名 `3f980000.usb`，**不是字面量 `dwc2`**（传错 → 绑定 -19 ENODEV / -16 EBUSY）；
   代码从 `uevent` 的 `USB_UDC_NAME` 自动读取。
5. **Python 环境**：Trixie 系统 Python 外部管理（PEP 668），用 venv（`/opt/usbfuzzer/.venv`）；
   国内清华镜像；只装最小集（fastapi/uvicorn/websockets），避免在 512MB 板上编译原生依赖。
6. **服务**：`usbd.service`（root 守护）、`usbfuzzer-web.service`（uvicorn）、
   `usbfuzzer-net.service`（开机联网 oneshot）——均 enable 开机自启。

### 12.1 开机联网 / 热点回退

`scripts/usbfuzzer-net.sh`（systemd oneshot）用 **nmcli**（NetworkManager 1.52）：开机后若已
连某个候选 Wi-Fi 则保持；否则在 `SCAN_TIMEOUT` 秒内扫描并连接；都失败就开热点
`<AP_NAME_PREFIX>_<MAC 尾 AP_MAC_BYTES 字节>`（如 `usb_fuzzer_b4c1`）。全部参数在
`/etc/usbfuzzer/network.conf`（从 `config/network.conf.example` 复制，shell 语法）：

| 键 | 含义 |
| --- | --- |
| `KNOWN_WIFIS` | 候选 Wi-Fi 数组，每项 `"SSID:密码"`，按优先级 |
| `SCAN_TIMEOUT` | 开机等待已知网络的秒数，超时回退热点 |
| `AP_NAME_PREFIX` / `AP_PASSWORD` / `AP_MAC_BYTES` | 热点名前缀 / 密码 / MAC 取几字节 |
| `WIFI_IFACE` | Wi-Fi 网卡名（默认 wlan0） |

热点的 DHCP 由 NM 的 shared 模式内置提供，**需 `dnsmasq-base`**（provision 会装）；热点网关
`10.42.0.1`，网页在两种模式下都绑 `0.0.0.0:10001`。当前状态（模式/SSID/IP/MAC）在系统信息页显示
（`common.sysinfo.network_info()` 经 nmcli 读取，`/api/sysinfo` 的 `network` 字段）。

### 12.2 fuzz 执行模型（为什么用子进程）

raw-gadget 的 `event_fetch` 是**阻塞 ioctl**、其 fd 无法 `select`、`O_NONBLOCK` 被拒；要在无主机/
主机卡死时超时只能靠 **SIGALRM**（仅主线程生效）。故 serve 循环跑在**可杀子进程**
`rawgadget_worker`：每用例 `setitimer` 超时、结果经 stdout 流回、stop 时父进程杀子进程。无主机时
每条干净变 `no_response`，绝不卡死 usbd。（recon 与 `_ep0_serve` 保持定时器覆盖应答阶段的 ep0 I/O。）

### 12.3 验证

```bash
systemctl status usbd usbfuzzer-web usbfuzzer-net
ls /dev/raw-gadget ; ls /sys/class/udc          # raw-gadget + UDC
curl -s http://<pi>:10001/api/engines           # 应含 "raw_gadget"
curl -s http://<pi>:10001/api/sysinfo           # network 字段有 mode/ssid/ip/mac
```

接真实 DUT：Pi 的 `USB` 数据口（micro-USB，靠中间）用数据线接目标主机的 USB Host 口，
`PWR IN` 单独供电。先用键盘模拟打字（最温和），再 Fuzz / 主机侦察观察 DUT 反应。
