# USB Fuzzer

> 面向 **Raspberry Pi Zero 2 W** 的便携式、网页操控的 **USB 协议 fuzzing + 设备模拟**一体机。

树莓派把自己伪装成一个 USB 设备，接进**待测主机（DUT）**的 USB 口：既能向主机的 USB 协议栈
注入畸形枚举做 fuzz，也能模拟成键鼠 / U盘 / 网卡等真实设备。全程用手机或电脑浏览器操作，走
树莓派自带的 Wi‑Fi——不用给树莓派接显示器和键盘。

USB 是整机设备的通用外设入口，主机侧的 USB 协议栈（枚举、描述符解析、类驱动）历来是内核
攻击面：一个畸形描述符或控制传输就可能让主机崩溃、卡死甚至提权。本工具就是用来对这一层做
**协议 fuzzing** 与**设备模拟**评估的（网络安全实验室 / ISO&nbsp;21434 场景）。

## 特性 / Features

### 协议 Fuzz（Linux raw-gadget）

- 逐字节构造设备响应，变异**描述符 / 控制传输 / 两者混合随机**；强度低/中/高（高强度叠加多处
  畸形的复合变异），异常用例记录原始字节、可**回放复现**。
- **capture→fuzz**：导入真实 USB 设备的原始描述符当基线，对 DUT 打「真实设备画像」的畸变枚举。
- **主机侦察 (scan)**：呈现一个合法设备，被动记录 DUT 枚举时发来的每个请求，判断主机认它为哪
  类、走到哪一步。
- **本地错误**（如 UDC 忙）与 **DUT 反馈**明确区分，不会把自己的错误误当成目标的响应。

### 设备模拟（ConfigFS，8 类真实设备）

- HID **键盘 / 鼠标（含滚轮）/ 媒体键 / 手柄**——支持指定输入或**随机「猴子」模式 × 次数**，可
  带种子复现。
- **U盘**——可**上传任意文件**作为盘内容，读写 / 只读 / 光盘模式；**串口**（CDC ACM，双向收发）；
  **USB 网卡**（CDC ECM，给 DUT 发 DHCP 建「假网络」）；**MIDI**。

### 整机 / Appliance

- 本地自托管的响应式网页（Bootstrap，手机/桌面通用，WebSocket 实时）：设备模拟 / USB Fuzz /
  测试日志 / 系统信息 / 帮助 / 关于。
- **开机自动联网**：范围内有已知 Wi‑Fi 就连它，否则自动开热点（名称/密码可配）——插上目标机、
  手机连热点即可操作，无需实验室网络。
- 测试日志逐用例落盘、可筛选 / 下载 / 回放，带保留轮转防写满 SD。

## 界面预览 / Screenshots

<!-- markdownlint-disable MD033 -- 截图网格需要 HTML 表格；GitHub 正常渲染 -->
<table>
<tr>
<td width="50%"><img src="docs/emulation.png" alt="设备模拟"><br><sub><b>设备模拟</b> — 8 类设备卡片平铺</sub></td>
<td width="50%"><img src="docs/usbfuzz.png" alt="USB Fuzz"><br><sub><b>USB Fuzz</b> — 目标画像 / 变异策略 / 强度 + 实时状态</sub></td>
</tr>
<tr>
<td><img src="docs/logs.png" alt="测试日志"><br><sub><b>测试日志</b> — 会话 · 逐用例原始字节 · 回放</sub></td>
<td><img src="docs/sysinfo.png" alt="系统信息"><br><sub><b>系统信息</b> — Wi‑Fi·热点 / MAC / UDC / 资源</sub></td>
</tr>
<tr>
<td><img src="docs/help.png" alt="帮助中心"><br><sub><b>帮助中心</b> — 概念术语 + 各功能页说明</sub></td>
<td valign="top"><br><sub>内置离线帮助中心：USB 主机/设备、UDC、raw-gadget、枚举与描述符、控制传输 / EP0 等概念，加各功能页的操作说明。</sub></td>
</tr>
</table>
<!-- markdownlint-enable MD033 -->

## 工作原理 / How it works

刻意拆成两个进程，**控制面（Wi‑Fi/网页）与数据面（USB）解耦**：

```text
  手机 / 电脑浏览器
        │  Wi‑Fi   HTTP :10001 + WebSocket
        ▼
  web  进程 (FastAPI)      serve 网页；把命令代理给 usbd；把 usbd 事件广播给所有浏览器
        │  IPC   (Unix socket)
        ▼
  usbd 进程 (root)         独占 UDC；跑引擎；写 JSONL 日志；状态的唯一权威
        │  USB   (dwc2 OTG, peripheral)
        ▼
  待测主机 DUT
```

同一时刻只有一个 gadget 能绑定 USB 设备控制器（UDC），所以**设备模拟与 Fuzz 互斥**；多个浏览器
可同时操作，而底层硬件始终是单一、串行的点。这样拆分也换来隔离：**fuzz 把 DUT 打挂时网页与日志
依然存活**，web 崩了不影响在跑的会话，usbd 崩了由 systemd 拉起。

## 适用范围 / Scope

- **在范围**：协议 / 软件层健壮性——畸形描述符与控制传输的 fuzzing，加 8 类标准设备的真实模拟。
- **不在范围**：链路 / 电气 / 时序层畸形（需 FPGA 级硬件），以及被动抓包 / MITM（Cynthion 的活）。
  本项目聚焦 Pi Zero 2 W 擅长的部分。

## 硬件 / Hardware

- Raspberry Pi **Zero 2 W**——micro-USB **数据**口与**供电**口分开，没有 VBUS/供电冲突。
- 一根 micro-USB↔USB-A/USB-C **数据线**：树莓派 `USB` 口 → DUT 的 USB Host 口；`PWR IN` 口单独供 5V。

## 部署到树莓派 / Deploy

烧录 **Raspberry Pi OS / Debian (64-bit)**，在 Imager 里预置 SSH，然后：

```bash
sudo bash scripts/provision.sh   # 依赖 + systemd 服务 + 编译 raw-gadget + 配 dwc2 + 开机联网
sudo reboot                      # 让 dwc2 外设模式与模块自加载生效
# 打开 http://<pi-ip 或热点网关 10.42.0.1>:10001
```

**开机联网**：真实 Wi‑Fi 凭据填在 `/etc/usbfuzzer/network.conf`（或仓库里被忽略的
`config/network.conf`；格式见 `config/network.conf.example`）。开机后若某个候选 Wi‑Fi 在范围内就
连它，否则自动开热点 `usb_fuzzer_<MAC 尾字节>`（默认密码 `12345678`）。当前 Wi‑Fi / 热点 / IP / MAC
在**系统信息**页显示。

三个 systemd 单元均开机自启：`usbd.service`（root 守护）、`usbfuzzer-web.service`（uvicorn）、
`usbfuzzer-net.service`（开机联网）。完整上机联调步骤与踩过的坑见 [TECHNICAL.md](TECHNICAL.md) §12。

> **状态**：已在真机（Pi Zero 2 W · Debian 13 / kernel 6.18 · dwc2 peripheral + raw-gadget）逐项
> 验证，并经一轮多智能体对抗式代码审查修复了 12 个确认缺陷。**摄像头（UVC）暂停**——dwc2 在该内核上
> 拒绝启动 UVC 等时端点（udc_start -19），是内核限制不是本项目逻辑问题（代码保留）。详见
> [TECHNICAL.md](TECHNICAL.md) §11。

## 快速开始（开发，无需硬件）/ Dev quick start

需要 Python ≥ 3.10。非 Linux / 无 UDC 的开发机上硬件引擎会上报「不可用」，网页仍能打开浏览
（设备模拟与 Fuzz 要在真机上跑）。

```bash
pip install "fastapi>=0.110" "uvicorn[standard]>=0.29"
bash scripts/run-dev.sh          # 启动 usbd + web，打开 http://localhost:10001
```

## 仓库结构 / Layout

```text
usb_fuzzer/
  common/    models（设备类型/Fuzz 参数/会话）, config, sysinfo（含 WiFi/MAC）
  usbd/      daemon, session（状态机 IDLE/EMULATING/FUZZING）, logger（JSONL）
    usb/     descriptors（构造+解析真实设备描述符）, hid_reports, hid_dsl —— 纯逻辑
    fuzz/    mutator（描述符/控制传输变异，纯逻辑）
    hw/      raw_gadget, configfs_hid（硬件绑定，仅 Linux）
    engines/ raw_gadget_engine（Fuzz）, configfs_emulation（8 类设备）
  ipc/       线协议 + UDS/TCP 传输 + client/server
  web/       FastAPI（REST + 上传 + 描述符解析 + WebSocket）+ 静态 UI（本地打包 Bootstrap）
config/      network.conf.example（开机联网/热点配置模板）
systemd/     usbd / usbfuzzer-web / usbfuzzer-net .service
scripts/     provision.sh, usbfuzzer-net.sh（连知名 WiFi / 否则热点）, run-dev.sh
```

## 文档 / Docs

只有两份，便于人和 AI 快速理解：

- **README.md**（本文）——项目是什么、能做什么、怎么部署与上手。
- **[TECHNICAL.md](TECHNICAL.md)**——全部技术细节与契约：架构、IPC、数据模型、状态机、引擎、日志、
  Web API、配置、部署与上机联调（§12）、实现状态与路线图（§11）。

## 版本更新记录 / Changelog

### v1.2.0 · 2026-07-21

- **开机自动联网**：范围内有已知 Wi‑Fi 就连，否则自动开热点 `usb_fuzzer_<MAC 尾字节>`（候选
  网络 / 热点名 / 密码等全可配）——插上目标机、手机连热点即可操作。
- **系统信息**页显示当前 Wi‑Fi / 热点模式、SSID、IP 与 MAC 地址。
- 一轮多智能体对抗式代码审查并修复 **12 个确认缺陷**（删除运行中会话曾卡死守护进程、查看大
  日志撑爆 IPC 64KB 上限致连接抖动、会话收尾竞态、主机侦察应答阶段超时覆盖、HID 有符号项
  定宽等）。
- 文档收敛为 README + TECHNICAL 两份（合并原 BRINGUP/DESIGN/REQUIREMENTS/ROADMAP）。

### v1.1.1 · 2026-07-21

- 主机侦察模式隐藏不适用的参数（种子 / 用例数量 / 间隔 / 变异强度），运行状态改为不定式
  「侦察中…」进度、总数显示「—」。

### v1.1.0 · 2026-07-21

- **capture→fuzz**：导入真实 USB 设备的原始描述符（`/sys` 的 descriptors 或粘贴 hex）作为
  fuzz 基线，对 DUT 打「真实设备画像」的畸变枚举。
- **主机类侦察 (scan)**：呈现一个合法设备，被动记录 DUT 枚举时发来的每个控制请求。
- Fuzz 引擎：高强度复合变异（每用例叠加 2 处畸形）+ 新增 bmAttributes/bMaxPower/随机 VID·PID
  策略；用例详情显示具体变异类型。
- 内部：抽出共享 EP0 分发 `_ep0_serve`；HID 报告描述符改用可读 DSL 构造（字节等价）。

### v1.0.1 · 2026-07-21

- 界面改版为 Bootstrap 风格：卡片式设备平铺、深色导航栏、右上状态胶囊 + 急停。
- 设备模拟扩展到 8 类，各含常规 + 高级参数；U盘含可拷出文件与只读/CDROM；串口双向；网卡
  一键假网络(DHCP)；MIDI 循环音阶。
- USB Fuzz 术语专业化（目标设备画像 / 变异策略）、变异强度低/中/高；用例回放。
- 测试日志改「#编号·类型·时间」命名 + 一键清空；新增帮助中心与关于页；全站按钮防呆。

### v1.0.0 · 2026-07-18

- 整机首版：raw-gadget 描述符 / 控制传输 Fuzz 引擎（子进程隔离 + SIGALRM 超时）。
- 两进程架构（web + usbd over IPC）、JSONL 会话日志、崩溃恢复与自动重连。
- Pi Zero 2 W 真机 bring-up：dwc2 peripheral + raw-gadget 编译加载。

## 联系作者 / Author

汽车网络安全工程师 · ISO/SAE 21434 从业者。

- 博客 / Blog：<https://cstriker1407.blog.csdn.net>

如有问题反馈、功能建议或合作意向，欢迎通过博客联系。

## 安全与许可 / Safety & License

仅用于**已授权**的测试——你自己的设备，或你有明确书面许可测试的系统。USB fuzzing 可能导致目标
崩溃、数据损坏甚至变砖。MIT License。
