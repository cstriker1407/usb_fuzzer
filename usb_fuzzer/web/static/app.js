"use strict";
const $ = (id) => document.getElementById(id);
const el = (t, p = {}) => Object.assign(document.createElement(t), p);

const api = {
  async get(p) { const r = await fetch(p); if (!r.ok) throw new Error((await r.json().catch(() => ({}))).detail || r.statusText); return r.json(); },
  async post(p, b) { const r = await fetch(p, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(b || {}) }); if (!r.ok) throw new Error((await r.json().catch(() => ({}))).detail || r.statusText); return r.json(); },
  async del(p) { const r = await fetch(p, { method: "DELETE" }); if (!r.ok) throw new Error(r.statusText); return r.json(); },
};
async function safe(fn) { try { await fn(); } catch (e) { alert("错误: " + e.message); } }
async function uploadFile(file) {
  const buf = await file.arrayBuffer();
  const r = await fetch("/api/upload?name=" + encodeURIComponent(file.name), { method: "POST", headers: { "Content-Type": "application/octet-stream" }, body: buf });
  if (!r.ok) throw new Error((await r.json().catch(() => ({}))).detail || r.statusText);
  return r.json();
}

const VERSION = "1.2.0";
const ABOUT = {
  author: { role: "汽车网络安全工程师 · ISO/SAE 21434 从业者", website: "cstriker1407.blog.csdn.net", website_url: "https://cstriker1407.blog.csdn.net", note: "如有问题反馈、功能建议或合作意向，欢迎通过上述网站联系。" },
  background: [
    "面向<strong>主机端 USB 协议栈健壮性</strong>测试的便携 fuzzer。Raspberry Pi Zero 2 W 伪装成一个（可畸形的）USB 设备接入<strong>待测主机（DUT）</strong>，通过自带 Wi‑Fi 上的网页操控——无需给树莓派接显示器键盘。",
    "USB 是所有整机设备的通用外设入口，主机侧的 USB 协议栈（枚举、描述符解析、类驱动）历来是内核攻击面：一个畸形的描述符或控制传输就可能让主机崩溃、卡死甚至提权。对它做<strong>协议层 fuzzing</strong>，是嵌入式/整机安全评估的重要一环。",
    "本工具把<strong>设备模拟</strong>与<strong>协议 Fuzz</strong> 整合到一个网页台：既能把树莓派变成键鼠/U盘/网卡等真实设备验证功能，也能对主机枚举注入畸变并记录、复现异常。控制面（Wi‑Fi/网页）与数据面（USB）物理隔离，fuzz 打挂 DUT 时网页与日志依然存活。",
  ],
  features: [
    "<strong>两进程架构</strong> — 控制面(Wi‑Fi/网页) 与 数据面(USB) 物理隔离，usbd 独占 UDC 保证单一串行点",
    "<strong>8 类设备模拟</strong> — HID 键鼠 / 媒体键 / 手柄、U盘(含可拷出文件)、串口、USB 网卡(假网络)、MIDI",
    "<strong>协议层 Fuzz</strong> — Linux raw-gadget 驱动，描述符 / 控制传输畸变（含高强度复合变异），逐用例记录原始字节、可复现回放",
    "<strong>capture→fuzz &amp; 主机侦察</strong> — 导入真实设备描述符作 fuzz 基线；被动记录 DUT 枚举请求，摸清主机认它为哪类、走到哪一步",
    "<strong>健壮执行</strong> — 阻塞 USB I/O 放进可杀子进程 + 超时，主机不轮询/卡死都不会拖垮守护进程",
    "<strong>离线自托管</strong> — 本地单机，内置前端资源，将来可切 AP 热点无外网运行",
  ],
  changelog: [
    { v: "1.2.0", date: "2026-07-21", items: [
      "<strong>开机自动联网</strong>：范围内有已知 Wi‑Fi 就连，否则自动开热点 usb_fuzzer_&lt;MAC 尾字节&gt;（候选网络/热点名/密码等全可配）——插上目标机、手机连热点即可操作",
      "<strong>系统信息</strong>页显示当前 Wi‑Fi/热点模式、SSID、IP 与 MAC 地址",
      "一轮多智能体对抗式代码审查并修复 <strong>12 个确认缺陷</strong>：删除运行中会话曾卡死守护进程、查看大日志撑爆 IPC 64KB 上限致连接抖动、会话收尾竞态、主机侦察应答阶段超时覆盖、HID 有符号项定宽等",
      "文档收敛为 README + TECHNICAL 两份（合并 BRINGUP/DESIGN/REQUIREMENTS/ROADMAP）",
    ] },
    { v: "1.1.1", date: "2026-07-21", items: [
      "主机侦察模式隐藏不适用的参数（种子/用例数量/间隔/变异强度），运行状态改为不定式“侦察中…”进度、总数显示“—”",
    ] },
    { v: "1.1.0", date: "2026-07-21", items: [
      "<strong>capture→fuzz</strong>：可导入真实 USB 设备的原始描述符（/sys 的 descriptors 或粘贴 hex）作为 fuzz 基线，对 DUT 打“真实设备画像”的畸变枚举",
      "<strong>主机类侦察 (scan)</strong>：呈现一个合法设备，被动记录 DUT 枚举时发来的每个控制请求，判断主机认它为哪类、走到哪一步",
      "Fuzz 引擎：高强度(高)复合变异（每用例叠加 2 处畸形）+ 新增 bmAttributes/bMaxPower/随机 VID·PID 策略；用例详情显示具体变异类型",
      "内部：抽出共享 EP0 分发 _ep0_serve；HID 报告描述符改用可读 DSL 构造（字节等价）",
    ] },
    { v: "1.0.1", date: "2026-07-21", items: [
      "界面改版为 Bootstrap 风格：卡片式设备平铺、深色导航栏、右上状态胶囊 + 急停",
      "设备模拟扩展到 8 类，各含常规 + 高级参数；U盘含可拷出文件与只读/CDROM；串口双向；网卡一键假网络(DHCP)；MIDI 循环音阶",
      "USB Fuzz 术语专业化（目标设备画像 / 变异策略）、变异强度低/中/高；用例回放",
      "测试日志改 #编号·类型·时间 命名 + 一键清空；新增帮助中心与关于页；全站按钮防呆（按状态启用/禁用）",
    ] },
    { v: "1.0.0", date: "2026-07-18", items: [
      "整机首版：raw-gadget 描述符/控制传输 Fuzz 引擎（子进程隔离 + SIGALRM 超时）",
      "两进程架构（web + usbd over IPC）、JSONL 会话日志、崩溃恢复与自动重连",
      "Pi Zero 2 W 真机 bring-up：dwc2 peripheral + raw-gadget 编译加载",
    ] },
  ],
};

const HELP = {
  concepts: [
    { id: "roles", title: "USB 主机与设备", body: "USB 是主从结构：<b>主机(Host)</b>（电脑/整机）主动供电、发起并轮询；<b>设备(Device)</b>被动应答。本工具让树莓派扮演<b>设备</b>，插进<b>待测主机(DUT)</b>的 USB 口，因此测的是<b>主机侧</b>的协议栈。" },
    { id: "udc", title: "UDC（USB 设备控制器）", body: "让一块板子能当 USB 设备的硬件控制器。Pi Zero 2 W 的 dwc2 控制器配成 <code>peripheral</code> 模式后出现 UDC（如 <code>3f980000.usb</code>）。同一时刻只能有一个 gadget 绑定它，所以<b>设备模拟与 Fuzz 互斥</b>。" },
    { id: "rawgadget", title: "raw-gadget", body: "Linux 内核模块，允许用户态<b>逐字节</b>构造 USB 设备的响应（描述符、控制传输），是做协议畸变的基础。相对 configfs 固定功能，它能发任意（含非法）内容。" },
    { id: "enum", title: "枚举与描述符", body: "主机发现设备后会<b>枚举</b>：依次索取<b>描述符</b>（设备/配置/接口/端点/字符串），据此加载驱动。描述符里的长度、类型、数量字段若畸形，可能触发主机解析 bug —— 这是描述符 Fuzz 的目标。" },
    { id: "control", title: "控制传输 / EP0", body: "枚举与配置都走<b>控制端点 EP0</b> 上的<b>控制传输</b>。畸变对控制请求的响应（方向位、超长/超短数据、非法请求码），可探测主机控制传输处理的健壮性。" },
  ],
  pages: [
    { id: "emu", title: "设备模拟", body: "把树莓派伪装成一个真实 USB 设备接入 DUT，用来验证“能发包”与观察 DUT 反应。点设备卡片进入，填<b>常规/高级</b>参数后<b>启动</b>。<ul><li><b>键鼠/媒体键</b>：系统总轮询，直接生效。</li><li><b>手柄</b>：需 DUT 上有读手柄的程序（如 joy.cpl）才可见。</li><li><b>U盘</b>：DUT 出现可移动磁盘，内含可拷出的 README.txt。</li><li><b>串口/网卡/MIDI</b>：呈现后持续到你点停止；网卡可给 DUT 发 DHCP 建“假网络”。</li></ul>同一时刻只能跑一个（单 UDC 互斥），切换前先停止。" },
    { id: "fuzz", title: "USB Fuzz", body: "向 DUT 的 USB 协议栈注入畸形枚举并记录反应。<ul><li><b>目标设备画像</b>：以哪种设备类型的合法枚举为基准做畸变（或混合随机）。</li><li><b>变异策略</b>：畸变描述符、控制传输、或两者混合随机。</li><li><b>高级</b>：<b>种子</b>决定用例序列（相同种子可复现）；<b>用例数量/间隔</b>；<b>变异强度</b>低/中/高（越高越激进）。</li></ul>右侧实时看进度、枚举通过/异常命中、当前用例。异常用例可在“测试日志”里<b>回放</b>复现。" },
    { id: "logs", title: "测试日志", body: "每次运行 = 一个会话，逐用例记录<b>原始字节</b>与结果（ok / no_response / stall / …），保证可复现。左侧选会话，右侧看用例；正在跑的会话<b>自动实时刷新</b>。可<b>仅看异常</b>、<b>下载 JSONL</b>、<b>删除</b>单条或<b>一键清空</b>。每行的<b>回放</b>按钮可重发该条用例。" },
    { id: "sys", title: "系统信息", body: "只读诊断页：主机名/内核/Python、UDC 名与 DUT 枚举状态、已注册引擎、SD 剩余、内存、运行时长。排查“设备起不来/引擎不可用”时先看这里。" },
  ],
};

const SEED_FIELD = { k: "seed", t: "text", label: "随机种子(可空,相同种子可复现)", def: "", showModes: ["random"] };
const DEVICES = [
  { k: "keyboard", label: "HID 键盘", icon: "bi-keyboard", desc: "向 DUT “打字”（键盘 HID）：指定文本或随机按键。",
    normal: [
      { k: "mode", t: "select", label: "输入方式", opts: ["text", "random"], optLabels: ["指定文本", "随机按键 × 次数"], def: "text" },
      { k: "text", t: "textarea", label: "要输入的文本", def: "hello world 123", showModes: ["text"] },
      { k: "count", t: "number", label: "随机按键数", def: 20, showModes: ["random"] },
    ], advanced: [{ k: "interval_ms", t: "number", label: "按键间隔 (ms)", def: 50 }, SEED_FIELD] },
  { k: "mouse", label: "HID 鼠标", icon: "bi-mouse", desc: "移动/点击/滚轮（鼠标 HID）：定向或随机。",
    normal: [
      { k: "mode", t: "select", label: "移动方式", opts: ["directed", "random"], optLabels: ["定向移动", "随机移动/点击/滚轮 × 次数"], def: "directed" },
      { k: "count", t: "number", label: "步数 / 动作数", def: 20 },
      { k: "dx", t: "number", label: "每步右移 dx", def: 5, showModes: ["directed"] },
    ], advanced: [{ k: "dy", t: "number", label: "每步下移 dy", def: 0, showModes: ["directed"] }, { k: "interval_ms", t: "number", label: "间隔 (ms)", def: 40 }, SEED_FIELD] },
  { k: "consumer", label: "媒体键", icon: "bi-volume-up", desc: "音量/播放等多媒体控制键：指定单键或随机。",
    normal: [
      { k: "mode", t: "select", label: "方式", opts: ["single", "random"], optLabels: ["指定单键", "随机媒体键 × 次数"], def: "single" },
      { k: "key", t: "select", label: "媒体键", opts: ["play_pause", "next", "prev", "stop", "mute", "volume_up", "volume_down"], optLabels: ["播放/暂停", "下一曲", "上一曲", "停止", "静音", "音量 +", "音量 -"], def: "volume_up", showModes: ["single"] },
      { k: "count", t: "number", label: "随机次数", def: 10, showModes: ["random"] },
    ], advanced: [{ k: "interval_ms", t: "number", label: "间隔 (ms)", def: 150 }, SEED_FIELD] },
  { k: "gamepad", label: "游戏手柄", icon: "bi-controller", desc: "按键+摇杆；需 DUT 上有读手柄的程序才可见。",
    normal: [
      { k: "mode", t: "select", label: "方式", opts: ["sequence", "random"], optLabels: ["按键+摇杆序列", "随机输入 × 次数"], def: "sequence" },
      { k: "buttons", t: "number", label: "依次按几个键", def: 4, showModes: ["sequence"] },
      { k: "count", t: "number", label: "摇杆步数 / 随机次数", def: 10 },
    ], advanced: [{ k: "interval_ms", t: "number", label: "间隔 (ms)", def: 100 }, SEED_FIELD] },
  { k: "mass_storage", label: "U盘", icon: "bi-usb-drive", desc: "虚拟可移动磁盘；可上传任意文件作为盘内容，读写模式 DUT 写入会存回镜像。",
    normal: [
      { k: "size_mb", t: "number", label: "磁盘大小 (MB)", def: 16 },
      { k: "mode", t: "select", label: "读写模式", opts: ["rw", "ro", "cdrom"], optLabels: ["读写 (DUT 可写)", "只读", "光盘 (cdrom)"], def: "rw" },
      { k: "upload", t: "file", label: "上传文件作为盘内容（留空=默认 README）" },
    ], advanced: [] },
  { k: "serial", label: "串口", icon: "bi-terminal", desc: "CDC ACM 串口；发文本/随机字节并回读 DUT。",
    normal: [
      { k: "mode", t: "select", label: "发送方式", opts: ["text", "random"], optLabels: ["指定文本", "随机字节 × 行数"], def: "text" },
      { k: "text", t: "textarea", label: "发往串口的文本", def: "hello from USB Fuzzer\n", showModes: ["text"] },
      { k: "repeat", t: "number", label: "发送次数", def: 1, showModes: ["text"] },
      { k: "count", t: "number", label: "随机行数", def: 10, showModes: ["random"] },
    ], advanced: [{ k: "echo", t: "select", label: "回显 DUT 数据", opts: ["no", "yes"], optLabels: ["否", "是"], def: "no" }, SEED_FIELD] },
  { k: "ethernet", label: "USB 网卡", icon: "bi-ethernet", desc: "CDC ECM 网卡；给 DUT 发 DHCP 建“假网络”。",
    normal: [{ k: "dhcp", t: "select", label: "给 DUT 发 DHCP", opts: ["yes", "no"], def: "yes" }], advanced: [{ k: "ip", t: "text", label: "Pi 侧 usb0 地址", def: "192.168.7.1/24" }] },
  { k: "midi", label: "MIDI", icon: "bi-music-note-beamed", desc: "USB MIDI 设备，循环弹一段音阶（用 amidi -l/MIDI-OX 查看）。",
    normal: [], advanced: [] },
  { k: "uvc", label: "摄像头", icon: "bi-camera-video", desc: "呈现成 USB 摄像头，向 DUT 推一路循环测试画面。",
    normal: [], advanced: [] },
];
const DEV_MAP = Object.fromEntries(DEVICES.map((d) => [d.k, d]));
const LABEL_CN = { keyboard: "键盘", mouse: "鼠标", consumer: "媒体键", gamepad: "手柄", mass_storage: "U盘", serial: "串口", ethernet: "网卡", midi: "MIDI", uvc: "摄像头", descriptor: "描述符Fuzz", control_transfer: "控制传输Fuzz", random: "随机Fuzz" };
function labelCN(l) { if (l && l.startsWith("replay#")) return "回放#" + l.slice(7); return LABEL_CN[l] || l; }

const S = { mode: "idle", activeSession: null, total: 0, sent: 0, anom: 0, logSid: null, tab: "emu", curDev: null, importedHex: "", isRecon: false };
const hex4 = (n) => (n || 0).toString(16).padStart(4, "0");
function hexToBytes(s) {
  const clean = (s || "").replace(/0x/gi, "").replace(/[^0-9a-fA-F]/g, "");
  const n = clean.length - (clean.length % 2);
  if (n < 2) return null;
  const out = new Uint8Array(n / 2);
  for (let i = 0; i < n; i += 2) out[i / 2] = parseInt(clean.substr(i, 2), 16);
  return out;
}

// ---- tabs ---------------------------------------------------------------- //
function showTab(name) {
  S.tab = name;
  document.querySelectorAll(".navbar-nav .nav-link").forEach((a) => a.classList.toggle("active", a.dataset.tab === name));
  document.querySelectorAll("section.page").forEach((s) => s.classList.toggle("d-none", s.id !== "page-" + name));
  if (name === "logs") safe(loadSessions);
  if (name === "sys") safe(loadSysinfo);
}
document.querySelectorAll(".navbar-nav .nav-link").forEach((a) => a.addEventListener("click", (e) => { e.preventDefault(); showTab(a.dataset.tab); }));
$("brand").addEventListener("click", () => showTab("emu"));
function help(pageId) {
  const p = HELP.pages.find((x) => x.id === pageId);
  if (!p) { showTab("help"); return; }
  $("help-drawer-title").textContent = p.title;
  $("help-drawer-body").innerHTML = p.body;
  bootstrap.Offcanvas.getOrCreateInstance($("helpDrawer")).show();
}
window.help = help;
$("help-drawer-more").addEventListener("click", (e) => { e.preventDefault(); bootstrap.Offcanvas.getOrCreateInstance($("helpDrawer")).hide(); showTab("help"); });

// ---- status + 按钮防呆 --------------------------------------------------- //
function updateButtons() {
  const idle = S.mode === "idle", emu = S.mode === "emulating", fz = S.mode === "fuzzing";
  const set = (id, dis) => { const n = $(id); if (n) n.disabled = dis; };
  set("emu-start", !idle); set("emu-stop", !emu);
  set("fz-start", !idle); set("fz-stop", !fz);
  set("estop", idle);
}
function renderStatus(st) {
  S.mode = st.mode; S.activeSession = st.active_session;
  const pill = $("status-pill");
  const map = { idle: ["text-bg-secondary", "空闲"], emulating: ["text-bg-success", "模拟中 · " + labelCN(st.label)], fuzzing: ["text-bg-primary", "Fuzzing · " + labelCN(st.label)] };
  const [cls, txt] = map[st.mode] || map.idle;
  pill.className = "badge rounded-pill " + cls;
  pill.innerHTML = `<i class="bi bi-circle-fill"></i> ${txt}`;
  updateButtons();
}
function setConn(ok) { $("conn").innerHTML = `<i class="bi bi-plug${ok ? "-fill text-success" : " text-danger"}"></i>`; }

// ---- websocket ----------------------------------------------------------- //
function connectWs() {
  const ws = new WebSocket(`${location.protocol === "https:" ? "wss" : "ws"}://${location.host}/ws`);
  ws.onopen = () => { setConn(true); api.get("/api/status").then((st) => { renderStatus(st); resyncActiveSession(st); }).catch(() => {}); if (S.tab === "logs") safe(loadSessions); };
  ws.onclose = () => { setConn(false); setTimeout(connectWs, 1000); };
  ws.onmessage = (m) => { let ev; try { ev = JSON.parse(m.data); } catch { return; } handleEvent(ev); };
}
function handleEvent(ev) {
  const p = ev.payload || {};
  if (ev.type === "status") renderStatus(p);
  else if (ev.type === "session_start") onSessionStart(p);
  else if (ev.type === "case") onCase(p);
  else if (ev.type === "session_end") onSessionEnd(p);
}
// Set up the fuzz run-status panel from a session's params + current counts.
// Shared by session_start (0/0) and reconnect/refresh resync (case_count/anomaly).
function applyFuzzState(params, sent, anom) {
  params = params || {};
  S.isRecon = params.target === "recon";
  const isReplay = params.replay_index != null || params.replay_of != null;
  S.sent = sent; S.anom = anom;
  $("fz-sent").textContent = sent; $("fz-anom").textContent = anom; $("fz-ok").textContent = Math.max(0, sent - anom);
  $("fz-current").textContent = "—";
  if (S.isRecon) {
    // 侦察：请求数未知，不定式进度条 + “—” 总数，而不是假的 X/500。
    S.total = 0; $("fz-total").textContent = "—";
    const b = $("fz-bar"); b.className = "progress-bar progress-bar-striped progress-bar-animated"; b.style.width = "100%"; b.textContent = "侦察中…";
  } else {
    S.total = isReplay ? 1 : (params.iterations || 0);   // replay 只有 1 条
    $("fz-total").textContent = S.total; $("fz-bar").className = "progress-bar";
    setBar(S.total > 0 ? Math.min(100, Math.round((sent / S.total) * 100)) : 0);
  }
}
function onSessionStart(s) {
  S.activeSession = s.id; S.sent = 0; S.anom = 0;
  if (s.mode === "fuzzing") applyFuzzState(s.params, 0, 0);
  else if (s.mode === "emulating") emuStatus("运行中…", "info");
  if (S.tab === "logs") openSession(s.id);
}
// Rebuild live fuzz progress after a WS reconnect or a browser refresh, since
// session_start is not replayed and /api/status carries no iterations/target.
async function resyncActiveSession(st) {
  if (!st || st.mode !== "fuzzing" || !st.active_session) return;
  try {
    const meta = (await api.get(`/api/sessions/${st.active_session}?limit=1`)).meta;
    if (meta) applyFuzzState(meta.params, meta.case_count || 0, meta.anomaly_count || 0);
  } catch { /* best effort */ }
}
function setBar(pct) { const b = $("fz-bar"); b.style.width = pct + "%"; b.textContent = pct + "%"; }
function onCase(c) {
  if (c.session !== S.activeSession) return;
  S.sent += 1; if (c.result !== "ok") S.anom += 1;   // count cases received, not the absolute index (replay 只发 1 条)
  if (S.mode === "fuzzing") {
    $("fz-sent").textContent = S.sent; $("fz-anom").textContent = S.anom; $("fz-ok").textContent = S.sent - S.anom;
    if (S.total > 0) setBar(Math.min(100, Math.round((S.sent / S.total) * 100)));
    const badge = c.result === "ok" ? '<span class="badge text-bg-success">ok</span>' : `<span class="badge text-bg-danger">${c.result}</span>`;
    $("fz-current").innerHTML = `#${c.index} ${badge}<br>${c.data_hex}`;
  } else if (S.mode === "emulating") { emuStatus(`已发送 ${S.sent}`, "info"); }
  if (S.logSid && c.session === S.logSid) { if (!($("log-anom").checked && c.result === "ok")) appendCaseRow(c); }
}
function onSessionEnd(s) {
  if (s.mode === "fuzzing" && S.isRecon) {
    const b = $("fz-bar"); b.classList.remove("progress-bar-striped", "progress-bar-animated"); b.style.width = "100%"; b.textContent = `侦察完成 · ${s.case_count} 请求`;
  }
  if (s.mode === "emulating" && S.curDev) emuStatus(`结束（${s.status}），共 ${s.case_count} 个动作`, s.anomaly_count ? "warning" : "secondary");
  if (S.logSid === s.id) $("log-live").classList.add("d-none");
  if (S.tab === "logs") loadSessions();
}

// ---- 设备模拟 ------------------------------------------------------------- //
let AVAIL_DEVS = [];
function renderTiles() {
  const box = $("emu-tiles"); box.innerHTML = "";
  const list = DEVICES.filter((d) => AVAIL_DEVS.includes(d.k));
  if (!list.length) { box.innerHTML = '<div class="col"><div class="alert alert-warning">设备模拟不可用（未检测到 configfs/UDC）。</div></div>'; return; }
  for (const d of list) {
    const col = el("div", { className: "col-6 col-md-4 col-lg-3" });
    col.innerHTML = `<div class="card h-100 device-tile shadow-sm text-center"><div class="card-body py-4"><i class="bi ${d.icon} tile-icon"></i><div class="fw-semibold mt-2">${d.label}</div><div class="small text-body-tertiary">${d.desc}</div></div></div>`;
    col.querySelector(".device-tile").addEventListener("click", () => openDevice(d.k));
    box.appendChild(col);
  }
}
function fieldCol(f) {
  const col = el("div", { className: f.t === "textarea" ? "col-12" : "col-sm-6" });
  if (f.showModes) col.dataset.showModes = f.showModes.join(",");
  col.appendChild(el("label", { className: "form-label small fw-semibold", textContent: f.label }));
  let node;
  if (f.t === "select") { node = el("select", { id: "ep-" + f.k, className: "form-select form-select-sm" }); f.opts.forEach((o, i) => node.appendChild(el("option", { value: o, textContent: (f.optLabels && f.optLabels[i]) || o }))); node.value = f.def; }
  else if (f.t === "textarea") { node = el("textarea", { id: "ep-" + f.k, className: "form-control form-control-sm", value: f.def, rows: 2 }); }
  else if (f.t === "text") { node = el("input", { id: "ep-" + f.k, type: "text", className: "form-control form-control-sm", value: f.def }); }
  else if (f.t === "file") { node = el("input", { id: "ep-" + f.k, type: "file", className: "form-control form-control-sm" }); }
  else { node = el("input", { id: "ep-" + f.k, type: "number", className: "form-control form-control-sm", value: f.def }); }
  col.appendChild(node); return col;
}
function openDevice(k) {
  const d = DEV_MAP[k]; S.curDev = k;
  $("emu-tiles").classList.add("d-none"); $("emu-panel").classList.remove("d-none");
  $("emu-icon").innerHTML = `<i class="bi ${d.icon}"></i>`; $("emu-title").textContent = d.label; $("emu-desc").textContent = d.desc;
  const box = $("emu-fields"); box.innerHTML = "";
  for (const f of d.normal) box.appendChild(fieldCol(f));
  if (d.advanced.length) {
    box.appendChild(el("div", { className: "col-12", innerHTML: '<hr class="my-1"><div class="text-body-tertiary small fw-semibold"><i class="bi bi-sliders"></i> 高级设置</div>' }));
    for (const f of d.advanced) box.appendChild(fieldCol(f));
  }
  if (!d.normal.length && !d.advanced.length) box.innerHTML = '<div class="col text-body-tertiary small">无参数，直接启动即可。</div>';
  // "方式"下拉切换时，只显示与当前模式匹配的字段
  const modeSel = $("ep-mode");
  if (modeSel) {
    const applyMode = () => {
      const m = modeSel.value;
      box.querySelectorAll("[data-show-modes]").forEach((c) => c.classList.toggle("d-none", !c.dataset.showModes.split(",").includes(m)));
    };
    modeSel.addEventListener("change", applyMode); applyMode();
  }
  $("emu-status").classList.add("d-none");
  updateButtons();
}
$("emu-back").addEventListener("click", () => { $("emu-panel").classList.add("d-none"); $("emu-tiles").classList.remove("d-none"); S.curDev = null; });
function emuStatus(msg, kind) { const a = $("emu-status"); a.className = `alert alert-${kind || "light"} border mt-3 mb-0 py-2 small`; a.textContent = msg; a.classList.remove("d-none"); }
$("emu-start").addEventListener("click", () => safe(async () => {
  const d = DEV_MAP[S.curDev]; const options = {};
  for (const f of [...d.normal, ...d.advanced]) {
    const n = $("ep-" + f.k); if (!n) continue;
    if (f.t === "file") {
      const file = n.files && n.files[0];
      if (file) { emuStatus(`上传 ${file.name} …`, "info"); const up = await uploadFile(file); options.upload_path = up.path; options.file_name = up.name; }
      continue;
    }
    options[f.k] = f.t === "number" ? parseInt(n.value || "0", 10) : n.value;
  }
  await api.post("/api/emulation/start", { params: { device_type: S.curDev, options } });
}));
$("emu-stop").addEventListener("click", () => safe(() => api.post("/api/stop")));

// ---- USB Fuzz ------------------------------------------------------------ //
const VAR_DESC = { random: "每条用例在“描述符变异”与“控制传输变异”间随机切换，广度探索。", descriptor: "变异设备/配置/接口/端点/字符串描述符的字段（越界长度、非法类型等）。", control_transfer: "变异对 EP0 控制请求的响应（方向、超长/超短数据、非法请求码等）。", recon: "呈现一个合法设备，被动记录 DUT 枚举时发来的每个控制请求（取描述符/设址/设配置/类请求…），判断主机认它为哪类、走到哪一步。不做任何变异。" };
function onVarChange() {
  const v = $("fz-var").value;
  $("fz-var-desc").textContent = VAR_DESC[v];
  // 主机侦察不变异、不随机：种子/用例数量/间隔/强度都不适用，隐藏之。
  $("fz-advanced").classList.toggle("d-none", v === "recon");
}
$("fz-var").addEventListener("change", onVarChange);

// 画像来源：内置基线 / 导入真实设备（capture→fuzz）
const fzSource = () => $("fz-source").value;
$("fz-source").addEventListener("change", () => {
  const imp = fzSource() === "imported";
  $("fz-src-builtin").classList.toggle("d-none", imp);
  $("fz-src-imported").classList.toggle("d-none", !imp);
});
// Invalidate a previous parse whenever inputs change or a re-parse fails, so
// 开始 Fuzz can never silently reuse a stale descriptor from an earlier file.
function clearImported() { S.importedHex = ""; $("fz-imp-info").classList.add("d-none"); }
$("fz-imp-file").addEventListener("change", clearImported);
$("fz-imp-hex").addEventListener("input", clearImported);
$("fz-imp-parse").addEventListener("click", () => safe(async () => {
  clearImported();  // drop any prior parse first; only a success below re-sets it
  const f = $("fz-imp-file").files[0];
  let body;
  if (f) body = await f.arrayBuffer();
  else { const b = hexToBytes($("fz-imp-hex").value); if (!b) throw new Error("请选择文件或粘贴描述符 hex"); body = b; }
  const r = await fetch("/api/descriptors/parse", { method: "POST", headers: { "Content-Type": "application/octet-stream" }, body });
  if (!r.ok) throw new Error((await r.json().catch(() => ({}))).detail || r.statusText);
  const d = await r.json(); S.importedHex = d.hex;
  const s = d.summary, c0 = s.configs[0] || { interfaces: [] };
  const ifs = c0.interfaces.map((it) => `${it.class_name}(${it.endpoints.length}EP)`).join(", ") || "无接口";
  const info = $("fz-imp-info"); info.classList.remove("d-none");
  info.innerHTML = `<b>已解析</b> ${d.size}B · VID:PID <code>${hex4(s.vendor_id)}:${hex4(s.product_id)}</code> · 类型猜测 <b>${s.class_guess}</b> · ${s.num_configurations} 配置 · 接口 [${ifs}]`;
}));
$("fz-start").addEventListener("click", () => safe(() => {
  const imported = fzSource() === "imported";
  if (imported && !S.importedHex) throw new Error("请先在“导入真实设备”里点“解析”导入一份描述符");
  return api.post("/api/fuzz/start", { params: {
    engine: "raw_gadget",
    device_class: imported ? "imported" : $("fz-dev").value,
    imported_descriptor: imported ? S.importedHex : "",
    target: $("fz-var").value,
    seed: $("fz-seed").value, iterations: parseInt($("fz-iter").value || "0", 10),
    interval_ms: parseInt($("fz-interval").value || "0", 10), intensity: parseInt($("fz-intensity").value || "2", 10),
  } });
}));
$("fz-stop").addEventListener("click", () => safe(() => api.post("/api/stop")));
$("estop").addEventListener("click", () => safe(() => api.post("/api/stop")));

// ---- 测试日志 ------------------------------------------------------------- //
function sessName(s) { const t = new Date(s.started_at * 1000); const hm = t.toTimeString().slice(0, 5); return `#${s.seq} · ${labelCN(s.label)} · ${hm}`; }
function statusCN(s) { return { done: "完成", stopped: "停止", error: "错误", running: "运行中" }[s] || s; }
function paramsSummary(meta) {
  const p = meta.params || {};
  if (meta.mode === "fuzzing") {
    const dev = p.device_class === "imported" ? "导入真实设备" : ({ random: "随机", keyboard: "键盘", mouse: "鼠标", mass_storage: "U盘", generic: "通用" }[p.device_class] || p.device_class || "?");
    if (p.target === "recon") return `主机侦察 · 画像:${dev}`;
    const strat = { random: "混合随机", descriptor: "描述符", control_transfer: "控制传输" }[p.target] || p.target;
    const inten = { 1: "低", 2: "中", 3: "高" }[p.intensity] || p.intensity;
    return `画像:${dev} · 策略:${strat} · 种子:${p.seed} · 间隔:${p.interval_ms}ms · 强度:${inten} · 共${p.iterations}条`;
  }
  const o = p.options || {};
  const parts = Object.entries(o).filter(([, v]) => v !== "" && v != null).map(([k, v]) => `${k}:${v}`);
  return parts.length ? parts.join(" · ") : "（无参数）";
}
async function loadSessions() {
  const sessions = await api.get("/api/sessions");
  const box = $("log-sessions"); box.innerHTML = "";
  if (!sessions.length) { box.innerHTML = '<div class="text-body-tertiary small p-3">暂无会话。</div>'; return; }
  for (const s of sessions) {
    const running = s.status === "running";
    const a = el("a", { href: "#", className: "list-group-item list-group-item-action py-2" + (s.id === S.logSid ? " active" : "") });
    // bg-white badges stay readable whether the row is white or active(blue)
    const badge = running ? '<span class="badge bg-white text-primary border">运行中</span>' : (s.anomaly_count ? `<span class="badge text-bg-danger">${s.anomaly_count} 异常</span>` : `<span class="badge bg-white text-secondary border">${statusCN(s.status)}</span>`);
    a.innerHTML = `<div class="d-flex justify-content-between align-items-center"><span class="fw-semibold small">${sessName(s)}</span>${badge}</div><div class="small text-body-tertiary">${s.case_count} 用例</div>`;
    a.addEventListener("click", (e) => { e.preventDefault(); openSession(s.id); });
    box.appendChild(a);
  }
}
$("log-refresh").addEventListener("click", () => safe(loadSessions));
$("log-clear").addEventListener("click", () => safe(async () => { if (!confirm("清空所有测试日志会话？此操作不可恢复。")) return; await api.post("/api/sessions/clear"); S.logSid = null; $("log-sid").textContent = "选择左侧一条会话"; $("log-cases").innerHTML = ""; await loadSessions(); }));
async function openSession(sid) {
  S.logSid = sid;
  const meta = (await api.get(`/api/sessions/${sid}?limit=1`)).meta;
  $("log-sid").textContent = meta ? sessName(meta) : sid;
  $("log-params").textContent = meta ? paramsSummary(meta) : "";
  $("log-live").classList.toggle("d-none", !(S.mode !== "idle" && sid === S.activeSession));
  await loadSessions(); await reloadCases();
}
async function reloadCases() {
  if (!S.logSid) return;
  const data = await api.get(`/api/sessions/${S.logSid}?only_anomaly=${$("log-anom").checked}&limit=3000`);
  const tb = $("log-cases"); tb.innerHTML = "";
  for (const c of data.cases || []) appendCaseRow(c);
}
function appendCaseRow(c) {
  const tb = $("log-cases"); const tr = el("tr");
  const badge = c.result === "ok" ? '<span class="badge text-bg-success">ok</span>' : `<span class="badge text-bg-danger">${c.result}</span>`;
  const t = c.ts ? new Date(c.ts * 1000).toLocaleTimeString() : "";
  tr.innerHTML = `<td>${c.index}</td><td class="text-nowrap">${t}</td><td class="font-monospace text-truncate" style="max-width:280px" title="${c.data_hex}">${c.data_hex}</td><td>${badge}</td><td class="small">${c.detail || ""}</td>`;
  const td = el("td"); const b = el("button", { className: "btn btn-sm btn-outline-secondary py-0", innerHTML: '<i class="bi bi-arrow-repeat"></i>' });
  b.title = "回放"; b.addEventListener("click", () => safe(() => api.post(`/api/sessions/${S.logSid}/replay/${c.index}`, {}))); td.appendChild(b); tr.appendChild(td);
  tb.appendChild(tr);
}
$("log-anom").addEventListener("change", () => safe(reloadCases));
$("log-delete").addEventListener("click", () => safe(async () => { if (!S.logSid || !confirm("删除该会话?")) return; await api.del(`/api/sessions/${S.logSid}`); S.logSid = null; $("log-sid").textContent = "选择左侧一条会话"; $("log-cases").innerHTML = ""; await loadSessions(); }));
$("log-download").addEventListener("click", () => safe(async () => {
  if (!S.logSid) return; const data = await api.get(`/api/sessions/${S.logSid}?limit=1000000`);
  const jsonl = (data.cases || []).map((c) => JSON.stringify(c)).join("\n");
  const a = el("a", { href: URL.createObjectURL(new Blob([jsonl], { type: "application/x-ndjson" })), download: `${S.logSid}.jsonl` });
  a.click(); URL.revokeObjectURL(a.href);
}));

// ---- 系统信息 ------------------------------------------------------------- //
function fmtB(n) { if (n == null) return "—"; const u = ["B", "KB", "MB", "GB", "TB"]; let i = 0; while (n >= 1024 && i < u.length - 1) { n /= 1024; i++; } return n.toFixed(1) + u[i]; }
function fmtDur(s) { if (s == null) return "—"; s = Math.floor(s); const d = Math.floor(s / 86400), h = Math.floor((s % 86400) / 3600), m = Math.floor((s % 3600) / 60); return (d ? d + "天 " : "") + h + "时 " + m + "分"; }
function netLabel(net) {
  if (!net) return ["bi-wifi-off", "未知", ""];
  if (net.mode === "ap") return ["bi-broadcast-pin", `热点 · ${net.ssid || "?"}`, net.ip || ""];
  if (net.mode === "client") return ["bi-wifi", `已连 · ${net.ssid || "?"}`, net.ip || ""];
  if (net.mode === "disconnected") return ["bi-wifi-off", "未连接", ""];
  return ["bi-wifi", net.ssid ? `${net.ssid}` : "未知", net.ip || ""];
}
async function loadSysinfo() {
  const s = await api.get("/api/sysinfo");
  const net = s.network || {};
  const [netIcon, netTxt, netIp] = netLabel(net);
  const items = [
    ["bi-hdd-network", "主机名", s.hostname], ["bi-motherboard", "内核", s.kernel], ["bi-pc", "平台", s.platform],
    [netIcon, "网络 / 热点", netIp ? `${netTxt} <span class="text-body-tertiary">(${netIp})</span>` : netTxt],
    ["bi-ethernet", "MAC 地址", `<span class="font-monospace">${net.mac || "—"}</span>`],
    ["bi-filetype-py", "Python", s.python], ["bi-usb-symbol", "UDC 设备", (s.udc && s.udc.name) || "—"],
    ["bi-usb-plug", "DUT/枚举状态", s.dut_state || "—"], ["bi-bug", "Fuzz 引擎", (s.engines && s.engines.fuzz_engines || []).join(", ") || "无"],
    ["bi-hdd-stack", "设备模拟", s.engines && s.engines.emulation ? (s.engines.emulation_devices || []).length + " 种可用" : "不可用"],
    ["bi-sd-card", "SD 剩余", s.disk ? `${s.disk.free_pct}% (${fmtB(s.disk.free)}/${fmtB(s.disk.total)})` : "—"],
    ["bi-memory", "内存可用", s.mem ? `${fmtB(s.mem.available)}/${fmtB(s.mem.total)}` : "—"], ["bi-clock-history", "运行时长", fmtDur(s.uptime_sec)],
  ];
  const box = $("sys-content"); box.innerHTML = "";
  for (const [ic, k, v] of items) {
    const col = el("div", { className: "col-6 col-md-4 col-lg-3" });
    col.innerHTML = `<div class="card shadow-sm h-100"><div class="card-body"><div class="text-body-tertiary small"><i class="bi ${ic}"></i> ${k}</div><div class="fw-semibold mt-1 text-break">${v}</div></div></div>`;
    box.appendChild(col);
  }
}
$("sys-refresh").addEventListener("click", () => safe(loadSysinfo));

// ---- 帮助 ---------------------------------------------------------------- //
function renderHelp() {
  const toc = (title, arr, pfx) => `<div class="text-body-tertiary small mb-1">${title}</div><ul class="list-unstyled mb-3">${arr.map((s) => `<li><a href="#${pfx}${s.id}" class="text-decoration-none small">${s.title}</a></li>`).join("")}</ul>`;
  const sec = (s, pfx) => `<div id="${pfx}${s.id}" style="scroll-margin-top:70px"><h6 class="fw-semibold" style="color:#1e3a8a">${s.title}</h6><div class="text-body-secondary small">${s.body}</div></div>`;
  $("help-content").innerHTML = `
  <div class="row g-3">
    <div class="col-lg-3"><div class="card shadow-sm sticky-top" style="top:70px"><div class="card-header bg-white py-2"><span class="small fw-semibold"><i class="bi bi-list-ul text-primary"></i> 目录</span></div>
      <div class="card-body p-2" style="max-height:calc(100vh - 8rem);overflow:auto">${toc("概念术语", HELP.concepts, "help-c-")}${toc("功能页详解", HELP.pages, "help-")}</div></div></div>
    <div class="col-lg-9">
      <div class="card shadow-sm mb-3"><div class="card-body"><h5 class="mb-1" style="color:#1e3a8a"><i class="bi bi-book text-primary"></i> 帮助中心</h5><p class="text-body-secondary small mb-0">按主题浏览概念与各功能页说明；左侧目录可锚点跳转，各页右上角“帮助”按钮也会跳到对应部分。</p></div></div>
      <div class="card shadow-sm mb-3"><div class="card-header bg-white py-2 fw-semibold"><i class="bi bi-braces text-primary"></i> 概念术语</div><div class="card-body">${HELP.concepts.map((s, i) => sec(s, "help-c-") + (i < HELP.concepts.length - 1 ? '<hr class="my-3">' : "")).join("")}</div></div>
      <div class="card shadow-sm"><div class="card-header bg-white py-2 fw-semibold"><i class="bi bi-window-stack text-primary"></i> 功能页详解</div><div class="card-body">${HELP.pages.map((s, i) => sec(s, "help-") + (i < HELP.pages.length - 1 ? '<hr class="my-3">' : "")).join("")}</div></div>
    </div>
  </div>`;
}

// ---- 关于 ---------------------------------------------------------------- //
function renderAbout() {
  const a = ABOUT.author;
  const feats = ABOUT.features.map((f) => `<li>${f}</li>`).join("");
  const bg = ABOUT.background.map((p) => `<p>${p}</p>`).join("");
  const logs = ABOUT.changelog.map((r, i) => `
    <div class="mb-4 ${i < ABOUT.changelog.length - 1 ? "pb-3 border-bottom" : ""}">
      <div class="d-flex justify-content-between align-items-baseline mb-2">
        <span><span class="badge ${i === 0 ? "bg-primary" : "bg-secondary"} fs-6" style="padding:.4rem .7rem">v${r.v}</span>${i === 0 ? '<span class="badge bg-success-subtle text-success-emphasis ms-2">当前版本</span>' : ""}</span>
        <small class="text-muted">${r.date}</small>
      </div>
      <ul class="mb-0" style="line-height:1.9">${r.items.map((x) => `<li>${x}</li>`).join("")}</ul>
    </div>`).join("");
  $("about-content").innerHTML = `
  <div class="mx-auto" style="max-width:820px">
    <div class="card shadow-sm mb-4"><div class="card-body p-4"><div class="d-flex align-items-center gap-3">
      <div style="font-size:3.2rem;line-height:1">🔌</div>
      <div><h4 class="mb-2 fw-bold" style="color:#1e3a8a">USB_Fuzzer</h4>
        <span class="badge bg-primary-subtle text-primary-emphasis" style="padding:.3rem .7rem">v${VERSION}</span>
        <div class="text-muted small mt-2">面向主机端 USB 协议栈健壮性测试的便携 fuzzer（Raspberry Pi Zero 2 W）</div></div>
    </div></div></div>

    <div class="card shadow-sm mb-4"><div class="card-header bg-white py-3"><h5 class="mb-0 fw-semibold" style="color:#1e3a8a">作者与联系方式</h5></div>
      <div class="card-body p-4"><div class="d-flex gap-4 mb-3"><div style="font-size:3.5rem;line-height:1">👨‍💻</div>
        <div><div class="mb-3">${a.role}</div>
          <div class="mb-3"><a href="${a.website_url}" target="_blank" rel="noopener" class="text-decoration-none fw-semibold" style="font-size:1.05rem"><i class="bi bi-globe text-primary"></i> ${a.website}</a></div>
          <div class="text-muted">${a.note}</div></div></div>
        <hr class="my-3"><div class="small text-muted">本工具基于 Linux USB Gadget（raw-gadget / ConfigFS）与开源库（FastAPI / Bootstrap）构建，遵循各自开源协议；供项目内部安全评估使用。</div></div></div>

    <div class="card shadow-sm mb-4"><div class="card-header bg-white py-3"><h5 class="mb-0 fw-semibold" style="color:#1e3a8a">项目背景</h5></div>
      <div class="card-body p-4">${bg}<hr class="my-4"><h6 class="fw-semibold mb-3" style="color:#1e3a8a">核心特性</h6><ul class="mb-0" style="line-height:2">${feats}</ul></div></div>

    <div class="card shadow-sm mb-4"><div class="card-header bg-white py-3"><h5 class="mb-0 fw-semibold" style="color:#1e3a8a">版本更新记录</h5></div>
      <div class="card-body p-4">${logs}</div></div>
  </div>`;
}

// ---- boot ---------------------------------------------------------------- //
async function boot() {
  $("nav-version").textContent = "v" + VERSION;
  renderAbout(); renderHelp(); onVarChange(); updateButtons();
  try { const st = await api.get("/api/status"); renderStatus(st); await resyncActiveSession(st); setConn(true); } catch { setConn(false); }
  try {
    const eng = await api.get("/api/engines");
    AVAIL_DEVS = eng.emulation_devices && eng.emulation_devices.length ? eng.emulation_devices : DEVICES.map((d) => d.k);
    if (!(eng.fuzz_engines || []).length) { const w = $("fz-warn"); w.textContent = "⚠ 未检测到 raw-gadget 引擎（需在真机上运行）。"; w.classList.remove("d-none"); }
  } catch { AVAIL_DEVS = DEVICES.map((d) => d.k); }
  renderTiles();
  connectWs();
}
boot();
