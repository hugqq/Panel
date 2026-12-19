# Panel 架构、数据库 Schema 与 API 接口规范

> **定位**：极简黑白、零文案噪音、单二进制高性能运维面板。  
> **技术栈**：前端 `React 19 + TypeScript + Vite + Tailwind CSS + shadcn/ui`（默认 `:18888`）｜后端 `Go 1.27+ + modernc.org/sqlite (CGO_ENABLED=0)`（默认 `:19999`）。  
> **已锁定核心决策**：默认纯白（其次纯黑）极简交互；主控 + 轻量 Go Agent 多节点架构；原生内核 WireGuard 自动组网 (`wg0`)；极简端口转发（无缝复用 `wg0` 内网）；纳入安全鉴权保险箱（P0）、防火墙闭环（P0）、异地备份存储源（P1）与四通道推送（Telegram / Bark / 邮箱 / 私有 Webhook，P1）。

---

## 1. 设计准则与工程拓扑

### 1.1 极简黑白交互规范

- **配色系统（Strict Monochrome）**：
  - **Light / 纯白（默认）**：画布 `#ffffff`，卡片 `#fafafa`，边框 `#e4e4e7`，主文本 `#09090b`，次文本 `#71717a`。
  - **Dark / 纯黑（次选切换）**：画布 `#09090b`，卡片 `#111113`，边框 `#27272a`，主文本 `#fafafa`，次文本 `#a1a1aa`。
  - 禁用装饰性渐变、玻璃拟态、营销引导语及多余描述副标题，所有页面以高密度数据表格、实时指标卡与单步模态框为主。
- **状态与排版规范**：
  - 状态仅使用三类极简符号：实心圆点 `●`（运行/在线/正常）、空心圆点 `○`（停止/离线/禁用）、高对比线框徽标 `[!]`（异常/告警/待续签）。
  - 所有 IP、端口、PID、容器 ID、SHA256、字节速率、时间戳及 Cron 表达式强制使用等宽字体（`JetBrains Mono` / `ui-monospace`）与 `tabular-nums` 对齐。
- **全局框架**：
  - **顶栏（`48px`）**：全局节点切换器 `[● Node ▾]`、`Ctrl+K` 命令面板、活跃后台任务指示器、黑白主题切换、账户/会话菜单。
  - **侧边栏**：支持展开（`200px`）与仅图标折叠（`48px`），包含 4 个分组共 18 个顶级入口（概览 2、核心服务 5、主机运维 6、安全与管理 5）。

### 1.2 端口、运行形态与全局网络区域

| 运行环境 | 端口规划 | 通信与托管方式 |
| :--- | :--- | :--- |
| **本地开发** | 前端 `:18888` / 后端 `:19999` | Vite Dev Server 监听 `:18888`，通过代理将 `/api`、`/ws` 与 `/entrance` 转发至 `127.0.0.1:19999` |
| **生产单二进制** | Web `:18888` / 控制面 `:19999` | `frontend/dist` 通过 `go:embed` 编译进 `panel-server`；`:18888` 统一提供 UI 与同源 API/WS（受安全入口保护），`:19999` 专用于远程 `panel-agent` TLS/WSS（可选 SHA-256 指纹钉扎）WebSocket 注册与心跳通道；`panel-server` 软链 `/usr/local/bin/panel` 同时提供救援 CLI（`info` / `reset-password` / `reset-2fa` / `reset-whitelist` / `reset-https`） |

- **全局网络区域策略 (`settings.network_region`，默认 `global`)**：支持一键切换 **国外 `global`（默认）** 与 **国内 `cn`**，联动全系统安装与包管理上游源（单节点可在 `nodes.region_mode` 覆写 `inherit | global | cn`）：

| 组件 | 国外 `global`（默认官方直连） | 国内 `cn`（镜像加速节点） |
| :--- | :--- | :--- |
| **系统源 / Docker 安装** | `deb.debian.org` / `get.docker.com` | 阿里云 / 清华 TUNA 源 / `get.docker.com --mirror Aliyun` |
| **Docker Registry** | Docker Hub 官方直连 (`registry-1.docker.io`) | 自动写入国内 `registry-mirrors` 到 `daemon.json` |
| **Node.js & npm** | `nodejs.org/dist` + `registry.npmjs.org` | `npmmirror.com/mirrors/node` + `registry.npmmirror.com` |
| **Python (`uv`) & PyPI** | GitHub Releases + `pypi.org/simple` | 国内反代镜像 + `pypi.tuna.tsinghua.edu.cn/simple` |
| **Go & GOPROXY** | `go.dev/dl` + `proxy.golang.org,direct` | `golang.google.cn/dl` + `goproxy.cn,direct` |

### 1.3 单一 Go Module 仓库结构

```text
Panel/
├── go.mod                          # 单一 Go Module，零 CGO 依赖 (CGO_ENABLED=0)
├── cmd/
│   ├── panel-server/               # 主控端入口 (embed 前端 + 内置 local agentcore)
│   └── panel-agent/                # 被控节点极简二进制 (无前端、无 SQLite，纯执行器)
├── internal/
│   ├── server/
│   │   ├── api/                    # HTTP/WS 路由、鉴权与节点路由网关 (X-Node-ID)
│   │   ├── auth/                   # 安全入口、Argon2id、Session、TOTP 2FA、防爆破锁定
│   │   ├── vault/                  # Master Key 管理与 AES-256-GCM 加解密核心
│   │   ├── store/                  # pure-Go SQLite 连接、WAL 初始化、迁移与 DAO
│   │   ├── nodehub/                # Agent 令牌/轮换密钥注册、WebSocket 会话池、http_stream 代理与心跳调度
│   │   ├── acme/                   # lego ACME 签发/自动续签 + Cloudflare/DNSPod/AliDNS
│   │   ├── backup/                 # 备份调度与异地存储客户端 (Local/S3/SFTP/WebDAV)
│   │   ├── cron/                   # robfig/cron/v3 调度引擎与执行日志落库
│   │   ├── notify/                 # 阈值告警引擎与多通道通知推送
│   │   ├── cve/                    # 面板 Go BuildInfo + 宿主机软件包 OSV.dev CVE 扫描
│   │   ├── ai/                     # OpenAI API 兼容代理与模块上下文 Prompt 构建器
│   │   └── catalog/                # 实时上游版本目录抓取与缓存 (Docker Hub/GitHub/Node/uv/Go)
│   ├── agentcore/                  # Master 本机与远程 Agent 100% 共用的节点执行内核
│   │   ├── metrics/                # CPU/内存/负载/磁盘IO/网卡吞吐采集 (2s 采样)
│   │   ├── docker/                 # Docker Engine SDK、docker run 解析器、Compose 栈
│   │   ├── website/                # Nginx / OpenResty vhost 配置渲染、语法校验、重载
│   │   ├── dbclient/               # PostgreSQL / MySQL / Redis 管理与 dump/restore
│   │   ├── runtime/                # Node.js / Python (uv) / Go 多版本秒装、软链切换与 .venv
│   │   ├── files/                  # 高级文件管理（多标签编辑/双栏跨节点直传/Grep/远程拉取/回收站）
│   │   ├── forward/                # 极简 TCP/UDP 端口转发 (本机映射 + 复用 wg0 跨节点内网转发)
│   │   ├── wireguard/              # 原生内核 WireGuard 自动组网 (wgctrl-go + Netlink wg0)
│   │   ├── firewall/               # ufw / firewalld / nftables 统一规则适配器
│   │   ├── process/                # 进程列表/信号控制 + systemd 服务管理
│   │   ├── disk/                   # 挂载点、目录占用分析、垃圾扫描与安全清理
│   │   └── ssh/                    # 本地 PTY、authorized_keys、sshd_config 校验与修改
│   ├── provider/                   # 跨平台 OS 抽象接口
│   │   ├── provider_linux.go       # Linux 真实系统调用/CLI 适配器
│   │   └── provider_windows.go     # Windows 本地开发兼容与 Mock 实现
│   └── embedfs/                    # go:embed frontend/dist 静态资源挂载
├── pkg/
│   └── protocol/                   # Master <-> Agent 控制帧、RPC 请求/响应、流头定义
├── frontend/                       # React + Vite + Tailwind + shadcn/ui
├── deploy/
│   ├── install.sh                  # 一键安装/升级脚本
│   ├── panel-server.service        # systemd 服务单元
│   ├── panel-agent.service         # Agent systemd 服务单元
│   └── templates/                  # 内置容器应用模板 (YAML)
└── docs/
    └── ARCHITECTURE.md             # 本架构规范文档
```

---

## 2. 核心架构与网络链路

### 2.1 主控 + 轻量 Go Agent 多节点架构

所有节点操作统一走 `agentcore` 执行抽象：当请求头 `X-Node-ID` 为 `local`（或省略）时，主控直接进程内调用本地 `agentcore`；当 `X-Node-ID` 为远程节点 ID 时，主控通过 `NodeHub` 在对应节点已建立的 **出站 TLS/WSS WebSocket（支持自签证书 SHA-256 指纹钉扎与 `enroll_token` / 轮换密钥 `agent.secret` 鉴权）** 长连接上反向复用并发 RPC、终端 PTY 流与分块 `http_stream` / `ws_proxy` 请求，透明穿透 NAT/内网防火墙，无需在被控端开放面板业务端口（后续版本再按需平滑演进至独立 `mTLS + yamux` 传输层多路复用）。

```mermaid
flowchart LR
    UI["Browser UI (:18888)"] -->|"HTTPS / WSS + X-Node-ID"| GW["Master Gateway (panel-server)"]
    GW -->|"Auth / Vault / SQLite"| DB["SQLite WAL + AES-256-GCM Vault"]
    GW -->|"X-Node-ID = local"| LocalCore["In-Process agentcore"]
    GW -->|"X-Node-ID = node_x"| Hub["NodeHub (:19999 /ws/agent)"]
    Agent1["panel-agent A (NAT Ready)"] -->|"Outbound WSS/TLS WebSocket + http_stream"| Hub
    Agent2["panel-agent B (NAT Ready)"] -->|"Outbound WSS/TLS WebSocket + http_stream"| Hub
    Agent1 -->|"Executes RPC / PTY / File / Docker"| OS1["Remote Host A"]
    Agent2 -->|"Executes RPC / PTY / File / Docker"| OS2["Remote Host B"]
```

### 2.2 极简端口转发（复用 `wg0` 内核加密内网）

端口转发完全绑定在当前所选节点，只需 **监听端口 + 协议 + 目标 `IP:端口`**：转发到 `127.0.0.1` 或同网段地址为直接转发；当目标填写另一节点的 `wg0` 内网地址（如 `10.66.0.2:443`）时，自动经由内核态 WireGuard 加密通道跨节点直达，无需额外维护独立的应用层隧道引擎。

```mermaid
flowchart LR
    Client["Client"] -->|"TCP / UDP :listen_port"| NodeA["Node A (panel-agent forwarder)"]
    NodeA -->|"Target = 127.0.0.1:port"| LocalSvc["Local Service"]
    NodeA -->|"Target = 10.66.0.2:port (via wg0)"| NodeB["Node B (10.66.0.2) Service"]
```

### 2.3 原生内核 WireGuard 自动组网架构 (`wg0`)

采用 Linux 内核原生 WireGuard（通过 Go `wgctrl` 与 Netlink 零守护进程操控 `wg0` 网卡，内存开销几乎为 0），由 Master 自动担任控制面下发虚拟内网 IP（如 `10.66.0.0/24`）与节点公钥/Endpoint：
- **公网节点 Full-Mesh 直连**：具备公网 IP 的节点之间自动点对点直连（`UDP :51820`），跨节点 Nginx 反代、数据库内网互联及转发直走加密 `wg0`。
- **NAT 内网节点中继**：无公网 IP 的节点自动配置 `PersistentKeepalive=25` 连入主控 Hub（开启 `net.ipv4.ip_forward=1`），实现全网零感知互通。
- **管理员客户端接入**：一键生成标准 `.conf` 与二维码，本地 Windows/macOS/手机使用官方 WireGuard 客户端扫码即可访问全集群私有服务。

```mermaid
flowchart LR
    M["Master Hub 10.66.0.1 (198.51.100.10:51820)"] <-->|"Full-Mesh UDP P2P"| A1["Edge Node 10.66.0.2 (203.0.113.20:51820)"]
    NAT["NAT Node 10.66.0.3 (Behind NAT)"] -->|"Keepalive 25s -> Hub Relay"| M
    Client["Admin Client 10.66.0.201 (.conf / QR)"] -->|"WireGuard Client"| M
    M -.->|"wgctrl Netlink Sync"| OS_M["Private Services (10.66.0.x:5432 / :6379)"]
```

---

## 3. 安全体系与跨平台抽象

### 3.1 AES-256-GCM 凭据保险箱（Vault）

- **主密钥（Master Key）**：32 字节随机密钥，首次启动自动生成并持久化为 `master.key`（生产环境 `DATA_DIR/master.key` 权限 `0600`），支持通过环境变量 `PANEL_MASTER_KEY` 注入。
- **初始口令**：未指定 `PANEL_INIT_PASS` 时自动生成 128 位随机密码并写入 `DATA_DIR/init_admin.txt`（`0600`），不在日志或启动输出中打印明文。
- **密文格式**：`enc:v1:<base64(12B_nonce || ciphertext || 16B_tag)>`。
- **强加密范围**：TOTP 密钥、DNS API Key/Secret、ACME 账户私钥、TLS 证书私钥、SSH 私钥与密码、数据库密码、S3/SFTP/WebDAV 凭据、告警通道 Token、节点证书 CA 私钥、Compose 环境变量全部经 Vault 加密后落盘；API 响应一律脱敏为 `••••••••` 或仅返回变更状态。

### 3.2 认证、会话与高危操作护栏

1. **隐藏安全入口（Secret Entrance）**：支持配置 `/entrance/:code`；未携带有效入口 Cookie 且非合法 API/Agent 路由时，直接返回空 `404`（不返回跳转页或 Server 头指纹）。
2. **密码与防爆破**：使用 `Argon2id` 存储面板登录口令；登录接口按 `IP + username` 滑窗计数，连续失败 5 次锁定 15 分钟并写入 `security` 审计日志与触发通知告警。
3. **两步验证与可吊销会话**：密码校验通过后若开启 2FA，签发 3 分钟有效且绑定来源 IP 的一次性 `mfa_ticket`；支持校验 6 位 TOTP 动态码（含 `totp_last_step` 防重放）或一次性备用恢复码，设置页展示后端离线生成的 SVG 二维码（`qr_matrix`），创建服务端 `sessions` 记录并下发 `HttpOnly + SameSite=Strict` 会话 Cookie（或 Bearer Token），支持随时查看在线设备并单条吊销。
4. **高危操作与防失联保护**：
   - 删除数据库/业务库、删除站点、移除容器/Compose 编排、强杀系统进程、清空回收站、节点令牌轮换与整机升级等高危接口强制校验请求头 `X-Confirm-Action: true`。
   - **多节点与流式传输**：Hub 支持 `http_stream` 分块流式代理，S3 / WebDAV / 纯 Go SFTP v3 异地备份支持可选 AES-256-GCM 分块加密，日志分页查询与异步任务实时取消。
   - **SSH 防锁死校验**：关闭密码登录前强制校验目标主机当前用户 `~/.ssh/authorized_keys` 存在至少一条有效公钥；修改 `sshd` 端口时自动调用防火墙模块探测并提示/同步放行新端口。
   - **配置快照回滚与防火墙 15s 自动回退**：Nginx/sshd 等配置修改自动留存最近 5 版快照支持一键回滚；修改 `nftables`/`ufw` 规则支持 15 秒未收到前端确认自动回退旧规则。
   - **网站防扫源站**：支持开启默认 Catch-All 阻断规则（HTTP `return 444` + `ssl_reject_handshake on`），防止直接扫描公网 IP 泄露真实域名证书。
   - **文件回收站**：文件删除默认重命名移入节点隐藏目录 `.panel_trash` 并登记 `file_trash` 表，支持一键恢复或彻底清除。
   - **按需零预装**：Panel 默认不预装 Docker、Nginx/OpenResty、PostgreSQL、MySQL 或 Redis；按需使用时可自选引擎与版本一键安装或纳管已有实例。

### 3.3 Linux（生产）与 Windows（本地开发）抽象矩阵

`internal/provider` 通过平台接口屏蔽操作系统差异（编译标签 `linux` / `windows`），保证 Windows 本机可完整运行前后端联调。

| 能力模块 | Linux 生产实现 (`provider_linux.go`) | Windows 本地开发实现 (`provider_windows.go`) |
| :--- | :--- | :--- |
| **监控指标 (Metrics)** | `gopsutil` + `/proc/stat` / `/proc/loadavg` / `/proc/net/dev` | `gopsutil` Windows 真实指标（Load1/5/15 兼容模拟为 0.00 或队列深度） |
| **容器管理 (Docker)** | Docker Engine Unix Socket (`/var/run/docker.sock`) + `docker compose` | Docker Desktop Named Pipe (`//./pipe/docker_engine`) + `docker compose` |
| **Web / Nginx** | 读写 `/etc/nginx` 或 `/usr/local/openresty/nginx`，调用 `nginx -t` / `reload` | 沙箱目录 `./data/mock/nginx/` 渲染配置，内置结构化语法检查 Mock |
| **防火墙 (Firewall)** | 自动探测 `nft` / `ufw` / `firewall-cmd` 并统一下发/读取规则 | 本地内存 + JSON 状态文件 Mock 规则增删查与监听端口探测 |
| **进程与服务** | `/proc` 遍历 + `syscall.Kill` + `systemctl` | `gopsutil` 进程遍历 + Windows 进程终止 + 模拟 Service 列表 |
| **SSH / 终端 PTY** | `creack/pty` 启动本地 `/bin/bash` + 读写 `/etc/ssh/sshd_config` | `ConPTY` / PowerShell 子进程包装 + 沙箱 `sshd_config` 模拟 |
| **端口转发** | Go 高性能零拷贝转发 / `nftables` DNAT（目标 `10.66.0.x` 自动走 `wg0`） | Go 用户态 TCP/UDP 本地端口转发 |
| **WireGuard 组网 (`wg0`)** | 内核 `wireguard` 模块 + `wgctrl` / Netlink 操控 + `nftables` 放行 `UDP 51820` | 拓扑分配、密钥生成、`.conf`/二维码导出与 Mock 节点状态联调 |
| **磁盘分析与清理** | `statfs` + 并发目录树扫描 + 清理 `/var/log/journal` / 包缓存 / 悬空镜像 | 目录树扫描 + 仅限沙箱/临时目录清理（禁止误删系统盘） |

---

## 4. 完整 SQLite 数据库 Schema（34 张表，`PRAGMA user_version = 2`）

连接启动强制开启：`PRAGMA journal_mode=WAL;`、`PRAGMA busy_timeout=5000;`、`PRAGMA foreign_keys=ON;`、`PRAGMA synchronous=NORMAL;`，并包含升级前 WAL 安全备份与 `monitor_checks` 历史拨测记录表。标有 `[AES-GCM]` 的列必须经过 Vault 加密存储。

### 4.1 鉴权与全局配置域（4 张）

```sql
CREATE TABLE users (
    id              TEXT PRIMARY KEY,
    username        TEXT NOT NULL UNIQUE,
    password_hash   TEXT NOT NULL,          -- Argon2id
    totp_secret_enc TEXT DEFAULT '',        -- [AES-GCM]
    totp_enabled    INTEGER NOT NULL DEFAULT 0,
    failed_attempts INTEGER NOT NULL DEFAULT 0,
    locked_until    INTEGER NOT NULL DEFAULT 0,
    last_login_at   INTEGER NOT NULL DEFAULT 0,
    last_login_ip   TEXT DEFAULT '',
    created_at      INTEGER NOT NULL,
    updated_at      INTEGER NOT NULL
);

CREATE TABLE sessions (
    id           TEXT PRIMARY KEY,
    user_id      TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    token_hash   TEXT NOT NULL UNIQUE,      -- SHA-256 of session token
    ip           TEXT NOT NULL,
    user_agent   TEXT DEFAULT '',
    expires_at   INTEGER NOT NULL,
    last_seen_at INTEGER NOT NULL,
    created_at   INTEGER NOT NULL
);
CREATE INDEX idx_sessions_user ON sessions(user_id);

CREATE TABLE settings (
    key          TEXT PRIMARY KEY,          -- panel_name, network_region ('global'|'cn'), outbound_proxy, entrance_code, ip_whitelist_json...
    value        TEXT NOT NULL,             -- [AES-GCM] when is_encrypted = 1
    is_encrypted INTEGER NOT NULL DEFAULT 0,
    updated_at   INTEGER NOT NULL
);

CREATE TABLE api_tokens (
    id               TEXT PRIMARY KEY,
    user_id          TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    name             TEXT NOT NULL,
    token_prefix     TEXT NOT NULL,
    token_hash       TEXT NOT NULL UNIQUE,
    scopes_json      TEXT NOT NULL DEFAULT '["*"]',
    allowed_ips_json TEXT NOT NULL DEFAULT '[]',
    expires_at       INTEGER NOT NULL DEFAULT 0,
    last_used_at     INTEGER NOT NULL DEFAULT 0,
    created_at       INTEGER NOT NULL
);
```

### 4.2 多节点与监控指标域（2 张）

```sql
CREATE TABLE nodes (
    id               TEXT PRIMARY KEY,      -- 固定 'local' 为主控本机，远程节点使用 UUID/ULID
    name             TEXT NOT NULL UNIQUE,
    is_local         INTEGER NOT NULL DEFAULT 0,
    public_ip        TEXT DEFAULT '',
    agent_port       INTEGER NOT NULL DEFAULT 0,
    region_mode      TEXT NOT NULL DEFAULT 'inherit', -- inherit | global | cn
    os               TEXT DEFAULT '',
    arch             TEXT DEFAULT '',
    kernel_version   TEXT DEFAULT '',
    agent_version    TEXT DEFAULT '',
    enroll_token_hash TEXT DEFAULT '',      -- 一次性注册令牌哈希
    cert_serial      TEXT DEFAULT '',
    cert_fingerprint TEXT DEFAULT '',
    status           TEXT NOT NULL DEFAULT 'offline', -- online | offline | pending
    latency_ms       INTEGER NOT NULL DEFAULT 0,
    tags_json        TEXT DEFAULT '[]',
    last_seen_at     INTEGER NOT NULL DEFAULT 0,
    created_at       INTEGER NOT NULL,
    updated_at       INTEGER NOT NULL
);

CREATE TABLE metric_points (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    node_id         TEXT NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
    ts              INTEGER NOT NULL,       -- Unix 秒级时间戳（原始 10s 聚合 / 历史降采样）
    cpu_pct         REAL NOT NULL,
    mem_pct         REAL NOT NULL,
    mem_used_bytes  INTEGER NOT NULL,
    mem_total_bytes INTEGER NOT NULL,
    load1           REAL NOT NULL,
    load5           REAL NOT NULL,
    load15          REAL NOT NULL,
    net_rx_bps      INTEGER NOT NULL,
    net_tx_bps      INTEGER NOT NULL,
    disk_read_bps   INTEGER NOT NULL,
    disk_write_bps  INTEGER NOT NULL
);
CREATE INDEX idx_metrics_node_ts ON metric_points(node_id, ts);
```

### 4.3 容器与应用商店域（2 张）

```sql
CREATE TABLE app_templates (
    id              TEXT PRIMARY KEY,
    slug            TEXT NOT NULL UNIQUE,
    name            TEXT NOT NULL,
    category        TEXT NOT NULL,          -- database | proxy | runtime | tool
    version         TEXT NOT NULL,
    compose_yaml    TEXT NOT NULL,
    env_schema_json TEXT NOT NULL DEFAULT '[]',
    is_builtin      INTEGER NOT NULL DEFAULT 0,
    source_url      TEXT DEFAULT '',
    created_at      INTEGER NOT NULL,
    updated_at      INTEGER NOT NULL
);

CREATE TABLE compose_stacks (
    id            TEXT PRIMARY KEY,
    node_id       TEXT NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
    name          TEXT NOT NULL,
    work_dir      TEXT NOT NULL,
    template_slug TEXT DEFAULT '',
    compose_yaml  TEXT NOT NULL,
    env_enc       TEXT DEFAULT '',          -- [AES-GCM] 原始 .env 文件全文 (落盘 0600)
    status        TEXT NOT NULL DEFAULT 'stopped', -- running | partial | stopped | error
    created_at    INTEGER NOT NULL,
    updated_at    INTEGER NOT NULL,
    UNIQUE(node_id, name)
);
```

### 4.4 网站、ACME 证书与 DNS 域（4 张）

```sql
CREATE TABLE dns_accounts (
    id              TEXT PRIMARY KEY,
    name            TEXT NOT NULL,
    provider        TEXT NOT NULL,          -- cloudflare | dnspod | alidns
    credentials_enc TEXT NOT NULL,          -- [AES-GCM] API Token / SecretId+Key JSON
    created_at      INTEGER NOT NULL,
    updated_at      INTEGER NOT NULL
);

CREATE TABLE acme_accounts (
    id                TEXT PRIMARY KEY,
    email             TEXT NOT NULL,
    ca_provider       TEXT NOT NULL,        -- letsencrypt | zerossl
    private_key_enc   TEXT NOT NULL,        -- [AES-GCM]
    registration_json TEXT NOT NULL,
    eab_kid           TEXT DEFAULT '',
    created_at        INTEGER NOT NULL
);

CREATE TABLE certificates (
    id              TEXT PRIMARY KEY,
    primary_domain  TEXT NOT NULL,
    domains_json    TEXT NOT NULL,          -- ["example.com", "*.example.com"]
    source          TEXT NOT NULL,          -- acme | upload
    challenge_type  TEXT NOT NULL,          -- dns01 | http01 | manual
    acme_account_id TEXT REFERENCES acme_accounts(id) ON DELETE SET NULL,
    dns_account_id  TEXT REFERENCES dns_accounts(id) ON DELETE SET NULL,
    cert_pem        TEXT NOT NULL,
    key_pem_enc     TEXT NOT NULL,          -- [AES-GCM]
    issuer          TEXT DEFAULT '',
    not_before      INTEGER NOT NULL DEFAULT 0,
    not_after       INTEGER NOT NULL DEFAULT 0,
    auto_renew      INTEGER NOT NULL DEFAULT 1,
    renew_status    TEXT NOT NULL DEFAULT 'ok', -- ok | pending | failed
    renew_error     TEXT DEFAULT '',
    created_at      INTEGER NOT NULL,
    updated_at      INTEGER NOT NULL
);

CREATE TABLE websites (
    id                 TEXT PRIMARY KEY,
    node_id            TEXT NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
    name               TEXT NOT NULL,
    domains_json       TEXT NOT NULL,       -- ["a.com", "www.a.com"]
    engine             TEXT NOT NULL DEFAULT 'nginx', -- nginx | openresty
    site_type          TEXT NOT NULL,       -- proxy | static | custom
    listen_ports_json  TEXT NOT NULL DEFAULT '[80]',
    root_dir           TEXT DEFAULT '',
    proxy_target       TEXT DEFAULT '',
    websocket_enabled  INTEGER NOT NULL DEFAULT 1,
    cert_id            TEXT REFERENCES certificates(id) ON DELETE SET NULL,
    https_enabled      INTEGER NOT NULL DEFAULT 0,
    force_https        INTEGER NOT NULL DEFAULT 0,
    http2_enabled      INTEGER NOT NULL DEFAULT 1,
    http3_enabled      INTEGER NOT NULL DEFAULT 0,
    access_log_enabled INTEGER NOT NULL DEFAULT 1,
    custom_conf        TEXT DEFAULT '',
    vhost_path         TEXT NOT NULL,
    enabled            INTEGER NOT NULL DEFAULT 1,
    status             TEXT NOT NULL DEFAULT 'active',
    created_at         INTEGER NOT NULL,
    updated_at         INTEGER NOT NULL
);
```

### 4.5 数据库与异地备份域（4 张）

```sql
CREATE TABLE db_servers (
    id                 TEXT PRIMARY KEY,
    node_id            TEXT NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
    name               TEXT NOT NULL,
    engine             TEXT NOT NULL,       -- postgres | mysql | redis
    deploy_mode        TEXT NOT NULL,       -- container | external
    container_id       TEXT DEFAULT '',
    host               TEXT NOT NULL,
    port               INTEGER NOT NULL,
    admin_user         TEXT DEFAULT '',
    admin_password_enc TEXT DEFAULT '',     -- [AES-GCM]
    status             TEXT NOT NULL DEFAULT 'unknown',
    created_at         INTEGER NOT NULL,
    updated_at         INTEGER NOT NULL
);

CREATE TABLE db_databases (
    id           TEXT PRIMARY KEY,
    server_id    TEXT NOT NULL REFERENCES db_servers(id) ON DELETE CASCADE,
    db_name      TEXT NOT NULL,
    username     TEXT DEFAULT '',
    password_enc TEXT DEFAULT '',           -- [AES-GCM]
    charset      TEXT DEFAULT 'utf8mb4',
    remark       TEXT DEFAULT '',
    created_at   INTEGER NOT NULL,
    UNIQUE(server_id, db_name)
);

CREATE TABLE storage_targets (
    id         TEXT PRIMARY KEY,
    name       TEXT NOT NULL UNIQUE,
    type       TEXT NOT NULL,               -- local | s3 | sftp | webdav
    config_enc TEXT NOT NULL,               -- [AES-GCM] Endpoint/Bucket/AK/SK/Path JSON
    is_default INTEGER NOT NULL DEFAULT 0,
    status     TEXT NOT NULL DEFAULT 'unknown',
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL
);

CREATE TABLE backup_records (
    id           TEXT PRIMARY KEY,
    node_id      TEXT NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
    category     TEXT NOT NULL,             -- postgres | mysql | redis | website | directory | panel
    source_id    TEXT DEFAULT '',
    source_name  TEXT NOT NULL,
    storage_id   TEXT NOT NULL REFERENCES storage_targets(id) ON DELETE RESTRICT,
    object_path  TEXT NOT NULL,
    size_bytes   INTEGER NOT NULL DEFAULT 0,
    sha256       TEXT DEFAULT '',
    is_encrypted INTEGER NOT NULL DEFAULT 0,
    status       TEXT NOT NULL,             -- running | success | failed
    error_msg    TEXT DEFAULT '',
    started_at   INTEGER NOT NULL,
    finished_at  INTEGER NOT NULL DEFAULT 0,
    created_at   INTEGER NOT NULL
);
CREATE INDEX idx_backups_cat_time ON backup_records(category, created_at DESC);
```

### 4.6 网络（转发隧道 + WireGuard 组网）、SSH 与文件回收站域（6 张）

> **注**：防火墙规则以目标主机实时内核状态（`nftables`/`ufw`/`firewalld`）作为唯一真实源（Source of Truth），Master 不做冗余规则库缓存，防止与终端手动变更脱节。

```sql
CREATE TABLE forward_rules (
    id             TEXT PRIMARY KEY,
    entry_node_id  TEXT NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
    listen_port    INTEGER NOT NULL,
    protocol       TEXT NOT NULL,           -- tcp | udp | tcp+udp
    target_node_id TEXT REFERENCES nodes(id) ON DELETE CASCADE, -- 跨节点转发目标，为空则直连外部/本机
    target_addr    TEXT NOT NULL,           -- 如 127.0.0.1:443（跨节点时自动经目标 wg0 IP 转发）
    auto_firewall  INTEGER NOT NULL DEFAULT 1,
    enabled        INTEGER NOT NULL DEFAULT 1,
    rx_bytes       INTEGER NOT NULL DEFAULT 0,
    tx_bytes       INTEGER NOT NULL DEFAULT 0,
    remark         TEXT DEFAULT '',
    created_at     INTEGER NOT NULL,
    updated_at     INTEGER NOT NULL,
    UNIQUE(entry_node_id, protocol, listen_port)
);

CREATE TABLE runtime_venvs (
    id             TEXT PRIMARY KEY,
    node_id        TEXT NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
    lang           TEXT NOT NULL DEFAULT 'python',
    venv_path      TEXT NOT NULL,
    version        TEXT NOT NULL,
    created_at     INTEGER NOT NULL,
    UNIQUE(node_id, venv_path)
);

CREATE TABLE ssh_keys (
    id              TEXT PRIMARY KEY,
    name            TEXT NOT NULL UNIQUE,
    algorithm       TEXT NOT NULL,          -- ed25519 | rsa4096
    public_key      TEXT NOT NULL,
    private_key_enc TEXT NOT NULL,          -- [AES-GCM]
    passphrase_enc  TEXT DEFAULT '',        -- [AES-GCM]
    fingerprint     TEXT NOT NULL,
    created_at      INTEGER NOT NULL
);

CREATE TABLE ssh_hosts (
    id                TEXT PRIMARY KEY,
    name              TEXT NOT NULL,
    group_name        TEXT DEFAULT 'default',
    host              TEXT NOT NULL,
    port              INTEGER NOT NULL DEFAULT 22,
    username          TEXT NOT NULL DEFAULT 'root',
    auth_type         TEXT NOT NULL,        -- key | password
    ssh_key_id        TEXT REFERENCES ssh_keys(id) ON DELETE SET NULL,
    password_enc      TEXT DEFAULT '',      -- [AES-GCM]
    last_connected_at INTEGER NOT NULL DEFAULT 0,
    remark            TEXT DEFAULT '',
    created_at        INTEGER NOT NULL,
    updated_at        INTEGER NOT NULL
);

CREATE TABLE file_trash (
    id            TEXT PRIMARY KEY,
    node_id       TEXT NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
    original_path TEXT NOT NULL,
    trash_token   TEXT NOT NULL UNIQUE,     -- .panel_trash 下实际文件名
    is_dir        INTEGER NOT NULL DEFAULT 0,
    size_bytes    INTEGER NOT NULL DEFAULT 0,
    deleted_by    TEXT NOT NULL,
    deleted_at    INTEGER NOT NULL
);
CREATE INDEX idx_trash_node_time ON file_trash(node_id, deleted_at DESC);

CREATE TABLE wg_networks (
    id             TEXT PRIMARY KEY,
    interface_name TEXT NOT NULL DEFAULT 'wg0',
    cidr           TEXT NOT NULL DEFAULT '10.66.0.0/24',
    listen_port    INTEGER NOT NULL DEFAULT 51820,
    hub_node_id    TEXT NOT NULL REFERENCES nodes(id) ON DELETE RESTRICT,
    mtu            INTEGER NOT NULL DEFAULT 1420,
    auto_firewall  INTEGER NOT NULL DEFAULT 1,
    enabled        INTEGER NOT NULL DEFAULT 1,
    updated_at     INTEGER NOT NULL
);

CREATE TABLE wg_peers (
    id                TEXT PRIMARY KEY,
    network_id        TEXT NOT NULL REFERENCES wg_networks(id) ON DELETE CASCADE,
    peer_type         TEXT NOT NULL,        -- node | client
    node_id           TEXT REFERENCES nodes(id) ON DELETE CASCADE,
    name              TEXT NOT NULL,
    overlay_ip        TEXT NOT NULL UNIQUE, -- 如 10.66.0.1 / 10.66.0.201
    public_key        TEXT NOT NULL,
    private_key_enc   TEXT NOT NULL,        -- [AES-GCM]
    preshared_key_enc TEXT DEFAULT '',      -- [AES-GCM]
    endpoint          TEXT DEFAULT '',      -- 如 198.51.100.10:51820
    is_nat            INTEGER NOT NULL DEFAULT 0,
    keepalive_sec     INTEGER NOT NULL DEFAULT 25,
    allowed_ips_json  TEXT NOT NULL DEFAULT '[]',
    rx_bytes          INTEGER NOT NULL DEFAULT 0,
    tx_bytes          INTEGER NOT NULL DEFAULT 0,
    last_handshake_at INTEGER NOT NULL DEFAULT 0,
    enabled           INTEGER NOT NULL DEFAULT 1,
    created_at        INTEGER NOT NULL,
    updated_at        INTEGER NOT NULL
);
```

### 4.7 计划任务、告警通知、异步任务、CVE/AI 与审计日志域（10 张）

```sql
CREATE TABLE cron_jobs (
    id              TEXT PRIMARY KEY,
    node_id         TEXT NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
    name            TEXT NOT NULL,
    job_type        TEXT NOT NULL,          -- shell | db_backup | site_backup | dir_backup | url_check | disk_clean | log_rotate
    cron_expr       TEXT NOT NULL,
    payload_json    TEXT NOT NULL,
    storage_id      TEXT REFERENCES storage_targets(id) ON DELETE SET NULL,
    retention_count INTEGER NOT NULL DEFAULT 7,
    timeout_sec     INTEGER NOT NULL DEFAULT 1800,
    alert_on_fail   INTEGER NOT NULL DEFAULT 1,
    enabled         INTEGER NOT NULL DEFAULT 1,
    last_run_at     INTEGER NOT NULL DEFAULT 0,
    last_status     TEXT DEFAULT '',
    next_run_at     INTEGER NOT NULL DEFAULT 0,
    created_at      INTEGER NOT NULL,
    updated_at      INTEGER NOT NULL
);

CREATE TABLE cron_job_runs (
    id           TEXT PRIMARY KEY,
    job_id       TEXT NOT NULL REFERENCES cron_jobs(id) ON DELETE CASCADE,
    trigger_type TEXT NOT NULL,             -- schedule | manual
    started_at   INTEGER NOT NULL,
    finished_at  INTEGER NOT NULL DEFAULT 0,
    duration_ms  INTEGER NOT NULL DEFAULT 0,
    exit_code    INTEGER NOT NULL DEFAULT 0,
    status       TEXT NOT NULL,             -- running | success | failed | timeout
    output_log   TEXT DEFAULT ''
);
CREATE INDEX idx_job_runs ON cron_job_runs(job_id, started_at DESC);

CREATE TABLE notify_channels (
    id                     TEXT PRIMARY KEY,
    name                   TEXT NOT NULL,
    channel_type           TEXT NOT NULL,   -- telegram | bark | email | webhook
    config_enc             TEXT NOT NULL,   -- [AES-GCM] TG BotToken+ChatID / Bark Server+Key / SMTP / HTTP POST Webhook JSON
    subscribed_events_json TEXT NOT NULL,   -- ["alert","uptime","cert","backup","security","cron","ddns"]（兼容 alert_metric/node_offline 等旧别名）
    enabled                INTEGER NOT NULL DEFAULT 1,
    created_at             INTEGER NOT NULL,
    updated_at             INTEGER NOT NULL
);

CREATE TABLE alert_rules (
    id                TEXT PRIMARY KEY,
    node_id           TEXT NOT NULL,        -- '*' 表示全部节点或指定 node_id
    metric_type       TEXT NOT NULL,        -- cpu | mem | disk | load | node_offline
    threshold         REAL NOT NULL,
    duration_sec      INTEGER NOT NULL DEFAULT 60,
    cooldown_sec      INTEGER NOT NULL DEFAULT 1800,
    enabled           INTEGER NOT NULL DEFAULT 1,
    last_triggered_at INTEGER NOT NULL DEFAULT 0,
    created_at        INTEGER NOT NULL
);

CREATE TABLE audit_logs (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id     TEXT DEFAULT '',
    username    TEXT DEFAULT '',
    category    TEXT NOT NULL,              -- auth | operation | security
    node_id     TEXT DEFAULT '',
    module      TEXT NOT NULL,              -- container | website | file | ssh | firewall | setting...
    action      TEXT NOT NULL,              -- create | delete | exec | login_fail...
    target      TEXT DEFAULT '',
    ip          TEXT NOT NULL,
    user_agent  TEXT DEFAULT '',
    status_code INTEGER NOT NULL,
    latency_ms  INTEGER NOT NULL,
    detail_json TEXT DEFAULT '{}',
    created_at  INTEGER NOT NULL
);
CREATE INDEX idx_audit_created ON audit_logs(created_at DESC);

CREATE TABLE async_tasks (
    id          TEXT PRIMARY KEY,
    node_id     TEXT NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
    task_type   TEXT NOT NULL,              -- install_engine | docker_pull | backup | agent_upgrade
    title       TEXT NOT NULL,
    status      TEXT NOT NULL,              -- running | done | failed
    log_text    TEXT DEFAULT '',
    started_at  INTEGER NOT NULL,
    finished_at INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE config_snapshots (
    id          TEXT PRIMARY KEY,
    node_id     TEXT NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
    target_path TEXT NOT NULL,
    content     TEXT NOT NULL,
    created_by  TEXT NOT NULL,
    created_at  INTEGER NOT NULL
);
CREATE INDEX idx_snap_node_path ON config_snapshots(node_id, target_path, created_at DESC);

CREATE TABLE docker_registries (
    id              TEXT PRIMARY KEY,
    name            TEXT NOT NULL UNIQUE,
    registry_url    TEXT NOT NULL,
    username        TEXT DEFAULT '',
    password_enc    TEXT DEFAULT '',        -- [AES-GCM]
    is_mirror       INTEGER NOT NULL DEFAULT 0,
    created_at      INTEGER NOT NULL
);

CREATE TABLE cve_scans (
    id             TEXT PRIMARY KEY,
    node_id        TEXT NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
    scope          TEXT NOT NULL,           -- panel | os
    total_packages INTEGER NOT NULL DEFAULT 0,
    vuln_count     INTEGER NOT NULL DEFAULT 0,
    high_count     INTEGER NOT NULL DEFAULT 0,
    findings_json  TEXT NOT NULL DEFAULT '[]',
    scanned_at     INTEGER NOT NULL
);

CREATE TABLE ai_providers (
    id          TEXT PRIMARY KEY,
    name        TEXT NOT NULL,
    base_url    TEXT NOT NULL,              -- 任意 OpenAI 兼容端点，如 https://api.deepseek.com/v1
    api_key_enc TEXT NOT NULL,              -- [AES-GCM]
    model       TEXT NOT NULL,
    is_default  INTEGER NOT NULL DEFAULT 0,
    enabled     INTEGER NOT NULL DEFAULT 1,
    updated_at  INTEGER NOT NULL
);
```

---

## 5. 完整 RESTful + WebSocket API 规范

### 5.1 全局协议约定

- **接口前缀**：REST `/api/v1/...`｜WebSocket `/ws/v1/...`｜Agent 注册通道 `/ws/agent`（运行在 `:19999`）。
- **请求头**：
  - `Authorization: Bearer <token>`（或自动携带 `HttpOnly` Cookie `panel_sid`）。
  - `X-Node-ID: <local|node_id>`：指定指令路由节点，默认 `local`。
  - `X-Confirm-Action: true`：高危变更/删除接口二次确认标识。
- **统一响应体**：

```json
{
  "code": 0,
  "data": {},
  "message": "ok"
}
```

- **分页响应结构**：`{ "items": [], "total": 0, "page": 1, "page_size": 20 }`。
- **核心错误码**：`0` 成功，`40001` 参数/语法校验失败，`40101` 未认证或会话已吊销，`40102` 需完成 2FA 验证，`40301` 账户锁定或缺少高危确认，`40404` 节点/资源不存在，`50201` 远程 Agent 离线或通道超时。

### 5.2 鉴权、安全入口与多节点（Auth & Nodes）

| 方法 | 路径 | 说明 |
| :--- | :--- | :--- |
| `GET` | `/entrance/:code` | 校验安全入口码并种下入口 Cookie，未命中入口返回空 `404` |
| `POST` | `/api/v1/auth/login` | 用户名 + 密码登录（返回会话，或返回 `require_2fa: true` + `mfa_ticket`） |
| `POST` | `/api/v1/auth/2fa/verify` | 提交 `mfa_ticket` 与 6 位 TOTP 动态码完成登录 |
| `POST` | `/api/v1/auth/logout` | 注销并吊销当前服务端 Session |
| `GET` | `/api/v1/auth/me` | 获取当前登录用户、2FA 状态与全局设置摘要 |
| `POST` | `/api/v1/auth/2fa/setup` | 生成 TOTP 密钥与 `otpauth://` 二维码 URI |
| `POST` | `/api/v1/auth/2fa/enable` | 验证首枚动态码并正式启用 2FA |
| `POST` | `/api/v1/auth/2fa/disable` | 校验当前密码 + 2FA 码后关闭 2FA |
| `GET` | `/api/v1/auth/sessions` | 查询全部在线会话（IP、UA、最后活跃时间） |
| `DELETE` | `/api/v1/auth/sessions/:id` | 强制踢下线指定会话 |
| `GET/POST/DELETE` | `/api/v1/auth/api-keys` | 签发与吊销个人 API Key（支持作用域与 IP 限制，供 CI/CD Webhook 调用） |
| `GET` | `/api/v1/nodes` | 节点列表（含在线状态、延迟、OS/架构、CPU/Mem 快照） |
| `POST` | `/api/v1/nodes` | 创建待接入节点，生成一次性注册 Token 与单行安装命令 |
| `POST` | `/api/v1/nodes/upgrade-all` | 向全部在线节点推送新版本 `panel-agent` 并校验 SHA-256 平滑升级 |
| `PUT` | `/api/v1/nodes/:id` | 修改节点名称、标签、公网入口 IP |
| `DELETE` | `/api/v1/nodes/:id` | 解绑节点并吊销其接入令牌与会话（需 `X-Confirm-Action`） |
| `GET` | `/api/v1/agent/install.sh` | 动态生成 `panel-agent` 一键安装脚本（含 SPKI 证书钉扎与 SHA-256 校验） |
| `GET` | `/ws/agent` | Agent TLS/WSS（可选 SHA-256 指纹钉扎）WebSocket 多路流接入端点 |

### 5.3 首页监控大屏（Metrics）

| 方法 | 路径 | 说明 |
| :--- | :--- | :--- |
| `GET` | `/api/v1/metrics/overview` | 当前节点主机信息、CPU、内存、Load、网卡、磁盘、运行时间快照 |
| `GET` | `/api/v1/metrics/history` | 查询历史指标序列（`?range=1h\|6h\|24h\|7d`） |
| `GET` | `/ws/v1/metrics/live` | 2 秒级实时监控曲线 WebSocket 推送流（支持 `?node_id=`） |

### 5.4 容器、一键 `docker run`、Compose 与应用商店

| 方法 | 路径 | 说明 |
| :--- | :--- | :--- |
| `GET` | `/api/v1/docker/containers` | 容器列表（状态、镜像、端口映射、CPU/Mem 占比） |
| `POST` | `/api/v1/docker/containers` | 结构化表单创建并启动容器（详见下方 `ContainerCreateSpec`） |
| `POST` | `/api/v1/docker/containers/:id/recreate` | 基于修改后的 `ContainerCreateSpec` 重建容器 |
| `POST` | `/api/v1/docker/containers/:id/:action` | 容器生命周期控制（`start \| stop \| restart \| pause \| unpause`） |
| `DELETE` | `/api/v1/docker/containers/:id` | 删除容器（支持 `?force=1&remove_volumes=0`，需 `X-Confirm-Action`） |
| `POST` | `/api/v1/docker/run/parse` | 将粘贴的 `docker run ...` 命令行解析为 `ContainerCreateSpec` 表单预览 |
| `POST` | `/api/v1/docker/run/exec` | 执行一键 `docker run`（表单结构或原始命令），流式返回拉取与创建结果 |
| `GET` | `/ws/v1/docker/containers/:id/logs` | 实时查看/搜索容器 stdout/stderr 日志 |
| `GET` | `/ws/v1/docker/containers/:id/exec` | 容器交互式 Exec 终端（`/bin/sh` 或 `/bin/bash`） |
| `GET` | `/api/v1/docker/stacks` | Compose 编排栈列表 |
| `POST` | `/api/v1/docker/stacks` | 新建 Compose 栈（YAML + 加密 `.env`）并支持立即拉起 |
| `PUT` | `/api/v1/docker/stacks/:id` | 更新 Compose YAML 与环境变量 |
| `POST` | `/api/v1/docker/stacks/:id/:action` | 编排控制（`up \| down \| restart \| pull`） |
| `DELETE` | `/api/v1/docker/stacks/:id` | 停止并删除 Compose 栈（需 `X-Confirm-Action`） |
| `GET` | `/ws/v1/docker/stacks/:id/logs` | Compose 栈聚合实时日志流 |
| `GET` | `/api/v1/apps/templates` | 获取默认内置与自定义应用模板列表 |
| `POST` | `/api/v1/apps/templates` | 新增/导入自定义应用模板（支持后续扩展） |
| `DELETE` | `/api/v1/apps/templates/:id` | 删除自定义应用模板 |
| `POST` | `/api/v1/apps/install` | 从应用模板一键实例化为 Compose 栈并启动 |
| `GET` | `/api/v1/docker/images` | 镜像列表 |
| `POST` | `/api/v1/docker/images/pull` | 拉取指定镜像（SSE/流式进度） |
| `DELETE` | `/api/v1/docker/images/:id` | 删除镜像 |
| `POST` | `/api/v1/docker/prune` | 一键清理悬空镜像、未用网络与构建缓存 |
| `GET` | `/api/v1/docker/volumes` | 数据卷列表 |
| `DELETE` | `/api/v1/docker/volumes/:name` | 删除数据卷 |
| `GET` | `/api/v1/docker/networks` | Docker 网络列表 |
| `POST` | `/api/v1/docker/networks` | 创建 Docker 网络（bridge / macvlan） |
| `DELETE` | `/api/v1/docker/networks/:id` | 删除 Docker 网络 |
| `GET/POST/DELETE` | `/api/v1/docker/registries` | 镜像加速源（`daemon.json`）与私有仓库加密凭据管理 |

**`ContainerCreateSpec` 结构化容器创建契约**（`POST /api/v1/docker/containers` 与 `POST /api/v1/docker/run/parse` 双向复用）：

```json
{
  "name": "web-gateway",
  "image": "openresty/openresty:alpine",
  "force_pull": false,
  "auto_remove": false,
  "publish_all_ports": false,
  "ports": [
    { "host_ip": "0.0.0.0", "host_port": 8080, "container_port": 80, "protocol": "tcp" }
  ],
  "networks": [
    { "network": "bridge", "mac_address": "", "ipv4": "", "ipv6": "" }
  ],
  "mounts": [
    { "type": "bind", "source": "/opt/panel/www", "target": "/usr/share/nginx/html", "read_only": false }
  ],
  "extra_hosts": [
    { "hostname": "pg.internal", "ip": "10.66.0.1" }
  ],
  "entrypoint": [],
  "command": [],
  "working_dir": "",
  "user": "",
  "open_stdin": false,
  "tty": true,
  "privileged": false,
  "resources": { "nano_cpus": 0, "cpu_shares": 1024, "memory_bytes": 0, "shm_size_bytes": 67108864 },
  "env": ["TZ=Asia/Shanghai"],
  "labels": { "managed-by": "panel" },
  "restart_policy": { "name": "unless-stopped", "maximum_retry_count": 5 }
}
```

### 5.5 网站（Nginx/OpenResty）、ACME 证书与 DNS

| 方法 | 路径 | 说明 |
| :--- | :--- | :--- |
| `GET` | `/api/v1/websites` | 站点列表（域名、类型、引擎、HTTPS 到期倒计时、状态） |
| `POST` | `/api/v1/websites/engine/install` | 按需选择 `nginx` / `openresty` 及指定版本异步安装（或卸载） |
| `POST` | `/api/v1/websites/default-block` | 启停防扫源站（未绑定域名 HTTP 444 + `ssl_reject_handshake on`） |
| `POST` | `/api/v1/websites` | 创建站点（反向代理 / 静态站点 / 自定义配置），自动生成 vhost 并校验 |
| `GET` | `/api/v1/websites/:id` | 获取站点详情与完整配置文本 |
| `PUT` | `/api/v1/websites/:id` | 更新站点配置、绑定证书、强制 HTTPS、HTTP/2/3、WebSocket |
| `DELETE` | `/api/v1/websites/:id` | 删除站点配置并重载（需 `X-Confirm-Action`） |
| `POST` | `/api/v1/websites/:id/toggle` | 启停站点 |
| `POST` | `/api/v1/websites/nginx/test` | 执行 `nginx -t` / `openresty -t` 语法检查 |
| `POST` | `/api/v1/websites/nginx/reload` | 平滑重载 Nginx / OpenResty |
| `GET` | `/ws/v1/websites/:id/logs` | 实时查看站点 access.log / error.log |
| `GET` | `/api/v1/certs/acme-accounts` | ACME 注册账户列表 |
| `POST` | `/api/v1/certs/acme-accounts` | 注册 Let's Encrypt / ZeroSSL 账户 |
| `DELETE` | `/api/v1/certs/acme-accounts/:id` | 删除 ACME 账户 |
| `GET` | `/api/v1/certs` | SSL 证书列表（签发商、域名 SAN、到期时间、自动续签状态） |
| `POST` | `/api/v1/certs` | 申请 ACME 证书（支持 DNS-01 泛域名 / HTTP-01） |
| `POST` | `/api/v1/certs/upload` | 手动上传托管 PEM 证书与私钥 |
| `POST` | `/api/v1/certs/:id/renew` | 立即触发单张证书续签 |
| `DELETE` | `/api/v1/certs/:id` | 删除证书（需 `X-Confirm-Action`） |
| `GET` | `/api/v1/dns/accounts` | DNS 凭据列表（Cloudflare / DNSPod / 阿里云） |
| `POST` | `/api/v1/dns/accounts` | 添加 DNS 账号并加密存储 API Key |
| `PUT` | `/api/v1/dns/accounts/:id` | 更新 DNS 凭据 |
| `DELETE` | `/api/v1/dns/accounts/:id` | 删除 DNS 账号 |
| `GET` | `/api/v1/dns/accounts/:id/zones` | 拉取账号下托管域名列表 |
| `GET` | `/api/v1/dns/accounts/:id/zones/:zone/records` | 查询域名 DNS 解析记录（A / AAAA / CNAME / TXT / MX） |
| `POST` | `/api/v1/dns/accounts/:id/zones/:zone/records` | 新增 DNS 解析记录 |
| `PUT` | `/api/v1/dns/accounts/:id/zones/:zone/records/:rid` | 修改 DNS 解析记录 |
| `DELETE` | `/api/v1/dns/accounts/:id/zones/:zone/records/:rid` | 删除 DNS 解析记录 |

### 5.6 数据库（PostgreSQL / MySQL / Redis）与异地备份

| 方法 | 路径 | 说明 |
| :--- | :--- | :--- |
| `GET` | `/api/v1/databases/servers` | 数据库实例列表（容器部署或外部纳管） |
| `GET` | `/api/v1/catalog/versions` | 实时拉取并缓存上游最新稳定/开发版本（`?target=openresty\|nginx\|postgres\|mysql\|redis\|node\|python\|go&refresh=1`） |
| `POST` | `/api/v1/databases/engine/install` | 按需选择 `postgres` / `mysql` / `redis` 版本、监听地址与端口一键安装 |
| `GET` | `/api/v1/runtimes/:lang` | 获取当前节点 `node` / `python` / `go` 已安装版本、全局默认版本与镜像源 |
| `POST` | `/api/v1/runtimes/:lang/install` | 下载预编译二进制并秒装指定版本（Python 通过 `uv`） |
| `POST` | `/api/v1/runtimes/:lang/use` | 原子切换全局 `/usr/local/bin/{node,python3,go}` 软链 |
| `DELETE` | `/api/v1/runtimes/:lang/:version` | 卸载指定非活跃版本 |
| `PUT` | `/api/v1/runtimes/:lang/mirror` | 切换 `npm` / `PyPI` / `GOPROXY` 镜像源及 Corepack 状态 |
| `GET/POST/DELETE` | `/api/v1/runtimes/python/venvs` | 项目级独立 `.venv` 虚拟环境管理 |
| `POST` | `/api/v1/databases/servers` | 一键拉起 PG/MySQL/Redis 容器或纳管已有实例 |
| `PUT` | `/api/v1/databases/servers/:id` | 修改连接信息或重置管理员密码 |
| `DELETE` | `/api/v1/databases/servers/:id` | 移除纳管或销毁实例（需 `X-Confirm-Action`） |
| `POST` | `/api/v1/databases/servers/:id/test` | 测试数据库实例连通性 |
| `GET` | `/api/v1/databases/servers/:id/dbs` | 列出 PG / MySQL 库与所属用户 |
| `POST` | `/api/v1/databases/servers/:id/dbs` | 新建数据库与独立授权账号 |
| `DELETE` | `/api/v1/databases/servers/:id/dbs/:db` | 删除数据库（需 `X-Confirm-Action`） |
| `POST` | `/api/v1/databases/servers/:id/users/password` | 修改数据库用户密码 |
| `GET` | `/api/v1/databases/redis/:id/info` | Redis 内存、命中率、连接数与 Keyspace 概览 |
| `GET` | `/api/v1/databases/redis/:id/keys` | SCAN 扫描 Redis Key 与 TTL/值预览 |
| `DELETE` | `/api/v1/databases/redis/:id/keys` | 删除指定 Redis Key |
| `GET` | `/api/v1/storages` | 备份存储源列表（本地 / S3 / SFTP / WebDAV） |
| `POST` | `/api/v1/storages` | 添加并加密保存异地存储源 |
| `PUT` | `/api/v1/storages/:id` | 编辑存储源或设为默认 |
| `DELETE` | `/api/v1/storages/:id` | 删除存储源 |
| `POST` | `/api/v1/storages/:id/test` | 测试存储源写入与列举权限 |
| `GET` | `/api/v1/backups` | 备份快照列表（支持按类别、节点、存储源过滤） |
| `POST` | `/api/v1/backups/run` | 手动触发一次数据库/网站/目录备份并上传目标存储源 |
| `POST` | `/api/v1/backups/:id/restore` | 从快照一键恢复（需 `X-Confirm-Action`） |
| `GET` | `/api/v1/backups/:id/download` | 下载备份压缩包 |
| `DELETE` | `/api/v1/backups/:id` | 删除备份记录及远端对象 |

### 5.7 文件管理与回收站（Files & Trash）

| 方法 | 路径 | 说明 |
| :--- | :--- | :--- |
| `GET` | `/api/v1/files/list` | 列出目录内容（支持排序、隐藏文件开关、`?path=`） |
| `GET` | `/api/v1/files/content` | 读取文本文件内容（限大小，供在线编辑器使用） |
| `PUT` | `/api/v1/files/content` | 保存文本文件内容 |
| `POST` | `/api/v1/files/mkdir` | 创建目录或空文件 |
| `POST` | `/api/v1/files/rename` | 重命名文件或目录 |
| `POST` | `/api/v1/files/copy` | 批量复制 |
| `POST` | `/api/v1/files/move` | 批量移动 |
| `POST` | `/api/v1/files/chmod` | 修改权限（如 `0644` / `0755`）与所属用户/组（支持递归） |
| `POST` | `/api/v1/files/compress` | 打包压缩（`tar.gz` / `zip`） |
| `POST` | `/api/v1/files/extract` | 解压到指定目录 |
| `POST` | `/api/v1/files/upload` | 多文件/分片流式上传 |
| `GET` | `/api/v1/files/download` | 流式下载（单文件直传，多文件流式打包） |
| `POST` | `/api/v1/files/delete` | 删除文件（默认移入 `.panel_trash`；`permanent=true` 需 `X-Confirm-Action`） |
| `POST` | `/api/v1/files/remote-download` | 从远程 HTTP URL 或 Git 仓库直接拉取到当前目录 |
| `POST` | `/api/v1/files/transfer-node` | 双栏模式经直连或主控流式转发将文件从当前节点直传至另一节点 |
| `GET` | `/api/v1/files/search` | 按文件名或文件内容（ripgrep）递归检索 |
| `GET` | `/api/v1/files/checksum` | 计算文件 SHA-256 / MD5 校验和 |
| `GET` | `/api/v1/files/trash` | 回收站文件列表 |
| `POST` | `/api/v1/files/trash/:id/restore` | 还原回收站条目至原路径 |
| `DELETE` | `/api/v1/files/trash` | 清空回收站或彻底删除指定条目 |

### 5.8 网络：WireGuard 组网、极简端口转发与防火墙

| 方法 | 路径 | 说明 |
| :--- | :--- | :--- |
| `GET` | `/api/v1/wg/topology` | 获取 `wg0` 组网配置、节点 Mesh 状态、握手时间与客户端列表 |
| `POST` | `/api/v1/wg/deploy-ssh` | 输入目标机 `IP + SSH端口 + root密码/密钥` 一键安装 Agent、开端口并自动加入 `wg0` 组网 |
| `PUT` | `/api/v1/wg/config` | 修改虚拟网段（如 `10.66.0.0/24`）、监听端口、MTU 或启停 `wg0` |
| `POST` | `/api/v1/wg/reconcile` | 立即全网下发同步全部节点 `wg0` Peer 公钥与路由 |
| `POST` | `/api/v1/wg/clients` | 新增管理员个人客户端并自动分配虚拟 IP |
| `GET` | `/api/v1/wg/clients/:id/export` | 导出标准 WireGuard `.conf` 文本与二维码生成载荷 |
| `DELETE` | `/api/v1/wg/clients/:id` | 吊销并移除客户端 Peer |
| `GET` | `/api/v1/forwards` | 端口转发规则列表（含实时 RX/TX 字节统计） |
| `POST` | `/api/v1/forwards` | 创建任意节点 → 任意节点/外部 IP 端口转发规则（支持自动放行入口端口） |
| `PUT` | `/api/v1/forwards/:id` | 修改规则并热重载 |
| `DELETE` | `/api/v1/forwards/:id` | 删除规则并关闭监听端口 |
| `POST` | `/api/v1/forwards/:id/toggle` | 启用/停用转发规则 |
| `GET` | `/api/v1/forwards/stats` | 获取转发规则实时流量统计 |
| `GET` | `/api/v1/firewall/status` | 获取当前节点防火墙驱动类型（`nftables`/`ufw`/`firewalld`）与开关状态 |
| `POST` | `/api/v1/firewall/toggle` | 开启或彻底关闭系统防火墙（停用/清空拦截，全部端口放行） |
| `GET` | `/api/v1/firewall/rules` | 获取生效中的入站/出站放行与封禁规则 |
| `POST` | `/api/v1/firewall/rules` | 新增放行或封禁规则（端口/段、协议、来源 IP/CIDR，支持 15s 防失联确认） |
| `POST` | `/api/v1/firewall/confirm` | 确认防火墙规则变更生效，取消 15s 自动回退定时器 |
| `DELETE` | `/api/v1/firewall/rules` | 移除指定防火墙规则 |
| `GET` | `/api/v1/firewall/listening-ports` | 扫描当前系统正在监听的端口与所属进程 |

### 5.9 进程管理、Systemd 与磁盘垃圾清理

| 方法 | 路径 | 说明 |
| :--- | :--- | :--- |
| `GET` | `/api/v1/processes` | 进程列表（PID、PPID、用户、CPU%、MEM%、连接数、命令行） |
| `POST` | `/api/v1/processes/:pid/kill` | 向进程发送信号（`SIGTERM` / `SIGKILL`，强杀需 `X-Confirm-Action`） |
| `GET` | `/api/v1/services` | `systemd` 服务单元列表与运行状态 |
| `POST` | `/api/v1/services/:name/:action` | 服务控制（`start \| stop \| restart \| enable \| disable`） |
| `POST` | `/api/v1/services/custom` | 轻量 Systemd 生成器（填名称/工作目录/启动命令，托管 Node/Python/Go 常驻项目） |
| `DELETE` | `/api/v1/services/custom/:name` | 停止并移除托管的 `.service` 单元 |
| `GET` | `/ws/v1/services/:name/logs` | 实时查看 `journalctl -u` 服务日志 |
| `GET` | `/api/v1/disks/mounts` | 挂载分区容量、inode 占用与读写健康状态 |
| `GET` | `/api/v1/disks/analyze` | 扫描指定路径大文件与 Top 目录空间占用（`?path=/`） |
| `POST` | `/api/v1/disks/clean/scan` | 一键扫描可安全清理垃圾（系统日志、包缓存、临时文件、Docker 悬空资源、回收站） |
| `POST` | `/api/v1/disks/clean/execute` | 按勾选分类执行清理并返回实际释放字节数 |

### 5.10 SSH 管理（公私钥、主机簿与 Web Terminal）

| 方法 | 路径 | 说明 |
| :--- | :--- | :--- |
| `GET` | `/api/v1/ssh/keys` | 密钥库列表（名称、算法、指纹、公钥预览） |
| `POST` | `/api/v1/ssh/keys` | 服务端生成 `Ed25519` / `RSA-4096` 密钥对或导入私钥（AES-GCM 加密） |
| `DELETE` | `/api/v1/ssh/keys/:id` | 删除密钥（需 `X-Confirm-Action`） |
| `POST` | `/api/v1/ssh/keys/:id/authorize` | 将公钥一键写入当前节点 `~/.ssh/authorized_keys` |
| `GET` | `/api/v1/ssh/hosts` | 已保存 SSH 远程主机簿 |
| `POST` | `/api/v1/ssh/hosts` | 新增 SSH 主机连接配置（绑定密钥或加密密码） |
| `PUT` | `/api/v1/ssh/hosts/:id` | 编辑主机连接配置 |
| `DELETE` | `/api/v1/ssh/hosts/:id` | 删除主机配置 |
| `GET` | `/api/v1/ssh/sshd-config` | 读取当前节点 `sshd_config` 关键安全项（端口、Root 登录、密码认证） |
| `PUT` | `/api/v1/ssh/sshd-config` | 修改 `sshd_config` 并自动重启生效（含防锁死公钥前置校验） |
| `GET` | `/ws/v1/ssh/terminal` | 交互式 `xterm.js` WebSocket（`?mode=local` 连节点 PTY 或 `?host_id=` 连远程 SSH） |

### 5.11 计划任务、告警通知、审计日志与面板设置

| 方法 | 路径 | 说明 |
| :--- | :--- | :--- |
| `GET` | `/api/v1/crons` | 计划任务列表（含上次状态、下次执行时间） |
| `POST` | `/api/v1/crons` | 创建定时任务（Shell / 备份 / 巡检 / 清理 / 日志轮转） |
| `PUT` | `/api/v1/crons/:id` | 更新 Cron 表达式与参数 |
| `DELETE` | `/api/v1/crons/:id` | 删除计划任务 |
| `POST` | `/api/v1/crons/:id/run` | 立即手动触发执行一次 |
| `POST` | `/api/v1/crons/:id/toggle` | 启用/暂停任务 |
| `GET` | `/api/v1/crons/:id/runs` | 查看历史执行记录与标准输出日志 |
| `GET` | `/api/v1/notifications/channels` | 通知通道列表 |
| `POST` | `/api/v1/notifications/channels` | 新增推送通道（`Telegram Bot` / `Bark` / `邮箱 SMTP` / `私有 Webhook HTTP POST`） |
| `PUT` | `/api/v1/notifications/channels/:id` | 更新通知通道与订阅事件 |
| `DELETE` | `/api/v1/notifications/channels/:id` | 删除通知通道 |
| `POST` | `/api/v1/notifications/channels/:id/test` | 发送一条测试告警消息 |
| `GET` | `/api/v1/notifications/rules` | 监控阈值告警规则列表 |
| `POST` | `/api/v1/notifications/rules` | 新增告警规则（CPU / 内存 / 磁盘 / 负载 / 节点离线） |
| `PUT` | `/api/v1/notifications/rules/:id` | 修改阈值或启停规则 |
| `DELETE` | `/api/v1/notifications/rules/:id` | 删除告警规则 |
| `GET` | `/api/v1/audits` | 审计日志分页检索（按分类、模块、节点、时间范围筛选） |
| `GET` | `/ws/v1/logs/stream` | 实时系统/面板日志流（`?source=panel\|system\|nginx`） |
| `GET` | `/api/v1/settings` | 读取面板设置（含 `network_region: global\|cn`、`outbound_proxy`、端口、安全入口、HTTPS、IP 白名单） |
| `PUT` | `/api/v1/settings` | 更新面板设置；变更 `network_region` 时自动联动切换全系统 Docker/Node/Python/Go 默认镜像源 |
| `GET/PUT` | `/api/v1/host/tuning` | 主机内核快捷调优（BBR+FQ、时区、文件句柄 `ulimit`、IPv4 转发） |
| `GET` | `/api/v1/tasks` | 全局后台异步任务列表与日志流 |
| `GET/POST` | `/api/v1/snapshots` | 查询与一键回滚配置文件最近 5 版历史快照 |
| `PUT` | `/api/v1/settings/password` | 修改管理员登录密码 |
| `POST` | `/api/v1/settings/migration/export` | 导出整机加密迁移包（SQLite + 站点 vhost + 证书 + SSH 密钥 + Cron + WireGuard 组网） |
| `POST` | `/api/v1/settings/migration/import` | 导入加密迁移包并在新机原地恢复 |

### 5.12 安全审计 CVE 扫描与嵌入式 AI 助手

| 方法 | 路径 | 说明 |
| :--- | :--- | :--- |
| `POST` | `/api/v1/security/cve/scan` | 异步扫描面板自身 SBOM 与宿主机已安装软件包 CVE（对接 OSV.dev） |
| `GET` | `/api/v1/security/cve/latest` | 获取最新面板安全基线与宿主机 CVE 漏洞清单 |
| `POST` | `/api/v1/security/cve/fix` | 定点执行 `--only-upgrade` 安全补丁升级（写入异步任务与审计日志） |
| `GET/POST/PUT/DELETE` | `/api/v1/ai/providers` | 管理任意 OpenAI API 兼容接口配置（`Base URL` / `API Key` / `Model`） |
| `POST` | `/api/v1/ai/providers/:id/models` | 代理请求 `{base_url}/models` 拉取可用模型列表 |
| `POST` | `/api/v1/ai/chat/stream` | SSE 流式对话（携带 `scene: metrics\|compose\|nginx\|ssh\|cron\|cve` 上下文，仅输出建议预览） |

---

## 6. 前端路由映射与分阶段开发路线

### 6.1 极简侧边栏路由（12 项顶级导航）

| 菜单项 | 前端路由 | 内置子标签（Tabs） |
| :--- | :--- | :--- |
| 首页 | `/` | 监控大屏（实时 4 核图 + 历史切换 + 节点概览） |
| 容器 | `/containers` | 容器列表、一键 Run / 应用商店、Compose YAML、镜像/卷/网络 |
| 网站 | `/websites` | 站点列表、SSL 证书（ACME）、DNS 托管解析 |
| 数据库 | `/databases` | 实例与库管理（PG/MySQL/Redis）、定期备份与恢复、存储源 |
| 环境 | `/runtimes` | Node.js / Python (uv) / Go 多版本安装、全局切换、镜像源与 `.venv` |
| 文件 | `/files` | 文件目录（书签/Grep/双栏跨节点直传/9格权限/内嵌终端）、多标签编辑、回收站 |
| 网络 | `/network` | WireGuard 组网 (`wg0`)、极简端口转发、防火墙规则、多节点管理 |
| 进程 | `/processes` | 进程列表、Systemd 服务 |
| SSH | `/ssh` | Web 终端、主机簿、公私钥管理、`sshd` 安全配置 |
| 磁盘 | `/disks` | 分区概览、空间占用分析、垃圾扫描与清理 |
| 计划 | `/crons` | 定时任务、执行日志 |
| 审计 | `/audits` | CVE 漏洞扫描（面板 + 系统）、操作审计、登录与安全记录、实时系统日志流 |
| 设置 | `/settings` | 基础与安全入口、2FA 与会话、AI 接口 (OpenAI 兼容)、告警与推送、主机调优 & 救援 CLI |

### 6.2 4 阶段实施路线图

- **阶段 1（安全骨架 + 本机系统运维 MVP）**：
  - 搭好 Go + React `shadcn/ui` 工程骨架（`:18888` / `:19999`）与 `provider` 跨平台层。
  - 实现 Vault 加密、登录/2FA/安全入口、审计日志、监控大屏、文件管理（含回收站）、进程与服务、磁盘垃圾清理、SSH 公私钥与 Web 终端、本机防火墙与面板设置。
- **阶段 2（容器引擎 + 计划任务）**：
  - 接入 Docker SDK，完成容器生命周期/日志/Exec、命令解析一键 `docker run`、Compose YAML 编排、内置可扩展应用列表，以及 `cron` 调度与执行日志。
- **阶段 3（网站 + DNS + 证书 + 数据库与异地备份）**：
  - 实现 Nginx/OpenResty vhost 管理、Cloudflare/DNSPod/阿里云 DNS 集成、`lego` ACME 自动签发与续签；完成 PG/MySQL/Redis 纳管与容器部署，以及 S3/SFTP/WebDAV 异地定时备份与恢复。
- **阶段 4（远程多节点 Agent + WireGuard 自动组网 + 端口转发 + 告警推送闭环 + 前端工程化）**：
  - 实现 `panel-agent` 一键安装脚本（含 SHA-256 与证书钉扎）、WebSocket `http_stream` / 流式终端接入、自升级失败自动回滚与顶部切节点全模块复用；接入内核态 WireGuard (`wg0`) 自动 Mesh 组网与客户端 `.conf`/离线 SVG 二维码导出、极简端口转发、页面可见性感知轮询、分页审计与任务取消、以及 TypeScript `noUnusedLocals`/`noUnusedParameters` 严格类型检查。
