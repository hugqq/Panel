# Changelog

## v1.0.0 (2026-12-19)

- **架构与界面**：Go 单二进制（`go:embed` 内置 HeroUI v3 极简黑白前端，支持中英文切换、页面可见性感知轮询、严格 TypeScript `noUnusedLocals`/`noUnusedParameters` 校验与生产强制 HTTPS）。
- **多节点集群与组网**：主控 + 轻量 `panel-agent` 出站 TLS/WSS WebSocket 长连接（支持自签证书 SHA-256 指纹钉扎、`enroll_token` 轮换密钥 `agent.secret` 与 `http_stream` 分块流式代理）；节点墙支持 **IP 自动解析国家并渲染内置矢量国旗**（默认 `ipinfo.io`，可切换 `无` / `ip-api.com` / `geojs.io`，SQLite 持久缓存 7 天）、卡片直接删除/解绑远程节点（自动重置 `wg_networks.hub_node_id` 避免外键阻塞）及本机 `MASTER` 版本显示同步；内置内核态 WireGuard (`wg0`) 自动 Mesh 组网、多节点前置负载均衡与端口转发、批量指令/文件分发。
- **核心运维（容器 / 网站 / 数据库 / 环境 / 文件 / 磁盘）**：
  - **容器**：Docker 生命周期、日志/Exec、命令解析一键 `docker run`、Compose 编排、镜像导出/导入、数据卷/自定义网络与内置应用模板。
  - **网站与证书**：Nginx/OpenResty vhost 自动补全与 `panel-extra/*.extra.conf`、`nginx -t` 回滚、实时日志、Cloudflare/DNSPod/阿里云 DNS 解析、DDNS 动态域名、`lego` ACME 自动签发与续签。
  - **数据库**：PostgreSQL / MySQL / MariaDB / Redis 容器与原生 `systemd` 一键部署及可视化参数配置、SQLite 浏览器与带单遍只读校验的 SQL 控制台（修复容器版 PostgreSQL 建库 `psql -c` 事务块报错并支持幂等建用户；补齐业务库密码查看/复制入口与新建留空生成自动展示，并修正 PostgreSQL 字符集显示为 `UTF8`）。
  - **文件与磁盘**：双栏文件拖拽互传、回收站、快照回滚、4 MiB 尾部只读预览、`chown`/`chmod`；**S.M.A.R.T. 物理磁盘健康检测**（绝对路径兜底查找 `smartctl`、NVMe `-d nvme` 控制器回退、`FAILED` 优先判断与磨损率解析、面板一键安装 `smartmontools`（`--no-install-recommends`））、NFS/SMB/Rclone 远程挂载与 `fstab` 管理。
- **备份、迁移与工具箱**：
  - Local / S3 / WebDAV / 纯 Go SFTP v3 备份支持可选 AES-256-GCM 分块加密，保留策略严格按 `node_id` 隔离；目录恢复禁止 `/` 并采用隔离暂存复制；整机迁移包强制口令加密（`PNLMIG1` + Argon2id + AES-256-GCM `.pmig`），导入与恢复前自动校验 `PRAGMA user_version` 并生成 `backups/pre-restore-<ts>/` 备份。
  - 工具箱支持 `qBittorrent`、`Vertex`、`Emby + 115 (QMediaSync)`、`cloudflared`/`frpc`/`frps`/`realm`/`gost` 隧道托管、`NodeQuality` 与 `iperf3` 测速。
- **安全加固、计划任务与工程化**：
  - 安全入口、Argon2id、TOTP 2FA、登录失败 24h IP 黑名单、API 请求限流、RBAC（`viewer` 禁止访问计划任务且脱敏 `compose_yaml`/容器环境变量；非 `*` 令牌禁止访问用户/密钥/会话/2FA/迁移/卸载接口）、脱敏详细审计日志、全站危险操作 `ConfirmDialog` 二次确认。
  - 安全基线体检、OSV.dev CVE 扫描与安全升级、SSH 三模式认证与 `sshguard` 防爆破（含 Linux Mock 驱动匹配修复）。
  - 异步任务统一支持 `StartAsyncStreamContext` 取消传播与 Unix 进程组 `SIGKILL`；计划任务严格校验 `job_type`、实现 `log_rotate` 日志轮转并修复通知事件规范与别名兼容。
  - `install.sh` / `update.sh` / `uninstall.sh` 集成 SHA-256 校验、SPKI 证书钉扎、更新前关闭 CLI 数据库连接、重装重启服务与 `panel-agent` 自升级 `--version` 预检 + 90s 看门狗 / `ExecStopPost` 自动回滚。
