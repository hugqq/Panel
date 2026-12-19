# Panel

极简黑白风格轻量级 Linux 服务器运维面板（React + HeroUI v3 + Go `CGO_ENABLED=0` 单二进制，Web UI `:18888` / Agent Hub `:19999`）。

## 核心特性

- **生产默认强制 HTTPS**：Linux 生产环境默认在 `:18888` / `:19999` 启用 TLS（同端口明文 HTTP 自动 `308` 跳转 HTTPS），支持 `panel-acme.crt/.key` 热重载、界面一键签发/续期 Let's Encrypt 域名与短期 IP 证书、或自动 ECDSA P-256 自签名证书。
- **多节点集中运维与前置负载均衡**：WebSocket 复用隧道 + SHA-256 指纹固定（`--tls-sha256`），支持 `http_stream` 流式传输与节点令牌轮换、批量指令/文件下发、多架构（`amd64`/`arm64`）在线升级，以及多前置节点对后端暴漏端口的自助勾选与负载均衡同步。
- **全栈运维与高阶工具箱**：Docker 镜像/数据卷/网络全生命周期管理、容器实时资源统计、仓库凭据编辑与 Compose 模板；网站实时日志与 DNS 解析/防护开关、S.M.A.R.T. 与 NFS/SMB/Rclone 开机自动挂载、主机系统调优与月流量配额保护、`NodeQuality` / `iperf3` / 网络诊断，以及一键托管 `cloudflared` / `frpc` / `frps` / `realm` / `gost`。
- **统一监控备份与系统安全**：独立「全局备份与恢复中心」（含 S3 / SFTP v3 / WebDAV 远程存储、WAL 安全数据库备份、可选 AES-256-GCM 分块加密）与「拨测监控与告警中心」（HTTP/TCP/Ping Uptime + 历史记录与证书到期推送）；支持 SSH 三模式认证（`both`/`password_only`/`key_only`）、宿主机 SSH 防爆破自动封禁、TOFU `known_hosts`、多用户只读 `viewer` RBAC、2FA 备用恢复码与离线 SVG 二维码（`qr_matrix`）、高危操作二次确认头 `X-Confirm-Action: true`、分页审计日志及后台任务取消。

## 一键安装

```bash
curl -fsSL https://raw.githubusercontent.com/hugqq/Panel/main/scripts/install.sh | sudo bash
```

支持环境变量自定义：
- `PANEL_WEB_PORT=18888`、`PANEL_API_PORT=19999`、`PANEL_DATA_DIR=/opt/panel/data`
- `PANEL_INIT_PASS=...`（未设置时自动生成 128 位随机密码并仅写入 `init_admin.txt` 权限 `0600`，不在日志或 systemd 单元中暴露明文；Vault 主密钥以 `master.key` 权限 `0600` 持久化）
- `PANEL_LOCAL_INSTALL=1`（显式允许安装当前目录或脚本旁的本地 `./panel-server` / `panel-agent` 二进制文件）
- `PANEL_SKIP_CHECKSUM=1`（默认强制校验 `checksums.txt` SHA-256，仅内网自建镜像无校验文件时可跳过）

## 一键更新

```bash
# 命令行一键从 GitHub Releases 更新（校验 SHA-256、WAL 安全备份与失败自动回滚，并同步更新 panel-agent 与脚本）
panel update
# 或
curl -fsSL https://raw.githubusercontent.com/hugqq/Panel/main/scripts/update.sh | sudo bash
```

## 一键卸载

```bash
# 完整卸载面板服务（含 panel-iperf3 / panel-acme-renew.timer）与托管防火墙规则（保留 Docker 容器、网站与业务文件）
panel uninstall
# 或保留 /opt/panel/data 数据目录
panel uninstall --keep-data
# 或独立脚本卸载
curl -fsSL https://raw.githubusercontent.com/hugqq/Panel/main/scripts/uninstall.sh | sudo bash -s -- --yes
```

## 常用救援命令（`/usr/local/bin/panel`）

- `panel info`：查看版本、端口、安全入口、镜像区域与 IP 白名单
- `panel version`：查看当前版本与构建架构
- `panel reset-password [新密码]`：重置管理员密码、清空 `ip_blacklist` 并注销现有会话
- `panel reset-2fa`：紧急解除 TOTP 双因素验证
- `panel reset-whitelist`：清空 IP 白名单
- `panel reset-blacklist [ip]`：解除指定 IP 或清空 24 小时登录黑名单
- `panel reset-entrance [code]`：清除或重设隐藏安全入口路径
- `panel reset-https`：清除自定义/DB 绑定的 HTTPS 证书并移除 `panel-acme.crt/.key` 后重置自签名证书（Linux 生产环境仍强制启用 HTTPS；本地开发可设 `PANEL_ALLOW_HTTP=1` 允许 HTTP）

## 本地开发编译

```bash
cd frontend && pnpm install && pnpm run typecheck && pnpm build
cd ..
CGO_ENABLED=0 go build -ldflags="-s -w" -o bin/panel-server ./cmd/panel-server
CGO_ENABLED=0 go build -ldflags="-s -w" -o bin/panel-agent ./cmd/panel-agent
```

本地调试允许 HTTP：`PANEL_ALLOW_HTTP=1 go run ./cmd/panel-server`
