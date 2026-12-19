import React, { useEffect, useRef, useState } from 'react'
import { Button, Chip, Input, Kbd, Spinner } from '@heroui/react'
import {
  Activity,
  Archive,
  Bell,
  Box,
  CalendarClock,
  ChevronLeft,
  ChevronRight,
  ChevronsUpDown,
  Cpu,
  Database,
  Folder,
  Globe,
  HardDrive,
  Info,
  KeyRound,
  Languages,
  LayoutDashboard,
  LogOut,
  Menu,
  Network,
  Pencil,
  Search,
  Server,
  Settings,
  ShieldCheck,
  Sliders,
  Sparkles,
  Terminal,
  User,
  Wrench,
  X,
} from 'lucide-react'
import { ApiError, api, getActiveNodeId, setActiveNodeId } from '../lib/api'
import { useVisibilityInterval } from '../hooks/useVisibilityInterval'
import { useI18n } from '../lib/i18n'
import { navigateTo } from '../lib/nav'
import { AiDrawer } from './AiDrawer'
import { PanelLogo } from './PanelLogo'
import { TaskItem, TasksDrawer } from './TasksDrawer'
import { HeroSelect, HeroTabs, Modal } from './UiPrimitives'

export type { TaskItem }

export type NavKey =
  | 'dashboard'
  | 'nodes'
  | 'containers'
  | 'websites'
  | 'databases'
  | 'runtimes'
  | 'tools'
  | 'files'
  | 'network'
  | 'processes'
  | 'ssh'
  | 'disks'
  | 'hostsys'
  | 'backups'
  | 'monitors'
  | 'crons'
  | 'audits'
  | 'settings'

export const NAV_ITEMS: { key: NavKey; label: string; group: string; icon: React.ComponentType<{ className?: string }> }[] = [
  { key: 'dashboard', label: '首页', group: '概览', icon: LayoutDashboard },
  { key: 'nodes', label: '节点', group: '概览', icon: Server },
  { key: 'containers', label: '容器', group: '核心服务', icon: Box },
  { key: 'websites', label: '网站', group: '核心服务', icon: Globe },
  { key: 'databases', label: '数据库', group: '核心服务', icon: Database },
  { key: 'runtimes', label: '环境', group: '核心服务', icon: Cpu },
  { key: 'tools', label: '工具', group: '核心服务', icon: Wrench },
  { key: 'files', label: '文件', group: '主机运维', icon: Folder },
  { key: 'network', label: '网络', group: '主机运维', icon: Network },
  { key: 'processes', label: '进程与服务', group: '主机运维', icon: Activity },
  { key: 'ssh', label: 'SSH', group: '主机运维', icon: Terminal },
  { key: 'disks', label: '磁盘', group: '主机运维', icon: HardDrive },
  { key: 'hostsys', label: '系统', group: '主机运维', icon: Sliders },
  { key: 'backups', label: '备份', group: '安全与管理', icon: Archive },
  { key: 'monitors', label: '监控', group: '安全与管理', icon: Bell },
  { key: 'crons', label: '计划', group: '安全与管理', icon: CalendarClock },
  { key: 'audits', label: '安全', group: '安全与管理', icon: ShieldCheck },
  { key: 'settings', label: '设置', group: '安全与管理', icon: Settings },
]

interface CommandPaletteEntry {
  id: string
  titleZh: string
  titleEn: string
  keywords: string
  subLabel: string
  adminOnly?: boolean
  onRun: () => void
}

export interface NodeSummary {
  id: string
  name: string
  is_local: boolean
  public_ip: string
  status: string
  latency_ms: number
}

export function Shell({
  activeNav,
  onSelectNav,
  skin,
  onToggleSkin,
  username,
  role = 'admin',
  onLogout,
  notifyToast,
  aiExternalPrompt,
  onClearAiPrompt,
  onTriggerAI,
  children,
}: {
  activeNav: NavKey
  onSelectNav: (nav: NavKey) => void
  skin: 'white' | 'black'
  onToggleSkin: (s: 'white' | 'black') => void
  username: string
  role?: 'admin' | 'viewer'
  onLogout: () => void
  notifyToast: (msg: string, isErr?: boolean) => void
  aiExternalPrompt?: string
  onClearAiPrompt?: () => void
  onTriggerAI?: (prompt: string) => void
  children: React.ReactNode
}) {
  const isViewer = role === 'viewer'
  const visibleNavItems = isViewer
    ? NAV_ITEMS.filter((i) => i.key !== 'ssh' && i.key !== 'files' && i.key !== 'hostsys')
    : NAV_ITEMS
  const { lang, setLang, toggleLang, t } = useI18n()
  const [collapsed, setCollapsed] = useState(false)
  const [mobileNavOpen, setMobileNavOpen] = useState(false)
  const [nodes, setNodes] = useState<NodeSummary[]>([
    { id: 'local', name: 'local-master', is_local: true, public_ip: '127.0.0.1', status: 'online', latency_ms: 0 },
  ])
  const [currentNode, setCurrentNode] = useState(() => getActiveNodeId())
  const [tasks, setTasks] = useState<TaskItem[]>([])
  const [tasksOpen, setTasksOpen] = useState(false)
  const [aiOpen, setAiOpen] = useState(false)
  const [cmdOpen, setCmdOpen] = useState(false)
  const [cmdQuery, setCmdQuery] = useState('')
  const [cmdIdx, setCmdIdx] = useState(0)
  const cmdListRef = useRef<HTMLDivElement>(null)

  const [renameTarget, setRenameTarget] = useState<NodeSummary | null>(null)
  const [renameVal, setRenameVal] = useState('')
  const [renaming, setRenaming] = useState(false)
  const [accountOpen, setAccountOpen] = useState(false)
  const [sysVer, setSysVer] = useState<{ version?: string; latest_version?: string; has_update?: boolean } | null>(null)
  const accountMenuRef = useRef<HTMLDivElement>(null)
  const prevRunningRef = useRef<Map<string, TaskItem>>(new Map())
  const nodesRef = useRef<NodeSummary[]>(nodes)
  nodesRef.current = nodes
  const currentNodeRef = useRef<string>(currentNode)
  currentNodeRef.current = currentNode
  const lastNodesKeyRef = useRef('')
  const hasRunning = tasks.some((t) => t.status === 'running')

  const nodesKey = (list: NodeSummary[]) => list.map((n) => `${n.id}|${n.name}|${n.status}|${n.public_ip}`).join(';')

  const loadNodesAndTasks = async () => {
    try {
      const [nList, tList] = await Promise.all([
        api<NodeSummary[]>('/api/v1/nodes', { nodeId: 'local', silentError: true }),
        api<TaskItem[]>('/api/v1/tasks', { nodeId: 'local', silentError: true }),
      ])
      if (Array.isArray(nList) && nList.length > 0) {
        setNodes(nList)
        if (currentNodeRef.current !== 'local' && !nList.some((n) => n.id === currentNodeRef.current)) {
          setCurrentNode('local')
          setActiveNodeId('local')
          window.dispatchEvent(new CustomEvent('panel:node-changed', { detail: 'local' }))
        }
        const nextKey = nodesKey(nList)
        if (nextKey !== lastNodesKeyRef.current) {
          lastNodesKeyRef.current = nextKey
          window.dispatchEvent(new CustomEvent('panel:nodes-updated', { detail: nList }))
        }
      }
      const list = Array.isArray(tList) ? tList : []
      const prevMap = prevRunningRef.current
      const nextRunning = new Map<string, TaskItem>()
      for (const t of list) {
        if (t.status === 'running') {
          nextRunning.set(t.id, t)
        } else if (prevMap.has(t.id)) {
          if (t.status === 'done') {
            notifyToast(`任务完成: ${t.title}`)
          } else if (t.status === 'failed') {
            notifyToast(`任务失败: ${t.title}`, true)
          } else if (t.status === 'cancelled') {
            notifyToast(`任务已取消: ${t.title}`)
          }
          window.dispatchEvent(new CustomEvent('panel:task-finished', { detail: t }))
        }
      }
      prevRunningRef.current = nextRunning
      setTasks(list)
    } catch {
      // silent background refresh
    }
  }

  useEffect(() => {
    loadNodesAndTasks()
    const syncNode = () => setCurrentNode(getActiveNodeId())
    window.addEventListener('panel:node-changed', syncNode)
    return () => window.removeEventListener('panel:node-changed', syncNode)
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [])

  useVisibilityInterval(loadNodesAndTasks, hasRunning ? 800 : 4000)

  useEffect(() => {
    const onStarted = () => {
      if (typeof window !== 'undefined' && window.innerWidth < 1024) {
        setAiOpen(false)
      }
      setTasksOpen(true)
      loadNodesAndTasks()
    }
    window.addEventListener('panel:task-started', onStarted)
    return () => window.removeEventListener('panel:task-started', onStarted)
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [])

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'k') {
        e.preventDefault()
        setCmdOpen((v) => !v)
      }
      if (e.key === 'Escape') {
        setCmdOpen(false)
        setAccountOpen(false)
      }
    }
    const onPointerDown = (e: MouseEvent) => {
      if (accountMenuRef.current && !accountMenuRef.current.contains(e.target as Node)) {
        setAccountOpen(false)
      }
    }
    window.addEventListener('keydown', onKey)
    window.addEventListener('mousedown', onPointerDown)
    return () => {
      window.removeEventListener('keydown', onKey)
      window.removeEventListener('mousedown', onPointerDown)
    }
  }, [])

  useEffect(() => {
    let cancelled = false
    api<{ version?: string; latest_version?: string; has_update?: boolean }>('/api/v1/system/version', {
      nodeId: 'local',
      silentError: true,
    })
      .then((res) => {
        if (!cancelled && res) setSysVer(res)
      })
      .catch(() => {})
    if (!isViewer && typeof window !== 'undefined' && !sessionStorage.getItem('panel:ver-checked')) {
      sessionStorage.setItem('panel:ver-checked', '1')
      api<{ version?: string; latest_version?: string; has_update?: boolean }>('/api/v1/system/version?check=1', {
        nodeId: 'local',
        silentError: true,
      })
        .then((res) => {
          if (!cancelled && res) setSysVer((prev) => ({ ...prev, ...res }))
        })
        .catch(() => {})
    }
    const onVerUpdated = (ev: Event) => {
      const detail = (ev as CustomEvent<{ version?: string; latest_version?: string; has_update?: boolean } | undefined>).detail
      if (detail) setSysVer((prev) => ({ ...prev, ...detail }))
    }
    window.addEventListener('panel:version-updated', onVerUpdated)
    return () => {
      cancelled = true
      window.removeEventListener('panel:version-updated', onVerUpdated)
    }
  }, [isViewer])

  useEffect(() => {
    if (aiExternalPrompt) {
      if (typeof window !== 'undefined' && window.innerWidth < 1024) {
        setTasksOpen(false)
      }
      setAiOpen(true)
    }
  }, [aiExternalPrompt])

  const openRename = (target?: string | NodeSummary) => {
    const found =
      target && typeof target === 'object'
        ? target
        : nodesRef.current.find((n) => n.id === (typeof target === 'string' && target ? target : currentNodeRef.current))
    if (!found) return
    setRenameTarget(found)
    setRenameVal(found.name)
  }

  useEffect(() => {
    const onRename = (ev: Event) => {
      openRename((ev as CustomEvent<string | NodeSummary | undefined>).detail)
    }
    window.addEventListener('panel:rename-node', onRename)
    return () => window.removeEventListener('panel:rename-node', onRename)
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [])

  const submitRename = async () => {
    if (!renameTarget || renaming) return
    const next = renameVal.trim()
    if (!next) {
      notifyToast(t('节点名称不能为空', 'Node name cannot be empty'), true)
      return
    }
    if (next === renameTarget.name) {
      setRenameTarget(null)
      return
    }
    setRenaming(true)
    try {
      const updated = await api<NodeSummary>(`/api/v1/nodes/${encodeURIComponent(renameTarget.id)}`, {
        method: 'PUT',
        nodeId: 'local',
        silentError: true,
        body: JSON.stringify({ name: next }),
      })
      const optimistic = nodesRef.current.map((n) => (n.id === updated.id ? updated : n))
      setNodes(optimistic)
      setRenameTarget(null)
      notifyToast(t('节点名称已更新', 'Node name updated'))

      const fresh = await api<NodeSummary[]>('/api/v1/nodes', { nodeId: 'local', silentError: true }).catch(() => null)
      const list = Array.isArray(fresh) && fresh.length > 0 ? fresh : optimistic
      if (Array.isArray(fresh) && fresh.length > 0) {
        setNodes(fresh)
      }
      lastNodesKeyRef.current = nodesKey(list)
      window.dispatchEvent(new CustomEvent('panel:nodes-updated', { detail: list }))
    } catch (err) {
      if (err instanceof ApiError && err.status === 409) {
        notifyToast(t('节点名称已存在，请换一个名称', 'Node name already exists'), true)
      } else {
        notifyToast(err instanceof Error ? err.message : String(err), true)
      }
    } finally {
      setRenaming(false)
    }
  }

  const switchNode = (id: string) => {
    setCurrentNode(id)
    setActiveNodeId(id)
    const found = nodes.find((n) => n.id === id)
    notifyToast(t('已切换当前节点: {name}', 'Switched node: {name}', { name: found?.name || id }))
    window.dispatchEvent(new CustomEvent('panel:node-changed', { detail: id }))
  }

  const runningTasksCount = tasks.filter((t) => t.status === 'running').length
  const navLabel = t(NAV_ITEMS.find((n) => n.key === activeNav)?.label || '首页')
  const paletteEntries: CommandPaletteEntry[] = [
    ...visibleNavItems.map((n) => ({
      id: `nav:${n.key}`,
      titleZh: n.label,
      titleEn: t(n.label),
      keywords: `${n.key} ${n.label} ${t(n.label)} ${n.group}`,
      subLabel: `/${n.key}`,
      onRun: () => onSelectNav(n.key),
    })),
    { id: 'tab:nodes-wall', titleZh: '多节点状态墙', titleEn: 'Cluster Status Wall', keywords: 'nodes cluster wall multi-node 节点 总览', subLabel: '/nodes?tab=wall', onRun: () => navigateTo('nodes', 'wall') },
    { id: 'tab:nodes-batch', titleZh: '多机批量指令 & 分发', titleEn: 'Batch Exec & File Push', keywords: 'batch exec command script 批量 命令 分发', subLabel: '/nodes?tab=batch', adminOnly: true, onRun: () => navigateTo('nodes', 'batch') },
    { id: 'tab:nodes-enroll', titleZh: '节点接入 & Agent 升级', titleEn: 'Enroll & Upgrade Agent', keywords: 'agent enroll upgrade 接入 升级', subLabel: '/nodes?tab=enroll', adminOnly: true, onRun: () => navigateTo('nodes', 'enroll') },
    { id: 'tab:c-apps', titleZh: 'Docker 应用列表 (模板)', titleEn: 'Docker App Catalog', keywords: 'docker app catalog template 应用 商店 模板', subLabel: '/containers?tab=apps', onRun: () => navigateTo('containers', 'apps') },
    { id: 'tab:c-compose', titleZh: 'Docker Compose 编排', titleEn: 'Docker Compose YAML', keywords: 'docker compose yaml stack 编排', subLabel: '/containers?tab=compose', onRun: () => navigateTo('containers', 'compose') },
    { id: 'tab:c-images', titleZh: 'Docker 镜像管理 (拉取/导出)', titleEn: 'Docker Images', keywords: 'docker image pull export import 镜像 拉取', subLabel: '/containers?tab=images', onRun: () => navigateTo('containers', 'images') },
    { id: 'tab:c-volumes', titleZh: 'Docker 数据卷 (Volumes)', titleEn: 'Docker Volumes', keywords: 'docker volumes 数据卷 挂载', subLabel: '/containers?tab=volumes', onRun: () => navigateTo('containers', 'volumes') },
    { id: 'tab:c-nets', titleZh: 'Docker 容器网络 (Networks)', titleEn: 'Docker Networks', keywords: 'docker networks bridge macvlan 网络', subLabel: '/containers?tab=networks', onRun: () => navigateTo('containers', 'networks') },
    { id: 'tab:c-reg', titleZh: 'Docker 仓库与镜像加速配置', titleEn: 'Docker Registries & Mirrors', keywords: 'docker registry mirror ghcr daemon.json 镜像加速 仓库', subLabel: '/containers (modal)', adminOnly: true, onRun: () => navigateTo('containers', undefined, { openDockerRegistries: true }) },
    { id: 'tab:w-logs', titleZh: '网站访问与错误日志', titleEn: 'Website Access/Error Logs', keywords: 'nginx openresty access error log 站点日志', subLabel: '/websites?tab=logs', onRun: () => navigateTo('websites', 'logs') },
    { id: 'tab:w-certs', titleZh: 'SSL 证书 (ACME / PEM)', titleEn: 'SSL Certificates', keywords: 'ssl tls acme letsencrypt 证书', subLabel: '/websites?tab=certs', adminOnly: true, onRun: () => navigateTo('websites', 'certs') },
    { id: 'tab:w-dns', titleZh: 'DNS 解析记录与账号', titleEn: 'DNS Records & Accounts', keywords: 'dns cloudflare dnspod alidns 解析 记录', subLabel: '/websites?tab=dns', adminOnly: true, onRun: () => navigateTo('websites', 'dns') },
    { id: 'tab:w-ddns', titleZh: 'DDNS 动态域名', titleEn: 'DDNS Tasks', keywords: 'ddns dynamic dns ipv4 ipv6 动态域名', subLabel: '/websites?tab=ddns', adminOnly: true, onRun: () => navigateTo('websites', 'ddns') },
    { id: 'tab:db-pg', titleZh: 'PostgreSQL 数据库管理', titleEn: 'PostgreSQL Databases', keywords: 'postgres postgresql db 数据库', subLabel: '/databases?tab=postgresql', onRun: () => navigateTo('databases', 'postgresql') },
    { id: 'tab:db-mysql', titleZh: 'MySQL 数据库管理', titleEn: 'MySQL Databases', keywords: 'mysql db 数据库', subLabel: '/databases?tab=mysql', onRun: () => navigateTo('databases', 'mysql') },
    { id: 'tab:db-maria', titleZh: 'MariaDB 数据库管理', titleEn: 'MariaDB Databases', keywords: 'mariadb mysql db 数据库', subLabel: '/databases?tab=mariadb', onRun: () => navigateTo('databases', 'mariadb') },
    { id: 'tab:db-redis', titleZh: 'Redis 缓存管理', titleEn: 'Redis Cache', keywords: 'redis cache db 数据库', subLabel: '/databases?tab=redis', onRun: () => navigateTo('databases', 'redis') },
    { id: 'tab:db-sqlite', titleZh: 'SQLite 浏览器与 SQL 查询', titleEn: 'SQLite Explorer & SQL', keywords: 'sqlite db browser sql query 数据库 查询', subLabel: '/databases?tab=sqlite', adminOnly: true, onRun: () => navigateTo('databases', 'sqlite') },
    { id: 'tab:rt-node', titleZh: 'Node.js 运行环境', titleEn: 'Node.js Runtime', keywords: 'node nodejs npm runtime 环境', subLabel: '/runtimes?tab=node', onRun: () => navigateTo('runtimes', 'node') },
    { id: 'tab:rt-py', titleZh: 'Python (uv) 运行环境', titleEn: 'Python (uv) Runtime', keywords: 'python uv venv pip runtime 环境', subLabel: '/runtimes?tab=python', onRun: () => navigateTo('runtimes', 'python') },
    { id: 'tab:rt-go', titleZh: 'Go 运行环境', titleEn: 'Go Runtime', keywords: 'golang go goproxy runtime 环境', subLabel: '/runtimes?tab=go', onRun: () => navigateTo('runtimes', 'go') },
    { id: 'tab:n-ifaces', titleZh: '宿主机网卡 & 连接统计', titleEn: 'NICs & Connections', keywords: 'nic interface ip mac tcp udp 网卡 连接', subLabel: '/network?tab=interfaces', onRun: () => navigateTo('network', 'interfaces') },
    { id: 'tab:n-routes', titleZh: '路由表 / ARP / 活跃连接', titleEn: 'Routes, ARP & Connections', keywords: 'route arp neighbor connection ss ip route 路由 邻居 连接', subLabel: '/network?tab=routes', onRun: () => navigateTo('network', 'routes') },
    { id: 'tab:n-traffic', titleZh: '月流量账单与配额保护', titleEn: 'Monthly Traffic & Quota', keywords: 'traffic quota vnstat bandwidth 月流量 配额 计费', subLabel: '/network?tab=traffic', onRun: () => navigateTo('network', 'traffic') },
    { id: 'tab:n-wg', titleZh: 'WireGuard 自动组网 (wg0)', titleEn: 'WireGuard Mesh (wg0)', keywords: 'wireguard wg0 mesh vpn 组网', subLabel: '/network?tab=wg', onRun: () => navigateTo('network', 'wg') },
    { id: 'tab:n-fwd', titleZh: 'TCP/UDP 端口转发', titleEn: 'Port Forwards', keywords: 'port forward nat 端口转发', subLabel: '/network?tab=forward', onRun: () => navigateTo('network', 'forward') },
    { id: 'tab:n-mfront', titleZh: '多节点前置负载均衡 & 暴露端口勾选', titleEn: 'Multi-Node Fronting & Port Checkboxes', keywords: 'load balance multi front proxy 负载均衡 多节点 前置 反代 暴露端口 勾选', subLabel: '/network?tab=multi_front', onRun: () => navigateTo('network', 'multi_front') },
    { id: 'tab:n-fw', titleZh: '主机防火墙 (nftables / ufw)', titleEn: 'Host Firewall', keywords: 'firewall nftables ufw 端口 放行 防火墙', subLabel: '/network?tab=firewall', onRun: () => navigateTo('network', 'firewall') },
    { id: 'tab:p-svc', titleZh: 'Systemd 服务管理', titleEn: 'Systemd Services', keywords: 'systemd service unit 服务 进程', subLabel: '/processes?tab=services', onRun: () => navigateTo('processes', 'services') },
    { id: 'tab:p-jrn', titleZh: 'Journald 系统日志', titleEn: 'Journald Logs', keywords: 'journalctl journald logs 系统日志', subLabel: '/processes?tab=journal', onRun: () => navigateTo('processes', 'journal') },
    { id: 'tab:p-logs', titleZh: '日志中心 (/var/log & 面板日志)', titleEn: 'Log Center (/var/log)', keywords: 'log center var log syslog auth.log dmesg 日志中心', subLabel: '/processes?tab=logs', adminOnly: true, onRun: () => navigateTo('processes', 'logs') },
    { id: 'tab:ssh-snip', titleZh: 'SSH 脚本库 / 命令片段', titleEn: 'SSH Script Snippets', keywords: 'ssh script snippet command 脚本 命令 片段', subLabel: '/ssh?tab=snippets', adminOnly: true, onRun: () => navigateTo('ssh', 'snippets') },
    { id: 'tab:ssh-keys', titleZh: 'SSH 公私钥库', titleEn: 'SSH Keys', keywords: 'ssh key ed25519 rsa 公钥 私钥', subLabel: '/ssh?tab=keys', adminOnly: true, onRun: () => navigateTo('ssh', 'keys') },
    { id: 'tab:ssh-known', titleZh: 'SSH 已信任主机 (Known Hosts)', titleEn: 'SSH Known Hosts', keywords: 'ssh known_hosts tofu 信任主机', subLabel: '/ssh?tab=known', adminOnly: true, onRun: () => navigateTo('ssh', 'known') },
    { id: 'tab:ssh-sshd', titleZh: 'sshd 安全与三模式认证', titleEn: 'sshd Lockout Guard', keywords: 'sshd ssh_config auth mode 认证 安全 防锁死', subLabel: '/ssh?tab=sshd', adminOnly: true, onRun: () => navigateTo('ssh', 'sshd') },
    { id: 'tab:d-smart', titleZh: '磁盘 S.M.A.R.T. 健康检测', titleEn: 'Disk S.M.A.R.T. Health', keywords: 'smart smartctl nvme ssd 硬盘 健康 温度', subLabel: '/disks?tab=smart', onRun: () => navigateTo('disks', 'smart') },
    { id: 'tab:d-rem', titleZh: '远程挂载 (NFS / SMB / Rclone)', titleEn: 'Remote Mounts', keywords: 'nfs smb cifs rclone 远程挂载', subLabel: '/disks?tab=remotes', adminOnly: true, onRun: () => navigateTo('disks', 'remotes') },
    { id: 'tab:d-fstab', titleZh: 'fstab 开机自动挂载', titleEn: 'Disk fstab Auto-Mount', keywords: 'fstab mount uuid boot 磁盘 自动挂载', subLabel: '/disks?tab=fstab', adminOnly: true, onRun: () => navigateTo('disks', 'fstab') },
    { id: 'tab:sys-tune', titleZh: '内核调优 (BBR / Swappiness)', titleEn: 'Kernel Tuning (BBR)', keywords: 'bbr sysctl swappiness ulimit ip_forward 内核调优', subLabel: '/hostsys?tab=tuning', adminOnly: true, onRun: () => navigateTo('hostsys', 'tuning') },
    { id: 'tab:sys-id', titleZh: '主机名 & 时区时间 (NTP)', titleEn: 'Hostname & Time', keywords: 'hostname timezone ntp 时区 主机名', subLabel: '/hostsys?tab=identity', adminOnly: true, onRun: () => navigateTo('hostsys', 'identity') },
    { id: 'tab:sys-net', titleZh: '系统 DNS & Hosts 编辑', titleEn: 'System DNS & Hosts', keywords: 'resolv.conf hosts dns 系统', subLabel: '/hostsys?tab=netfiles', adminOnly: true, onRun: () => navigateTo('hostsys', 'netfiles') },
    { id: 'tab:sys-pkg', titleZh: '软件包与系统更新 (apt/dnf/apk)', titleEn: 'System Packages & Updates', keywords: 'apt dnf yum apk package update upgrade 软件包 更新', subLabel: '/hostsys?tab=packages', adminOnly: true, onRun: () => navigateTo('hostsys', 'packages') },
    { id: 'tab:sys-usr', titleZh: 'Linux 用户与组', titleEn: 'Linux Users & Groups', keywords: 'linux users groups sudo who last passwd 用户 组', subLabel: '/hostsys?tab=users', adminOnly: true, onRun: () => navigateTo('hostsys', 'users') },
    { id: 'tab:sys-pwr', titleZh: '主机重启与关机', titleEn: 'Host Power Control', keywords: 'reboot poweroff 重启 关机', subLabel: '/hostsys?tab=power', adminOnly: true, onRun: () => navigateTo('hostsys', 'power') },
    { id: 'tab:bak-list', titleZh: '备份快照与恢复', titleEn: 'Backups & Restore', keywords: 'backup restore 备份 恢复', subLabel: '/backups?tab=backups', onRun: () => navigateTo('backups', 'backups') },
    { id: 'tab:bak-st', titleZh: '异地存储源 (S3 / SFTP / WebDAV)', titleEn: 'Remote Storage Targets', keywords: 's3 r2 sftp webdav 存储源', subLabel: '/backups?tab=storages', adminOnly: true, onRun: () => navigateTo('backups', 'storages') },
    { id: 'tab:bak-snap', titleZh: '配置文件历史快照', titleEn: 'Config Snapshots', keywords: 'snapshot rollback 配置 快照 回滚', subLabel: '/backups?tab=snapshots', adminOnly: true, onRun: () => navigateTo('backups', 'snapshots') },
    { id: 'tab:bak-mig', titleZh: '面板整机加密迁移', titleEn: 'Full Panel Migration', keywords: 'migration export import 整机 迁移', subLabel: '/backups?tab=migration', adminOnly: true, onRun: () => navigateTo('backups', 'migration') },
    { id: 'tab:mon-up', titleZh: '站点 & 端口可用性拨测', titleEn: 'Uptime Monitors', keywords: 'uptime http tcp ping 拨测 监控', subLabel: '/monitors?tab=uptime', onRun: () => navigateTo('monitors', 'uptime') },
    { id: 'tab:mon-rules', titleZh: '告警策略 & 自定义规则', titleEn: 'Alert Rules', keywords: 'alert rule threshold 告警 规则 阈值', subLabel: '/monitors?tab=rules', onRun: () => navigateTo('monitors', 'rules') },
    { id: 'tab:mon-ev', titleZh: '告警事件历史', titleEn: 'Alert Events', keywords: 'alert history events 告警 历史', subLabel: '/monitors?tab=events', onRun: () => navigateTo('monitors', 'events') },
    { id: 'tab:mon-ch', titleZh: '告警推送通道 (TG/Bark/SMTP)', titleEn: 'Notification Channels', keywords: 'telegram bark smtp webhook 推送 通知', subLabel: '/monitors?tab=channels', adminOnly: true, onRun: () => navigateTo('monitors', 'channels') },
    { id: 'tab:mon-sp', titleZh: '公开状态页 (Status Page)', titleEn: 'Public Status Pages', keywords: 'status page uptime public 状态页 公开监控', subLabel: '/monitors?tab=statuspage', onRun: () => navigateTo('monitors', 'statuspage') },
    { id: 'tab:aud-cve', titleZh: 'CVE 漏洞扫描与修复', titleEn: 'CVE Vulnerability Scan', keywords: 'cve security scan osv 漏洞 扫描 修复', subLabel: '/audits?tab=cve', onRun: () => navigateTo('audits', 'cve') },
    { id: 'tab:aud-base', titleZh: '安全基线 / 体检', titleEn: 'Security Baseline', keywords: 'baseline security audit check 安全基线 体检 评分', subLabel: '/audits?tab=baseline', onRun: () => navigateTo('audits', 'baseline') },
    { id: 'tab:cron-hist', titleZh: '后台任务历史', titleEn: 'Task History', keywords: 'task history async log 任务历史 后台日志', subLabel: '/crons?tab=history', onRun: () => navigateTo('crons', 'history') },
    { id: 'tab:aud-sshg', titleZh: '宿主机 SSH 防爆破联动', titleEn: 'Host SSH Brute-Force Guard', keywords: 'ssh guard fail2ban 防爆破 封禁', subLabel: '/audits?tab=sshguard', adminOnly: true, onRun: () => navigateTo('audits', 'sshguard') },
    { id: 'tab:aud-bl', titleZh: 'Web 登录 IP 黑名单', titleEn: 'Web Login IP Blacklist', keywords: 'blacklist ip ban 黑名单', subLabel: '/audits?tab=blacklist', adminOnly: true, onRun: () => navigateTo('audits', 'blacklist') },
    { id: 'tab:aud-logs', titleZh: '操作审计日志', titleEn: 'Operation Audit Logs', keywords: 'audit logs 审计 操作日志', subLabel: '/audits?tab=logs', onRun: () => navigateTo('audits', 'logs') },
    { id: 'tab:tool-tun', titleZh: '穿透与中转 (cloudflared/frp/realm/gost)', titleEn: 'Tunnels & Relays', keywords: 'cloudflared frp frpc frps realm gost tunnel 穿透 中转', subLabel: '/tools?tab=tunnels', adminOnly: true, onRun: () => navigateTo('tools', 'tunnels') },
    { id: 'tab:tool-diag', titleZh: '网络质量 & 测速 (NodeQuality/iperf3/Diag)', titleEn: 'NodeQuality / iperf3 / Diag', keywords: 'nodequality iperf3 ping tcping mtr 测速 诊断', subLabel: '/tools?tab=utility', onRun: () => navigateTo('tools', 'utility') },
    { id: 'tab:set-reg', titleZh: '区域节点与出站代理', titleEn: 'Language, Region & Proxy', keywords: 'region mirror proxy cn global 镜像 区域 代理', subLabel: '/settings?tab=region', adminOnly: true, onRun: () => navigateTo('settings', 'region') },
    { id: 'tab:set-sec', titleZh: '安全入口、白名单与面板 HTTPS', titleEn: 'Security Entrance & Panel HTTPS', keywords: 'entrance whitelist https tls password 安全入口 白名单 改密', subLabel: '/settings?tab=sec', adminOnly: true, onRun: () => navigateTo('settings', 'sec') },
    { id: 'tab:set-mfa', titleZh: '2FA / 在线会话 / API Key', titleEn: '2FA / Sessions / API Keys', keywords: 'totp 2fa mfa session api key 双因素 会话', subLabel: '/settings?tab=mfa', adminOnly: true, onRun: () => navigateTo('settings', 'mfa') },
    { id: 'tab:set-users', titleZh: '用户与只读角色管理', titleEn: 'Users & Roles (RBAC)', keywords: 'users rbac viewer admin 用户 角色 权限', subLabel: '/settings?tab=users', adminOnly: true, onRun: () => navigateTo('settings', 'users') },
    { id: 'tab:set-ai', titleZh: 'AI 服务商接口配置', titleEn: 'AI Providers (OpenAI)', keywords: 'ai openai provider key 接口 模型', subLabel: '/settings?tab=ai', adminOnly: true, onRun: () => navigateTo('settings', 'ai') },
    { id: 'tab:set-about', titleZh: '系统版本、一键更新与卸载', titleEn: 'Updates, Version & Uninstall', keywords: 'update version release upgrade uninstall cli 更新 版本 关于 卸载', subLabel: '/settings?tab=about', adminOnly: true, onRun: () => navigateTo('settings', 'about') },
    ...(isViewer
      ? [
          {
            id: 'tab:set-account',
            titleZh: '账户安全 (改密 / 2FA / 会话)',
            titleEn: 'Account Security (Password / 2FA / Sessions)',
            keywords: 'account password 2fa totp session 改密 会话',
            subLabel: '/settings',
            onRun: () => navigateTo('settings'),
          },
        ]
      : []),
    ...nodes.map((nd) => ({
      id: `node:${nd.id}`,
      titleZh: `切换节点: ${nd.name}`,
      titleEn: `Switch Node: ${nd.name}`,
      keywords: `switch node ${nd.name} ${nd.public_ip} ${nd.id}`,
      subLabel: nd.public_ip || nd.id,
      onRun: () => switchNode(nd.id),
    })),
  ]
  const q = cmdQuery.trim().toLowerCase()
  const matchedCmds = paletteEntries.filter(
    (item) =>
      (!isViewer || !item.adminOnly) &&
      (!q ||
        item.titleZh.toLowerCase().includes(q) ||
        item.titleEn.toLowerCase().includes(q) ||
        item.keywords.toLowerCase().includes(q) ||
        item.subLabel.toLowerCase().includes(q)),
  )
  const filteredCmds = matchedCmds.slice(0, 24)

  const runCmdItem = (item: CommandPaletteEntry) => {
    item.onRun()
    setCmdOpen(false)
    setCmdQuery('')
    setCmdIdx(0)
  }

  useEffect(() => {
    setCmdIdx(0)
  }, [cmdQuery, cmdOpen])

  useEffect(() => {
    if (cmdOpen) {
      cmdListRef.current?.querySelector('[data-cmd-active="true"]')?.scrollIntoView({ block: 'nearest' })
    }
  }, [cmdIdx, cmdOpen])
  const mobileBottomItems: { key: NavKey; label: string; icon: React.ComponentType<{ className?: string }> }[] = isViewer
    ? [
        { key: 'dashboard', label: '首页', icon: LayoutDashboard },
        { key: 'containers', label: '容器', icon: Box },
        { key: 'websites', label: '网站', icon: Globe },
        { key: 'monitors', label: '监控', icon: Bell },
      ]
    : [
        { key: 'dashboard', label: '首页', icon: LayoutDashboard },
        { key: 'containers', label: '容器', icon: Box },
        { key: 'websites', label: '网站', icon: Globe },
        { key: 'files', label: '文件', icon: Folder },
      ]
  const verText = sysVer?.version || 'v1.0.0'
  const hasUpdate = !isViewer && Boolean(sysVer?.has_update)

  return (
    <div className="h-dvh flex flex-col bg-[var(--bg)] text-[var(--text)] overflow-hidden">
      {/* HeroUI Frosted Top Bar */}
      <header className="h-12 shrink-0 border-b border-[var(--border)] px-2.5 sm:px-3.5 flex items-center justify-between gap-1.5 sm:gap-2 bg-[var(--bg-elevated)]/90 backdrop-blur-md">
        <div className="flex items-center gap-2 sm:gap-2.5 min-w-0">
          <Button
            size="sm"
            variant="outline"
            isIconOnly
            className="md:hidden shrink-0"
            onPress={() => setMobileNavOpen(true)}
            aria-label={t('打开导航菜单', 'Open navigation menu')}
          >
            <Menu className="w-4 h-4" />
          </Button>
          <Button
            size="sm"
            variant="outline"
            isIconOnly
            className="hidden md:inline-flex shrink-0"
            onPress={() => setCollapsed((c) => !c)}
            aria-label={t('折叠侧边栏', 'Toggle sidebar')}
          >
            {collapsed ? <ChevronRight className="w-3.5 h-3.5" /> : <ChevronLeft className="w-3.5 h-3.5" />}
          </Button>
          <div className="flex items-center gap-2 font-semibold tracking-wider text-[13px] shrink-0">
            <PanelLogo size={24} />
            <span className="hidden sm:inline">PANEL</span>
          </div>
          <span className="text-[var(--text-subtle)]">/</span>
          <Chip size="sm" variant="soft" className="font-medium truncate max-w-[110px] sm:max-w-none">
            {navLabel}
          </Chip>
        </div>

        <div className="flex items-center gap-1.5 sm:gap-2 shrink-0">
          <div className="hidden md:flex items-center gap-1 shrink-0">
            <div className="w-[245px]">
              <HeroSelect
                size="sm"
                ariaLabel={t('切换管理节点', 'Switch target node')}
                value={currentNode}
                onChange={switchNode}
                options={nodes.map((n) => ({
                  value: n.id,
                  label: `${n.status === 'online' ? '●' : '○'} ${n.name} (${n.public_ip || n.id})`,
                }))}
              />
            </div>
            {!isViewer && (
              <Button
                size="sm"
                variant="outline"
                isIconOnly
                className="h-7 w-7 min-w-7 shrink-0"
                onPress={() => openRename(currentNode)}
                aria-label={t('自定义节点名称', 'Rename node')}
              >
                <Pencil className="w-3.5 h-3.5" />
              </Button>
            )}
          </div>

          <Button size="sm" variant="outline" className="mono px-2 sm:px-2.5 gap-1.5" onPress={() => setCmdOpen(true)} aria-label={t('快速跳转', 'Quick jump')}>
            <Search className="w-3.5 h-3.5" />
            <Kbd className="hidden sm:inline-flex text-[10px] px-1.5 py-0.5 border border-[var(--border)] bg-[var(--surface-2)] rounded">
              Ctrl K
            </Kbd>
          </Button>

          {!isViewer && (
            <Button
              size="sm"
              variant={aiOpen ? 'primary' : 'outline'}
              className="px-2 sm:px-3"
              onPress={() =>
                setAiOpen((v) => {
                  const next = !v
                  if (next && typeof window !== 'undefined' && window.innerWidth < 1024) setTasksOpen(false)
                  return next
                })
              }
            >
              <Sparkles className="w-3.5 h-3.5" />
              <span>AI</span>
            </Button>
          )}

          <Button
            size="sm"
            variant={tasksOpen ? 'primary' : 'outline'}
            className="mono px-2 sm:px-3"
            onPress={() =>
              setTasksOpen((v) => {
                const next = !v
                if (next && typeof window !== 'undefined' && window.innerWidth < 1024) setAiOpen(false)
                return next
              })
            }
          >
            {runningTasksCount > 0 ? (
              <Spinner size="sm" color="current" />
            ) : (
              <span className="w-1.5 h-1.5 rounded-full bg-[var(--text-subtle)] inline-block" />
            )}
            <span className="hidden sm:inline">
              {t('任务', 'Tasks')} ({runningTasksCount || tasks.length})
            </span>
            <span className="sm:hidden">({runningTasksCount || tasks.length})</span>
          </Button>

          <Button
            size="sm"
            variant="outline"
            className="hidden sm:inline-flex shrink-0 mono px-2.5"
            onPress={toggleLang}
            aria-label={t('切换语言', 'Switch language')}
          >
            <Languages className="w-3.5 h-3.5" />
            <span>{lang === 'zh' ? 'EN' : '中文'}</span>
          </Button>

          <HeroTabs
            className="hidden sm:block shrink-0"
            value={skin}
            onChange={(k) => onToggleSkin(k as 'white' | 'black')}
            items={[
              { key: 'white', label: t('纯白', 'Light') },
              { key: 'black', label: t('纯黑', 'Dark') },
            ]}
          />

          <Button size="sm" variant="outline" isIconOnly className="hidden sm:inline-flex" onPress={onLogout} aria-label={`${t('退出', 'Sign out')} (${username})`}>
            <LogOut className="w-3.5 h-3.5" />
          </Button>
        </div>
      </header>

      {/* Main Body */}
      <div className="flex-1 flex min-h-0 relative">
        {/* Left Navigation (Desktop) */}
        <aside
          className={`hidden md:flex shrink-0 border-r border-[var(--border)] bg-[var(--bg-elevated)] flex-col pt-3 pb-2 relative overflow-visible transition-all ${
            collapsed ? 'w-14 px-2' : 'w-44 px-2.5'
          }`}
        >
          <nav className="space-y-0.5 flex-1 overflow-y-auto">
            {visibleNavItems.map((item, idx) => {
              const Icon = item.icon
              const active = activeNav === item.key
              const showGroup = !collapsed && (idx === 0 || visibleNavItems[idx - 1].group !== item.group)
              return (
                <React.Fragment key={item.key}>
                  {showGroup && (
                    <div className={`px-2.5 text-[10px] font-medium uppercase tracking-wider text-[var(--text-subtle)] ${idx > 0 ? 'pt-3 pb-1' : 'pb-1'}`}>
                      {t(item.group)}
                    </div>
                  )}
                  <button
                    onClick={() => onSelectNav(item.key)}
                    title={t(item.label)}
                    className={`w-full flex items-center gap-2.5 px-2.5 py-2 rounded-lg text-[12px] font-medium transition-all cursor-pointer ${
                      active
                        ? 'bg-[var(--accent-bg)] text-[var(--accent-fg)] shadow-sm'
                        : 'text-[var(--text-muted)] hover:text-[var(--text)] hover:bg-[var(--surface-hover)]'
                    }`}
                  >
                    <Icon className="w-4 h-4 shrink-0" />
                    {!collapsed && <span className="truncate">{t(item.label)}</span>}
                  </button>
                </React.Fragment>
              )
            })}
          </nav>
          <div ref={accountMenuRef} className="relative pt-2 border-t border-[var(--border)]">
            {accountOpen && (
              <div
                className={`absolute bottom-full mb-1.5 z-50 rounded-xl border border-[var(--border)] bg-[var(--bg-elevated)] shadow-xl p-1.5 space-y-0.5 ${
                  collapsed ? 'left-0 w-44' : 'left-0 right-0'
                }`}
              >
                <div className="px-2.5 py-1.5 border-b border-[var(--border)] mb-1 flex items-center justify-between gap-1.5">
                  <span className="mono text-[11px] font-medium truncate">{username}</span>
                  {isViewer && (
                    <Chip size="sm" variant="soft" className="mono text-[9px] px-1.5 h-4 shrink-0">
                      {t('只读', 'VIEWER')}
                    </Chip>
                  )}
                </div>
                <button
                  type="button"
                  onClick={() => {
                    setAccountOpen(false)
                    if (isViewer) navigateTo('settings')
                    else navigateTo('settings', 'sec')
                  }}
                  className="w-full flex items-center gap-2 px-2.5 py-1.5 rounded-lg text-[11px] text-[var(--text-muted)] hover:text-[var(--text)] hover:bg-[var(--surface-hover)] cursor-pointer text-left"
                >
                  <KeyRound className="w-3.5 h-3.5 shrink-0" />
                  <span>{t('修改密码', 'Change Password')}</span>
                </button>
                <button
                  type="button"
                  onClick={() => {
                    setAccountOpen(false)
                    if (isViewer) navigateTo('settings')
                    else navigateTo('settings', 'mfa')
                  }}
                  className="w-full flex items-center gap-2 px-2.5 py-1.5 rounded-lg text-[11px] text-[var(--text-muted)] hover:text-[var(--text)] hover:bg-[var(--surface-hover)] cursor-pointer text-left"
                >
                  <ShieldCheck className="w-3.5 h-3.5 shrink-0" />
                  <span>{t('2FA 与会话', '2FA & Sessions')}</span>
                </button>
                {!isViewer && (
                  <button
                    type="button"
                    onClick={() => {
                      setAccountOpen(false)
                      navigateTo('settings', 'about')
                    }}
                    className="w-full flex items-center justify-between gap-2 px-2.5 py-1.5 rounded-lg text-[11px] text-[var(--text-muted)] hover:text-[var(--text)] hover:bg-[var(--surface-hover)] cursor-pointer text-left"
                  >
                    <span className="flex items-center gap-2 min-w-0">
                      <Info className="w-3.5 h-3.5 shrink-0" />
                      <span className="truncate">{t('更新与关于', 'Updates & About')}</span>
                    </span>
                    {hasUpdate && <span className="w-1.5 h-1.5 rounded-full bg-[var(--text)] shrink-0" />}
                  </button>
                )}
                <div className="border-t border-[var(--border)] my-1" />
                <button
                  type="button"
                  onClick={() => {
                    setAccountOpen(false)
                    onLogout()
                  }}
                  className="w-full flex items-center gap-2 px-2.5 py-1.5 rounded-lg text-[11px] text-[var(--text-muted)] hover:text-[var(--text)] hover:bg-[var(--surface-hover)] cursor-pointer text-left"
                >
                  <LogOut className="w-3.5 h-3.5 shrink-0" />
                  <span>{t('退出登录', 'Sign out')}</span>
                </button>
              </div>
            )}

            {collapsed ? (
              <button
                type="button"
                onClick={() => setAccountOpen((v) => !v)}
                title={`${username} · ${verText}`}
                className="w-full flex items-center justify-center py-2 rounded-lg text-[var(--text-muted)] hover:text-[var(--text)] hover:bg-[var(--surface-hover)] cursor-pointer relative"
              >
                <User className="w-4 h-4 shrink-0" />
                {hasUpdate && <span className="w-1.5 h-1.5 rounded-full bg-[var(--text)] absolute top-1.5 right-2" />}
              </button>
            ) : (
              <div className="space-y-1">
                <button
                  type="button"
                  onClick={() => setAccountOpen((v) => !v)}
                  className="w-full flex items-center justify-between gap-1.5 px-2 py-1.5 rounded-lg text-[11px] text-[var(--text-muted)] hover:text-[var(--text)] hover:bg-[var(--surface-hover)] cursor-pointer"
                >
                  <span className="flex items-center gap-1.5 min-w-0">
                    <span className="mono truncate font-medium">{username}</span>
                    {isViewer && (
                      <Chip size="sm" variant="soft" className="mono text-[9px] px-1.5 h-4 shrink-0">
                        {t('只读', 'VIEWER')}
                      </Chip>
                    )}
                  </span>
                  <ChevronsUpDown className="w-3 h-3 shrink-0 text-[var(--text-subtle)]" />
                </button>
                {isViewer ? (
                  <div className="px-2 pb-0.5 text-[10px] text-[var(--text-subtle)] mono truncate">{verText}</div>
                ) : (
                  <button
                    type="button"
                    onClick={() => navigateTo('settings', 'about')}
                    title={
                      hasUpdate
                        ? t('发现新版本 {v}', 'Update available: {v}', { v: sysVer?.latest_version || '' })
                        : t('查看版本与更新', 'Version & Updates')
                    }
                    className="w-full px-2 py-0.5 rounded flex items-center justify-between text-[10px] text-[var(--text-subtle)] hover:text-[var(--text)] mono cursor-pointer"
                  >
                    <span className="truncate">{verText}</span>
                    {hasUpdate && <span className="w-1.5 h-1.5 rounded-full bg-[var(--text)] shrink-0" />}
                  </button>
                )}
              </div>
            )}
          </div>
        </aside>

        {/* Mobile Slide-Over Navigation Drawer */}
        {mobileNavOpen && (
          <div
            className="fixed inset-0 z-50 md:hidden flex bg-black/45 backdrop-blur-[2px]"
            onClick={(e) => {
              if (e.target === e.currentTarget) setMobileNavOpen(false)
            }}
          >
            <aside className="w-72 max-w-[85vw] h-full bg-[var(--bg-elevated)] border-r border-[var(--border)] flex flex-col shadow-2xl">
              <div className="h-12 px-3.5 border-b border-[var(--border)] flex items-center justify-between">
                <div className="flex items-center gap-2 font-semibold tracking-wider text-[13px]">
                  <PanelLogo size={24} />
                  <span>PANEL</span>
                </div>
                <Button size="sm" variant="outline" isIconOnly onPress={() => setMobileNavOpen(false)} aria-label={t('关闭菜单', 'Close menu')}>
                  <X className="w-3.5 h-3.5" />
                </Button>
              </div>
              <div className="px-3 py-2.5 border-b border-[var(--border)]">
                <div className="text-[10px] uppercase tracking-wider text-[var(--text-subtle)] mb-1">{t('当前管理节点', 'Active Node')}</div>
                <div className="flex items-center gap-1.5">
                  <HeroSelect
                    size="sm"
                    className="flex-1"
                    ariaLabel={t('当前管理节点', 'Active Node')}
                    value={currentNode}
                    onChange={switchNode}
                    options={nodes.map((n) => ({
                      value: n.id,
                      label: `${n.status === 'online' ? '●' : '○'} ${n.name} (${n.public_ip || n.id})`,
                    }))}
                  />
                  {!isViewer && (
                    <Button
                      size="sm"
                      variant="outline"
                      isIconOnly
                      className="h-7 w-7 min-w-7 shrink-0"
                      onPress={() => {
                        setMobileNavOpen(false)
                        openRename(currentNode)
                      }}
                      aria-label={t('自定义节点名称', 'Rename node')}
                    >
                      <Pencil className="w-3.5 h-3.5" />
                    </Button>
                  )}
                </div>
              </div>
              <nav className="flex-1 overflow-y-auto px-2.5 py-2 space-y-0.5">
                {visibleNavItems.map((item, idx) => {
                  const Icon = item.icon
                  const active = activeNav === item.key
                  const showGroup = idx === 0 || visibleNavItems[idx - 1].group !== item.group
                  return (
                    <React.Fragment key={item.key}>
                      {showGroup && (
                        <div className={`px-2.5 text-[10px] font-medium uppercase tracking-wider text-[var(--text-subtle)] ${idx > 0 ? 'pt-3 pb-1' : 'pb-1'}`}>
                          {t(item.group)}
                        </div>
                      )}
                      <button
                        onClick={() => {
                          onSelectNav(item.key)
                          setMobileNavOpen(false)
                        }}
                        className={`w-full flex items-center gap-2.5 px-2.5 py-2 rounded-lg text-[12px] font-medium transition-all cursor-pointer ${
                          active
                            ? 'bg-[var(--accent-bg)] text-[var(--accent-fg)] shadow-sm'
                            : 'text-[var(--text-muted)] hover:text-[var(--text)] hover:bg-[var(--surface-hover)]'
                        }`}
                      >
                        <Icon className="w-4 h-4 shrink-0" />
                        <span className="truncate">{t(item.label)}</span>
                      </button>
                    </React.Fragment>
                  )
                })}
              </nav>
              <div className="border-t border-[var(--border)] p-3 space-y-2.5 pb-safe">
                <div className="flex items-center justify-between gap-2">
                  <span className="text-[11px] text-[var(--text-muted)]">{t('语言', 'Language')}</span>
                  <HeroTabs
                    value={lang}
                    onChange={(k) => setLang(k as 'zh' | 'en')}
                    items={[
                      { key: 'zh', label: '中文' },
                      { key: 'en', label: 'EN' },
                    ]}
                  />
                </div>
                <div className="flex items-center justify-between gap-2">
                  <span className="text-[11px] text-[var(--text-muted)]">{t('界面皮肤', 'Theme')}</span>
                  <HeroTabs
                    value={skin}
                    onChange={(k) => onToggleSkin(k as 'white' | 'black')}
                    items={[
                      { key: 'white', label: t('纯白', 'Light') },
                      { key: 'black', label: t('纯黑', 'Dark') },
                    ]}
                  />
                </div>
                <div className="flex items-center justify-between gap-2 pt-1 border-t border-[var(--border)]">
                  <div className="flex items-center gap-1.5 min-w-0">
                    <button
                      type="button"
                      onClick={() => {
                        setMobileNavOpen(false)
                        if (isViewer) navigateTo('settings')
                        else navigateTo('settings', 'mfa')
                      }}
                      className="inline-flex items-center gap-1.5 min-w-0 hover:text-[var(--text)] cursor-pointer"
                    >
                      <span className="mono text-[11px] text-[var(--text-subtle)] truncate">{username}</span>
                      {isViewer && (
                        <Chip size="sm" variant="soft" className="mono text-[9px] px-1.5 h-4 shrink-0">
                          {t('只读', 'VIEWER')}
                        </Chip>
                      )}
                    </button>
                    {isViewer ? (
                      <span className="mono text-[10px] text-[var(--text-subtle)] shrink-0">· {verText}</span>
                    ) : (
                      <button
                        type="button"
                        onClick={() => {
                          setMobileNavOpen(false)
                          navigateTo('settings', 'about')
                        }}
                        className="inline-flex items-center gap-1 mono text-[10px] text-[var(--text-subtle)] hover:text-[var(--text)] shrink-0 cursor-pointer"
                      >
                        <span>· {verText}</span>
                        {hasUpdate && <span className="w-1.5 h-1.5 rounded-full bg-[var(--text)]" />}
                      </button>
                    )}
                  </div>
                  <Button size="sm" variant="outline" onPress={onLogout}>
                    <LogOut className="w-3.5 h-3.5" />
                    <span>{t('退出', 'Sign out')}</span>
                  </Button>
                </div>
              </div>
            </aside>
          </div>
        )}

        {/* Active View Content — Full-Viewport Workspace Canvas */}
        <main className="flex-1 min-w-0 min-h-0 flex flex-col overflow-y-auto md:overflow-hidden p-3 sm:p-4 bg-[var(--bg)]">{children}</main>

        <AiDrawer
          open={aiOpen}
          onClose={() => setAiOpen(false)}
          navKey={activeNav}
          navLabel={navLabel}
          isViewer={isViewer}
          externalPrompt={aiExternalPrompt}
          onClearExternalPrompt={onClearAiPrompt}
        />

        <TasksDrawer
          open={tasksOpen}
          onClose={() => setTasksOpen(false)}
          tasks={tasks}
          setTasks={setTasks}
          isViewer={isViewer}
          onRefresh={loadNodesAndTasks}
          onTriggerAI={onTriggerAI}
        />
      </div>

      {/* Mobile Bottom Quick Navigation Bar */}
      <nav className="md:hidden shrink-0 border-t border-[var(--border)] bg-[var(--bg-elevated)]/95 backdrop-blur-md grid grid-cols-5 px-1 pt-1.5 pb-safe">
        {mobileBottomItems.map((item) => {
          const Icon = item.icon
          const active = activeNav === item.key
          return (
            <button
              key={item.key}
              onClick={() => onSelectNav(item.key)}
              className={`flex flex-col items-center justify-center gap-0.5 py-1 rounded-lg text-[10px] transition-colors cursor-pointer ${
                active ? 'text-[var(--text)] font-semibold' : 'text-[var(--text-subtle)]'
              }`}
            >
              <Icon className="w-4 h-4" />
              <span>{t(item.label)}</span>
            </button>
          )
        })}
        <button
          onClick={() => setMobileNavOpen(true)}
          className={`flex flex-col items-center justify-center gap-0.5 py-1 rounded-lg text-[10px] transition-colors cursor-pointer ${
            !mobileBottomItems.some((i) => i.key === activeNav)
              ? 'text-[var(--text)] font-semibold'
              : 'text-[var(--text-subtle)]'
          }`}
        >
          <Menu className="w-4 h-4" />
          <span>{t('更多', 'More')}</span>
        </button>
      </nav>

      {/* Ctrl+K Command Palette */}
      {cmdOpen && (
        <Modal
          title={t('快速跳转模块与功能', 'Quick Jump')}
          onClose={() => {
            setCmdOpen(false)
            setCmdIdx(0)
          }}
          widthClass="max-w-lg"
        >
          <div className="space-y-3">
            <div className="flex items-center gap-2 border-b border-[var(--border)] pb-2.5">
              <Search className="w-4 h-4 text-[var(--text-subtle)] shrink-0" />
              <Input
                className="flex-1 h-8 text-[13px] border-none shadow-none bg-transparent"
                placeholder={t('搜模块 / 功能 / 节点 (WireGuard, 月流量, BBR, 防爆破, cloudflared...)', 'Search module, feature or node (WireGuard, Traffic, BBR, SSH Guard...)')}
                value={cmdQuery}
                onChange={(e) => setCmdQuery(e.target.value)}
                onKeyDown={(e) => {
                  if (e.key === 'ArrowDown') {
                    e.preventDefault()
                    setCmdIdx((i) => (filteredCmds.length ? (i + 1) % filteredCmds.length : 0))
                  } else if (e.key === 'ArrowUp') {
                    e.preventDefault()
                    setCmdIdx((i) => (filteredCmds.length ? (i - 1 + filteredCmds.length) % filteredCmds.length : 0))
                  } else if (e.key === 'Enter' && !e.nativeEvent.isComposing) {
                    e.preventDefault()
                    if (filteredCmds[cmdIdx]) runCmdItem(filteredCmds[cmdIdx])
                  }
                }}
                autoFocus
              />
            </div>
            <div ref={cmdListRef} className="max-h-80 overflow-y-auto space-y-0.5">
              {filteredCmds.length === 0 && (
                <div className="py-8 text-center text-[12px] text-[var(--text-subtle)] mono">
                  {t('无匹配功能', 'No matching results')}
                </div>
              )}
              {filteredCmds.map((item, idx) => (
                <button
                  key={item.id}
                  data-cmd-active={idx === cmdIdx ? 'true' : undefined}
                  onMouseEnter={() => setCmdIdx(idx)}
                  onClick={() => runCmdItem(item)}
                  className={`w-full flex items-center justify-between px-3 py-2 rounded-lg text-[12px] cursor-pointer text-left ${
                    idx === cmdIdx ? 'bg-[var(--surface-hover)] text-[var(--text)]' : 'hover:bg-[var(--surface-hover)]'
                  }`}
                >
                  <span className="font-medium truncate">{t(item.titleZh, item.titleEn)}</span>
                  <span className="mono text-[11px] text-[var(--text-subtle)] shrink-0 ml-2">{item.subLabel}</span>
                </button>
              ))}
            </div>
            <div className="border-t border-[var(--border)] pt-2 flex flex-wrap items-center justify-between gap-2 text-[10px] text-[var(--text-subtle)] mono">
              <span>{t('↑↓ 选择 · Enter 跳转 · Esc 关闭', '↑↓ Navigate · Enter Open · Esc Close')}</span>
              <span>
                {t('已显示 {shown} / 共 {total} 项', 'Showing {shown} / {total}', {
                  shown: filteredCmds.length,
                  total: matchedCmds.length,
                })}
                {matchedCmds.length > filteredCmds.length ? t('，输入关键词筛选', ', type to filter') : ''}
              </span>
            </div>
          </div>
        </Modal>
      )}
      {/* Rename Node Modal */}
      {renameTarget && (
        <Modal
          title={t('自定义节点名称', 'Rename Node')}
          onClose={() => !renaming && setRenameTarget(null)}
          widthClass="max-w-sm"
        >
          <div className="space-y-3">
            <p className="text-[11px] text-[var(--text-muted)]">
              {t('仅修改面板显示名称，不会更改系统主机名。', 'Only changes the display name in Panel; does not alter the OS hostname.')}
            </p>
            <Input
              className="h-8 w-full mono"
              maxLength={64}
              autoFocus
              placeholder={t('输入新的节点名称', 'Enter node name')}
              value={renameVal}
              onChange={(e) => setRenameVal(e.target.value)}
              onKeyDown={(e) => {
                if (e.key === 'Enter' && !e.nativeEvent.isComposing) {
                  e.preventDefault()
                  submitRename()
                }
              }}
            />
            <div className="flex justify-end gap-2">
              <Button size="sm" variant="outline" isDisabled={renaming} onPress={() => setRenameTarget(null)}>
                {t('取消', 'Cancel')}
              </Button>
              <Button size="sm" variant="primary" isDisabled={renaming || !renameVal.trim()} onPress={submitRename}>
                {t('保存', 'Save')}
              </Button>
            </div>
          </div>
        </Modal>
      )}
    </div>
  )
}
