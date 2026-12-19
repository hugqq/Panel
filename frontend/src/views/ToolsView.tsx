import { useEffect, useMemo, useRef, useState } from 'react'
import { Button, Card, Chip, Input, Label, Skeleton, Spinner, TextArea } from '@heroui/react'
import {
  Activity,
  ArrowLeft,
  ChevronRight,
  Cloud,
  Copy,
  Download,
  ExternalLink,
  Film,
  Gauge,
  History,
  Layers,
  Network,
  Package,
  Play,
  RefreshCw,
  RotateCw,
  ScrollText,
  Search,
  Square,
  Trash2,
  Upload,
} from 'lucide-react'
import { api, copyText, fmtBps, fmtBytes, fmtTime, getCached } from '../lib/api'
import { useVisibilityInterval } from '../hooks/useVisibilityInterval'
import { useI18n } from '../lib/i18n'
import { useHashTab } from '../lib/nav'
import { NodeQualityModal, NQRunSummary } from '../components/NodeQualityModal'
import { Iperf3Modal, Iperf3RunSummary, Iperf3ServerStatus } from '../components/Iperf3Modal'
import { NetDiagModal } from '../components/NetDiagModal'
import {
  EmbyDefaults,
  EmbyDetailModal,
  EmbyInstallModal,
  EmbyStackModal,
  EmbyStatus,
  EmbyUninstallModal,
  QMSDetailModal,
  QMSInstallModal,
  QMediaSyncStatus,
} from '../components/EmbyStackModals'
import {
  AutoScrollPre,
  HeroCheckbox,
  HeroSelect,
  HeroSwitch,
  HeroTabs,
  Modal,
  PageShell,
  PageToolbar,
  StatusDot,
  ViewportCard,
  useConfirmDialog,
} from '../components/UiPrimitives'

interface QBVersionSpec {
  version: string
  libtorrent_versions: string[]
  family: string
  recommended?: boolean
}

interface ToolsCatalog {
  qb_versions: QBVersionSpec[]
  default_qb_version: string
  default_lt_version: string
  default_vertex_image: string
  default_emby_image: string
  default_qmediasync_image: string
  default_emby_network: string
  manifest_ref: string
  arch: string
}

interface QBStatus {
  installed: boolean
  running: boolean
  service_state: string
  sub_state: string
  version: string
  detected_version: string
  libtorrent_version: string
  web_port: number
  incoming_port: number
  username: string
  download_dir: string
  cache_mib: number
  pid: number
  cpu_pct: number
  mem_bytes: number
  uptime: string
  installed_at: number
  has_password: boolean
  api_ok: boolean
  dl_speed: number
  up_speed: number
  dl_total: number
  up_total: number
  dht_nodes: number
  connection_status: string
  torrents_total: number
  torrents_downloading: number
  torrents_seeding: number
  torrents_paused: number
}

interface VertexStatus {
  installed: boolean
  running: boolean
  container_state: string
  container_name: string
  image: string
  port: number
  data_dir: string
  username: string
  tz: string
  cpu_pct: number
  mem_bytes: number
  mem_usage_text: string
  started_at: string
  installed_at: number
  has_password: boolean
  http_ok: boolean
  http_status: number
}

interface ToolsStatus {
  qbittorrent: QBStatus
  vertex: VertexStatus
  emby?: EmbyStatus
  qmediasync?: QMediaSyncStatus
  docker_installed: boolean
  dri_available?: boolean
  host_ip: string
  total_mem_mib: number
  arch: string
}

interface TunnelToolStatus {
  id: 'cloudflared' | 'frpc' | 'frps' | 'realm' | 'gost'
  name: string
  category: string
  installed: boolean
  running: boolean
  service_name: string
  version: string
  config_path: string
  config_text: string
  extra_args: string
}

interface ToolTileItem {
  id: 'qb' | 'vertex' | 'emby' | 'qmediasync' | 'nodequality' | 'iperf3' | 'netdiag' | 'pt-pack' | 'emby-pack' | 'cloudflared' | 'frpc' | 'frps' | 'realm' | 'gost'
  kind: 'service' | 'utility' | 'pack'
  packInstalledCount?: number
  packTotalCount?: number
  isTunnel?: boolean
  name: string
  category: string
  subtitle: string
  installed: boolean
  running: boolean
  warn?: boolean
  statusText?: string
  busy?: boolean
  primaryLabel?: string
  secondaryLabel?: string
  searchKeywords?: string
  summaryLine1: string
  summaryLine2: string
  footerTag: string
  webUrl: string
  icon: React.ReactNode
  customFooter?: React.ReactNode
  onCardClick?: () => void
  onPrimary: () => void
  onManage: () => void
  onSecondary?: () => void
  onStartStop: () => void
  onRestart: () => void
  onLogs: () => void
}

function QBIcon() {
  return (
    <svg viewBox="0 0 24 24" className="w-[18px] h-[18px]" fill="none" stroke="currentColor" strokeWidth="1.9" strokeLinecap="round" strokeLinejoin="round">
      <circle cx="8.5" cy="12" r="3.5" />
      <path d="M12 10.5v7" />
      <path d="M14.5 6.5v11" />
      <path d="M14.5 11.5a3.5 3.5 0 1 1 0 5" />
    </svg>
  )
}

function VertexIcon() {
  return (
    <svg viewBox="0 0 24 24" className="w-[18px] h-[18px]" fill="none" stroke="currentColor" strokeWidth="1.9" strokeLinecap="round" strokeLinejoin="round">
      <polygon points="12 3 21 8.5 12 14 3 8.5 12 3" />
      <polyline points="3 13 12 18.5 21 13" />
      <polyline points="6 17.5 12 21 18 17.5" />
    </svg>
  )
}

export function ToolsView({ toast, role = 'admin' }: { toast: (m: string, err?: boolean) => void; role?: 'admin' | 'viewer' }) {
  const isViewer = role === 'viewer'
  const { t } = useI18n()
  const { confirm, confirmDialog } = useConfirmDialog()

  const cachedStatus = getCached<ToolsStatus>('/api/v1/tools/status')
  const cachedCatalog = getCached<ToolsCatalog>('/api/v1/tools/catalog')

  const [loaded, setLoaded] = useState(() => Boolean(cachedStatus))
  const [status, setStatus] = useState<ToolsStatus | null>(() => cachedStatus ?? null)
  const [catalog, setCatalog] = useState<ToolsCatalog | null>(() => cachedCatalog ?? null)
  const [refreshing, setRefreshing] = useState(false)

  // Filter & search & sub-page
  const [filterTab, setFilterTab] = useHashTab<'all' | 'installed' | 'available' | 'tunnels' | 'utility'>('all', [
    'all',
    'installed',
    'available',
    'tunnels',
    'utility',
  ])
  const [query, setQuery] = useState('')
  const [activePack, setActivePack] = useState<'pt-pack' | 'emby-pack' | null>(null)
  const [tunnels, setTunnels] = useState<TunnelToolStatus[]>([])
  const [tunnelModal, setTunnelModal] = useState<TunnelToolStatus | null>(null)
  const [tunCfg, setTunCfg] = useState('')
  const [tunExtraArgs, setTunExtraArgs] = useState('')
  const [tunUninstallConfirm, setTunUninstallConfirm] = useState<TunnelToolStatus | null>(null)
  const [tunPurge, setTunPurge] = useState(false)

  // NodeQuality diagnostic modal & recent runs
  const [nqRuns, setNqRuns] = useState<NQRunSummary[]>([])
  const [nqOpen, setNqOpen] = useState(false)
  const [nqTab, setNqTab] = useState<'new' | 'result' | 'history'>('new')
  const [nqRunId, setNqRunId] = useState('')

  // iperf3 server status, test modal & recent runs
  const [iperfServer, setIperfServer] = useState<Iperf3ServerStatus | null>(null)
  const [iperfRuns, setIperfRuns] = useState<Iperf3RunSummary[]>([])
  const [iperfToggling, setIperfToggling] = useState(false)
  const [iperfOpen, setIperfOpen] = useState(false)
  const [iperfTab, setIperfTab] = useState<'new' | 'result' | 'history'>('new')
  const [iperfRunId, setIperfRunId] = useState('')
  const [netDiagOpen, setNetDiagOpen] = useState(false)

  // Detail & management modal
  const [detailTarget, setDetailTarget] = useState<'qb' | 'vertex' | 'emby' | 'qmediasync' | null>(null)

  // Emby + 115 (QMediaSync) modals
  const [embyModalOpen, setEmbyModalOpen] = useState(false)
  const [qmsModalOpen, setQmsModalOpen] = useState(false)
  const [embyStackOpen, setEmbyStackOpen] = useState(false)
  const [embyUninstallTarget, setEmbyUninstallTarget] = useState<'emby' | 'qmediasync' | null>(null)

  // qBittorrent deploy / version switch modal
  const [qbModalOpen, setQbModalOpen] = useState(false)
  const [qbVer, setQbVer] = useState('4.3.9')
  const [ltVer, setLtVer] = useState('v1.2.20')
  const [qbWebPort, setQbWebPort] = useState('8080')
  const [qbInPort, setQbInPort] = useState('6881')
  const [qbUser, setQbUser] = useState('admin')
  const [qbPass, setQbPass] = useState('')
  const [qbDownloadDir, setQbDownloadDir] = useState('/opt/qbittorrent/downloads')
  const [qbCacheMiB, setQbCacheMiB] = useState('256')
  const [submitting, setSubmitting] = useState(false)

  // Vertex deploy / restore modal
  const [vModalOpen, setVModalOpen] = useState(false)
  const [vName, setVName] = useState('vertex')
  const [vImage, setVImage] = useState('lswl/vertex:stable')
  const [vPort, setVPort] = useState('3000')
  const [vDataDir, setVDataDir] = useState('/opt/vertex')
  const [vUser, setVUser] = useState('admin')
  const [vPass, setVPass] = useState('')
  const [vTZ, setVTZ] = useState('Asia/Shanghai')
  const [vRestoreURL, setVRestoreURL] = useState('')
  const [vRestorePass, setVRestorePass] = useState('')
  const [vPurgeData, setVPurgeData] = useState(false)

  // One-click stack combo modal
  const [stackOpen, setStackOpen] = useState(false)
  const [stackQB, setStackQB] = useState(true)
  const [stackVertex, setStackVertex] = useState(true)
  const [stackVertexPurgeData, setStackVertexPurgeData] = useState(false)
  const [stackQBVer, setStackQBVer] = useState('4.3.9')
  const [stackLTVer, setStackLTVer] = useState('v1.2.20')
  const [stackSharedPass, setStackSharedPass] = useState('')

  // Logs & uninstall modals
  const [logsTarget, setLogsTarget] = useState<'qb' | 'vertex' | string | null>(null)
  const [logsText, setLogsText] = useState('')
  const [logsLoading, setLogsLoading] = useState(false)

  const [uninstallTarget, setUninstallTarget] = useState<'qb' | 'vertex' | null>(null)
  const [purgeData, setPurgeData] = useState(false)

  useEffect(() => {
    if (isViewer && filterTab === 'tunnels') {
      setFilterTab('all')
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [isViewer, filterTab])

  const loadAll = async (silent = false) => {
    try {
      const [st, cat, runs, ipfSrv, ipfRuns, tunList] = await Promise.all([
        api<ToolsStatus>('/api/v1/tools/status', { silentError: silent }),
        api<ToolsCatalog>('/api/v1/tools/catalog', { silentError: silent }),
        api<NQRunSummary[]>('/api/v1/tools/nodequality/runs?limit=5', { nodeId: 'local', silentError: true }).catch(() => []),
        api<Iperf3ServerStatus>('/api/v1/tools/iperf3/server', { nodeId: 'local', silentError: true }).catch(() => null),
        api<Iperf3RunSummary[]>('/api/v1/tools/iperf3/runs?limit=5', { nodeId: 'local', silentError: true }).catch(() => []),
        isViewer ? Promise.resolve([]) : api<TunnelToolStatus[]>('/api/v1/tools/tunnels', { silentError: true }).catch(() => []),
      ])
      setStatus(st)
      setCatalog(cat)
      if (Array.isArray(runs)) setNqRuns(runs)
      if (ipfSrv) setIperfServer(ipfSrv)
      if (Array.isArray(ipfRuns)) setIperfRuns(ipfRuns)
      if (Array.isArray(tunList)) setTunnels(tunList)
      setLoaded(true)
    } catch {
      // handled by api() when !silent
    }
  }

  const loadAllRef = useRef(loadAll)
  loadAllRef.current = loadAll

  useEffect(() => {
    loadAllRef.current(false)
    const onTaskFinished = (ev: Event) => {
      const tsk = (ev as CustomEvent<{ task_type?: string }>).detail
      if (tsk?.task_type === 'node_quality' || tsk?.task_type === 'iperf3' || tsk?.task_type === 'install_engine') {
        loadAllRef.current(true)
      }
    }
    const onNode = () => {
      loadAllRef.current(false)
    }
    window.addEventListener('panel:task-finished', onTaskFinished)
    window.addEventListener('panel:node-changed', onNode)
    return () => {
      window.removeEventListener('panel:task-finished', onTaskFinished)
      window.removeEventListener('panel:node-changed', onNode)
    }
  }, [])

  useVisibilityInterval(() => loadAllRef.current(true), 5000)

  const qbVersionOptions = useMemo(() => {
    const list = catalog?.qb_versions || []
    return list.map((item) => ({
      value: item.version,
      label: item.recommended ? `${item.version} (${t('默认推荐', 'Recommended')})` : item.version,
    }))
  }, [catalog, t])

  const defaultLT = (ver: string) => (ver === '4.1.9.1' ? '1_1_14' : 'v1.2.20')

  const ltOptionsFor = (ver: string) => {
    const spec = (catalog?.qb_versions || []).find((x) => x.version === ver)
    const list = spec?.libtorrent_versions || [defaultLT(ver)]
    return list.map((lt) => ({ value: lt, label: `libtorrent ${lt}` }))
  }

  const syncModalQB = (ver: string) => {
    setQbVer(ver)
    const spec = (catalog?.qb_versions || []).find((x) => x.version === ver)
    if (spec && spec.libtorrent_versions.length > 0 && !spec.libtorrent_versions.includes(ltVer)) {
      setLtVer(spec.libtorrent_versions[0])
    }
  }

  const syncStackQB = (ver: string) => {
    setStackQBVer(ver)
    const spec = (catalog?.qb_versions || []).find((x) => x.version === ver)
    if (spec && spec.libtorrent_versions.length > 0 && !spec.libtorrent_versions.includes(stackLTVer)) {
      setStackLTVer(spec.libtorrent_versions[0])
    }
  }

  const defaultCacheForHost = () => {
    const total = status?.total_mem_mib || 0
    return total > 0 && total <= 1024 ? '256' : '512'
  }

  const openQBModal = (useInstalled = false) => {
    const qb = status?.qbittorrent
    if (useInstalled && qb?.installed) {
      const ver = qb.version || catalog?.default_qb_version || '4.3.9'
      setQbVer(ver)
      setLtVer(qb.libtorrent_version || defaultLT(ver))
      setQbWebPort(String(qb.web_port || 8080))
      setQbInPort(String(qb.incoming_port || 6881))
      setQbUser(qb.username || 'admin')
      setQbPass('')
      setQbDownloadDir(qb.download_dir || '/opt/qbittorrent/downloads')
      setQbCacheMiB(String(qb.cache_mib || defaultCacheForHost()))
    } else {
      setQbVer(catalog?.default_qb_version || '4.3.9')
      setLtVer(catalog?.default_lt_version || 'v1.2.20')
      setQbWebPort('8080')
      setQbInPort('6881')
      setQbUser('admin')
      setQbPass('')
      setQbDownloadDir('/opt/qbittorrent/downloads')
      setQbCacheMiB(defaultCacheForHost())
    }
    setQbModalOpen(true)
  }

  const openVertexModal = (useInstalled = false) => {
    const v = status?.vertex
    if (useInstalled && v?.installed) {
      setVName(v.container_name || 'vertex')
      setVImage(v.image || 'lswl/vertex:stable')
      setVPort(String(v.port || 3000))
      setVDataDir(v.data_dir || '/opt/vertex')
      setVUser(v.username || 'admin')
      setVPass('')
      setVTZ(v.tz || 'Asia/Shanghai')
    } else {
      setVName('vertex')
      setVImage(catalog?.default_vertex_image || 'lswl/vertex:stable')
      setVPort('3000')
      setVDataDir('/opt/vertex')
      setVUser('admin')
      setVPass('')
      setVTZ('Asia/Shanghai')
    }
    setVRestoreURL('')
    setVRestorePass('')
    setVPurgeData(false)
    setVModalOpen(true)
  }

  const submitQBInstall = async (e: React.FormEvent) => {
    e.preventDefault()
    setSubmitting(true)
    try {
      await api('/api/v1/tools/qbittorrent/install', {
        method: 'POST',
        body: JSON.stringify({
          qb_version: qbVer,
          libtorrent_version: ltVer,
          web_port: Number(qbWebPort) || 8080,
          incoming_port: Number(qbInPort) || 6881,
          username: qbUser.trim() || 'admin',
          password: qbPass,
          download_dir: qbDownloadDir.trim() || '/opt/qbittorrent/downloads',
          cache_mib: Number(qbCacheMiB) || 256,
        }),
      })
      setQbModalOpen(false)
      toast(t(`已开始部署 qBittorrent ${qbVer}`, `Started deploying qBittorrent ${qbVer}`))
    } finally {
      setSubmitting(false)
    }
  }

  const doSubmitVertexInstall = async () => {
    setSubmitting(true)
    try {
      await api('/api/v1/tools/vertex/install', {
        method: 'POST',
        confirm: vPurgeData,
        body: JSON.stringify({
          container_name: vName.trim() || 'vertex',
          image: vImage.trim() || 'lswl/vertex:stable',
          port: Number(vPort) || 3000,
          data_dir: vDataDir.trim() || '/opt/vertex',
          username: vUser.trim() || 'admin',
          password: vPass,
          tz: vTZ.trim() || 'Asia/Shanghai',
          restore_zip_url: vRestoreURL.trim(),
          restore_zip_password: vRestorePass,
          purge_data: vPurgeData,
        }),
      })
      setVModalOpen(false)
      toast(t('已开始部署 Vertex 容器', 'Started deploying Vertex'))
    } finally {
      setSubmitting(false)
    }
  }

  const submitVertexInstall = async (e: React.FormEvent) => {
    e.preventDefault()
    if (vPurgeData) {
      const targetDir = vDataDir.trim() || '/opt/vertex'
      confirm({
        title: t('确认清空数据并重装 Vertex', 'Purge Data & Reinstall Vertex'),
        message: t(
          '将在部署前永久删除 {dir} 中的所有数据文件（含隐藏文件，不可恢复）；如填写了 data.zip 恢复地址将在清空后解压恢复。',
          'This will permanently delete all files inside {dir} before deploying (restore archive, if set, will be extracted afterward).',
          { dir: targetDir },
        ),
        danger: true,
        confirmText: t('确认清空并部署', 'Purge & Deploy'),
        onConfirm: doSubmitVertexInstall,
      })
      return
    }
    await doSubmitVertexInstall()
  }

  const doSubmitStackInstall = async () => {
    setSubmitting(true)
    try {
      await api('/api/v1/tools/stack/install', {
        method: 'POST',
        confirm: stackVertex && stackVertexPurgeData,
        body: JSON.stringify({
          install_qb: stackQB,
          install_vertex: stackVertex,
          qb: {
            qb_version: stackQBVer || '4.3.9',
            libtorrent_version: stackLTVer || 'v1.2.20',
            web_port: Number(qbWebPort) || 8080,
            incoming_port: Number(qbInPort) || 6881,
            username: qbUser.trim() || 'admin',
            password: stackSharedPass,
            download_dir: '/opt/qbittorrent/downloads',
            cache_mib: Number(defaultCacheForHost()) || 256,
          },
          vertex: {
            container_name: 'vertex',
            image: catalog?.default_vertex_image || 'lswl/vertex:stable',
            port: Number(vPort) || 3000,
            data_dir: '/opt/vertex',
            username: vUser.trim() || 'admin',
            password: stackSharedPass,
            tz: 'Asia/Shanghai',
            purge_data: stackVertex && stackVertexPurgeData,
          },
        }),
      })
      setStackOpen(false)
      toast(t('已提交懒人PT工具包部署任务', 'Started Lazy PT Toolkit deployment task'))
    } finally {
      setSubmitting(false)
    }
  }

  const submitStackInstall = async (e: React.FormEvent) => {
    e.preventDefault()
    if (!stackQB && !stackVertex) {
      toast(t('请至少选择一项要部署的工具', 'Select at least one tool to deploy'), true)
      return
    }
    if (stackVertex && stackVertexPurgeData) {
      confirm({
        title: t('确认清空 Vertex 数据并部署', 'Purge Vertex Data & Deploy'),
        message: t(
          '将在部署前永久删除 /opt/vertex 中的所有数据文件（含隐藏文件，不可恢复）。',
          'This will permanently delete all files inside /opt/vertex before deploying.',
        ),
        danger: true,
        confirmText: t('确认清空并部署', 'Purge & Deploy'),
        onConfirm: doSubmitStackInstall,
      })
      return
    }
    await doSubmitStackInstall()
  }

  const actionTool = async (target: 'qb' | 'vertex' | 'emby' | 'qmediasync', action: 'start' | 'stop' | 'restart') => {
    const epMap: Record<'qb' | 'vertex' | 'emby' | 'qmediasync', string> = {
      qb: `/api/v1/tools/qbittorrent/${action}`,
      vertex: `/api/v1/tools/vertex/${action}`,
      emby: `/api/v1/tools/emby/${action}`,
      qmediasync: `/api/v1/tools/qmediasync/${action}`,
    }
    await api(epMap[target], { method: 'POST' })
    toast(t(`已执行 ${action}`, `Executed ${action}`))
    await loadAll(true)
  }

  const openLogs = async (target: string) => {
    setLogsTarget(target)
    setLogsLoading(true)
    try {
      const ep =
        target === 'qb'
          ? '/api/v1/tools/qbittorrent/logs'
          : target === 'vertex'
            ? '/api/v1/tools/vertex/logs'
            : target === 'emby'
              ? '/api/v1/tools/emby/logs'
              : target === 'qmediasync'
                ? '/api/v1/tools/qmediasync/logs'
                : `/api/v1/tools/tunnels/${target}/logs`
      const d = await api<{ logs: string }>(ep)
      setLogsText(d.logs || t('(暂无日志输出)', '(No logs available)'))
    } finally {
      setLogsLoading(false)
    }
  }

  const copyToolPassword = async (target: 'qb' | 'vertex') => {
    const ep = target === 'qb' ? '/api/v1/tools/qbittorrent/password' : '/api/v1/tools/vertex/password'
    const d = await api<{ password: string }>(ep)
    await copyText(d.password)
    toast(t('已复制密码到剪贴板', 'Password copied to clipboard'))
  }

  const confirmUninstall = async () => {
    if (!uninstallTarget) return
    const target = uninstallTarget
    const ep = target === 'qb' ? '/api/v1/tools/qbittorrent/uninstall' : '/api/v1/tools/vertex/uninstall'
    await api(ep, {
      method: 'POST',
      confirm: true,
      body: JSON.stringify({ purge_data: purgeData }),
    })
    setUninstallTarget(null)
    if (detailTarget === target) {
      setDetailTarget(null)
    }
    setPurgeData(false)
    toast(t('已提交卸载任务', 'Uninstall task started'))
    await loadAll(true)
  }

  const rawHost = (status?.host_ip || '').trim()
  const isLoopback = !rawHost || rawHost === '127.0.0.1' || rawHost === 'localhost' || rawHost === '::1'
  const webHost = isLoopback ? window.location.hostname || '127.0.0.1' : rawHost

  const qb = status?.qbittorrent
  const vx = status?.vertex
  const emby = status?.emby
  const qms = status?.qmediasync
  const qbInstalled = Boolean(qb?.installed)
  const qbRunning = Boolean(qb?.running)
  const vxInstalled = Boolean(vx?.installed)
  const vxRunning = Boolean(vx?.running)
  const ptInstalledCount = (qbInstalled ? 1 : 0) + (vxInstalled ? 1 : 0)
  const ptRunningCount = (qbRunning ? 1 : 0) + (vxRunning ? 1 : 0)

  const embyInstalled = Boolean(emby?.installed)
  const embyRunning = Boolean(emby?.running)
  const qmsInstalled = Boolean(qms?.installed)
  const qmsRunning = Boolean(qms?.running)
  const embyPackInstalledCount = (embyInstalled ? 1 : 0) + (qmsInstalled ? 1 : 0)
  const embyPackRunningCount = (embyRunning ? 1 : 0) + (qmsRunning ? 1 : 0)

  const embyDefaults: EmbyDefaults = {
    embyImage: catalog?.default_emby_image || 'amilys/embyserver:latest',
    qmsImage: catalog?.default_qmediasync_image || 'qicfan/qmediasync:latest',
    driAvailable: Boolean(status?.dri_available),
  }

  const openStackModal = () => {
    if (qbInstalled && !vxInstalled) {
      setStackQB(false)
      setStackVertex(true)
    } else if (!qbInstalled && vxInstalled) {
      setStackQB(true)
      setStackVertex(false)
    } else {
      setStackQB(true)
      setStackVertex(true)
    }
    setStackSharedPass('')
    setStackVertexPurgeData(false)
    setStackQBVer(catalog?.default_qb_version || '4.3.9')
    setStackLTVer(catalog?.default_lt_version || 'v1.2.20')
    setQbWebPort(String(qb?.web_port || 8080))
    setQbInPort(String(qb?.incoming_port || 6881))
    setVPort(String(vx?.port || 3000))
    setStackOpen(true)
  }

  const handleRefresh = async () => {
    setRefreshing(true)
    try {
      await loadAll(false)
    } finally {
      setRefreshing(false)
    }
  }

  const toggleLocalIperf3 = async (enabled: boolean) => {
    setIperfToggling(true)
    try {
      const st = await api<Iperf3ServerStatus>('/api/v1/tools/iperf3/server', {
        method: 'POST',
        nodeId: 'local',
        body: JSON.stringify({
          target_type: 'local',
          target_id: 'local',
          enabled,
          port: iperfServer?.port || 5201,
          auto_firewall: iperfServer?.auto_firewall ?? true,
        }),
      })
      setIperfServer(st)
      toast(
        st.running
          ? t(`本机 iperf3 服务已开启 (:${st.port})`, `Local iperf3 server started (:${st.port})`)
          : t('本机 iperf3 服务已关闭', 'Local iperf3 server stopped'),
      )
    } finally {
      setIperfToggling(false)
    }
  }

  const ptComponentTiles: ToolTileItem[] = useMemo(() => {
    return [
      {
        id: 'qb',
        kind: 'service',
        name: 'qBittorrent',
        category: t('PT 下载器', 'BitTorrent Client'),
        subtitle: qbInstalled
          ? `v${qb?.version || qb?.detected_version || '4.3.9'} · ${qb?.libtorrent_version || 'v1.2.20'}`
          : t('PT 下载 · 默认 v4.3.9', 'PT Client · Default v4.3.9'),
        installed: qbInstalled,
        running: qbRunning,
        summaryLine1: !qbInstalled
          ? t('支持 4.1.9.1 ~ 5.3.1 (10 个版本)', 'Supports 4.1.9.1–5.3.1 (10 versions)')
          : qbRunning
            ? `↓ ${fmtBps(qb?.dl_speed)} · ↑ ${fmtBps(qb?.up_speed)}`
            : `${t('服务已停止', 'Service stopped')} · :${qb?.web_port || 8080}`,
        summaryLine2: !qbInstalled
          ? t('SHA-256 校验 · systemd 托管', 'SHA-256 verified · systemd')
          : qbRunning
            ? `CPU ${(qb?.cpu_pct || 0).toFixed(1)}% · ${fmtBytes(qb?.mem_bytes)} · :${qb?.web_port || 8080}`
            : `${qb?.download_dir || '/opt/qbittorrent/downloads'}`,
        footerTag: 'systemd',
        webUrl: `http://${webHost}:${qb?.web_port || 8080}`,
        icon: <QBIcon />,
        onPrimary: () => openQBModal(false),
        onManage: () => setDetailTarget('qb'),
        onStartStop: () => actionTool('qb', qbRunning ? 'stop' : 'start'),
        onRestart: () => actionTool('qb', 'restart'),
        onLogs: () => openLogs('qb'),
      },
      {
        id: 'vertex',
        kind: 'service',
        name: 'Vertex',
        category: t('PT 自动化面板', 'PT Automation'),
        subtitle: vxInstalled
          ? `${vx?.container_name || 'vertex'} · :${vx?.port || 3000}`
          : 'lswl/vertex:stable · Docker',
        installed: vxInstalled,
        running: vxRunning,
        summaryLine1: !vxInstalled
          ? t('自动配置账密 · 支持 data.zip 恢复', 'Auto credentials · data.zip restore')
          : vxRunning
            ? `${vx?.http_ok ? `HTTP ${vx.http_status}` : t('HTTP 未就绪', 'HTTP Offline')} · :${vx?.port || 3000}`
            : `${t('容器已停止', 'Container stopped')} · :${vx?.port || 3000}`,
        summaryLine2: !vxInstalled
          ? `${t('默认端口', 'Default Port')} 3000`
          : vxRunning
            ? `CPU ${(vx?.cpu_pct || 0).toFixed(2)}% · ${fmtBytes(vx?.mem_bytes)}`
            : `${vx?.data_dir || '/opt/vertex'}`,
        footerTag: status?.docker_installed ? t('Docker 就绪', 'Docker Ready') : t('自动装 Docker', 'Auto Docker'),
        webUrl: `http://${webHost}:${vx?.port || 3000}`,
        icon: <VertexIcon />,
        onPrimary: () => openVertexModal(false),
        onManage: () => setDetailTarget('vertex'),
        onStartStop: () => actionTool('vertex', vxRunning ? 'stop' : 'start'),
        onRestart: () => actionTool('vertex', 'restart'),
        onLogs: () => openLogs('vertex'),
      },
    ]
  }, [qb, vx, qbInstalled, qbRunning, vxInstalled, vxRunning, status?.docker_installed, webHost, t])

  const embyComponentTiles: ToolTileItem[] = useMemo(() => {
    return [
      {
        id: 'emby',
        kind: 'service',
        name: 'Emby Server',
        category: t('媒体服务端', 'Media Server'),
        subtitle: embyInstalled
          ? `${emby?.container_name || 'emby'} · :${emby?.port || 8096}`
          : 'amilys/embyserver:latest · Docker',
        installed: embyInstalled,
        running: embyRunning,
        summaryLine1: !embyInstalled
          ? t('挂载 /media · 支持本地文件夹映射', 'Mounts /media · Local folder mounts')
          : embyRunning
            ? `${emby?.http_ok ? `HTTP ${emby.http_status}` : t('HTTP 未就绪', 'HTTP Offline')} · :${emby?.port || 8096}`
            : `${t('容器已停止', 'Container stopped')} · :${emby?.port || 8096}`,
        summaryLine2: !embyInstalled
          ? `${t('默认端口', 'Default Port')} 8096`
          : embyRunning
            ? `CPU ${(emby?.cpu_pct || 0).toFixed(2)}% · ${fmtBytes(emby?.mem_bytes)}${(emby?.local_mounts?.length || 0) > 0 ? ` · ${emby?.local_mounts?.length} ${t('个本地映射', 'local')}` : ''}`
            : `${emby?.media_dir || '/opt/emby-115/media'}${(emby?.local_mounts?.length || 0) > 0 ? ` · ${emby?.local_mounts?.length} ${t('个本地映射', 'local')}` : ''}`,
        footerTag: status?.docker_installed ? t('Docker 就绪', 'Docker Ready') : t('自动装 Docker', 'Auto Docker'),
        webUrl: `http://${webHost}:${emby?.port || 8096}`,
        icon: <Film className="w-[18px] h-[18px]" />,
        onPrimary: () => setEmbyModalOpen(true),
        onManage: () => setDetailTarget('emby'),
        onStartStop: () => actionTool('emby', embyRunning ? 'stop' : 'start'),
        onRestart: () => actionTool('emby', 'restart'),
        onLogs: () => openLogs('emby'),
      },
      {
        id: 'qmediasync',
        kind: 'service',
        name: 'QMediaSync (115)',
        category: t('115 STRM + 302 直连', '115 STRM + 302 Direct'),
        subtitle: qmsInstalled
          ? `${qms?.container_name || 'qmediasync'} · :${qms?.web_port || 12333} / :${qms?.proxy_port || 8095}`
          : 'qicfan/qmediasync:latest · Docker',
        installed: qmsInstalled,
        running: qmsRunning,
        summaryLine1: !qmsInstalled
          ? t('115 开放平台同步 STRM + 内置 302 直连', '115 STRM sync + built-in 302 direct')
          : qmsRunning
            ? `${qms?.http_ok ? `HTTP ${qms.http_status}` : t('HTTP 未就绪', 'HTTP Offline')} · WebUI :${qms?.web_port || 12333}`
            : `${t('容器已停止', 'Container stopped')} · :${qms?.web_port || 12333}`,
        summaryLine2: !qmsInstalled
          ? `${t('管理 :12333 · 302 代理 :8095', 'WebUI :12333 · 302 Proxy :8095')}`
          : qmsRunning
            ? `302 :${qms?.proxy_port || 8095} · CPU ${(qms?.cpu_pct || 0).toFixed(2)}% · ${fmtBytes(qms?.mem_bytes)}`
            : `${qms?.media_dir || '/opt/emby-115/media'}`,
        footerTag: status?.docker_installed ? t('Docker 就绪', 'Docker Ready') : t('自动装 Docker', 'Auto Docker'),
        webUrl: `http://${webHost}:${qms?.web_port || 12333}`,
        icon: <Cloud className="w-[18px] h-[18px]" />,
        onPrimary: () => setQmsModalOpen(true),
        onManage: () => setDetailTarget('qmediasync'),
        onStartStop: () => actionTool('qmediasync', qmsRunning ? 'stop' : 'start'),
        onRestart: () => actionTool('qmediasync', 'restart'),
        onLogs: () => openLogs('qmediasync'),
      },
    ]
  }, [emby, qms, embyInstalled, embyRunning, qmsInstalled, qmsRunning, status?.docker_installed, webHost, t])

  const tiles: ToolTileItem[] = useMemo(() => {
    const latestNQ = nqRuns[0]
    const nqRunning = latestNQ?.status === 'running'

    let ptPackRunning = false
    let ptPackWarn = false
    let ptPackStatusText = t('未安装', 'Not Installed')
    if (ptInstalledCount === 1) {
      if (ptRunningCount === 1) {
        ptPackRunning = true
        ptPackStatusText = t('运行 1/2', '1/2 Running')
      } else {
        ptPackWarn = true
        ptPackStatusText = t('已装 1/2', '1/2 Installed')
      }
    } else if (ptInstalledCount === 2) {
      if (ptRunningCount === 2) {
        ptPackRunning = true
        ptPackStatusText = t('运行中', 'Running')
      } else if (ptRunningCount === 1) {
        ptPackWarn = true
        ptPackStatusText = t('部分运行', 'Partial')
      } else {
        ptPackWarn = true
        ptPackStatusText = t('已停止', 'Stopped')
      }
    }

    const ptPackTile: ToolTileItem = {
      id: 'pt-pack',
      kind: 'pack',
      packInstalledCount: ptInstalledCount,
      packTotalCount: 2,
      name: t('懒人PT工具包', 'Lazy PT Toolkit'),
      category: t('PT 工具包', 'PT Toolkit'),
      subtitle: 'qBittorrent + Vertex',
      installed: ptInstalledCount > 0,
      running: ptPackRunning,
      warn: ptPackWarn,
      statusText: ptPackStatusText,
      searchKeywords: 'pt qb qbittorrent vertex 懒人 工具包 下载 刷流 自动化 torrent bittorrent docker systemd',
      summaryLine1: !qbInstalled
        ? `qBittorrent: ${t('未安装 · 默认 v4.3.9', 'Not installed · v4.3.9')}`
        : qbRunning
          ? `qBittorrent: ↓ ${fmtBps(qb?.dl_speed)} · ↑ ${fmtBps(qb?.up_speed)}`
          : `qBittorrent: ${t('已停止', 'Stopped')} · :${qb?.web_port || 8080}`,
      summaryLine2: !vxInstalled
        ? `Vertex: ${t('未安装 · 默认 :3000', 'Not installed · :3000')}`
        : vxRunning
          ? `Vertex: ${vx?.http_ok ? t('运行中', 'Running') : t('HTTP 未就绪', 'HTTP Offline')} · :${vx?.port || 3000}`
          : `Vertex: ${t('已停止', 'Stopped')} · :${vx?.port || 3000}`,
      footerTag:
        ptInstalledCount === 0
          ? 'systemd + Docker'
          : ptInstalledCount === 1
            ? t('已装 1/2', '1/2 installed')
            : t('已装 2/2', '2/2 installed'),
      webUrl: '',
      icon: <Package className="w-[18px] h-[18px]" />,
      onCardClick: () => setActivePack('pt-pack'),
      onManage: () => setActivePack('pt-pack'),
      onPrimary: openStackModal,
      onStartStop: () => {},
      onRestart: () => {},
      onLogs: () => {},
    }

    let embyPackRunning = false
    let embyPackWarn = false
    let embyPackStatusText = t('未安装', 'Not Installed')
    if (embyPackInstalledCount === 1) {
      if (embyPackRunningCount === 1) {
        embyPackRunning = true
        embyPackStatusText = t('运行 1/2', '1/2 Running')
      } else {
        embyPackWarn = true
        embyPackStatusText = t('已装 1/2', '1/2 Installed')
      }
    } else if (embyPackInstalledCount === 2) {
      if (embyPackRunningCount === 2) {
        embyPackRunning = true
        embyPackStatusText = t('运行中', 'Running')
      } else if (embyPackRunningCount === 1) {
        embyPackWarn = true
        embyPackStatusText = t('部分运行', 'Partial')
      } else {
        embyPackWarn = true
        embyPackStatusText = t('已停止', 'Stopped')
      }
    }

    const embyPackTile: ToolTileItem = {
      id: 'emby-pack',
      kind: 'pack',
      packInstalledCount: embyPackInstalledCount,
      packTotalCount: 2,
      name: t('Emby + 115 直连', 'Emby + 115 Direct'),
      category: t('影音直连工具包', 'Media & 115 Direct'),
      subtitle: 'amilys/embyserver + QMediaSync',
      installed: embyPackInstalledCount > 0,
      running: embyPackRunning,
      warn: embyPackWarn,
      statusText: embyPackStatusText,
      searchKeywords: 'emby 115 qmediasync strm 302 amilys 影音 网盘 直连 docker 媒体 电影 剧集',
      summaryLine1: !embyInstalled
        ? `Emby: ${t('未安装 · 默认 :8096', 'Not installed · :8096')}`
        : embyRunning
          ? `Emby: ${emby?.http_ok ? t('运行中', 'Running') : t('HTTP 未就绪', 'HTTP Offline')} · :${emby?.port || 8096}`
          : `Emby: ${t('已停止', 'Stopped')} · :${emby?.port || 8096}`,
      summaryLine2: !qmsInstalled
        ? `QMediaSync: ${t('未安装 · :12333 / 302 :8095', 'Not installed · :12333 / :8095')}`
        : qmsRunning
          ? `QMediaSync: ${qms?.http_ok ? t('运行中', 'Running') : t('HTTP 未就绪', 'HTTP Offline')} · 302 :${qms?.proxy_port || 8095}`
          : `QMediaSync: ${t('已停止', 'Stopped')} · :${qms?.web_port || 12333}`,
      footerTag:
        embyPackInstalledCount === 0
          ? 'Docker · 302'
          : embyPackInstalledCount === 1
            ? t('已装 1/2', '1/2 installed')
            : t('已装 2/2', '2/2 installed'),
      webUrl: '',
      icon: <Film className="w-[18px] h-[18px]" />,
      onCardClick: () => setActivePack('emby-pack'),
      onManage: () => setActivePack('emby-pack'),
      onPrimary: () => setEmbyStackOpen(true),
      onStartStop: () => {},
      onRestart: () => {},
      onLogs: () => {},
    }

    return [
      ptPackTile,
      embyPackTile,
      {
        id: 'nodequality',
        kind: 'utility',
        name: 'NodeQuality',
        category: t('节点诊断', 'Node Diagnostics'),
        subtitle: t('IP / 网络 / 回程 / 硬件质量', 'IP / Net / Backroute / Hardware'),
        installed: false,
        running: true,
        statusText: nqRunning ? t('测试中', 'Running') : t('就绪', 'Ready'),
        busy: nqRunning,
        primaryLabel: nqRunning ? t('查看进度', 'View Progress') : t('开始测试', 'Run Test'),
        secondaryLabel: nqRuns.length > 0 ? t('历史', 'History') : undefined,
        searchKeywords: 'nodequality ip net network backroute hardware trace 节点 测试 诊断 回程 流媒体',
        summaryLine1: nqRunning
          ? t(`正在测试 ${latestNQ.target_name} (${latestNQ.progress?.completed || 0}/${latestNQ.progress?.total || 0})`, `Testing ${latestNQ.target_name} (${latestNQ.progress?.completed || 0}/${latestNQ.progress?.total || 0})`)
          : latestNQ
            ? `${latestNQ.target_name} · ${latestNQ.summary?.headline || latestNQ.status}`
            : t('硬件 · IP 纯净度 · 网络 · 三网回程', 'Hardware · IP · Network · Backroute'),
        summaryLine2: nqRunning
          ? t('点击查看实时进度与日志输出', 'Click to view live progress and logs')
          : latestNQ
            ? `${fmtTime(latestNQ.started_at)} · ${latestNQ.duration_sec || 0}s`
            : t('支持本机 / SSH 节点 · 可勾选测试项', 'Local & SSH targets · Selectable modules'),
        footerTag: t('免安装 · 免上传', 'Zero-install · Local report'),
        webUrl: '',
        icon: <Activity className="w-[18px] h-[18px]" />,
        onCardClick: isViewer
          ? (nqRuns.length > 0
              ? () => {
                  setNqRunId(latestNQ.id)
                  setNqTab('history')
                  setNqOpen(true)
                }
              : undefined)
          : undefined,
        onPrimary: () => {
          if (isViewer) {
            if (nqRuns.length > 0) {
              setNqRunId(latestNQ.id)
              setNqTab('history')
              setNqOpen(true)
            }
            return
          }
          if (nqRunning && latestNQ) {
            setNqRunId(latestNQ.id)
            setNqTab('result')
          } else {
            setNqTab('new')
          }
          setNqOpen(true)
        },
        onManage: () => {
          if (nqRunning && latestNQ) {
            setNqRunId(latestNQ.id)
            setNqTab('result')
          } else {
            setNqTab('new')
          }
          setNqOpen(true)
        },
        onSecondary: nqRuns.length > 0 ? () => {
          setNqRunId(latestNQ.id)
          setNqTab('history')
          setNqOpen(true)
        } : undefined,
        onStartStop: () => {},
        onRestart: () => {},
        onLogs: () => {},
      },
      (() => {
        const latestIperf = iperfRuns[0]
        const ipfTestRunning = latestIperf?.status === 'running'
        const srvRunning = Boolean(iperfServer?.running)
        const srvPort = iperfServer?.port || 5201
        const openIperfModal = (tab: 'new' | 'result' | 'history', runId = '') => {
          if (runId) setIperfRunId(runId)
          setIperfTab(tab)
          setIperfOpen(true)
        }
        return {
          id: 'iperf3' as const,
          kind: 'utility' as const,
          name: 'iperf3',
          category: t('带宽测速', 'Bandwidth Test'),
          subtitle: t('节点对端 TCP/UDP 测速', 'Peer-to-Peer TCP/UDP Speedtest'),
          installed: false,
          running: srvRunning,
          statusText: iperfToggling
            ? t('切换中', 'Switching')
            : ipfTestRunning
              ? t('测速中', 'Testing')
              : srvRunning
                ? t('监听中', 'Listening')
                : t('已关闭', 'Stopped'),
          busy: ipfTestRunning || iperfToggling,
          searchKeywords: 'iperf iperf3 bandwidth speedtest tcp udp 带宽 测速 节点 对端 吞吐',
          summaryLine1: srvRunning
            ? t(`服务端监听中 · :${srvPort} (可持续运行)`, `Server listening · :${srvPort} (persistent)`)
            : t(`服务端已关闭 (默认关闭 · :${srvPort})`, `Server stopped (off by default · :${srvPort})`),
          summaryLine2: ipfTestRunning
            ? `${latestIperf.source_name} → ${latestIperf.peer_name} (${latestIperf.peer_host}:${latestIperf.peer_port})`
            : latestIperf
              ? `${(latestIperf.summary?.headline || latestIperf.status).replace(/\.00\b/g, '').replace(/\s+(Mbps|Gbps|Kbps)\b/g, (_, u) => u[0])} · ${latestIperf.peer_name}`
              : t('可选取面板节点 / SSH / 自定义对端测速', 'Test against Panel nodes, SSH hosts, or custom peers'),
          footerTag: `:${srvPort}`,
          webUrl: '',
          icon: <Gauge className="w-[18px] h-[18px]" />,
          onCardClick: isViewer
            ? (iperfRuns.length > 0 ? () => openIperfModal('history', latestIperf?.id || '') : () => {})
            : () => openIperfModal(ipfTestRunning && latestIperf ? 'result' : 'new', latestIperf?.id || ''),
          onPrimary: () => openIperfModal(ipfTestRunning && latestIperf ? 'result' : 'new', latestIperf?.id || ''),
          onManage: () => openIperfModal('new'),
          onStartStop: () => {},
          onRestart: () => {},
          onLogs: () => {},
          customFooter: (
            <>
              {isViewer ? (
                <span className="mono text-[11px] text-[var(--text-subtle)]">
                  {srvRunning ? t(`监听 :${srvPort}`, `On :${srvPort}`) : t('服务端关闭', 'Server Off')}
                </span>
              ) : (
                <HeroSwitch
                  checked={srvRunning}
                  isDisabled={iperfToggling}
                  onChange={toggleLocalIperf3}
                  label={srvRunning ? t(`监听 :${srvPort}`, `On :${srvPort}`) : t('服务端关闭', 'Server Off')}
                />
              )}
              <div className="flex items-center gap-1.5 shrink-0">
                {iperfRuns.length > 0 && (
                  <Button
                    size="sm"
                    variant="outline"
                    isIconOnly={!isViewer}
                    aria-label={t('测速历史', 'History')}
                    onPress={() => openIperfModal('history', latestIperf?.id || '')}
                  >
                    <History className="w-3 h-3" />
                    {isViewer && <span>{t('历史', 'History')}</span>}
                  </Button>
                )}
                {!isViewer && (
                  <Button
                    size="sm"
                    variant="primary"
                    onPress={() => openIperfModal(ipfTestRunning && latestIperf ? 'result' : 'new', latestIperf?.id || '')}
                  >
                    {ipfTestRunning ? t('查看进度', 'View') : t('测速', 'Test')}
                  </Button>
                )}
              </div>
            </>
          ),
        }
      })(),
      {
        id: 'netdiag' as const,
        kind: 'utility' as const,
        name: t('网络诊断', 'Net Diag'),
        category: t('连通排障', 'Diagnostics'),
        subtitle: 'Ping / TCPing / DNS / MTR',
        installed: false,
        running: false,
        statusText: t('随时可用', 'Ready'),
        busy: false,
        searchKeywords: 'ping tcping dns mtr traceroute dig nslookup 诊断 延迟 端口 路由 连通性',
        summaryLine1: t('支持 ICMP Ping · TCPing 端口探测', 'ICMP Ping & TCPing port latency probe'),
        summaryLine2: t('支持 A/AAAA/MX/TXT/CNAME 解析与 MTR 路由追踪', 'DNS record lookup & MTR / traceroute'),
        footerTag: 'NET',
        webUrl: '',
        icon: <Activity className="w-[18px] h-[18px]" />,
        onCardClick: isViewer ? () => {} : () => setNetDiagOpen(true),
        onPrimary: () => setNetDiagOpen(true),
        onManage: () => setNetDiagOpen(true),
        onStartStop: () => {},
        onRestart: () => {},
        onLogs: () => {},
        customFooter: isViewer ? (
          <div className="w-full flex items-center justify-between text-[11px] mono text-[var(--text-subtle)]">
            <span>NET</span>
            <span>{t('仅管理员可用', 'Admin Only')}</span>
          </div>
        ) : (
          <Button size="sm" variant="primary" className="w-full" onPress={() => setNetDiagOpen(true)}>
            {t('打开网络诊断', 'Open Net Diag')}
          </Button>
        ),
      },
      ...tunnels.map((tn): ToolTileItem => ({
        id: tn.id,
        kind: 'service',
        isTunnel: true,
        name: tn.name,
        category: tn.category,
        subtitle: tn.service_name,
        installed: tn.installed,
        running: tn.running,
        searchKeywords: `${tn.id} ${tn.name} ${tn.category} tunnel relay 穿透 中转`,
        summaryLine1: tn.installed ? `${t('版本', 'Ver')}: ${tn.version || 'installed'}` : t('未安装 · 点击部署一键拉取官方二进制', 'Not installed · 1-click official binary deploy'),
        summaryLine2: `${t('配置', 'Cfg')}: ${tn.config_path}`,
        footerTag: tn.id.toUpperCase(),
        webUrl: '',
        icon: <Network className="w-[18px] h-[18px]" />,
        onPrimary: () => {
          setTunnelModal(tn)
          setTunCfg(tn.config_text || '')
          setTunExtraArgs(tn.extra_args || '')
        },
        onManage: () => {
          setTunnelModal(tn)
          setTunCfg(tn.config_text || '')
          setTunExtraArgs(tn.extra_args || '')
        },
        onStartStop: async () => {
          const act = tn.running ? 'stop' : 'start'
          await api(`/api/v1/tools/tunnels/${tn.id}/${act}`, { method: 'POST' })
          toast(t(`已执行 ${act}`, `Executed ${act}`))
          await loadAll(true)
        },
        onRestart: async () => {
          await api(`/api/v1/tools/tunnels/${tn.id}/restart`, { method: 'POST' })
          toast(t('已重启服务', 'Service restarted'))
          await loadAll(true)
        },
        onLogs: async () => {
          setLogsTarget(tn.id)
          setLogsLoading(true)
          try {
            const d = await api<{ logs: string }>(`/api/v1/tools/tunnels/${tn.id}/logs`)
            setLogsText(d.logs || t('(暂无日志输出)', '(No logs available)'))
          } finally {
            setLogsLoading(false)
          }
        },
      })),
    ]
  }, [qb, vx, qbInstalled, qbRunning, vxInstalled, vxRunning, ptInstalledCount, ptRunningCount, emby, qms, embyInstalled, embyRunning, qmsInstalled, qmsRunning, embyPackInstalledCount, embyPackRunningCount, nqRuns, iperfServer, iperfRuns, iperfToggling, status?.docker_installed, catalog, tunnels, isViewer, t])

  const installableTiles = tiles.filter((x) => x.kind === 'service' || x.kind === 'pack')
  const installedCount = installableTiles.filter((x) => x.installed).length
  const availableCount = installableTiles.length - installedCount
  const tunnelTilesCount = tiles.filter((x) => x.isTunnel).length
  const utilityCount = tiles.filter((x) => x.kind === 'utility').length

  const filteredTiles = useMemo(() => {
    const q = query.trim().toLowerCase()
    return tiles.filter((item) => {
      const isInstallable = item.kind === 'service' || item.kind === 'pack'
      if (filterTab === 'installed' && (!isInstallable || !item.installed)) return false
      if (filterTab === 'available' && (!isInstallable || item.installed)) return false
      if (filterTab === 'tunnels' && !item.isTunnel) return false
      if (filterTab === 'utility' && item.kind !== 'utility') return false
      if (!q) return true
      return (
        item.name.toLowerCase().includes(q) ||
        item.category.toLowerCase().includes(q) ||
        item.subtitle.toLowerCase().includes(q) ||
        item.id.toLowerCase().includes(q) ||
        (item.searchKeywords || '').toLowerCase().includes(q)
      )
    })
  }, [tiles, filterTab, query])

  const renderToolCard = (item: ToolTileItem) => {
    const handleCardClick = () => {
      if (item.onCardClick) item.onCardClick()
      else if (item.installed) item.onManage()
      else if (!isViewer) item.onPrimary()
    }
    return (
      <Card
        key={item.id}
        data-tool-tile={item.id}
        className="bg-[var(--surface-2)]/60 hover:bg-[var(--surface-2)] border border-[var(--border)] hover:border-[var(--border-strong)] rounded-xl p-4 flex flex-col justify-between gap-3 shadow-none transition-colors"
      >
        <div
          role="button"
          tabIndex={0}
          onClick={handleCardClick}
          onKeyDown={(e) => {
            if (e.key === 'Enter' || e.key === ' ') {
              e.preventDefault()
              handleCardClick()
            }
          }}
          className="flex flex-col gap-2.5 cursor-pointer outline-none"
        >
          <div className="flex items-start justify-between gap-2">
            <div className="flex items-center gap-2.5 min-w-0">
              <div className="w-9 h-9 rounded-lg bg-[var(--bg-elevated)] border border-[var(--border)] flex items-center justify-center shrink-0 text-[var(--text)]">
                {item.icon}
              </div>
              <div className="min-w-0">
                <div className="text-[13px] font-semibold tracking-tight truncate">{item.name}</div>
                <div className="mono text-[11px] text-[var(--text-muted)] truncate">{item.subtitle}</div>
              </div>
            </div>
            <span className="inline-flex items-center gap-1.5 text-[11px] mono shrink-0 pt-0.5 text-[var(--text-muted)]">
              {item.busy ? (
                <Spinner size="sm" color="current" />
              ) : (
                <StatusDot ok={item.running} warn={item.warn ?? (item.installed && !item.running)} />
              )}
              <span>
                {item.statusText
                  ? item.statusText
                  : item.running
                    ? t('运行中', 'Running')
                    : item.installed
                      ? t('已停止', 'Stopped')
                      : t('未安装', 'Not Installed')}
              </span>
            </span>
          </div>

          <div className="min-h-[34px] flex flex-col justify-center gap-0.5 mono text-[11px] text-[var(--text-muted)]">
            <div className="truncate">{item.summaryLine1}</div>
            <div className="truncate text-[var(--text-subtle)]">{item.summaryLine2}</div>
          </div>
        </div>

        <div className="flex items-center justify-between gap-2 pt-2.5 border-t border-[var(--border)]/60">
          {item.customFooter ? (
            item.customFooter
          ) : item.kind === 'utility' ? (
            <>
              <span className="mono text-[11px] text-[var(--text-subtle)] truncate">{item.footerTag}</span>
              <div className="flex items-center gap-1.5 shrink-0">
                {item.onSecondary && item.secondaryLabel && (
                  <Button size="sm" variant="outline" onPress={item.onSecondary}>
                    <History className="w-3 h-3" />
                    {item.secondaryLabel}
                  </Button>
                )}
                {!isViewer && (
                  <Button size="sm" variant="primary" onPress={item.onPrimary}>
                    {item.primaryLabel || t('打开', 'Open')}
                  </Button>
                )}
              </div>
            </>
          ) : item.kind === 'pack' ? (
            (() => {
              const packInstalled = item.packInstalledCount ?? 0
              const packTotal = item.packTotalCount ?? 2
              return (
                <>
                  <span className="mono text-[11px] text-[var(--text-subtle)] truncate">{item.footerTag}</span>
                  <div className="flex items-center gap-1.5 shrink-0">
                    {isViewer ? (
                      <Button size="sm" variant="outline" onPress={item.onManage}>
                        {t('查看', 'View')}
                        <ChevronRight className="w-3.5 h-3.5" />
                      </Button>
                    ) : packInstalled === 0 ? (
                      <>
                        <Button size="sm" variant="outline" onPress={item.onManage}>
                          {t('打开', 'Open')}
                        </Button>
                        <Button size="sm" variant="primary" onPress={item.onPrimary}>
                          {t('一键部署', 'Deploy')}
                        </Button>
                      </>
                    ) : packInstalled < packTotal ? (
                      <>
                        <Button size="sm" variant="outline" onPress={item.onPrimary}>
                          {t('部署', 'Deploy')}
                        </Button>
                        <Button size="sm" variant="primary" onPress={item.onManage}>
                          {t('管理', 'Manage')}
                        </Button>
                      </>
                    ) : (
                      <Button size="sm" variant="outline" onPress={item.onManage}>
                        {t('管理', 'Manage')}
                        <ChevronRight className="w-3.5 h-3.5" />
                      </Button>
                    )}
                  </div>
                </>
              )
            })()
          ) : !item.installed ? (
            <>
              <span className="mono text-[11px] text-[var(--text-subtle)] truncate">{item.footerTag}</span>
              {isViewer ? (
                <span className="mono text-[11px] text-[var(--text-subtle)]">{t('未安装', 'Not Installed')}</span>
              ) : (
                <Button size="sm" variant="primary" onPress={item.onPrimary}>
                  {t('部署', 'Deploy')}
                </Button>
              )}
            </>
          ) : (
            <>
              <div className="flex items-center gap-1">
                {item.running && item.webUrl && (
                  <Button
                    size="sm"
                    variant="outline"
                    isIconOnly
                    aria-label={t('打开 WebUI', 'Open WebUI')}
                    onPress={() => window.open(item.webUrl, '_blank', 'noopener,noreferrer')}
                  >
                    <ExternalLink className="w-3.5 h-3.5" />
                  </Button>
                )}
                {!isViewer && (
                  <>
                    <Button
                      size="sm"
                      variant="outline"
                      isIconOnly
                      aria-label={item.running ? t('停止', 'Stop') : t('启动', 'Start')}
                      onPress={item.onStartStop}
                    >
                      {item.running ? <Square className="w-3 h-3" /> : <Play className="w-3 h-3" />}
                    </Button>
                    <Button
                      size="sm"
                      variant="outline"
                      isIconOnly
                      aria-label={t('重启', 'Restart')}
                      onPress={item.onRestart}
                    >
                      <RotateCw className="w-3 h-3" />
                    </Button>
                  </>
                )}
                <Button
                  size="sm"
                  variant="outline"
                  isIconOnly
                  aria-label={t('日志', 'Logs')}
                  onPress={item.onLogs}
                >
                  <ScrollText className="w-3 h-3" />
                </Button>
              </div>
              <Button size="sm" variant="outline" onPress={item.onManage}>
                {isViewer ? t('详情', 'Details') : t('管理', 'Manage')}
              </Button>
            </>
          )}
        </div>
      </Card>
    )
  }

  return (
    <PageShell>
      {activePack === 'pt-pack' ? (
        <>
          <PageToolbar>
            <div className="flex flex-wrap items-center gap-2.5 min-w-0">
              <Button size="sm" variant="outline" onPress={() => setActivePack(null)}>
                <ArrowLeft className="w-3.5 h-3.5" />
                {t('返回', 'Back')}
              </Button>
              <div className="flex items-center gap-2 min-w-0">
                <div className="w-7 h-7 rounded-lg bg-[var(--surface-2)] border border-[var(--border)] flex items-center justify-center shrink-0 text-[var(--text)]">
                  <Package className="w-3.5 h-3.5" />
                </div>
                <span className="text-[14px] font-semibold tracking-tight truncate">{t('懒人PT工具包', 'Lazy PT Toolkit')}</span>
                <Chip size="sm" variant="soft" className="mono gap-1.5 shrink-0">
                  <StatusDot
                    ok={ptRunningCount > 0 && (ptInstalledCount === 1 || ptRunningCount === 2)}
                    warn={ptInstalledCount > 0 && ((ptInstalledCount === 1 && ptRunningCount === 0) || (ptInstalledCount === 2 && ptRunningCount < 2))}
                  />
                  <span>{ptInstalledCount}/2 {t('已安装', 'installed')}</span>
                </Chip>
              </div>
            </div>
            <div className="flex flex-wrap items-center gap-2">
              <Button size="sm" variant="outline" isDisabled={refreshing} onPress={handleRefresh}>
                <RefreshCw className={`w-3.5 h-3.5 ${refreshing ? 'animate-spin' : ''}`} />
                {t('刷新', 'Refresh')}
              </Button>
              {!isViewer && (
                <Button size="sm" variant="primary" onPress={openStackModal}>
                  <Layers className="w-3.5 h-3.5" />
                  {ptInstalledCount === 0 ? t('一键部署', 'Deploy All') : t('组合部署', 'Combo Deploy')}
                </Button>
              )}
            </div>
          </PageToolbar>

          <ViewportCard bodyClassName="p-4 flex flex-col gap-3">
            {!loaded ? (
              <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 xl:grid-cols-4 gap-3 content-start">
                <Skeleton className="h-[164px] rounded-xl" />
                <Skeleton className="h-[164px] rounded-xl" />
              </div>
            ) : (
              <>
                {qbInstalled && vxInstalled && (
                  <div className="flex flex-wrap items-center justify-between gap-2 px-3.5 py-2.5 rounded-xl bg-[var(--surface-2)]/60 border border-[var(--border)] text-[12px]">
                    <span className="text-[var(--text-muted)]">
                      {t('Vertex 连接 qBittorrent 内网地址', 'Internal qBittorrent URL for Vertex')}
                    </span>
                    <button
                      type="button"
                      onClick={async () => {
                        const u = `http://host.docker.internal:${qb?.web_port || 8080}`
                        await copyText(u)
                        toast(t('已复制下载器内网地址', 'Copied downloader URL'))
                      }}
                      className="mono text-[11px] inline-flex items-center gap-1.5 hover:underline cursor-pointer"
                    >
                      <span>http://host.docker.internal:{qb?.web_port || 8080}</span>
                      <Copy className="w-3 h-3" />
                    </button>
                  </div>
                )}
                <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 xl:grid-cols-4 gap-3 content-start">
                  {ptComponentTiles.map(renderToolCard)}
                </div>
              </>
            )}
          </ViewportCard>
        </>
      ) : activePack === 'emby-pack' ? (
        <>
          <PageToolbar>
            <div className="flex flex-wrap items-center gap-2.5 min-w-0">
              <Button size="sm" variant="outline" onPress={() => setActivePack(null)}>
                <ArrowLeft className="w-3.5 h-3.5" />
                {t('返回', 'Back')}
              </Button>
              <div className="flex items-center gap-2 min-w-0">
                <div className="w-7 h-7 rounded-lg bg-[var(--surface-2)] border border-[var(--border)] flex items-center justify-center shrink-0 text-[var(--text)]">
                  <Film className="w-3.5 h-3.5" />
                </div>
                <span className="text-[14px] font-semibold tracking-tight truncate">{t('Emby + 115 直连', 'Emby + 115 Direct')}</span>
                <Chip size="sm" variant="soft" className="mono gap-1.5 shrink-0">
                  <StatusDot
                    ok={embyPackRunningCount > 0 && (embyPackInstalledCount === 1 || embyPackRunningCount === 2)}
                    warn={embyPackInstalledCount > 0 && ((embyPackInstalledCount === 1 && embyPackRunningCount === 0) || (embyPackInstalledCount === 2 && embyPackRunningCount < 2))}
                  />
                  <span>{embyPackInstalledCount}/2 {t('已安装', 'installed')}</span>
                </Chip>
              </div>
            </div>
            <div className="flex flex-wrap items-center gap-2">
              <Button size="sm" variant="outline" isDisabled={refreshing} onPress={handleRefresh}>
                <RefreshCw className={`w-3.5 h-3.5 ${refreshing ? 'animate-spin' : ''}`} />
                {t('刷新', 'Refresh')}
              </Button>
              {!isViewer && (
                <Button size="sm" variant="primary" onPress={() => setEmbyStackOpen(true)}>
                  <Layers className="w-3.5 h-3.5" />
                  {embyPackInstalledCount === 0 ? t('一键部署', 'Deploy All') : t('组合部署', 'Combo Deploy')}
                </Button>
              )}
            </div>
          </PageToolbar>

          <ViewportCard bodyClassName="p-4 flex flex-col gap-3">
            {!loaded ? (
              <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 xl:grid-cols-4 gap-3 content-start">
                <Skeleton className="h-[164px] rounded-xl" />
                <Skeleton className="h-[164px] rounded-xl" />
              </div>
            ) : (
              <>
                <div className="rounded-xl bg-[var(--surface-2)]/60 border border-[var(--border)] px-3.5 py-2.5 flex flex-col gap-2 text-[12px]">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <span className="text-[var(--text-muted)]">
                      {t('QMediaSync 容器内连 Emby 地址 / 共享媒体目录', 'Internal Emby URL / Shared Media Dir')}
                    </span>
                    <div className="flex flex-wrap items-center gap-3">
                      <button
                        type="button"
                        onClick={async () => {
                          const u = `http://${emby?.container_name || 'emby'}:8096`
                          await copyText(u)
                          toast(t('已复制 Emby 内网地址', 'Copied internal Emby URL'))
                        }}
                        className="mono text-[11px] inline-flex items-center gap-1.5 hover:underline cursor-pointer"
                      >
                        <span>http://{emby?.container_name || 'emby'}:8096</span>
                        <Copy className="w-3 h-3" />
                      </button>
                      <span className="mono text-[11px] text-[var(--text-subtle)]">
                        {emby?.media_dir || qms?.media_dir || '/opt/emby-115/media'} → /media
                      </span>
                    </div>
                  </div>
                  <div className="text-[11px] text-[var(--text-subtle)] leading-relaxed">
                    {t(
                      `1. 打开 QMediaSync (:${qms?.web_port || 12333}，初始账密 admin / admin123) 扫码绑定 115 并同步 STRM 到 /media；2. 在 Emby (:${emby?.port || 8096}) 添加 /media 或本地映射目录到媒体库（如需挂载本地目录，可在部署/重配 Emby 时添加映射）；3. 播放器连接 302 端口 :${qms?.proxy_port || 8095} 或 Emby 实现直连播放。`,
                      `1. Open QMediaSync (:${qms?.web_port || 12333}, default admin / admin123) to bind 115 and sync .strm to /media; 2. Add /media or local mapped folders in Emby (:${emby?.port || 8096}) (configure extra local mounts when deploying/reconfiguring Emby); 3. Connect players to 302 port :${qms?.proxy_port || 8095} or Emby for direct playback.`,
                    )}
                  </div>
                </div>
                <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 xl:grid-cols-4 gap-3 content-start">
                  {embyComponentTiles.map(renderToolCard)}
                </div>
              </>
            )}
          </ViewportCard>
        </>
      ) : (
        <>
          <PageToolbar>
            <div className="flex flex-wrap items-center gap-2.5 min-w-0">
              <HeroTabs
                value={filterTab}
                onChange={(k) => setFilterTab(k as typeof filterTab)}
                items={[
                  { key: 'all', label: `${t('全部', 'All')} (${tiles.length})` },
                  { key: 'installed', label: `${t('已安装', 'Installed')} (${installedCount})` },
                  { key: 'available', label: `${t('未安装', 'Available')} (${availableCount})` },
                  ...(isViewer ? [] : [{ key: 'tunnels', label: `${t('穿透 & 中转', 'Tunnels')} (${tunnelTilesCount})` }]),
                  { key: 'utility', label: `${t('诊断', 'Diagnostics')} (${utilityCount})` },
                ]}
              />
              <div className="relative w-full sm:w-52">
                <Search className="w-3.5 h-3.5 text-[var(--text-subtle)] absolute left-2.5 top-1/2 -translate-y-1/2 pointer-events-none" />
                <Input
                  aria-label={t('搜索工具', 'Search tools')}
                  value={query}
                  onChange={(e) => setQuery(e.target.value)}
                  placeholder={t('搜索工具...', 'Search tools...')}
                  className="w-full h-8 pl-8 text-[12px]"
                />
              </div>
            </div>
            <div className="flex flex-wrap items-center gap-2">
              <Button size="sm" variant="outline" isDisabled={refreshing} onPress={handleRefresh}>
                <RefreshCw className={`w-3.5 h-3.5 ${refreshing ? 'animate-spin' : ''}`} />
                {t('刷新', 'Refresh')}
              </Button>
            </div>
          </PageToolbar>

          <ViewportCard bodyClassName="p-4 flex flex-col">
            {!loaded ? (
              <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 xl:grid-cols-4 gap-3 content-start">
                <Skeleton className="h-[164px] rounded-xl" />
                <Skeleton className="h-[164px] rounded-xl" />
              </div>
            ) : filteredTiles.length === 0 ? (
              <div className="flex-1 flex flex-col items-center justify-center text-center gap-3 py-12">
                <div className="text-[13px] font-medium text-[var(--text-muted)]">{t('暂无匹配的工具', 'No matching tools')}</div>
                <Button
                  size="sm"
                  variant="outline"
                  onPress={() => {
                    setFilterTab('all')
                    setQuery('')
                  }}
                >
                  {t('重置筛选', 'Reset Filters')}
                </Button>
              </div>
            ) : (
              <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 xl:grid-cols-4 gap-3 content-start">
                {filteredTiles.map(renderToolCard)}
              </div>
            )}
          </ViewportCard>
        </>
      )}

      {/* Detail & Live Monitoring Modal */}
      {detailTarget === 'qb' && qb && (
        <Modal title="qBittorrent" onClose={() => setDetailTarget(null)} widthClass="max-w-xl">
          <div className="space-y-3.5">
            <div className="flex flex-wrap items-center justify-between gap-2 p-2.5 rounded-xl bg-[var(--surface-2)] border border-[var(--border)]">
              <div className="flex flex-wrap items-center gap-2 min-w-0">
                <Chip size="sm" variant="soft" color={qb.running ? 'success' : 'warning'} className="mono gap-1.5">
                  <StatusDot ok={qb.running} warn={!qb.running} />
                  <span>{qb.running ? t('运行中', 'Running') : t('已停止', 'Stopped')}</span>
                </Chip>
                <a
                  href={`http://${webHost}:${qb.web_port || 8080}`}
                  target="_blank"
                  rel="noopener noreferrer"
                  className="mono text-[12px] font-medium inline-flex items-center gap-1 hover:underline truncate"
                >
                  <span>http://{webHost}:{qb.web_port || 8080}</span>
                  <ExternalLink className="w-3 h-3 shrink-0" />
                </a>
                <Chip size="sm" variant="soft" color={qb.api_ok ? 'success' : 'default'} className="mono">
                  {qb.api_ok ? 'API OK' : t('API 未连接', 'API Offline')}
                </Chip>
              </div>
              {!isViewer && qb.has_password && (
                <Button size="sm" variant="outline" onPress={() => copyToolPassword('qb')}>
                  <Copy className="w-3 h-3" />
                  {t('复制密码', 'Copy Password')}
                </Button>
              )}
            </div>

            <div className="grid grid-cols-2 gap-2.5">
              <Card className="p-3 bg-[var(--surface-2)]/60 border border-[var(--border)] rounded-xl shadow-none gap-1">
                <div className="flex items-center justify-between text-[11px] text-[var(--text-muted)]">
                  <span>{t('下载速度', 'Download Speed')}</span>
                  <Download className="w-3.5 h-3.5" />
                </div>
                <div className="mono text-[15px] font-semibold">{fmtBps(qb.dl_speed)}</div>
                <div className="mono text-[11px] text-[var(--text-subtle)]">
                  {t('累计', 'Total')}: {fmtBytes(qb.dl_total)}
                </div>
              </Card>

              <Card className="p-3 bg-[var(--surface-2)]/60 border border-[var(--border)] rounded-xl shadow-none gap-1">
                <div className="flex items-center justify-between text-[11px] text-[var(--text-muted)]">
                  <span>{t('上传速度', 'Upload Speed')}</span>
                  <Upload className="w-3.5 h-3.5" />
                </div>
                <div className="mono text-[15px] font-semibold">{fmtBps(qb.up_speed)}</div>
                <div className="mono text-[11px] text-[var(--text-subtle)]">
                  {t('累计', 'Total')}: {fmtBytes(qb.up_total)}
                </div>
              </Card>

              <Card className="p-3 bg-[var(--surface-2)]/60 border border-[var(--border)] rounded-xl shadow-none gap-1">
                <div className="text-[11px] text-[var(--text-muted)]">{t('种子任务', 'Torrents')}</div>
                <div className="mono text-[15px] font-semibold">
                  {qb.torrents_seeding} / {qb.torrents_downloading} / {qb.torrents_total}
                </div>
                <div className="mono text-[11px] text-[var(--text-subtle)]">
                  {t('做种 / 下载 / 总数', 'Seed / DL / Total')} · DHT {qb.dht_nodes}
                </div>
              </Card>

              <Card className="p-3 bg-[var(--surface-2)]/60 border border-[var(--border)] rounded-xl shadow-none gap-1">
                <div className="text-[11px] text-[var(--text-muted)]">{t('资源占用', 'Resource Usage')}</div>
                <div className="mono text-[15px] font-semibold">
                  {qb.cpu_pct.toFixed(1)}% · {fmtBytes(qb.mem_bytes)}
                </div>
                <div className="mono text-[11px] text-[var(--text-subtle)]">
                  PID {qb.pid || '-'} · {qb.uptime || '-'}
                </div>
              </Card>
            </div>

            <div className="rounded-xl border border-[var(--border)] divide-y divide-[var(--border)] text-[12px]">
              <div className="px-3 py-2 flex items-center justify-between gap-2">
                <span className="text-[var(--text-muted)]">{t('版本 / libtorrent', 'Version / libtorrent')}</span>
                <span className="mono">v{qb.version || qb.detected_version} · {qb.libtorrent_version}</span>
              </div>
              <div className="px-3 py-2 flex items-center justify-between gap-2">
                <span className="text-[var(--text-muted)]">{t('用户名 / 连接状态', 'Username / Connection')}</span>
                <span className="mono">{qb.username || 'admin'} · {qb.connection_status || qb.service_state}</span>
              </div>
              <div className="px-3 py-2 flex items-center justify-between gap-2">
                <span className="text-[var(--text-muted)]">{t('WebUI / 入站端口', 'WebUI / Incoming Port')}</span>
                <span className="mono">{qb.web_port} / {qb.incoming_port}</span>
              </div>
              <div className="px-3 py-2 flex items-center justify-between gap-2">
                <span className="text-[var(--text-muted)]">{t('下载目录 / 缓存上限', 'Save Path / Cache Limit')}</span>
                <span className="mono truncate max-w-[65%]">{qb.download_dir} · {qb.cache_mib} MiB</span>
              </div>
            </div>

            <div className="flex flex-wrap items-center justify-between gap-2 pt-1">
              <div className="flex flex-wrap items-center gap-1.5">
                {!isViewer && (
                  <>
                    {qb.running ? (
                      <Button size="sm" variant="outline" onPress={() => actionTool('qb', 'stop')}>
                        <Square className="w-3.5 h-3.5" />
                        {t('停止', 'Stop')}
                      </Button>
                    ) : (
                      <Button size="sm" variant="primary" onPress={() => actionTool('qb', 'start')}>
                        <Play className="w-3.5 h-3.5" />
                        {t('启动', 'Start')}
                      </Button>
                    )}
                    <Button size="sm" variant="outline" onPress={() => actionTool('qb', 'restart')}>
                      <RotateCw className="w-3.5 h-3.5" />
                      {t('重启', 'Restart')}
                    </Button>
                    <Button size="sm" variant="outline" onPress={() => openQBModal(true)}>
                      <RefreshCw className="w-3.5 h-3.5" />
                      {t('切换版本 / 重配', 'Version / Reconfigure')}
                    </Button>
                  </>
                )}
                <Button size="sm" variant="outline" onPress={() => openLogs('qb')}>
                  <ScrollText className="w-3.5 h-3.5" />
                  {t('日志', 'Logs')}
                </Button>
              </div>
              {!isViewer && (
                <Button
                  size="sm"
                  variant="danger"
                  onPress={() => {
                    setPurgeData(false)
                    setUninstallTarget('qb')
                  }}
                >
                  <Trash2 className="w-3.5 h-3.5" />
                  {t('卸载', 'Uninstall')}
                </Button>
              )}
            </div>
          </div>
        </Modal>
      )}

      {detailTarget === 'vertex' && vx && (
        <Modal title="Vertex" onClose={() => setDetailTarget(null)} widthClass="max-w-xl">
          <div className="space-y-3.5">
            <div className="flex flex-wrap items-center justify-between gap-2 p-2.5 rounded-xl bg-[var(--surface-2)] border border-[var(--border)]">
              <div className="flex flex-wrap items-center gap-2 min-w-0">
                <Chip
                  size="sm"
                  variant="soft"
                  color={vx.container_state === 'restarting' ? 'warning' : vx.running ? 'success' : 'warning'}
                  className="mono gap-1.5"
                >
                  <StatusDot
                    ok={vx.running && vx.container_state !== 'restarting'}
                    warn={!vx.running || vx.container_state === 'restarting'}
                  />
                  <span>
                    {vx.container_state === 'restarting'
                      ? t('重启中', 'Restarting')
                      : vx.running
                        ? t('运行中', 'Running')
                        : t('已停止', 'Stopped')}
                  </span>
                </Chip>
                <a
                  href={`http://${webHost}:${vx.port || 3000}`}
                  target="_blank"
                  rel="noopener noreferrer"
                  className="mono text-[12px] font-medium inline-flex items-center gap-1 hover:underline truncate"
                >
                  <span>http://{webHost}:{vx.port || 3000}</span>
                  <ExternalLink className="w-3 h-3 shrink-0" />
                </a>
                <Chip size="sm" variant="soft" color={vx.http_ok ? 'success' : 'default'} className="mono">
                  {vx.http_ok ? `HTTP ${vx.http_status}` : t('HTTP 未就绪', 'HTTP Unreachable')}
                </Chip>
              </div>
              {!isViewer && vx.has_password && (
                <Button size="sm" variant="outline" onPress={() => copyToolPassword('vertex')}>
                  <Copy className="w-3 h-3" />
                  {t('复制密码', 'Copy Password')}
                </Button>
              )}
            </div>

            <div className="grid grid-cols-2 gap-2.5">
              <Card className="p-3 bg-[var(--surface-2)]/60 border border-[var(--border)] rounded-xl shadow-none gap-1">
                <div className="text-[11px] text-[var(--text-muted)]">{t('容器状态', 'Container State')}</div>
                <div className="mono text-[15px] font-semibold">{vx.container_state || '-'}</div>
                <div className="mono text-[11px] text-[var(--text-subtle)] truncate">{vx.container_name}</div>
              </Card>

              <Card className="p-3 bg-[var(--surface-2)]/60 border border-[var(--border)] rounded-xl shadow-none gap-1">
                <div className="text-[11px] text-[var(--text-muted)]">{t('HTTP 探活', 'HTTP Probe')}</div>
                <div className="mono text-[15px] font-semibold">
                  {vx.http_ok ? `OK (${vx.http_status})` : t('未响应', 'No Response')}
                </div>
                <div className="mono text-[11px] text-[var(--text-subtle)]">127.0.0.1:{vx.port}</div>
              </Card>

              <Card className="p-3 bg-[var(--surface-2)]/60 border border-[var(--border)] rounded-xl shadow-none gap-1">
                <div className="text-[11px] text-[var(--text-muted)]">{t('CPU 占用', 'CPU Usage')}</div>
                <div className="mono text-[15px] font-semibold">{vx.cpu_pct.toFixed(2)}%</div>
              </Card>

              <Card className="p-3 bg-[var(--surface-2)]/60 border border-[var(--border)] rounded-xl shadow-none gap-1">
                <div className="text-[11px] text-[var(--text-muted)]">{t('内存占用', 'Memory Usage')}</div>
                <div className="mono text-[15px] font-semibold">{fmtBytes(vx.mem_bytes)}</div>
                <div className="mono text-[11px] text-[var(--text-subtle)] truncate">{vx.mem_usage_text || '-'}</div>
              </Card>
            </div>

            <div className="rounded-xl border border-[var(--border)] divide-y divide-[var(--border)] text-[12px]">
              <div className="px-3 py-2 flex items-center justify-between gap-2">
                <span className="text-[var(--text-muted)]">{t('Docker 镜像', 'Docker Image')}</span>
                <span className="mono">{vx.image}</span>
              </div>
              <div className="px-3 py-2 flex items-center justify-between gap-2">
                <span className="text-[var(--text-muted)]">{t('登录账号 / 时区', 'Username / TZ')}</span>
                <span className="mono">{vx.username || 'admin'} · {vx.tz || 'Asia/Shanghai'}</span>
              </div>
              <div className="px-3 py-2 flex items-center justify-between gap-2">
                <span className="text-[var(--text-muted)]">{t('数据持久化目录', 'Data Directory')}</span>
                <span className="mono truncate max-w-[65%]">{vx.data_dir}</span>
              </div>
              {qb?.installed && (
                <div className="px-3 py-2 flex items-center justify-between gap-2">
                  <span className="text-[var(--text-muted)]">{t('容器内连 qBittorrent', 'Internal qB URL')}</span>
                  <button
                    type="button"
                    onClick={async () => {
                      const u = `http://host.docker.internal:${qb.web_port || 8080}`
                      await copyText(u)
                      toast(t('已复制下载器内网地址', 'Copied downloader URL'))
                    }}
                    className="mono text-[11px] inline-flex items-center gap-1 hover:underline cursor-pointer"
                  >
                    <span>http://host.docker.internal:{qb.web_port || 8080}</span>
                    <Copy className="w-3 h-3" />
                  </button>
                </div>
              )}
            </div>

            <div className="flex flex-wrap items-center justify-between gap-2 pt-1">
              <div className="flex flex-wrap items-center gap-1.5">
                {!isViewer && (
                  <>
                    {vx.running ? (
                      <Button size="sm" variant="outline" onPress={() => actionTool('vertex', 'stop')}>
                        <Square className="w-3.5 h-3.5" />
                        {t('停止', 'Stop')}
                      </Button>
                    ) : (
                      <Button size="sm" variant="primary" onPress={() => actionTool('vertex', 'start')}>
                        <Play className="w-3.5 h-3.5" />
                        {t('启动', 'Start')}
                      </Button>
                    )}
                    <Button size="sm" variant="outline" onPress={() => actionTool('vertex', 'restart')}>
                      <RotateCw className="w-3.5 h-3.5" />
                      {t('重启', 'Restart')}
                    </Button>
                    <Button size="sm" variant="outline" onPress={() => openVertexModal(true)}>
                      <RefreshCw className="w-3.5 h-3.5" />
                      {t('重配 / 恢复备份', 'Reconfigure / Restore')}
                    </Button>
                  </>
                )}
                <Button size="sm" variant="outline" onPress={() => openLogs('vertex')}>
                  <ScrollText className="w-3.5 h-3.5" />
                  {t('日志', 'Logs')}
                </Button>
              </div>
              {!isViewer && (
                <Button
                  size="sm"
                  variant="danger"
                  onPress={() => {
                    setPurgeData(false)
                    setUninstallTarget('vertex')
                  }}
                >
                  <Trash2 className="w-3.5 h-3.5" />
                  {t('卸载', 'Uninstall')}
                </Button>
              )}
            </div>
          </div>
        </Modal>
      )}

      {/* qBittorrent Deploy / Version Switch Modal */}
      {qbModalOpen && (
        <Modal
          title={qb?.installed ? t('切换 qBittorrent 版本 / 重配', 'Switch qBittorrent Version / Reconfigure') : t('部署 qBittorrent', 'Deploy qBittorrent')}
          onClose={() => setQbModalOpen(false)}
          widthClass="max-w-lg"
        >
          <form onSubmit={submitQBInstall} className="space-y-3">
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
              <div className="space-y-1">
                <Label className="text-[11px] text-[var(--text-muted)]">{t('qBittorrent 版本', 'qBittorrent Version')}</Label>
                <HeroSelect value={qbVer} onChange={syncModalQB} options={qbVersionOptions} className="w-full" />
              </div>
              <div className="space-y-1">
                <Label className="text-[11px] text-[var(--text-muted)]">{t('libtorrent 版本', 'libtorrent Version')}</Label>
                <HeroSelect value={ltVer} onChange={setLtVer} options={ltOptionsFor(qbVer)} className="w-full" />
              </div>
            </div>

            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
              <div className="space-y-1">
                <Label className="text-[11px] text-[var(--text-muted)]">{t('WebUI 端口', 'WebUI Port')}</Label>
                <Input className="w-full mono" type="number" min={1024} max={65535} value={qbWebPort} onChange={(e) => setQbWebPort(e.target.value)} />
              </div>
              <div className="space-y-1">
                <Label className="text-[11px] text-[var(--text-muted)]">{t('BT 入站端口', 'Incoming Port')}</Label>
                <Input className="w-full mono" type="number" min={1024} max={65535} value={qbInPort} onChange={(e) => setQbInPort(e.target.value)} />
              </div>
            </div>

            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
              <div className="space-y-1">
                <Label className="text-[11px] text-[var(--text-muted)]">{t('WebUI 用户名', 'Username')}</Label>
                <Input className="w-full mono" value={qbUser} onChange={(e) => setQbUser(e.target.value)} />
              </div>
              <div className="space-y-1">
                <Label className="text-[11px] text-[var(--text-muted)]">{t('WebUI 密码 (留空保持或自动生成)', 'Password (blank = keep/auto)')}</Label>
                <Input className="w-full mono" type="password" placeholder={t('留空自动生成随机密码', 'Leave empty to keep or auto-generate')} value={qbPass} onChange={(e) => setQbPass(e.target.value)} />
              </div>
            </div>

            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
              <div className="space-y-1">
                <Label className="text-[11px] text-[var(--text-muted)]">{t('默认下载目录', 'Download Directory')}</Label>
                <Input className="w-full mono" value={qbDownloadDir} onChange={(e) => setQbDownloadDir(e.target.value)} />
              </div>
              <div className="space-y-1">
                <Label className="text-[11px] text-[var(--text-muted)]">{t('内存缓存 (MiB, 建议 ≤ 1/4 内存)', 'Cache (MiB, <= 1/4 RAM)')}</Label>
                <Input className="w-full mono" type="number" min={16} max={65536} value={qbCacheMiB} onChange={(e) => setQbCacheMiB(e.target.value)} />
              </div>
            </div>

            <div className="flex justify-end gap-2 pt-2">
              <Button size="sm" variant="outline" onPress={() => setQbModalOpen(false)}>
                {t('取消', 'Cancel')}
              </Button>
              <Button size="sm" variant="primary" type="submit" isDisabled={submitting}>
                {t('确认部署', 'Deploy')}
              </Button>
            </div>
          </form>
        </Modal>
      )}

      {/* Vertex Deploy / Restore Modal */}
      {vModalOpen && (
        <Modal title={t('部署 Vertex 容器', 'Deploy Vertex Container')} onClose={() => setVModalOpen(false)} widthClass="max-w-lg">
          <form onSubmit={submitVertexInstall} className="space-y-3">
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
              <div className="space-y-1">
                <Label className="text-[11px] text-[var(--text-muted)]">{t('容器名称', 'Container Name')}</Label>
                <Input className="w-full mono" value={vName} onChange={(e) => setVName(e.target.value)} />
              </div>
              <div className="space-y-1">
                <Label className="text-[11px] text-[var(--text-muted)]">{t('Docker 镜像', 'Docker Image')}</Label>
                <Input className="w-full mono" value={vImage} onChange={(e) => setVImage(e.target.value)} />
              </div>
            </div>

            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
              <div className="space-y-1">
                <Label className="text-[11px] text-[var(--text-muted)]">{t('WebUI 端口', 'WebUI Port')}</Label>
                <Input className="w-full mono" type="number" min={1024} max={65535} value={vPort} onChange={(e) => setVPort(e.target.value)} />
              </div>
              <div className="space-y-1">
                <Label className="text-[11px] text-[var(--text-muted)]">{t('宿主机数据目录', 'Host Data Directory')}</Label>
                <Input className="w-full mono" value={vDataDir} onChange={(e) => setVDataDir(e.target.value)} />
              </div>
            </div>

            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
              <div className="space-y-1">
                <Label className="text-[11px] text-[var(--text-muted)]">{t('管理员用户名', 'Username')}</Label>
                <Input className="w-full mono" value={vUser} onChange={(e) => setVUser(e.target.value)} />
              </div>
              <div className="space-y-1">
                <Label className="text-[11px] text-[var(--text-muted)]">{t('管理员密码 (留空自动生成)', 'Password (blank = keep/auto)')}</Label>
                <Input className="w-full mono" type="password" placeholder={t('留空自动生成随机密码', 'Leave empty to keep or auto-generate')} value={vPass} onChange={(e) => setVPass(e.target.value)} />
              </div>
            </div>

            <div className="space-y-1">
              <Label className="text-[11px] text-[var(--text-muted)]">{t('时区 (TZ)', 'Timezone (TZ)')}</Label>
              <Input className="w-full mono" value={vTZ} onChange={(e) => setVTZ(e.target.value)} />
            </div>

            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
              <div className="space-y-1">
                <Label className="text-[11px] text-[var(--text-muted)]">{t('可选: data.zip 恢复 URL', 'Optional: data.zip Restore URL')}</Label>
                <Input className="w-full mono" placeholder="https://example.com/data.zip" value={vRestoreURL} onChange={(e) => setVRestoreURL(e.target.value)} />
              </div>
              <div className="space-y-1">
                <Label className="text-[11px] text-[var(--text-muted)]">{t('可选: 压缩包解压密码', 'Optional: Zip Password')}</Label>
                <Input className="w-full mono" type="password" value={vRestorePass} onChange={(e) => setVRestorePass(e.target.value)} />
              </div>
            </div>

            <div className="p-2.5 rounded-xl bg-amber-500/10 border border-amber-500/30 text-[11px]">
              <HeroCheckbox
                checked={vPurgeData}
                onChange={setVPurgeData}
                label={t(
                  '部署前清空 Vertex 数据目录 ({dir}) 下的所有数据文件（若填写了 data.zip 将在清空后恢复）',
                  'Purge all files in Vertex data dir ({dir}) before deploying (restore zip extracts after)',
                  { dir: vDataDir.trim() || '/opt/vertex' },
                )}
              />
            </div>

            <div className="flex justify-end gap-2 pt-2">
              <Button size="sm" variant="outline" onPress={() => setVModalOpen(false)}>
                {t('取消', 'Cancel')}
              </Button>
              <Button size="sm" variant={vPurgeData ? 'danger' : 'primary'} type="submit" isDisabled={submitting}>
                {vPurgeData ? t('清空数据并重装', 'Purge & Reinstall') : t('确认部署', 'Deploy')}
              </Button>
            </div>
          </form>
        </Modal>
      )}

      {/* One-Click Stack Combo Modal */}
      {stackOpen && (
        <Modal title={t('一键部署 · 懒人PT工具包', 'Deploy Lazy PT Toolkit')} onClose={() => setStackOpen(false)} widthClass="max-w-md">
          <form onSubmit={submitStackInstall} className="space-y-3.5">
            <div className="space-y-2 p-3 rounded-xl bg-[var(--surface-2)] border border-[var(--border)]">
              <HeroCheckbox
                checked={stackQB}
                onChange={setStackQB}
                label={<span className="mono">qBittorrent ({stackQBVer} / {stackLTVer})</span>}
              />
              <HeroCheckbox
                checked={stackVertex}
                onChange={setStackVertex}
                label={<span className="mono">Vertex ({catalog?.default_vertex_image || 'lswl/vertex:stable'})</span>}
              />
            </div>

            {stackQB && (
              <div className="grid grid-cols-2 gap-3">
                <div className="space-y-1">
                  <Label className="text-[11px] text-[var(--text-muted)]">{t('qBittorrent 版本', 'qBittorrent Version')}</Label>
                  <HeroSelect value={stackQBVer} onChange={syncStackQB} options={qbVersionOptions} className="w-full" />
                </div>
                <div className="space-y-1">
                  <Label className="text-[11px] text-[var(--text-muted)]">{t('libtorrent 版本', 'libtorrent Version')}</Label>
                  <HeroSelect value={stackLTVer} onChange={setStackLTVer} options={ltOptionsFor(stackQBVer)} className="w-full" />
                </div>
              </div>
            )}

            <div className="grid grid-cols-2 gap-3">
              <div className="space-y-1">
                <Label className="text-[11px] text-[var(--text-muted)]">{t('qBittorrent 端口', 'qB Web Port')}</Label>
                <Input className="w-full mono" type="number" value={qbWebPort} onChange={(e) => setQbWebPort(e.target.value)} />
              </div>
              <div className="space-y-1">
                <Label className="text-[11px] text-[var(--text-muted)]">{t('Vertex 端口', 'Vertex Port')}</Label>
                <Input className="w-full mono" type="number" value={vPort} onChange={(e) => setVPort(e.target.value)} />
              </div>
            </div>

            <div className="space-y-1">
              <Label className="text-[11px] text-[var(--text-muted)]">{t('统一初始密码 (留空各自自动生成)', 'Shared Password (blank = auto)')}</Label>
              <Input className="w-full mono" type="password" value={stackSharedPass} onChange={(e) => setStackSharedPass(e.target.value)} />
            </div>

            {stackVertex && (
              <div className="p-2.5 rounded-xl bg-amber-500/10 border border-amber-500/30 text-[11px]">
                <HeroCheckbox
                  checked={stackVertexPurgeData}
                  onChange={setStackVertexPurgeData}
                  label={t(
                    '部署前清空 Vertex 数据目录 (/opt/vertex) 下的所有数据文件',
                    'Purge all files in Vertex data dir (/opt/vertex) before deploying',
                  )}
                />
              </div>
            )}

            <div className="flex justify-end gap-2 pt-1">
              <Button size="sm" variant="outline" onPress={() => setStackOpen(false)}>
                {t('取消', 'Cancel')}
              </Button>
              <Button size="sm" variant={stackVertex && stackVertexPurgeData ? 'danger' : 'primary'} type="submit" isDisabled={submitting}>
                {stackVertex && stackVertexPurgeData ? t('清空数据并部署', 'Purge & Deploy') : t('开始组合部署', 'Start Combo Deploy')}
              </Button>
            </div>
          </form>
        </Modal>
      )}

      {/* Logs Modal */}
      {logsTarget && (
        <Modal
          title={
            logsTarget === 'qb'
              ? t('qBittorrent 运行日志', 'qBittorrent Service Logs')
              : logsTarget === 'vertex'
                ? t('Vertex 容器日志', 'Vertex Container Logs')
                : logsTarget === 'emby'
                  ? t('Emby Server 容器日志', 'Emby Server Container Logs')
                  : logsTarget === 'qmediasync'
                    ? t('QMediaSync 容器日志', 'QMediaSync Container Logs')
                    : `${logsTarget} ${t('运行日志', 'Service Logs')}`
          }
          onClose={() => setLogsTarget(null)}
          widthClass="max-w-3xl"
        >
          <div className="space-y-3">
            <div className="flex justify-end">
              <Button size="sm" variant="outline" isDisabled={logsLoading} onPress={() => openLogs(logsTarget)}>
                <RefreshCw className={`w-3.5 h-3.5 ${logsLoading ? 'animate-spin' : ''}`} />
                {t('刷新日志', 'Refresh')}
              </Button>
            </div>
            <AutoScrollPre text={logsText} className="max-h-[60vh]" />
          </div>
        </Modal>
      )}

      {/* Uninstall Modal */}
      {uninstallTarget && (
        <Modal
          title={uninstallTarget === 'qb' ? t('确认卸载 qBittorrent', 'Uninstall qBittorrent') : t('确认卸载 Vertex', 'Uninstall Vertex')}
          onClose={() => setUninstallTarget(null)}
          widthClass="max-w-md"
        >
          <div className="space-y-4">
            <p className="text-[12px] text-[var(--text-muted)] leading-relaxed">
              {uninstallTarget === 'qb'
                ? t('将停止并移除 qbittorrent-nox 服务与二进制文件。', 'This will stop and remove the qbittorrent-nox systemd unit and binary.')
                : t('将强制停止并删除 Vertex Docker 容器。', 'This will remove the Vertex Docker container.')}
            </p>
            <HeroCheckbox
              checked={purgeData}
              onChange={setPurgeData}
              label={
                uninstallTarget === 'qb'
                  ? t('同时删除配置目录与下载目录', 'Also delete config and download directories')
                  : t('同时删除 Vertex 数据持久化目录', 'Also delete Vertex host data directory')
              }
            />
            <div className="flex justify-end gap-2 pt-1">
              <Button size="sm" variant="outline" onPress={() => setUninstallTarget(null)}>
                {t('取消', 'Cancel')}
              </Button>
              <Button size="sm" variant="danger" onPress={confirmUninstall}>
                {t('确认卸载', 'Confirm Uninstall')}
              </Button>
            </div>
          </div>
        </Modal>
      )}
      <NodeQualityModal
        open={nqOpen}
        initialTab={nqTab}
        initialRunId={nqRunId}
        onClose={() => setNqOpen(false)}
        onRunsChanged={() => loadAll(true)}
        toast={toast}
      />
      <Iperf3Modal
        open={iperfOpen}
        initialTab={iperfTab}
        initialRunId={iperfRunId}
        onClose={() => setIperfOpen(false)}
        onChanged={() => loadAll(true)}
        toast={toast}
      />
      <NetDiagModal open={netDiagOpen} onClose={() => setNetDiagOpen(false)} toast={toast} />

      <EmbyDetailModal
        open={detailTarget === 'emby'}
        emby={emby}
        qms={qms}
        webHost={webHost}
        isViewer={isViewer}
        onClose={() => setDetailTarget(null)}
        onAction={(act) => actionTool('emby', act)}
        onReconfigure={() => setEmbyModalOpen(true)}
        onOpenLogs={() => openLogs('emby')}
        onRequestUninstall={() => setEmbyUninstallTarget('emby')}
        toast={toast}
      />
      <QMSDetailModal
        open={detailTarget === 'qmediasync'}
        qms={qms}
        emby={emby}
        webHost={webHost}
        isViewer={isViewer}
        onClose={() => setDetailTarget(null)}
        onAction={(act) => actionTool('qmediasync', act)}
        onReconfigure={() => setQmsModalOpen(true)}
        onOpenLogs={() => openLogs('qmediasync')}
        onRequestUninstall={() => setEmbyUninstallTarget('qmediasync')}
        toast={toast}
      />
      <EmbyInstallModal
        open={embyModalOpen}
        emby={emby}
        defaults={embyDefaults}
        onClose={() => setEmbyModalOpen(false)}
        onSubmitted={() => loadAll(true)}
        toast={toast}
      />
      <QMSInstallModal
        open={qmsModalOpen}
        qms={qms}
        defaults={embyDefaults}
        onClose={() => setQmsModalOpen(false)}
        onSubmitted={() => loadAll(true)}
        toast={toast}
      />
      <EmbyStackModal
        open={embyStackOpen}
        emby={emby}
        qms={qms}
        defaults={embyDefaults}
        onClose={() => setEmbyStackOpen(false)}
        onSubmitted={() => loadAll(true)}
        toast={toast}
      />
      <EmbyUninstallModal
        target={embyUninstallTarget}
        onClose={() => setEmbyUninstallTarget(null)}
        onUninstalled={() => {
          if (detailTarget === embyUninstallTarget) {
            setDetailTarget(null)
          }
          loadAll(true)
        }}
        toast={toast}
      />

      {tunnelModal && (
        <Modal
          title={`${tunnelModal.name} · ${tunnelModal.installed ? t('配置与管理', 'Configure & Manage') : t('部署与初始化配置', 'Deploy & Configure')}`}
          onClose={() => setTunnelModal(null)}
          widthClass="max-w-2xl"
        >
          <div className="space-y-3">
            <div className="panel-surface p-2.5 flex flex-wrap items-center justify-between gap-2 text-[11px] mono">
              <span>{tunnelModal.config_path}</span>
              <span className="text-[var(--text-muted)]">{tunnelModal.service_name}</span>
            </div>

            <div className="flex flex-wrap gap-1.5">
              {tunnelModal.id === 'cloudflared' && (
                <Button
                  size="sm"
                  variant="outline"
                  onPress={() => setTunCfg('# Cloudflare Zero Trust Tunnel Token\nTUNNEL_TOKEN=eyJhIjoi...\n')}
                >
                  {t('填入 Token 模板', 'Token Template')}
                </Button>
              )}
              {tunnelModal.id === 'frpc' && (
                <Button
                  size="sm"
                  variant="outline"
                  onPress={() =>
                    setTunCfg(
                      'serverAddr = "1.2.3.4"\nserverPort = 7000\nauth.token = "panel_frp_token"\n\n[[proxies]]\nname = "ssh"\ntype = "tcp"\nlocalIP = "127.0.0.1"\nlocalPort = 22\nremotePort = 6022\n',
                    )
                  }
                >
                  {t('SSH/TCP 穿透模板', 'TCP Tunnel Template')}
                </Button>
              )}
              {tunnelModal.id === 'frps' && (
                <Button
                  size="sm"
                  variant="outline"
                  onPress={() =>
                    setTunCfg(
                      'bindPort = 7000\nauth.token = "panel_frp_token"\nvhostHTTPPort = 8080\nwebServer.addr = "127.0.0.1"\nwebServer.port = 7500\nwebServer.user = "admin"\nwebServer.password = "admin"\n',
                    )
                  }
                >
                  {t('标准服务端模板', 'Server Template')}
                </Button>
              )}
              {tunnelModal.id === 'realm' && (
                <Button
                  size="sm"
                  variant="outline"
                  onPress={() =>
                    setTunCfg((prev) =>
                      `${prev.trimEnd()}\n\n[[endpoints]]\nlisten = "0.0.0.0:20080"\nremote = "10.66.0.2:80"\n`,
                    )
                  }
                >
                  {t('+ 追加转发端点', '+ Append Endpoint')}
                </Button>
              )}
              {tunnelModal.id === 'gost' && (
                <Button
                  size="sm"
                  variant="outline"
                  onPress={() =>
                    setTunCfg(
                      'services:\n  - name: relay-0\n    addr: ":18080"\n    handler:\n      type: relay\n    listener:\n      type: tcp\n    forwarder:\n      nodes:\n        - name: target-0\n          addr: "127.0.0.1:80"\n',
                    )
                  }
                >
                  {t('Relay 转发模板', 'Relay Template')}
                </Button>
              )}
            </div>

            <div>
              <Label className="block text-[11px] text-[var(--text-muted)] mb-1">{t('配置文件内容', 'Configuration Content')}</Label>
              <TextArea
                aria-label="Tunnel Config"
                spellCheck={false}
                className="mono w-full min-h-[220px] text-[12px]"
                value={tunCfg}
                onChange={(e) => setTunCfg(e.target.value)}
              />
            </div>

            <div>
              <Label className="block text-[11px] text-[var(--text-muted)] mb-1">{t('额外启动参数 (可选)', 'Extra CLI Args (optional)')}</Label>
              <Input className="mono w-full h-8" value={tunExtraArgs} onChange={(e) => setTunExtraArgs(e.target.value)} />
            </div>

            <div className="flex flex-wrap items-center justify-between gap-2 pt-1">
              {tunnelModal.installed ? (
                <Button
                  size="sm"
                  variant="outline"
                  onPress={() => {
                    setTunPurge(false)
                    setTunUninstallConfirm(tunnelModal)
                  }}
                >
                  {t('卸载', 'Uninstall')}
                </Button>
              ) : (
                <span />
              )}
              <div className="flex gap-2">
                <Button size="sm" variant="outline" onPress={() => setTunnelModal(null)}>
                  {t('取消')}
                </Button>
                <Button
                  size="sm"
                  variant="primary"
                  onPress={async () => {
                    if (tunnelModal.installed) {
                      await api(`/api/v1/tools/tunnels/${tunnelModal.id}/config`, {
                        method: 'PUT',
                        body: JSON.stringify({ config_text: tunCfg, extra_args: tunExtraArgs }),
                      })
                      toast(t('{name} 配置已保存并重启', '{name} config saved & restarted', { name: tunnelModal.name }))
                    } else {
                      await api(`/api/v1/tools/tunnels/${tunnelModal.id}/install`, {
                        method: 'POST',
                        body: JSON.stringify({ config_text: tunCfg, extra_args: tunExtraArgs }),
                      })
                      toast(t('已发起 {name} 安装部署任务', 'Install started for {name}', { name: tunnelModal.name }))
                    }
                    setTunnelModal(null)
                    loadAll(true)
                  }}
                >
                  {tunnelModal.installed ? t('保存配置并重启', 'Save & Restart') : t('立即安装并启动', 'Install & Start')}
                </Button>
              </div>
            </div>
          </div>
        </Modal>
      )}

      {tunUninstallConfirm && (
        <Modal title={`${t('确认卸载', 'Confirm Uninstall')} · ${tunUninstallConfirm.name}`} onClose={() => setTunUninstallConfirm(null)} widthClass="max-w-md">
          <div className="space-y-4">
            <p className="text-[12px] text-[var(--text-muted)]">
              {t('将停止并移除 systemd 服务 {svc} 与二进制文件。', 'Stops and removes systemd unit {svc} and binary.', {
                svc: tunUninstallConfirm.service_name,
              })}
            </p>
            <HeroCheckbox checked={tunPurge} onChange={setTunPurge} label={t('同时删除配置文件目录', 'Also delete config directory')} />
            <div className="flex justify-end gap-2">
              <Button size="sm" variant="outline" onPress={() => setTunUninstallConfirm(null)}>{t('取消')}</Button>
              <Button
                size="sm"
                variant="danger"
                onPress={async () => {
                  await api(`/api/v1/tools/tunnels/${tunUninstallConfirm.id}?purge=${tunPurge ? '1' : '0'}`, {
                    method: 'DELETE',
                    confirm: true,
                  })
                  toast(t('已卸载 {name}', 'Uninstalled {name}', { name: tunUninstallConfirm.name }))
                  setTunUninstallConfirm(null)
                  setTunnelModal(null)
                  loadAll(true)
                }}
              >
                {t('确认卸载', 'Confirm Uninstall')}
              </Button>
            </div>
          </div>
        </Modal>
      )}
      {confirmDialog}
    </PageShell>
  )
}
