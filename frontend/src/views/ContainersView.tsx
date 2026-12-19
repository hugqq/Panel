import { useEffect, useRef, useState } from 'react'
import { Button, Card, Input, Label, Spinner, TextArea } from '@heroui/react'
import { Box } from 'lucide-react'
import { Terminal } from '@xterm/xterm'
import { FitAddon } from '@xterm/addon-fit'
import { api, downloadURL, fmtBytes, fmtTime, getCached, wsURL } from '../lib/api'
import { useI18n } from '../lib/i18n'
import { navigateTo, useHashTab } from '../lib/nav'
import {
  ConfirmDialog,
  EmptyBox,
  HeroCheckbox,
  HeroSelect,
  HeroTabs,
  LoadingCard,
  Modal,
  PageShell,
  PageToolbar,
  StatusDot,
  ViewportCard,
  useConfirmDialog,
} from '../components/UiPrimitives'

interface ContainerItem {
  id: string
  name: string
  image: string
  state: string
  status: string
  ports: string
}

interface ImageItem {
  id: string
  tags: string[]
  size: number
  created: number
}

interface AppTemplate {
  id: string
  slug: string
  name: string
  category: string
  version: string
  compose_yaml: string
  is_builtin?: boolean
}

interface VolumeItem {
  name: string
  driver: string
  mountpoint: string
  created_at: string
  used_by: string[]
}

interface NetworkItem {
  id: string
  name: string
  driver: string
  scope: string
  subnet: string
  gateway: string
  internal: boolean
  containers: string[]
}

interface ComposeStack {
  id: string
  name: string
  work_dir: string
  compose_yaml: string
  env: string
  status: string
  updated_at: number
}

interface RegistryItem {
  id: string
  name: string
  registry_url: string
  username: string
}

interface ContainerStatItem {
  id: string
  name: string
  cpu_perc: string
  mem_usage: string
  mem_perc: string
}

interface ContainerPortSpec {
  host_ip: string
  host_port: number
  container_port: number
  protocol: string
}

interface ContainerNetworkSpec {
  network: string
  mac_address: string
  ipv4: string
  ipv6: string
}

interface ContainerMountSpec {
  type: string
  source: string
  target: string
  read_only: boolean
}

interface ContainerExtraHostSpec {
  hostname: string
  ip: string
}

interface ContainerSpec {
  name: string
  image: string
  force_pull?: boolean
  auto_remove?: boolean
  publish_all_ports?: boolean
  ports?: ContainerPortSpec[]
  networks?: ContainerNetworkSpec[]
  mounts?: ContainerMountSpec[]
  extra_hosts?: ContainerExtraHostSpec[]
  entrypoint?: string[]
  command?: string[]
  working_dir?: string
  user?: string
  open_stdin?: boolean
  tty?: boolean
  privileged?: boolean
  resources?: {
    nano_cpus?: number
    cpu_shares?: number
    memory_bytes?: number
    shm_size_bytes?: number
  }
  env?: string[]
  labels?: Record<string, string>
  restart_policy?: {
    name: string
    maximum_retry_count?: number
  }
  purge_mounts?: string[]
}

const BLOCKED_PURGE_ROOTS = new Set([
  '/',
  '/bin',
  '/boot',
  '/dev',
  '/etc',
  '/home',
  '/lib',
  '/lib64',
  '/opt',
  '/proc',
  '/root',
  '/run',
  '/sbin',
  '/sys',
  '/tmp',
  '/usr',
  '/var',
  '/var/lib',
  '/var/run',
  '/opt/panel',
  '/var/lib/panel',
  '/media',
  '/mnt',
  '/srv',
  '/data',
])

function isPurgeableMount(m: ContainerMountSpec): boolean {
  const src = (m.source || '').trim()
  const tgt = (m.target || '').trim()
  if (!src || !tgt || m.read_only) return false
  if (src.startsWith('/var/run/docker.sock') || src.startsWith('/etc/localtime') || src.startsWith('/etc/timezone')) {
    return false
  }
  if (src.startsWith('/')) {
    const clean = src.length > 1 ? src.replace(/\/+$/, '') : src
    return !BLOCKED_PURGE_ROOTS.has(clean)
  }
  return /^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,127}$/.test(src)
}

interface ContainerInspectResp {
  id: string
  name: string
  running: boolean
  auto_remove: boolean
  spec: ContainerSpec
}

function splitShellArgs(input: string): string[] {
  const s = input.trim()
  if (!s) return []
  const out: string[] = []
  let cur = ''
  let quote: '"' | "'" | '' = ''
  let hasToken = false
  for (let i = 0; i < s.length; i++) {
    const ch = s[i]
    if (quote) {
      if (ch === '\\' && quote === '"' && i + 1 < s.length) {
        cur += s[++i]
      } else if (ch === quote) {
        quote = ''
      } else {
        cur += ch
      }
      hasToken = true
    } else if (ch === '"' || ch === "'") {
      quote = ch
      hasToken = true
    } else if (/\s/.test(ch)) {
      if (hasToken) {
        out.push(cur)
        cur = ''
        hasToken = false
      }
    } else if (ch === '\\' && i + 1 < s.length) {
      cur += s[++i]
      hasToken = true
    } else {
      cur += ch
      hasToken = true
    }
  }
  if (hasToken) out.push(cur)
  return out
}

function formatShellArgs(args?: string[]): string {
  if (!Array.isArray(args) || args.length === 0) return ''
  return args
    .map((a) => (/[\s"'\\]/.test(a) ? `"${a.replace(/\\/g, '\\\\').replace(/"/g, '\\"')}"` : a))
    .join(' ')
}

function labelsToLines(labels?: Record<string, string>): string {
  if (!labels) return ''
  return Object.keys(labels)
    .sort()
    .map((k) => `${k}=${labels[k] ?? ''}`)
    .join('\n')
}

function linesToLabels(text: string): Record<string, string> {
  const out: Record<string, string> = {}
  for (const raw of text.split('\n')) {
    const line = raw.trim()
    if (!line) continue
    const idx = line.indexOf('=')
    if (idx <= 0) continue
    const k = line.slice(0, idx).trim()
    const v = line.slice(idx + 1)
    if (k) out[k] = v
  }
  return out
}

function nextCloneName(base: string, existing: ContainerItem[]): string {
  const names = new Set(existing.map((c) => c.name))
  const clean = (base || 'container').replace(/^-+/, '')
  const candidate = `${clean}-copy`
  if (!names.has(candidate)) return candidate
  let idx = 2
  while (names.has(`${clean}-copy-${idx}`)) idx++
  return `${clean}-copy-${idx}`
}

export function ContainersView({
  toast,
  skin = 'white',
  role = 'admin',
  onAskAI,
}: {
  toast: (m: string, err?: boolean) => void
  skin?: 'white' | 'black'
  role?: 'admin' | 'viewer'
  onAskAI?: (prompt: string) => void
}) {
  const isViewer = role === 'viewer'
  const { lang, t } = useI18n()
  const { confirm, confirmDialog } = useConfirmDialog()
  type ContainersResp = { installed: boolean; items: ContainerItem[] }
  const cachedC = getCached<ContainersResp>('/api/v1/docker/containers')

  const [tab, setTab] = useHashTab<'containers' | 'apps' | 'compose' | 'images' | 'volumes' | 'networks'>('containers', [
    'containers',
    'apps',
    'compose',
    'images',
    'volumes',
    'networks',
  ])
  const [loaded, setLoaded] = useState(() => Boolean(cachedC))
  const [installed, setInstalled] = useState(() => cachedC?.installed ?? true)
  const [installingDocker, setInstallingDocker] = useState(false)
  const [containers, setContainers] = useState<ContainerItem[]>(() => cachedC?.items || [])
  const [templates, setTemplates] = useState<AppTemplate[]>(() => getCached<AppTemplate[]>('/api/v1/apps/templates') || [])
  const [stacks, setStacks] = useState<ComposeStack[]>(() => getCached<ComposeStack[]>('/api/v1/docker/stacks') || [])
  const [images, setImages] = useState<ImageItem[]>(() => getCached<ImageItem[]>('/api/v1/docker/images') || [])
  const [volumes, setVolumes] = useState<VolumeItem[]>([])
  const [networks, setNetworks] = useState<NetworkItem[]>([])
  const [registries, setRegistries] = useState<RegistryItem[]>(() => (isViewer ? [] : getCached<RegistryItem[]>('/api/v1/docker/registries') || []))

  const [pullModal, setPullModal] = useState(false)
  const [pullRef, setPullRef] = useState('nginx:alpine')
  const imgImportRef = useRef<HTMLInputElement>(null)
  const [volModal, setVolModal] = useState(false)
  const [volName, setVolName] = useState('')
  const [netModal, setNetModal] = useState(false)
  const [netName, setNetName] = useState('')
  const [netDriver, setNetDriver] = useState('bridge')
  const [netSubnet, setNetSubnet] = useState('')
  const [netGateway, setNetGateway] = useState('')
  const [tplModal, setTplModal] = useState(false)
  const [tplName, setTplName] = useState('')
  const [tplCategory, setTplCategory] = useState('自定义')
  const [tplYaml, setTplYaml] = useState('')

  // Compose editor state
  const [stackName, setStackName] = useState('edge-gateway')
  const [composeYaml, setComposeYaml] = useState(
    `services:\n  app:\n    image: nginx:alpine\n    container_name: edge-gateway\n    restart: unless-stopped\n    ports:\n      - "8080:80"\n    env_file:\n      - .env\n`,
  )
  const [envText, setEnvText] = useState('TZ=Asia/Shanghai\nAPI_KEY=changeme\n')

  // Create / Edit / Clone container modal
  const [createOpen, setCreateOpen] = useState(false)
  const [modalMode, setModalMode] = useState<'create' | 'edit' | 'clone'>('create')
  const [editTarget, setEditTarget] = useState<ContainerItem | null>(null)
  const [editWasAutoRemove, setEditWasAutoRemove] = useState(false)
  const [inspectingKey, setInspectingKey] = useState('')
  const [submittingContainer, setSubmittingContainer] = useState(false)
  const [formTab, setFormTab] = useState<'net' | 'mounts' | 'hosts' | 'cmd' | 'res' | 'env' | 'restart'>('net')
  const [dockerRunInput, setDockerRunInput] = useState('')
  const [cName, setCName] = useState('')
  const [cImage, setCImage] = useState('')
  const [cForcePull, setCForcePull] = useState(false)
  const [cAutoRemove, setCAutoRemove] = useState(false)
  const [cPublishAll, setCPublishAll] = useState(false)
  const [cPorts, setCPorts] = useState<ContainerPortSpec[]>([])
  const [cNetworks, setCNetworks] = useState<ContainerNetworkSpec[]>([
    { network: 'bridge', mac_address: '', ipv4: '', ipv6: '' },
  ])
  const [cMounts, setCMounts] = useState<ContainerMountSpec[]>([])
  const [cHosts, setCHosts] = useState<ContainerExtraHostSpec[]>([])
  const [cCmd, setCCmd] = useState('')
  const [cEntry, setCEntry] = useState('')
  const [cWorkDir, setCWorkDir] = useState('')
  const [cUser, setCUser] = useState('')
  const [cTTY, setCTTY] = useState(false)
  const [cStdin, setCStdin] = useState(false)
  const [cPrivileged, setCPrivileged] = useState(false)
  const [cCpu, setCCpu] = useState(0)
  const [cMemMB, setCMemMB] = useState(0)
  const [cEnvLines, setCEnvLines] = useState('')
  const [cLabelsLines, setCLabelsLines] = useState('')
  const [cRestart, setCRestart] = useState('unless-stopped')
  const [cPurgeMounts, setCPurgeMounts] = useState<string[]>([])
  const [composePurge, setComposePurge] = useState(false)

  // Logs & Exec & Confirm & Mirrors
  const [logsModal, setLogsModal] = useState<{ title: string; text: string; containerId?: string } | null>(null)
  const logsWSRef = useRef<WebSocket | null>(null)
  const [execTarget, setExecTarget] = useState<ContainerItem | null>(null)
  const execTermRef = useRef<HTMLDivElement>(null)
  const [delTarget, setDelTarget] = useState<ContainerItem | null>(null)
  const [statsMap, setStatsMap] = useState<Record<string, ContainerStatItem>>({})
  const [stackDelName, setStackDelName] = useState<string | null>(null)
  const [appInstTpl, setAppInstTpl] = useState<AppTemplate | null>(null)
  const [appInstName, setAppInstName] = useState('')
  const [appInstEnv, setAppInstEnv] = useState('TZ=Asia/Shanghai\n')
  const [appInstPurge, setAppInstPurge] = useState(false)
  const [mirrorsOpen, setMirrorsOpen] = useState(false)
  const [mirrorsText, setMirrorsText] = useState('')

  const openMirrorsModal = async () => {
    setMirrorsOpen(true)
    try {
      const res = await api<{ mirrors?: string[] }>('/api/v1/docker/mirrors', { silentError: true })
      setMirrorsText((res?.mirrors || []).join('\n'))
    } catch {
      // keep existing textarea text on error
    }
  }
  const [editingRegId, setEditingRegId] = useState('')
  const [regUrl, setRegUrl] = useState('')
  const [regUser, setRegUser] = useState('')
  const [regPass, setRegPass] = useState('')

  const load = async () => {
    try {
      const cRes = await api<ContainersResp>('/api/v1/docker/containers')
      setInstalled(cRes.installed)
      setContainers(cRes.items || [])
      setLoaded(true)
      if (cRes.installed) {
        api<ImageItem[]>('/api/v1/docker/images').then((d) => setImages(d || [])).catch(() => {})
        api<VolumeItem[]>('/api/v1/docker/volumes').then((d) => setVolumes(d || [])).catch(() => {})
        api<NetworkItem[]>('/api/v1/docker/networks').then((d) => setNetworks(d || [])).catch(() => {})
        api<ContainerStatItem[]>('/api/v1/docker/stats', { silentError: true })
          .then((list) => {
            const mp: Record<string, ContainerStatItem> = {}
            for (const st of list || []) {
              if (st.id) mp[st.id] = st
              if (st.name) mp[st.name] = st
            }
            setStatsMap(mp)
          })
          .catch(() => {})
      }
      api<AppTemplate[]>('/api/v1/apps/templates').then((d) => setTemplates(d || [])).catch(() => {})
      api<ComposeStack[]>('/api/v1/docker/stacks').then((d) => setStacks(d || [])).catch(() => {})
      if (!isViewer) {
        api<RegistryItem[]>('/api/v1/docker/registries', { silentError: true }).then((d) => setRegistries(d || [])).catch(() => {})
      }
    } catch (e) {
      setLoaded(true)
      toast(e instanceof Error ? e.message : String(e), true)
    }
  }

  useEffect(() => {
    load()
    const openRegFromNav = () => {
      if (!isViewer && sessionStorage.getItem('panel:open-docker-registries') === '1') {
        sessionStorage.removeItem('panel:open-docker-registries')
        openMirrorsModal()
      }
    }
    openRegFromNav()
    const onNode = () => load()
    const onTaskDone = () => {
      setInstallingDocker(false)
      load()
    }
    window.addEventListener('panel:node-changed', onNode)
    window.addEventListener('panel:task-finished', onTaskDone)
    window.addEventListener('panel:open-docker-registries', openRegFromNav)
    return () => {
      window.removeEventListener('panel:node-changed', onNode)
      window.removeEventListener('panel:task-finished', onTaskDone)
      window.removeEventListener('panel:open-docker-registries', openRegFromNav)
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [])

  const resetContainerForm = () => {
    setDockerRunInput('')
    setCName('')
    setCImage('')
    setCForcePull(false)
    setCAutoRemove(false)
    setCPublishAll(false)
    setCPorts([])
    setCNetworks([{ network: 'bridge', mac_address: '', ipv4: '', ipv6: '' }])
    setCMounts([])
    setCHosts([])
    setCCmd('')
    setCEntry('')
    setCWorkDir('')
    setCUser('')
    setCTTY(false)
    setCStdin(false)
    setCPrivileged(false)
    setCCpu(0)
    setCMemMB(0)
    setCEnvLines('')
    setCLabelsLines('')
    setCRestart('unless-stopped')
    setCPurgeMounts([])
    setEditWasAutoRemove(false)
  }

  const applySpecToForm = (spec: Partial<ContainerSpec>) => {
    setCName(spec.name || '')
    setCImage(spec.image || '')
    setCForcePull(Boolean(spec.force_pull))
    setCAutoRemove(Boolean(spec.auto_remove))
    setCPublishAll(Boolean(spec.publish_all_ports))
    setCPorts(Array.isArray(spec.ports) ? spec.ports : [])
    setCNetworks(
      Array.isArray(spec.networks) && spec.networks.length > 0
        ? spec.networks
        : [{ network: 'bridge', mac_address: '', ipv4: '', ipv6: '' }],
    )
    setCMounts(Array.isArray(spec.mounts) ? spec.mounts : [])
    setCHosts(Array.isArray(spec.extra_hosts) ? spec.extra_hosts : [])
    setCEntry(formatShellArgs(spec.entrypoint))
    setCCmd(formatShellArgs(spec.command))
    setCWorkDir(spec.working_dir || '')
    setCUser(spec.user || '')
    setCTTY(Boolean(spec.tty))
    setCStdin(Boolean(spec.open_stdin))
    setCPrivileged(Boolean(spec.privileged))
    const nano = Number(spec.resources?.nano_cpus || 0)
    const mem = Number(spec.resources?.memory_bytes || 0)
    setCCpu(nano > 0 ? Number((nano / 1e9).toFixed(2)) : 0)
    setCMemMB(mem > 0 ? Math.round(mem / (1024 * 1024)) : 0)
    setCEnvLines(Array.isArray(spec.env) ? spec.env.join('\n') : '')
    setCLabelsLines(labelsToLines(spec.labels))
    setCRestart(spec.restart_policy?.name || 'unless-stopped')
  }

  const openCreateModal = () => {
    resetContainerForm()
    setModalMode('create')
    setEditTarget(null)
    setFormTab('net')
    setCreateOpen(true)
  }

  const openInspectModal = async (c: ContainerItem, mode: 'edit' | 'clone') => {
    const key = `${c.id}:${mode}`
    setInspectingKey(key)
    try {
      const info = await api<ContainerInspectResp>(`/api/v1/docker/containers/${encodeURIComponent(c.id)}`)
      resetContainerForm()
      const spec: ContainerSpec = { ...(info.spec || { name: c.name, image: c.image }) }
      if (mode === 'edit') {
        spec.name = spec.name || c.name
        setEditWasAutoRemove(Boolean(info.auto_remove))
      } else {
        spec.name = nextCloneName(spec.name || c.name, containers)
        spec.force_pull = false
        spec.networks = (spec.networks || [{ network: 'bridge', mac_address: '', ipv4: '', ipv6: '' }]).map((n) => ({
          network: n.network || 'bridge',
          mac_address: '',
          ipv4: '',
          ipv6: '',
        }))
        if (spec.labels) {
          const filtered: Record<string, string> = {}
          for (const [k, v] of Object.entries(spec.labels)) {
            if (!k.startsWith('com.docker.compose.')) filtered[k] = v
          }
          spec.labels = filtered
        }
        setEditWasAutoRemove(false)
      }
      applySpecToForm(spec)
      setModalMode(mode)
      setEditTarget(c)
      setFormTab('net')
      setCreateOpen(true)
    } catch {
      // handled by api() error toast
    } finally {
      setInspectingKey('')
    }
  }

  const parseDockerRun = async () => {
    if (!dockerRunInput.trim()) return
    try {
      const spec = await api<ContainerSpec>('/api/v1/docker/run/parse', {
        method: 'POST',
        body: JSON.stringify({ command: dockerRunInput }),
      })
      applySpecToForm(spec)
      toast(t('已解析 docker run 命令至表单', 'Parsed docker run command'))
    } catch (e) {
      toast(e instanceof Error ? e.message : String(e), true)
    }
  }

  const getPurgeableMounts = (): ContainerMountSpec[] => {
    const seen = new Set<string>()
    const out: ContainerMountSpec[] = []
    for (const m of cMounts) {
      const src = (m.source || '').trim()
      if (!isPurgeableMount(m) || seen.has(src)) continue
      seen.add(src)
      out.push({ ...m, source: src, target: (m.target || '').trim() })
    }
    return out
  }

  const submitContainer = async () => {
    if (!cImage.trim()) {
      toast(t('镜像名称不能为空', 'Image name is required'), true)
      return
    }
    const purgeableSources = new Set(getPurgeableMounts().map((m) => m.source))
    const selectedPurge = modalMode === 'edit' ? cPurgeMounts.filter((s) => purgeableSources.has(s)) : []
    const payload: ContainerSpec = {
      name: cName.trim(),
      image: cImage.trim(),
      force_pull: cForcePull,
      auto_remove: cAutoRemove,
      publish_all_ports: cPublishAll,
      ports: cPorts,
      networks: cNetworks.filter((n) => n.network),
      mounts: cMounts.filter((m) => m.target),
      extra_hosts: cHosts.filter((h) => h.hostname && h.ip),
      entrypoint: splitShellArgs(cEntry),
      command: splitShellArgs(cCmd),
      working_dir: cWorkDir.trim(),
      user: cUser.trim(),
      open_stdin: cStdin,
      tty: cTTY,
      privileged: cPrivileged,
      resources: {
        nano_cpus: Math.round(cCpu * 1e9),
        memory_bytes: Math.round(cMemMB * 1024 * 1024),
      },
      env: cEnvLines
        .split('\n')
        .map((s) => s.trim())
        .filter(Boolean),
      labels: linesToLabels(cLabelsLines),
      restart_policy: { name: cRestart, maximum_retry_count: cRestart === 'on-failure' ? 3 : 0 },
      ...(selectedPurge.length > 0 ? { purge_mounts: selectedPurge } : {}),
    }
    const doSubmit = async () => {
      setSubmittingContainer(true)
      try {
        if (modalMode === 'edit' && editTarget) {
          await api(`/api/v1/docker/containers/${encodeURIComponent(editTarget.id)}`, {
            method: 'PUT',
            confirm: true,
            body: JSON.stringify(payload),
          })
          toast(t('容器已更新并重启', 'Container updated and restarted'))
        } else {
          await api('/api/v1/docker/containers', {
            method: 'POST',
            body: JSON.stringify(payload),
          })
          toast(
            modalMode === 'clone'
              ? t('已复用配置创建并启动容器', 'Container cloned and started')
              : t('容器已创建并启动', 'Container created and started'),
          )
        }
        setCreateOpen(false)
        setEditTarget(null)
        setCPurgeMounts([])
        load()
      } catch {
        // handled by api() error toast
      } finally {
        setSubmittingContainer(false)
      }
    }
    if (selectedPurge.length > 0) {
      confirm({
        title: t('确认清空挂载数据并重建容器', 'Purge Mounts & Recreate'),
        message: t(
          '将在重建前永久清空以下映射目录或删除命名卷，且无法回滚旧数据：{items}',
          'This will permanently wipe the following mapped directories/volumes before recreating (no rollback): {items}',
          { items: selectedPurge.join('、') },
        ),
        danger: true,
        confirmText: t('确认清空并重建', 'Purge & Recreate'),
        onConfirm: doSubmit,
      })
      return
    }
    await doSubmit()
  }

  const openLogs = (c: ContainerItem) => {
    logsWSRef.current?.close()
    setLogsModal({ title: `${t('实时日志', 'Live Logs')} · ${c.name}`, text: 'connecting...\n', containerId: c.id })
    const ws = new WebSocket(wsURL(`/ws/v1/docker/containers/${c.id}/logs`))
    logsWSRef.current = ws
    let first = true
    ws.onmessage = (ev) => {
      const chunk = String(ev.data || '')
      setLogsModal((prev) => {
        if (!prev) return prev
        const nextText = first ? chunk : prev.text + chunk
        first = false
        return { ...prev, text: nextText.slice(-32000) }
      })
    }
  }

  const execTermInstanceRef = useRef<Terminal | null>(null)
  const skinRef = useRef(skin)
  skinRef.current = skin

  useEffect(() => {
    if (!execTarget || !execTermRef.current) return
    const term = new Terminal({
      fontSize: 12,
      fontFamily: 'ui-monospace, Consolas, monospace',
      cursorBlink: true,
      theme: skinRef.current === 'black' ? { background: '#09090b', foreground: '#fafafa' } : { background: '#ffffff', foreground: '#09090b', cursor: '#09090b' },
    })
    execTermInstanceRef.current = term
    const fit = new FitAddon()
    term.loadAddon(fit)
    term.open(execTermRef.current)
    fit.fit()

    const ws = new WebSocket(wsURL(`/ws/v1/docker/containers/${execTarget.id}/exec`))
    ws.binaryType = 'arraybuffer'
    ws.onopen = () => {
      ws.send(JSON.stringify({ type: 'resize', cols: term.cols, rows: term.rows }))
    }
    ws.onmessage = (ev) => {
      if (ev.data instanceof ArrayBuffer) term.write(new Uint8Array(ev.data))
      else term.write(String(ev.data))
    }
    term.onData((d) => {
      if (ws.readyState === WebSocket.OPEN) ws.send(d)
    })
    const onResize = () => {
      fit.fit()
      if (ws.readyState === WebSocket.OPEN) {
        ws.send(JSON.stringify({ type: 'resize', cols: term.cols, rows: term.rows }))
      }
    }
    window.addEventListener('resize', onResize)
    return () => {
      window.removeEventListener('resize', onResize)
      ws.close()
      execTermInstanceRef.current = null
      term.dispose()
    }
  }, [execTarget])

  useEffect(() => {
    if (!execTermInstanceRef.current) return
    execTermInstanceRef.current.options.theme =
      skin === 'black' ? { background: '#09090b', foreground: '#fafafa' } : { background: '#ffffff', foreground: '#09090b', cursor: '#09090b' }
  }, [skin])

  const runComposeAction = async (action: 'up' | 'pull' | 'down' | 'save', purgeData = false) => {
    try {
      const res = await api<{ output: string }>('/api/v1/docker/stacks', {
        method: 'POST',
        confirm: purgeData,
        body: JSON.stringify({
          name: stackName.trim(),
          compose_yaml: composeYaml,
          env: envText,
          action,
          ...(purgeData ? { purge_data: true } : {}),
        }),
      })
      toast(`Stack ${stackName}: ${action} ${t('完成', 'completed')}`)
      if (purgeData) setComposePurge(false)
      if (res?.output) setLogsModal({ title: `Compose · ${stackName}`, text: res.output })
      load()
    } catch (e) {
      toast(e instanceof Error ? e.message : String(e), true)
    }
  }

  return (
    <PageShell>
      <PageToolbar>
        <HeroTabs
          value={tab}
          onChange={(k) => setTab(k as typeof tab)}
          items={[
            { key: 'containers', label: t('容器列表', 'Containers') },
            { key: 'apps', label: t('应用列表', 'App Catalog') },
            { key: 'compose', label: 'Compose YAML' },
            { key: 'images', label: t('镜像', 'Images') },
            { key: 'volumes', label: t('数据卷', 'Volumes') },
            { key: 'networks', label: t('网络', 'Networks') },
          ]}
        />

        {!isViewer && (
          <div className="flex flex-wrap items-center gap-2">
            {tab === 'apps' && (
              <Button
                size="sm"
                variant="outline"
                onPress={() => {
                  setTplName('')
                  setTplYaml(composeYaml)
                  setTplModal(true)
                }}
              >
                {t('+ 新增模板', '+ Save Template')}
              </Button>
            )}
            <Button size="sm" variant="outline" onPress={openMirrorsModal}>
              {t('仓库与加速配置', 'Registries & Mirrors')}
            </Button>
            <Button size="sm" variant="primary" onPress={openCreateModal} isDisabled={!installed}>
              {t('+ 创建容器', '+ Create Container')}
            </Button>
          </div>
        )}
      </PageToolbar>

      {!loaded && tab === 'containers' && <LoadingCard rows={6} />}

      {loaded && !installed && tab === 'containers' && (
        <EmptyBox
          icon={<Box className="w-5 h-5" />}
          title={t('Docker Engine 尚未安装', 'Docker Engine Not Installed')}
          description={t(
            '当前主机未检测到 /var/run/docker.sock。可根据全局网络区域（国外/国内）一键安装最新 Docker Engine。',
            '/var/run/docker.sock was not found on this host. Click below to install Docker Engine based on your global network region.',
          )}
          action={
            !isViewer ? (
              <Button
                variant="primary"
                isDisabled={installingDocker}
                onPress={async () => {
                  setInstallingDocker(true)
                  try {
                    await api('/api/v1/docker/install', { method: 'POST' })
                    toast(t('已提交 Docker 安装后台任务，可在右侧实时查看日志', 'Docker installation task started; view live logs in Tasks drawer'))
                  } catch {
                    setInstallingDocker(false)
                  }
                }}
              >
                {installingDocker && <Spinner size="sm" color="current" />}
                <span>{installingDocker ? t('正在安装 Docker Engine...', 'Installing Docker Engine...') : t('一键安装 Docker Engine', 'Install Docker Engine')}</span>
              </Button>
            ) : undefined
          }
        />
      )}

      {loaded && installed && tab === 'containers' && (
        <ViewportCard>
          <div className="table-wrap">
            <table className="panel-table">
              <thead>
                <tr>
                  <th>{t('容器名称', 'Name')}</th>
                  <th>{t('镜像', 'Image')}</th>
                  <th>{t('状态', 'Status')}</th>
                  <th>{t('端口映射', 'Ports')}</th>
                  <th className="text-right">{t('操作', 'Actions')}</th>
                </tr>
              </thead>
              <tbody>
                {containers.length === 0 && (
                  <tr>
                    <td colSpan={5} className="text-center text-[var(--text-subtle)] py-12">
                      {t('暂无容器', 'No containers')}
                    </td>
                  </tr>
                )}
                {containers.map((c) => {
                  const st = statsMap[c.name] || statsMap[c.id] || statsMap[c.id.slice(0, 12)]
                  return (
                  <tr key={c.id}>
                    <td className="mono font-medium">
                      <div className="flex items-center gap-1.5">
                        <StatusDot ok={c.state === 'running'} />
                        <span>{c.name}</span>
                      </div>
                    </td>
                    <td className="mono text-[var(--text-muted)]">{c.image}</td>
                    <td className="mono text-[11px]">
                      <div>{c.status}</div>
                      {st && (
                        <div className="text-[10px] text-[var(--text-subtle)]">
                          CPU {st.cpu_perc} · RAM {st.mem_usage} ({st.mem_perc})
                        </div>
                      )}
                    </td>
                    <td className="mono text-[11px] text-[var(--text-muted)]">{c.ports || '-'}</td>
                    <td className="text-right whitespace-nowrap">
                      <div className="inline-flex items-center gap-1">
                        {!isViewer && (
                          <>
                            {c.state === 'running' ? (
                              <Button
                                size="sm"
                                variant="outline"
                                onPress={async () => {
                                  await api(`/api/v1/docker/containers/${c.id}/stop`, { method: 'POST' })
                                  toast(t('已停止 {name}', 'Stopped {name}', { name: c.name }))
                                  load()
                                }}
                              >
                                {t('停止')}
                              </Button>
                            ) : (
                              <Button
                                size="sm"
                                variant="outline"
                                onPress={async () => {
                                  await api(`/api/v1/docker/containers/${c.id}/start`, { method: 'POST' })
                                  toast(t('已启动 {name}', 'Started {name}', { name: c.name }))
                                  load()
                                }}
                              >
                                {t('启动')}
                              </Button>
                            )}
                            <Button
                              size="sm"
                              variant="outline"
                              onPress={async () => {
                                await api(`/api/v1/docker/containers/${c.id}/restart`, { method: 'POST' })
                                toast(t('已重启 {name}', 'Restarted {name}', { name: c.name }))
                                load()
                              }}
                            >
                              {t('重启')}
                            </Button>
                            <Button
                              size="sm"
                              variant="outline"
                              isDisabled={Boolean(inspectingKey)}
                              onPress={() => openInspectModal(c, 'edit')}
                            >
                              {inspectingKey === `${c.id}:edit` && <Spinner size="sm" color="current" />}
                              {t('编辑', 'Edit')}
                            </Button>
                            <Button
                              size="sm"
                              variant="outline"
                              isDisabled={Boolean(inspectingKey)}
                              onPress={() => openInspectModal(c, 'clone')}
                            >
                              {inspectingKey === `${c.id}:clone` && <Spinner size="sm" color="current" />}
                              {t('复用', 'Clone')}
                            </Button>
                          </>
                        )}
                        <Button size="sm" variant="outline" onPress={() => openLogs(c)}>
                          {t('日志')}
                        </Button>
                        {!isViewer && c.state === 'running' && (
                          <Button size="sm" variant="outline" onPress={() => setExecTarget(c)}>
                            {t('终端')}
                          </Button>
                        )}
                        {!isViewer && (
                          <Button size="sm" variant="outline" onPress={() => setDelTarget(c)}>
                            {t('删除')}
                          </Button>
                        )}
                      </div>
                    </td>
                  </tr>
                  )
                })}
              </tbody>
            </table>
          </div>
        </ViewportCard>
      )}

      {tab === 'apps' && (
        <ViewportCard bodyClassName="p-4">
          <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3">
            {templates.map((tpl) => (
              <Card key={tpl.id} className="bg-[var(--surface-2)]/60 border border-[var(--border)] rounded-xl p-4 flex flex-col justify-between gap-3 shadow-none">
                <div>
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-semibold text-[13px]">{tpl.name}</span>
                    <span className="mono text-[11px] text-[var(--text-subtle)]">{tpl.version}</span>
                  </div>
                  <div className="text-[11px] text-[var(--text-muted)] mt-0.5">{tpl.category}</div>
                </div>
                {!isViewer && (
                  <div className="flex justify-end gap-1.5">
                    {tpl.is_builtin === false && (
                      <Button
                        size="sm"
                        variant="outline"
                        onPress={() => {
                          confirm({
                            title: t('删除应用模板', 'Delete Template'),
                            message: t('确认删除自定义应用模板 {name}？', 'Delete custom app template {name}?', { name: tpl.name }),
                            danger: true,
                            onConfirm: async () => {
                              await api(`/api/v1/apps/templates/${tpl.id}`, { method: 'DELETE' })
                              toast(t('已删除自定义模板', 'Custom template deleted'))
                              load()
                            },
                          })
                        }}
                      >
                        {t('删除')}
                      </Button>
                    )}
                    <Button
                      size="sm"
                      variant="primary"
                      onPress={() => {
                        setAppInstTpl(tpl)
                        setAppInstName(`${tpl.slug}-1`)
                        setAppInstEnv('TZ=Asia/Shanghai\n')
                        setAppInstPurge(false)
                      }}
                    >
                      {t('部署', 'Deploy')}
                    </Button>
                  </div>
                )}
              </Card>
            ))}
          </div>
        </ViewportCard>
      )}

      {tab === 'compose' && (
        <div className="flex-1 min-h-0 flex flex-col gap-3">
          {stacks.length > 0 && (
            <div className="shrink-0 flex flex-wrap gap-1.5">
              {stacks.map((s) => (
                <Button
                  key={s.id}
                  size="sm"
                  variant={stackName === s.name ? 'primary' : 'outline'}
                  className="mono"
                  onPress={() => {
                    setStackName(s.name)
                    setComposeYaml(s.compose_yaml)
                    setEnvText(s.env || '')
                  }}
                >
                  <StatusDot ok={s.status === 'running'} />
                  <span>{s.name}</span>
                </Button>
              ))}
            </div>
          )}

          <div className="flex-1 min-h-0 grid grid-cols-1 lg:grid-cols-3 gap-3">
            <ViewportCard
              className="lg:col-span-2 min-h-[380px] lg:min-h-0"
              bodyClassName="flex flex-col overflow-hidden"
              header={
                <>
                  <div className="flex items-center gap-2.5 min-w-0">
                    <span className="text-[12px] font-semibold whitespace-nowrap shrink-0">{t('项目名', 'Stack')}</span>
                    <Input
                      className="mono h-8 w-44 sm:w-52"
                      value={stackName}
                      onChange={(e) => setStackName(e.target.value)}
                    />
                  </div>
                  {!isViewer && (
                    <div className="flex flex-wrap items-center gap-2 shrink-0">
                      <HeroCheckbox
                        checked={composePurge}
                        onChange={setComposePurge}
                        label={<span className="text-[11px]">{t('清空数据重装', 'Purge & up')}</span>}
                      />
                      <Button
                        size="sm"
                        variant={composePurge ? 'danger' : 'primary'}
                        className="mono"
                        onPress={() => {
                          if (composePurge) {
                            confirm({
                              title: t('确认清空数据并重新部署编排', 'Purge Stack Data & Redeploy'),
                              message: t(
                                '将对编排 {name} 执行 docker compose down -v 并删除工作目录内除 docker-compose.yml / .env 外的残留数据文件，然后重新启动。此操作不可恢复。',
                                'This will run docker compose down -v for stack {name} and remove residual data files in its workDir (keeping docker-compose.yml and .env), then start fresh.',
                                { name: stackName },
                              ),
                              danger: true,
                              confirmText: t('确认清空并启动', 'Purge & Up'),
                              onConfirm: () => runComposeAction('up', true),
                            })
                            return
                          }
                          void runComposeAction('up', false)
                        }}
                      >
                        up -d
                      </Button>
                      <Button size="sm" variant="outline" className="mono" onPress={() => runComposeAction('pull')}>
                        pull
                      </Button>
                      <Button
                        size="sm"
                        variant="outline"
                        className="mono"
                        onPress={() => {
                          confirm({
                            title: t('停止 Compose 编排', 'Compose Down'),
                            message: t('确认执行 docker compose down 停止并移除编排 {name} 的容器与网络？', 'Stop and remove containers/networks for stack {name}?', { name: stackName }),
                            danger: true,
                            onConfirm: () => runComposeAction('down'),
                          })
                        }}
                      >
                        down
                      </Button>
                      {stacks.some((s) => s.name === stackName) && (
                        <Button size="sm" variant="outline" onPress={() => setStackDelName(stackName)}>
                          {t('删除编排', 'Delete Stack')}
                        </Button>
                      )}
                    </div>
                  )}
                </>
              }
            >
              <TextArea
                aria-label="docker-compose.yml"
                spellCheck={false}
                disabled={isViewer}
                className="flex-1 w-full h-full mono text-[12px] leading-relaxed p-4 border-0 rounded-none resize-none bg-transparent shadow-none outline-none"
                value={composeYaml}
                onChange={(e) => setComposeYaml(e.target.value)}
              />
            </ViewportCard>

            <ViewportCard
              className="min-h-[260px] lg:min-h-0"
              bodyClassName="flex flex-col overflow-hidden"
              header={<span className="font-semibold text-[12px] h-8 inline-flex items-center">{t('环境变量 (.env)', 'Env Vars (.env)')}</span>}
              footer={
                !isViewer ? (
                  <div className="flex gap-2">
                    <Button size="sm" variant="outline" className="flex-1" onPress={() => runComposeAction('save')}>
                      {t('保存编排配置', 'Save Stack Config')}
                    </Button>
                    <Button
                      size="sm"
                      variant="outline"
                      onPress={() => {
                        setTplName(stackName)
                        setTplYaml(composeYaml)
                        setTplModal(true)
                      }}
                    >
                      {t('存为模板', 'Save as Template')}
                    </Button>
                  </div>
                ) : undefined
              }
            >
              <TextArea
                aria-label=".env"
                spellCheck={false}
                disabled={isViewer}
                className="flex-1 w-full h-full mono text-[12px] leading-relaxed p-4 border-0 rounded-none resize-none bg-transparent shadow-none outline-none"
                placeholder="KEY=VALUE"
                value={envText}
                onChange={(e) => setEnvText(e.target.value)}
              />
            </ViewportCard>
          </div>
        </div>
      )}

      {tab === 'images' && (
        <ViewportCard
          header={
            <>
              <span className="font-semibold text-[12px]">{t('Docker 镜像管理', 'Docker Images')} ({images.length})</span>
              {!isViewer && (
                <div className="flex flex-wrap gap-1.5">
                  <Button size="sm" variant="primary" onPress={() => setPullModal(true)}>
                    {t('+ 拉取镜像', '+ Pull Image')}
                  </Button>
                  <Button size="sm" variant="outline" onPress={() => imgImportRef.current?.click()}>
                    {t('导入 .tar', 'Import .tar')}
                  </Button>
                  <input
                    ref={imgImportRef}
                    type="file"
                    accept=".tar,.tar.gz,.tgz"
                    className="hidden"
                    onChange={async (e) => {
                      const f = e.target.files?.[0]
                      if (!f) return
                      const fd = new FormData()
                      fd.append('file', f)
                      const res = await api<{ output: string }>('/api/v1/docker/images/import', { method: 'POST', body: fd })
                      toast(res?.output || t('镜像导入完成', 'Image imported'))
                      e.target.value = ''
                      load()
                    }}
                  />
                  <Button
                    size="sm"
                    variant="outline"
                    onPress={() => {
                      confirm({
                        title: t('清理无用 Docker 资源', 'Docker Prune'),
                        message: t('将清理所有停止的容器、未挂载网络、悬空镜像与构建缓存，确认执行？', 'Prune stopped containers, unused networks, dangling images and build cache?'),
                        danger: true,
                        onConfirm: async () => {
                          const res = await api<{ output: string }>('/api/v1/docker/prune', { method: 'POST', confirm: true })
                          toast(t('已完成无用资源清理', 'Pruned unused resources'))
                          if (res?.output) setLogsModal({ title: 'Docker Prune', text: res.output })
                          load()
                        },
                      })
                    }}
                  >
                    {t('清理悬空资源', 'Prune Unused')}
                  </Button>
                </div>
              )}
            </>
          }
        >
          <div className="table-wrap">
            <table className="panel-table">
              <thead>
                <tr>
                  <th>Tag</th>
                  <th>Image ID</th>
                  <th>{t('体积', 'Size')}</th>
                  <th>{t('创建时间', 'Created')}</th>
                  {!isViewer && <th className="text-right">{t('操作')}</th>}
                </tr>
              </thead>
              <tbody>
                {images.length === 0 && (
                  <tr>
                    <td colSpan={isViewer ? 4 : 5} className="text-center text-[var(--text-subtle)] py-12">
                      {t('暂无镜像', 'No images')}
                    </td>
                  </tr>
                )}
                {images.map((im) => {
                  const primaryTag = (im.tags || []).find((tag) => tag && tag !== '<none>:<none>') || im.id
                  return (
                    <tr key={im.id}>
                      <td className="mono font-medium">{(im.tags && im.tags.join(', ')) || '<none>'}</td>
                      <td className="mono text-[var(--text-muted)]">{im.id.slice(0, 19)}</td>
                      <td className="mono">{fmtBytes(im.size)}</td>
                      <td className="mono text-[var(--text-muted)]">{fmtTime(im.created)}</td>
                      {!isViewer && (
                        <td className="text-right whitespace-nowrap">
                          <div className="inline-flex gap-1.5">
                            <Button
                              size="sm"
                              variant="outline"
                              onPress={() => window.open(downloadURL(`/api/v1/docker/images/export?ref=${encodeURIComponent(primaryTag)}`), '_blank', 'noopener,noreferrer')}
                            >
                              {t('导出', 'Export')}
                            </Button>
                            <Button
                              size="sm"
                              variant="outline"
                              onPress={() => {
                                confirm({
                                  title: t('强制删除镜像', 'Remove Image'),
                                  message: t('确认强制删除镜像 {tag}？', 'Force remove image {tag}?', { tag: primaryTag || im.id }),
                                  danger: true,
                                  onConfirm: async () => {
                                    await api(`/api/v1/docker/images/${encodeURIComponent(im.id)}?force=1`, { method: 'DELETE', confirm: true })
                                    toast(t('镜像已删除', 'Image removed'))
                                    load()
                                  },
                                })
                              }}
                            >
                              {t('删除')}
                            </Button>
                          </div>
                        </td>
                      )}
                    </tr>
                  )
                })}
              </tbody>
            </table>
          </div>
        </ViewportCard>
      )}

      {tab === 'volumes' && (
        <ViewportCard
          header={
            <>
              <span className="font-semibold text-[12px]">{t('Docker 数据卷 (Volumes)', 'Docker Volumes')} ({volumes.length})</span>
              {!isViewer && (
                <Button size="sm" variant="primary" onPress={() => setVolModal(true)}>
                  {t('+ 创建数据卷', '+ Create Volume')}
                </Button>
              )}
            </>
          }
        >
          <div className="table-wrap">
            <table className="panel-table">
              <thead>
                <tr>
                  <th>{t('卷名称', 'Name')}</th>
                  <th>{t('驱动', 'Driver')}</th>
                  <th>{t('宿主机挂载路径', 'Mountpoint')}</th>
                  <th>{t('关联容器', 'Used By')}</th>
                  {!isViewer && <th className="text-right">{t('操作')}</th>}
                </tr>
              </thead>
              <tbody>
                {volumes.length === 0 && (
                  <tr>
                    <td colSpan={isViewer ? 4 : 5} className="text-center text-[var(--text-subtle)] py-12">
                      {t('暂无数据卷', 'No Docker volumes')}
                    </td>
                  </tr>
                )}
                {volumes.map((v) => (
                  <tr key={v.name}>
                    <td className="mono font-medium">{v.name}</td>
                    <td className="mono">{v.driver}</td>
                    <td className="mono text-[11px] text-[var(--text-muted)] max-w-xs truncate" title={v.mountpoint}>{v.mountpoint}</td>
                    <td className="mono text-[11px]">{(v.used_by && v.used_by.join(', ')) || '-'}</td>
                    {!isViewer && (
                      <td className="text-right whitespace-nowrap">
                        <div className="inline-flex gap-1.5">
                          {v.mountpoint && (
                            <Button size="sm" variant="outline" onPress={() => navigateTo('files', undefined, { filesPath: v.mountpoint })}>
                              {t('浏览文件', 'Browse')}
                            </Button>
                          )}
                          <Button
                            size="sm"
                            variant="outline"
                            onPress={() => {
                              confirm({
                                title: t('删除数据卷', 'Remove Volume'),
                                message: t('确认删除数据卷 {name}？卷内持久化数据将不可恢复。', 'Delete volume {name}? Persistent data will be lost.', { name: v.name }),
                                danger: true,
                                onConfirm: async () => {
                                  await api(`/api/v1/docker/volumes/${encodeURIComponent(v.name)}`, { method: 'DELETE', confirm: true })
                                  toast(t('数据卷已删除', 'Volume removed'))
                                  load()
                                },
                              })
                            }}
                          >
                            {t('删除')}
                          </Button>
                        </div>
                      </td>
                    )}
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </ViewportCard>
      )}

      {tab === 'networks' && (
        <ViewportCard
          header={
            <>
              <span className="font-semibold text-[12px]">{t('Docker 容器网络 (Networks)', 'Docker Networks')} ({networks.length})</span>
              {!isViewer && (
                <Button size="sm" variant="primary" onPress={() => setNetModal(true)}>
                  {t('+ 创建网络', '+ Create Network')}
                </Button>
              )}
            </>
          }
        >
          <div className="table-wrap">
            <table className="panel-table">
              <thead>
                <tr>
                  <th>{t('网络名称', 'Name')}</th>
                  <th>{t('驱动', 'Driver')}</th>
                  <th>{t('子网 / 网关', 'Subnet / Gateway')}</th>
                  <th>{t('接入容器', 'Containers')}</th>
                  {!isViewer && <th className="text-right">{t('操作')}</th>}
                </tr>
              </thead>
              <tbody>
                {networks.map((n) => (
                  <tr key={n.id}>
                    <td className="mono font-medium">{n.name}</td>
                    <td className="mono">{n.driver}</td>
                    <td className="mono text-[11px] text-[var(--text-muted)]">{n.subnet ? `${n.subnet} (${n.gateway || '-'})` : '-'}</td>
                    <td className="mono text-[11px]">{(n.containers && n.containers.join(', ')) || '-'}</td>
                    {!isViewer && (
                      <td className="text-right">
                        {!['bridge', 'host', 'none'].includes(n.name) && (
                          <Button
                            size="sm"
                            variant="outline"
                            onPress={() => {
                              confirm({
                                title: t('删除 Docker 网络', 'Remove Network'),
                                message: t('确认删除网络 {name}？', 'Remove Docker network {name}?', { name: n.name }),
                                danger: true,
                                onConfirm: async () => {
                                  await api(`/api/v1/docker/networks/${encodeURIComponent(n.id)}`, { method: 'DELETE', confirm: true })
                                  toast(t('网络已删除', 'Network removed'))
                                  load()
                                },
                              })
                            }}
                          >
                            {t('删除')}
                          </Button>
                        )}
                      </td>
                    )}
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </ViewportCard>
      )}

      {/* Structured Create / Edit / Clone Container Modal */}
      {createOpen && (
        <Modal
          title={
            modalMode === 'edit'
              ? t('编辑容器 · {name}', 'Edit Container · {name}', { name: editTarget?.name || '' })
              : modalMode === 'clone'
                ? t('复用容器 · {name}', 'Clone Container · {name}', { name: editTarget?.name || '' })
                : t('创建容器', 'Create Container')
          }
          onClose={() => {
            if (!submittingContainer) setCreateOpen(false)
          }}
          widthClass="max-w-3xl"
        >
          <div className="space-y-4">
            {modalMode === 'create' && (
              <div className="panel-surface p-2.5 space-y-2">
                <div className="text-[11px] text-[var(--text-muted)]">{t('命令输入 (一键解析 `docker run` 到下方表单)', 'Command Input (parse `docker run` into the form below)')}</div>
                <div className="flex gap-2">
                  <Input
                    className="mono flex-1 h-8"
                    placeholder="docker run -d --name redis -p 6379:6379 --restart always redis:7-alpine"
                    value={dockerRunInput}
                    onChange={(e) => setDockerRunInput(e.target.value)}
                  />
                  <Button size="sm" variant="outline" onPress={parseDockerRun}>
                    {t('解析命令', 'Parse')}
                  </Button>
                </div>
              </div>
            )}

            {modalMode === 'edit' && (
              <div className="px-3 py-2 rounded-xl bg-[var(--surface-2)] border border-[var(--border)] text-[11px] text-[var(--text-muted)] leading-relaxed space-y-1">
                <div>
                  {t(
                    '保存后将按新配置重建并启动容器，不会删除已挂载目录或命名卷；如启动失败将自动回滚原容器。',
                    'Saving recreates and restarts the container with the updated config while preserving mounted dirs/volumes; failures roll back automatically.',
                  )}
                </div>
                {editWasAutoRemove && (
                  <div className="text-amber-600">
                    {t('注意：原容器启用了 --rm，重建失败时原容器无法自动恢复。', 'Note: original container uses --rm and cannot be auto-rolled back if recreate fails.')}
                  </div>
                )}
                {cLabelsLines.includes('com.docker.compose.project=') && (
                  <div className="text-amber-600">
                    {t('提示：该容器带有 Compose 标签，直接编辑重建后可能与原 Compose YAML 存在差异。', 'Tip: this container has Compose labels; recreating directly may diverge from Compose YAML.')}
                  </div>
                )}
              </div>
            )}

            {modalMode === 'clone' && (
              <div className="px-3 py-2 rounded-xl bg-[var(--surface-2)] border border-[var(--border)] text-[11px] text-[var(--text-muted)] leading-relaxed">
                {t(
                  '已复用原容器配置（已自动清空静态 IP/MAC 与 Compose 标签），请确认容器名称与主机端口避免冲突。',
                  'Cloned from original container (static IP/MAC and Compose labels cleared); check name and host ports to avoid conflicts.',
                )}
              </div>
            )}

            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
              <div>
                <Label className="block text-[11px] text-[var(--text-muted)] mb-1">{t('名称')}</Label>
                <Input className="mono h-8 w-full" value={cName} onChange={(e) => setCName(e.target.value)} placeholder="my-app" />
              </div>
              <div>
                <Label className="block text-[11px] text-[var(--text-muted)] mb-1">{t('镜像 *', 'Image *')}</Label>
                <Input className="mono h-8 w-full" value={cImage} onChange={(e) => setCImage(e.target.value)} placeholder="nginx:alpine" />
              </div>
            </div>

            <div className="flex flex-wrap gap-4 text-[12px]">
              <HeroCheckbox checked={cForcePull} onChange={setCForcePull} label={t('强制拉取镜像', 'Force pull')} />
              <HeroCheckbox checked={cAutoRemove} onChange={setCAutoRemove} label={t('退出后自动删除', 'Auto remove (--rm)')} />
              <HeroCheckbox checked={cPublishAll} onChange={setCPublishAll} label={t('暴露所有端口 (-P)', 'Publish all ports (-P)')} />
            </div>

            <div className="space-y-2">
              <div className="flex items-center justify-between">
                <span className="text-[12px] font-medium">{t('端口映射', 'Port Mappings')}</span>
                <Button
                  size="sm"
                  variant="outline"
                  onPress={() => setCPorts((p) => [...p, { host_ip: '', host_port: 8080, container_port: 80, protocol: 'tcp' }])}
                >
                  {t('+ 添加端口', '+ Add Port')}
                </Button>
              </div>
              {cPorts.map((p, i) => (
                <div key={i} className="grid grid-cols-2 sm:grid-cols-5 gap-2 items-center">
                  <Input
                    className="mono h-8"
                    placeholder={t('主机 IP (留空全部)', 'Host IP (blank = all)')}
                    value={p.host_ip}
                    onChange={(e) => setCPorts((arr) => arr.map((x, idx) => (idx === i ? { ...x, host_ip: e.target.value } : x)))}
                  />
                  <Input
                    type="number"
                    className="mono h-8"
                    placeholder={t('主机端口', 'Host Port')}
                    value={String(p.host_port)}
                    onChange={(e) => setCPorts((arr) => arr.map((x, idx) => (idx === i ? { ...x, host_port: Number(e.target.value) } : x)))}
                  />
                  <Input
                    type="number"
                    className="mono h-8"
                    placeholder={t('容器端口', 'Container Port')}
                    value={String(p.container_port)}
                    onChange={(e) => setCPorts((arr) => arr.map((x, idx) => (idx === i ? { ...x, container_port: Number(e.target.value) } : x)))}
                  />
                  <HeroSelect
                    value={p.protocol}
                    onChange={(v) => setCPorts((arr) => arr.map((x, idx) => (idx === i ? { ...x, protocol: v } : x)))}
                    options={[
                      { value: 'tcp', label: 'tcp' },
                      { value: 'udp', label: 'udp' },
                    ]}
                  />
                  <Button size="sm" variant="outline" onPress={() => setCPorts((arr) => arr.filter((_, idx) => idx !== i))}>
                    {t('删除')}
                  </Button>
                </div>
              ))}
            </div>

            <HeroTabs
              value={formTab}
              onChange={(k) => setFormTab(k as typeof formTab)}
              items={[
                { key: 'net', label: t('网络') },
                { key: 'mounts', label: t('挂载', 'Mounts') },
                { key: 'hosts', label: t('主机映射', 'Extra Hosts') },
                { key: 'cmd', label: t('命令', 'Command') },
                { key: 'res', label: t('资源', 'Resources') },
                { key: 'env', label: t('标签 & 环境变量', 'Labels & Env') },
                { key: 'restart', label: t('重启规则', 'Restart Policy') },
              ]}
            />

            {formTab === 'net' && (
              <div className="space-y-2">
                <Button
                  size="sm"
                  variant="outline"
                  onPress={() => setCNetworks((arr) => [...arr, { network: 'bridge', mac_address: '', ipv4: '', ipv6: '' }])}
                >
                  {t('+ 添加网络', '+ Add Network')}
                </Button>
                {cNetworks.map((n, i) => (
                  <div key={i} className="grid grid-cols-1 sm:grid-cols-5 gap-2 items-center">
                    <Input
                      className="mono h-8"
                      placeholder="bridge / host / macvlan"
                      value={n.network}
                      onChange={(e) => setCNetworks((arr) => arr.map((x, idx) => (idx === i ? { ...x, network: e.target.value } : x)))}
                    />
                    <Input
                      className="mono h-8"
                      placeholder={t('MAC 地址', 'MAC Address')}
                      value={n.mac_address}
                      onChange={(e) => setCNetworks((arr) => arr.map((x, idx) => (idx === i ? { ...x, mac_address: e.target.value } : x)))}
                    />
                    <Input
                      className="mono h-8"
                      placeholder={t('IPv4 地址', 'IPv4 Address')}
                      value={n.ipv4}
                      onChange={(e) => setCNetworks((arr) => arr.map((x, idx) => (idx === i ? { ...x, ipv4: e.target.value } : x)))}
                    />
                    <Input
                      className="mono h-8"
                      placeholder={t('IPv6 地址', 'IPv6 Address')}
                      value={n.ipv6}
                      onChange={(e) => setCNetworks((arr) => arr.map((x, idx) => (idx === i ? { ...x, ipv6: e.target.value } : x)))}
                    />
                    {cNetworks.length > 1 && (
                      <Button size="sm" variant="outline" onPress={() => setCNetworks((arr) => arr.filter((_, idx) => idx !== i))}>
                        {t('删除')}
                      </Button>
                    )}
                  </div>
                ))}
              </div>
            )}

            {formTab === 'mounts' && (
              <div className="space-y-2">
                <Button
                  size="sm"
                  variant="outline"
                  onPress={() => setCMounts((m) => [...m, { type: 'bind', source: '/opt/data', target: '/data', read_only: false }])}
                >
                  {t('+ 添加挂载目录', '+ Add Mount')}
                </Button>
                {cMounts.map((m, i) => (
                  <div key={i} className="grid grid-cols-1 sm:grid-cols-4 gap-2 items-center">
                    <Input
                      className="mono h-8"
                      placeholder={t('宿主机路径 / 卷名', 'Host Path / Volume')}
                      value={m.source}
                      onChange={(e) => setCMounts((arr) => arr.map((x, idx) => (idx === i ? { ...x, source: e.target.value } : x)))}
                    />
                    <Input
                      className="mono h-8"
                      placeholder={t('容器内路径', 'Container Path')}
                      value={m.target}
                      onChange={(e) => setCMounts((arr) => arr.map((x, idx) => (idx === i ? { ...x, target: e.target.value } : x)))}
                    />
                    <HeroCheckbox
                      checked={m.read_only}
                      onChange={(v) => setCMounts((arr) => arr.map((x, idx) => (idx === i ? { ...x, read_only: v } : x)))}
                      label={t('只读 (ro)', 'Read-only (ro)')}
                    />
                    <Button size="sm" variant="outline" onPress={() => setCMounts((arr) => arr.filter((_, idx) => idx !== i))}>
                      {t('删除')}
                    </Button>
                  </div>
                ))}
              </div>
            )}

            {formTab === 'hosts' && (
              <div className="space-y-2">
                <Button size="sm" variant="outline" onPress={() => setCHosts((h) => [...h, { hostname: 'host.docker.internal', ip: '172.17.0.1' }])}>
                  {t('+ 添加 Host 映射', '+ Add Host Entry')}
                </Button>
                {cHosts.map((h, i) => (
                  <div key={i} className="grid grid-cols-1 sm:grid-cols-3 gap-2">
                    <Input
                      className="mono h-8"
                      placeholder={t('域名', 'Hostname')}
                      value={h.hostname}
                      onChange={(e) => setCHosts((arr) => arr.map((x, idx) => (idx === i ? { ...x, hostname: e.target.value } : x)))}
                    />
                    <Input
                      className="mono h-8"
                      placeholder="IP"
                      value={h.ip}
                      onChange={(e) => setCHosts((arr) => arr.map((x, idx) => (idx === i ? { ...x, ip: e.target.value } : x)))}
                    />
                    <Button size="sm" variant="outline" onPress={() => setCHosts((arr) => arr.filter((_, idx) => idx !== i))}>
                      {t('删除')}
                    </Button>
                  </div>
                ))}
              </div>
            )}

            {formTab === 'cmd' && (
              <div className="space-y-2.5">
                <div className="grid grid-cols-1 sm:grid-cols-2 gap-2">
                  <Input className="mono h-8" placeholder="Entrypoint" value={cEntry} onChange={(e) => setCEntry(e.target.value)} />
                  <Input className="mono h-8" placeholder="Command" value={cCmd} onChange={(e) => setCCmd(e.target.value)} />
                  <Input className="mono h-8" placeholder="WorkingDir (/app)" value={cWorkDir} onChange={(e) => setCWorkDir(e.target.value)} />
                  <Input className="mono h-8" placeholder="User (0:0)" value={cUser} onChange={(e) => setCUser(e.target.value)} />
                </div>
                <div className="flex flex-wrap gap-4 text-[12px]">
                  <HeroCheckbox checked={cStdin} onChange={setCStdin} label="stdin (-i)" />
                  <HeroCheckbox checked={cTTY} onChange={setCTTY} label="TTY (-t)" />
                  <HeroCheckbox checked={cPrivileged} onChange={setCPrivileged} label={t('特权模式 (--privileged)', 'Privileged (--privileged)')} />
                </div>
              </div>
            )}

            {formTab === 'res' && (
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                <div>
                  <Label className="block text-[11px] text-[var(--text-muted)] mb-1">{t('CPU 核数限制 (0 = 不限)', 'CPU Limit (cores, 0 = unlimited)')}</Label>
                  <Input type="number" step="0.5" className="mono h-8 w-full" value={String(cCpu)} onChange={(e) => setCCpu(Number(e.target.value))} />
                </div>
                <div>
                  <Label className="block text-[11px] text-[var(--text-muted)] mb-1">{t('内存上限 MiB (0 = 不限)', 'Memory Limit MiB (0 = unlimited)')}</Label>
                  <Input type="number" className="mono h-8 w-full" value={String(cMemMB)} onChange={(e) => setCMemMB(Number(e.target.value))} />
                </div>
              </div>
            )}

            {formTab === 'env' && (
              <div className="space-y-3">
                <div>
                  <Label className="block text-[11px] text-[var(--text-muted)] mb-1">{t('环境变量 (每行 KEY=VALUE)', 'Environment Variables (KEY=VALUE per line)')}</Label>
                  <TextArea spellCheck={false} className="mono w-full min-h-[160px] text-[12px] leading-relaxed resize-y" value={cEnvLines} onChange={(e) => setCEnvLines(e.target.value)} placeholder="TZ=Asia/Shanghai" />
                </div>
                <div>
                  <Label className="block text-[11px] text-[var(--text-muted)] mb-1">{t('标签 Labels (每行 KEY=VALUE)', 'Labels (KEY=VALUE per line)')}</Label>
                  <TextArea spellCheck={false} className="mono w-full min-h-[110px] text-[12px] leading-relaxed resize-y" value={cLabelsLines} onChange={(e) => setCLabelsLines(e.target.value)} placeholder="app=web" />
                </div>
              </div>
            )}

            {formTab === 'restart' && (
              <HeroSelect
                value={cRestart}
                onChange={setCRestart}
                options={[
                  { value: 'no', label: t('no (不重启)', 'no') },
                  { value: 'unless-stopped', label: t('unless-stopped (推荐)', 'unless-stopped (Recommended)') },
                  { value: 'always', label: t('always (总是重启)', 'always') },
                  { value: 'on-failure', label: t('on-failure (失败时重启)', 'on-failure') },
                ]}
              />
            )}

            {modalMode === 'edit' && (() => {
              const purgeable = getPurgeableMounts()
              if (purgeable.length === 0) return null
              const activeCount = purgeable.filter((m) => cPurgeMounts.includes(m.source)).length
              return (
                <div className="p-2.5 rounded-xl bg-amber-500/10 border border-amber-500/30 space-y-2 text-[11px]">
                  <div className="text-amber-700 dark:text-amber-400 leading-relaxed">
                    {t(
                      '勾选后将在重建前清空对应目录内所有文件或删除命名卷，且无法回滚旧数据。',
                      'Checked directories will have all files wiped (or named volumes removed) before recreating, with no rollback.',
                    )}
                  </div>
                  <div className="space-y-1.5 max-h-36 overflow-y-auto pr-1">
                    {purgeable.map((m) => (
                      <HeroCheckbox
                        key={m.source}
                        checked={cPurgeMounts.includes(m.source)}
                        onChange={(checked) =>
                          setCPurgeMounts((prev) =>
                            checked ? [...prev.filter((x) => x !== m.source), m.source] : prev.filter((x) => x !== m.source),
                          )
                        }
                        label={
                          <span className="mono text-[11px]">
                            {m.source} → {m.target}
                          </span>
                        }
                      />
                    ))}
                  </div>
                  {activeCount > 0 && (
                    <div className="text-red-600 dark:text-red-400 font-medium">
                      {t('已选择清空 {n} 个挂载源', 'Selected {n} mount(s) to purge', { n: activeCount })}
                    </div>
                  )}
                </div>
              )
            })()}

            <div className="flex justify-end gap-2 pt-2 border-t border-[var(--border)]">
              <Button size="sm" variant="outline" isDisabled={submittingContainer} onPress={() => setCreateOpen(false)}>
                {t('取消')}
              </Button>
              <Button
                size="sm"
                variant={
                  modalMode === 'edit' && getPurgeableMounts().some((m) => cPurgeMounts.includes(m.source))
                    ? 'danger'
                    : 'primary'
                }
                isDisabled={submittingContainer}
                onPress={submitContainer}
              >
                {submittingContainer && <Spinner size="sm" color="current" />}
                {modalMode === 'edit'
                  ? getPurgeableMounts().some((m) => cPurgeMounts.includes(m.source))
                    ? t('清空数据并重建', 'Purge & Recreate')
                    : t('保存并重启', 'Save & Restart')
                  : t('确认创建', 'Create')}
              </Button>
            </div>
          </div>
        </Modal>
      )}

      {/* Registry & Mirror Config Modal */}
      {mirrorsOpen && (
        <Modal title={t('仓库与镜像加速配置', 'Registries & Mirrors')} onClose={() => setMirrorsOpen(false)} widthClass="max-w-xl">
          <div className="space-y-4">
            <div className="space-y-2">
              <Label className="block text-[11px] text-[var(--text-muted)]">{t('Docker daemon.json registry-mirrors (每行一个 URL)', 'Docker daemon.json registry-mirrors (one URL per line)')}</Label>
              <TextArea spellCheck={false} className="mono w-full min-h-[120px] text-[12px] leading-relaxed resize-y" value={mirrorsText} onChange={(e) => setMirrorsText(e.target.value)} placeholder="https://docker.1ms.run" />
              <div className="flex justify-end">
                <Button
                  size="sm"
                  variant="outline"
                  onPress={async () => {
                    const mirrors = mirrorsText.split('\n').map((s) => s.trim()).filter(Boolean)
                    await api('/api/v1/docker/registries', {
                      method: 'POST',
                      body: JSON.stringify({ mirrors }),
                    })
                    toast(t('Docker 镜像加速已写入 daemon.json', 'Docker daemon mirrors updated'))
                  }}
                >
                  {t('仅保存镜像加速配置', 'Save Daemon Mirrors')}
                </Button>
              </div>
            </div>
            <div className="border-t border-[var(--border)] pt-3 space-y-2">
              <div className="text-[12px] font-medium">
                {editingRegId ? t('编辑私有仓库凭据', 'Edit Registry Credential') : t('新增私有仓库凭据 (ghcr.io / ACR / DockerHub)', 'Add Private Registry Credential')}
              </div>
              <Input className="mono h-8 w-full" placeholder="Registry URL (e.g. ghcr.io)" value={regUrl} onChange={(e) => setRegUrl(e.target.value)} />
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-2">
                <Input className="mono h-8 w-full" placeholder={t('用户名', 'Username')} value={regUser} onChange={(e) => setRegUser(e.target.value)} />
                <Input type="password" className="mono h-8 w-full" placeholder={editingRegId ? t('新密码 (留空保留原密码)', 'New password (blank to keep)') : t('密码 / Token', 'Password / Token')} value={regPass} onChange={(e) => setRegPass(e.target.value)} />
              </div>
              {registries.length > 0 && (
                <div className="space-y-1.5 pt-1">
                  {registries.map((r) => (
                    <div key={r.id} className="panel-surface px-2.5 py-1.5 flex items-center justify-between gap-2 text-[11px] mono">
                      <span className="truncate">{r.registry_url} ({r.username || '-'})</span>
                      <div className="flex items-center gap-1 shrink-0">
                        <Button
                          size="sm"
                          variant="outline"
                          onPress={() => {
                            setEditingRegId(r.id)
                            setRegUrl(r.registry_url)
                            setRegUser(r.username)
                            setRegPass('')
                          }}
                        >
                          {t('编辑', 'Edit')}
                        </Button>
                        <Button
                          size="sm"
                          variant="outline"
                          onPress={() => {
                            confirm({
                              title: t('删除镜像仓库凭据', 'Delete Registry'),
                              message: t('确认删除仓库 {url} 的登录凭据？', 'Delete credentials for {url}?', { url: r.registry_url }),
                              danger: true,
                              onConfirm: async () => {
                                await api(`/api/v1/docker/registries/${encodeURIComponent(r.id)}`, { method: 'DELETE' })
                                if (editingRegId === r.id) {
                                  setEditingRegId('')
                                  setRegUrl('')
                                  setRegUser('')
                                  setRegPass('')
                                }
                                toast(t('已删除仓库凭据', 'Registry deleted'))
                                load()
                              },
                            })
                          }}
                        >
                          {t('删除')}
                        </Button>
                      </div>
                    </div>
                  ))}
                </div>
              )}
            </div>
            <div className="flex justify-end gap-2">
              {editingRegId && (
                <Button
                  size="sm"
                  variant="outline"
                  onPress={() => {
                    setEditingRegId('')
                    setRegUrl('')
                    setRegUser('')
                    setRegPass('')
                  }}
                >
                  {t('取消编辑', 'Cancel Edit')}
                </Button>
              )}
              <Button size="sm" variant="outline" onPress={() => setMirrorsOpen(false)}>
                {t('关闭')}
              </Button>
              <Button
                size="sm"
                variant="primary"
                isDisabled={!regUrl.trim()}
                onPress={async () => {
                  if (editingRegId) {
                    await api(`/api/v1/docker/registries/${encodeURIComponent(editingRegId)}`, {
                      method: 'PUT',
                      body: JSON.stringify({ registry_url: regUrl.trim(), username: regUser.trim(), password: regPass }),
                    })
                  } else {
                    await api('/api/v1/docker/registries', {
                      method: 'POST',
                      body: JSON.stringify({ registry_url: regUrl.trim(), username: regUser.trim(), password: regPass }),
                    })
                  }
                  toast(t('仓库凭据已保存', 'Registry credential saved'))
                  setEditingRegId('')
                  setRegUrl('')
                  setRegUser('')
                  setRegPass('')
                  load()
                }}
              >
                {editingRegId ? t('更新仓库凭据', 'Update Registry') : t('保存仓库凭据', 'Save Registry')}
              </Button>
            </div>
          </div>
        </Modal>
      )}

      {logsModal && (
        <Modal
          title={logsModal.title}
          onClose={() => {
            logsWSRef.current?.close()
            logsWSRef.current = null
            setLogsModal(null)
          }}
          widthClass="max-w-3xl"
        >
          <div className="space-y-2">
            {onAskAI && (
              <div className="flex justify-end">
                <Button
                  size="sm"
                  variant="outline"
                  onPress={() =>
                    onAskAI(
                      lang === 'en'
                        ? `Diagnose anomalies in container ${logsModal.title} logs:\n${logsModal.text.slice(-1500)}`
                        : `请诊断容器 ${logsModal.title} 的运行日志异常：\n${logsModal.text.slice(-1500)}`,
                    )
                  }
                >
                  {t('✦ AI 诊断日志', '✦ AI Diagnose Logs')}
                </Button>
              </div>
            )}
            <pre className="mono text-[11px] bg-[var(--surface)] border border-[var(--border)] rounded p-3 max-h-[65vh] overflow-auto whitespace-pre-wrap">
              {logsModal.text}
            </pre>
          </div>
        </Modal>
      )}

      {execTarget && (
        <Modal title={`${t('容器交互终端', 'Container Shell')} · ${execTarget.name}`} onClose={() => setExecTarget(null)} widthClass="max-w-4xl">
          <div ref={execTermRef} className="h-[420px] w-full border border-[var(--border)] rounded p-1" />
        </Modal>
      )}

      <ConfirmDialog
        open={!!delTarget}
        danger
        title={t('删除容器', 'Delete Container')}
        message={t('确认强制移除容器 "{name}"？此操作不可撤销。', 'Force remove container "{name}"? This cannot be undone.', { name: delTarget?.name || '' })}
        onCancel={() => setDelTarget(null)}
        onConfirm={async () => {
          if (!delTarget) return
          await api(`/api/v1/docker/containers/${delTarget.id}?force=1`, { method: 'DELETE', confirm: true })
          toast(t('已删除容器 {name}', 'Deleted container {name}', { name: delTarget.name }))
          setDelTarget(null)
          load()
        }}
      />

      {pullModal && (
        <Modal title={t('拉取 Docker 镜像', 'Pull Docker Image')} onClose={() => setPullModal(false)} widthClass="max-w-md">
          <div className="space-y-3">
            <Input className="mono w-full h-8" placeholder="nginx:alpine" value={pullRef} onChange={(e) => setPullRef(e.target.value)} />
            <Button
              size="sm"
              variant="primary"
              fullWidth
              onPress={async () => {
                await api('/api/v1/docker/images/pull', { method: 'POST', body: JSON.stringify({ image: pullRef.trim() }) })
                toast(t('已提交拉取镜像任务', 'Image pull started'))
                setPullModal(false)
              }}
            >
              {t('开始拉取', 'Pull Image')}
            </Button>
          </div>
        </Modal>
      )}

      {volModal && (
        <Modal title={t('创建数据卷', 'Create Volume')} onClose={() => setVolModal(false)} widthClass="max-w-md">
          <div className="space-y-3">
            <Input className="mono w-full h-8" placeholder="app_data" value={volName} onChange={(e) => setVolName(e.target.value)} />
            <Button
              size="sm"
              variant="primary"
              fullWidth
              onPress={async () => {
                await api('/api/v1/docker/volumes', { method: 'POST', body: JSON.stringify({ name: volName.trim(), driver: 'local' }) })
                toast(t('数据卷已创建', 'Volume created'))
                setVolModal(false)
                setVolName('')
                load()
              }}
            >
              {t('创建', 'Create')}
            </Button>
          </div>
        </Modal>
      )}

      {netModal && (
        <Modal title={t('创建 Docker 网络', 'Create Docker Network')} onClose={() => setNetModal(false)} widthClass="max-w-md">
          <div className="space-y-3">
            <Input className="mono w-full h-8" placeholder={t('网络名称 e.g. app-net', 'Network name')} value={netName} onChange={(e) => setNetName(e.target.value)} />
            <HeroSelect
              value={netDriver}
              onChange={setNetDriver}
              options={[
                { value: 'bridge', label: 'bridge' },
                { value: 'macvlan', label: 'macvlan' },
                { value: 'overlay', label: 'overlay' },
              ]}
            />
            <Input className="mono w-full h-8" placeholder={t('子网 (可选) e.g. 172.28.0.0/16', 'Subnet (optional)')} value={netSubnet} onChange={(e) => setNetSubnet(e.target.value)} />
            <Input className="mono w-full h-8" placeholder={t('网关 (可选) e.g. 172.28.0.1', 'Gateway (optional)')} value={netGateway} onChange={(e) => setNetGateway(e.target.value)} />
            <Button
              size="sm"
              variant="primary"
              fullWidth
              onPress={async () => {
                await api('/api/v1/docker/networks', {
                  method: 'POST',
                  body: JSON.stringify({ name: netName.trim(), driver: netDriver, subnet: netSubnet.trim(), gateway: netGateway.trim() }),
                })
                toast(t('网络已创建', 'Network created'))
                setNetModal(false)
                setNetName('')
                load()
              }}
            >
              {t('创建网络', 'Create Network')}
            </Button>
          </div>
        </Modal>
      )}

      {tplModal && (
        <Modal title={t('保存自定义应用模板', 'Save Custom App Template')} onClose={() => setTplModal(false)} widthClass="max-w-lg">
          <div className="space-y-3">
            <Input className="w-full h-8" placeholder={t('模板名称', 'Template Name')} value={tplName} onChange={(e) => setTplName(e.target.value)} />
            <Input className="w-full h-8" placeholder={t('分类', 'Category')} value={tplCategory} onChange={(e) => setTplCategory(e.target.value)} />
            <TextArea aria-label="Compose YAML" className="mono w-full min-h-[160px] text-[12px]" value={tplYaml} onChange={(e) => setTplYaml(e.target.value)} />
            <Button
              size="sm"
              variant="primary"
              fullWidth
              onPress={async () => {
                await api('/api/v1/apps/templates', {
                  method: 'POST',
                  body: JSON.stringify({ name: tplName.trim(), category: tplCategory.trim(), compose_yaml: tplYaml }),
                })
                toast(t('已保存自定义模板', 'Custom template saved'))
                setTplModal(false)
                load()
              }}
            >
              {t('保存模板', 'Save Template')}
            </Button>
          </div>
        </Modal>
      )}

      {appInstTpl && (
        <Modal title={`${t('部署应用', 'Deploy App')} · ${appInstTpl.name}`} onClose={() => setAppInstTpl(null)} widthClass="max-w-md">
          <div className="space-y-3">
            <div>
              <Label className="block text-[11px] text-[var(--text-muted)] mb-1">{t('实例 / 编排名称', 'Stack Name')}</Label>
              <Input className="mono h-8 w-full" value={appInstName} onChange={(e) => setAppInstName(e.target.value)} />
            </div>
            <div>
              <Label className="block text-[11px] text-[var(--text-muted)] mb-1">{t('环境变量 (.env)', 'Environment (.env)')}</Label>
              <TextArea spellCheck={false} className="mono w-full min-h-[110px] text-[12px]" value={appInstEnv} onChange={(e) => setAppInstEnv(e.target.value)} />
            </div>
            <div className="p-2.5 rounded-xl bg-amber-500/10 border border-amber-500/30 text-[11px]">
              <HeroCheckbox
                checked={appInstPurge}
                onChange={setAppInstPurge}
                label={t(
                  '部署前清空同名编排的旧数据卷与工作目录残留',
                  'Purge existing data volumes and residual files for a stack with the same name',
                )}
              />
            </div>
            <div className="flex justify-end gap-2">
              <Button size="sm" variant="outline" onPress={() => setAppInstTpl(null)}>{t('取消')}</Button>
              <Button
                size="sm"
                variant={appInstPurge ? 'danger' : 'primary'}
                onPress={async () => {
                  const targetName = appInstName.trim() || `${appInstTpl.slug}-1`
                  const doInstallApp = async () => {
                    await api('/api/v1/apps/install', {
                      method: 'POST',
                      confirm: appInstPurge,
                      body: JSON.stringify({
                        slug: appInstTpl.slug,
                        name: targetName,
                        env: appInstEnv,
                        ...(appInstPurge ? { purge_data: true } : {}),
                      }),
                    })
                    toast(t('已发起 {name} 部署任务', 'Deployment started for {name}', { name: appInstTpl.name }))
                    setAppInstTpl(null)
                    setAppInstPurge(false)
                  }
                  if (appInstPurge) {
                    confirm({
                      title: t('确认清空旧数据并部署应用', 'Purge Old Data & Deploy App'),
                      message: t(
                        '将对同名编排 {name} 执行 docker compose down -v 并删除工作目录内除 docker-compose.yml / .env 外的残留数据文件（不可恢复）。',
                        'This will run docker compose down -v and wipe residual data files for stack {name} before deploying.',
                        { name: targetName },
                      ),
                      danger: true,
                      confirmText: t('确认清空并部署', 'Purge & Deploy'),
                      onConfirm: doInstallApp,
                    })
                    return
                  }
                  await doInstallApp()
                }}
              >
                {appInstPurge ? t('清空数据并部署', 'Purge & Deploy') : t('确认部署', 'Deploy')}
              </Button>
            </div>
          </div>
        </Modal>
      )}

      <ConfirmDialog
        open={!!stackDelName}
        danger
        title={t('删除 Compose 编排', 'Delete Compose Stack')}
        message={t('确认停止并删除编排 {name} 及其工作目录？', 'Stop and remove stack {name} and its working directory?', { name: stackDelName || '' })}
        onCancel={() => setStackDelName(null)}
        onConfirm={async () => {
          if (!stackDelName) return
          await api(`/api/v1/docker/stacks/${encodeURIComponent(stackDelName)}`, { method: 'DELETE', confirm: true })
          toast(t('已删除编排 {name}', 'Deleted stack {name}', { name: stackDelName }))
          setStackDelName(null)
          load()
        }}
      />
      {confirmDialog}
    </PageShell>
  )
}
