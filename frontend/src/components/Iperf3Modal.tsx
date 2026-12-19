import React, { useEffect, useMemo, useRef, useState } from 'react'
import { Button, Card, Chip, Input, Label, Spinner } from '@heroui/react'
import {
  ArrowDown,
  ArrowUp,
  Copy,
  Gauge,
  History,
  Play,
  RefreshCw,
  RotateCcw,
  Server,
  Square,
  Trash2,
} from 'lucide-react'
import { api, copyText, fmtBytes, fmtTime } from '../lib/api'
import { useI18n } from '../lib/i18n'
import {
  AutoScrollPre,
  HeroCheckbox,
  HeroSelect,
  HeroSwitch,
  HeroTabs,
  Modal,
  StatusChip,
  StatusDot,
} from './UiPrimitives'

export interface Iperf3ServerStatus {
  target_type: 'local' | 'node' | 'ssh_host'
  target_id: string
  target_name: string
  host_ip: string
  installed: boolean
  version: string
  running: boolean
  enabled: boolean
  port: number
  auto_firewall: boolean
  pid: number
  uptime: string
  managed_by: string
}

export interface Iperf3Options {
  protocol: 'tcp' | 'udp'
  direction: 'upload' | 'download' | 'both'
  duration: number
  parallel: number
  bitrate: string
  ip_version: 'auto' | 'ipv4' | 'ipv6'
}

export interface Iperf3Interval {
  start: number
  end: number
  seconds: number
  bytes: number
  bits_per_second: number
  retransmits?: number
  jitter_ms?: number
  lost_packets?: number
  packets?: number
  lost_percent?: number
}

export interface Iperf3PhaseResult {
  phase: 'upload' | 'download'
  protocol: string
  duration_sec: number
  bytes: number
  sender_bps: number
  receiver_bps: number
  retransmits: number
  jitter_ms: number
  lost_packets: number
  packets: number
  lost_percent: number
  intervals?: Iperf3Interval[]
  error?: string
}

export interface Iperf3Summary {
  headline: string
  upload_bps: number
  download_bps: number
  upload_bytes: number
  download_bytes: number
  retransmits: number
  jitter_ms: number
  lost_percent: number
  protocol: string
  direction: string
}

export interface Iperf3Result {
  upload?: Iperf3PhaseResult
  download?: Iperf3PhaseResult
  raw_errors?: Record<string, string>
}

export interface Iperf3RunSummary {
  id: string
  task_id: string
  source_type: 'local' | 'node' | 'ssh_host'
  source_id: string
  source_name: string
  source_host: string
  peer_type: 'local' | 'node' | 'ssh_host' | 'public' | 'custom'
  peer_id: string
  peer_name: string
  peer_host: string
  peer_port: number
  options: Iperf3Options
  status: string
  summary: Iperf3Summary
  error_msg: string
  started_at: number
  finished_at: number
  duration_sec: number
}

export interface Iperf3RunDetail extends Iperf3RunSummary {
  result?: Iperf3Result
  log_text: string
}

interface NodeItem {
  id: string
  name: string
  is_local: boolean
  public_ip: string
  os: string
  status: string
}

interface SSHHostItem {
  id: string
  name: string
  host: string
  port: number
  username: string
}

export interface Iperf3PublicNode {
  id: string
  name: string
  region: string
  region_code: string
  provider: string
  host: string
  port_min: number
  port_max: number
  healthy_port: number
  status: 'online' | 'offline' | 'unknown'
  latency_ms: number
  last_checked_at: number
  last_ok_at: number
  fail_count: number
  last_error?: string
  source: 'builtin' | 'feed'
}

export interface Iperf3PublicNodesState {
  updated_at: number
  feed_synced_at: number
  feed_ok: boolean
  feed_error?: string
  next_check_at: number
  nodes: Iperf3PublicNode[]
}

export function fmtBitrate(bps?: number | null): string {
  const n = Number(bps || 0)
  if (n <= 0) return '0 bps'
  if (n >= 1e9) return `${(n / 1e9).toFixed(2)} Gbps`
  if (n >= 1e6) return `${(n / 1e6).toFixed(2)} Mbps`
  if (n >= 1e3) return `${(n / 1e3).toFixed(1)} Kbps`
  return `${Math.round(n)} bps`
}

function isLoopbackHost(h?: string): boolean {
  const s = (h || '').trim().toLowerCase()
  return !s || s === '127.0.0.1' || s === 'localhost' || s === '::1'
}

function encodeTargetKey(type: 'local' | 'node' | 'ssh_host', id: string): string {
  return `${type}:${type === 'local' ? 'local' : id}`
}

function decodeTargetKey(key: string): { target_type: 'local' | 'node' | 'ssh_host'; target_id: string } {
  const idx = key.indexOf(':')
  if (idx < 0) return { target_type: 'local', target_id: 'local' }
  const tt = key.slice(0, idx)
  const tid = key.slice(idx + 1)
  if (tt === 'node' || tt === 'ssh_host') {
    return { target_type: tt, target_id: tid }
  }
  return { target_type: 'local', target_id: 'local' }
}

export function Iperf3Modal({
  open,
  initialTab = 'new',
  initialRunId = '',
  onClose,
  onChanged,
  toast,
}: {
  open: boolean
  initialTab?: 'new' | 'result' | 'history'
  initialRunId?: string
  onClose: () => void
  onChanged: () => void
  toast: (m: string, err?: boolean) => void
}) {
  const { t } = useI18n()

  const [tab, setTab] = useState<'new' | 'result' | 'history'>(initialTab)
  const [runs, setRuns] = useState<Iperf3RunSummary[]>([])
  const [selectedRunId, setSelectedRunId] = useState(initialRunId)
  const [detail, setDetail] = useState<Iperf3RunDetail | null>(null)
  const [detailLoading, setDetailLoading] = useState(false)
  const [intervalTab, setIntervalTab] = useState<'upload' | 'download'>('upload')

  // Metadata
  const [nodes, setNodes] = useState<NodeItem[]>([])
  const [sshHosts, setSshHosts] = useState<SSHHostItem[]>([])
  const [publicState, setPublicState] = useState<Iperf3PublicNodesState | null>(null)
  const [publicRefreshing, setPublicRefreshing] = useState(false)
  const [showOfflinePublic, setShowOfflinePublic] = useState(false)

  // Persistent Server management
  const [srvTargetKey, setSrvTargetKey] = useState('local:local')
  const [srvStatus, setSrvStatus] = useState<Iperf3ServerStatus | null>(null)
  const [srvLoading, setSrvLoading] = useState(false)
  const [srvToggling, setSrvToggling] = useState(false)
  const [srvPortInput, setSrvPortInput] = useState('5201')
  const [srvAutoFW, setSrvAutoFW] = useState(true)

  // Client test form
  const [sourceKey, setSourceKey] = useState('local:local')
  const [peerMode, setPeerMode] = useState<'node' | 'ssh_host' | 'public' | 'custom'>('custom')
  const [peerNodeId, setPeerNodeId] = useState('')
  const [peerSSHHostId, setPeerSSHHostId] = useState('')
  const [peerPublicId, setPeerPublicId] = useState('')
  const [peerHost, setPeerHost] = useState('')
  const [peerPort, setPeerPort] = useState('5201')
  const [peerPortMin, setPeerPortMin] = useState(0)
  const [peerPortMax, setPeerPortMax] = useState(0)
  const [peerName, setPeerName] = useState('')
  const [direction, setDirection] = useState<'upload' | 'download' | 'both'>('both')
  const [protocol, setProtocol] = useState<'tcp' | 'udp'>('tcp')
  const [duration, setDuration] = useState('10')
  const [parallel, setParallel] = useState('1')
  const [bitrate, setBitrate] = useState('100M')
  const [ipVersion, setIpVersion] = useState<'auto' | 'ipv4' | 'ipv6'>('auto')
  const [submitting, setSubmitting] = useState(false)

  // Peer server quick-check / toggle
  const [peerSrvStatus, setPeerSrvStatus] = useState<Iperf3ServerStatus | null>(null)
  const [peerSrvBusy, setPeerSrvBusy] = useState(false)

  const prevStatusRef = useRef('')
  const initializedPeerRef = useRef(false)

  const onlineRemoteNodes = useMemo(
    () => nodes.filter((n) => !n.is_local && n.status === 'online'),
    [nodes],
  )
  const allRemoteNodes = useMemo(() => nodes.filter((n) => !n.is_local), [nodes])
  const localNode = useMemo(() => nodes.find((n) => n.is_local), [nodes])

  const suggestedHostFor = (tt: 'local' | 'node' | 'ssh_host', tid: string, nList: NodeItem[], hList: SSHHostItem[]): string => {
    if (tt === 'local') {
      const loc = nList.find((n) => n.is_local)
      if (loc && !isLoopbackHost(loc.public_ip)) return loc.public_ip
      const winHost = window.location.hostname
      if (!isLoopbackHost(winHost)) return winHost
      return '127.0.0.1'
    }
    if (tt === 'node') {
      const nd = nList.find((n) => n.id === tid)
      return nd?.public_ip || ''
    }
    const sh = hList.find((h) => h.id === tid)
    return sh?.host || ''
  }

  const fetchServerStatus = async (targetKey: string, silent = false) => {
    const { target_type, target_id } = decodeTargetKey(targetKey)
    if (!silent) setSrvLoading(true)
    try {
      const qs = new URLSearchParams({ target_type, target_id }).toString()
      const st = await api<Iperf3ServerStatus>(`/api/v1/tools/iperf3/server?${qs}`, {
        nodeId: 'local',
        silentError: silent,
      })
      setSrvStatus(st)
      setSrvPortInput(String(st.port || 5201))
      setSrvAutoFW(st.auto_firewall ?? true)
    } catch {
      if (!silent) setSrvStatus(null)
    } finally {
      if (!silent) setSrvLoading(false)
    }
  }

  const loadMetaAndRuns = async () => {
    const [rList, nList, hList, pubSt] = await Promise.all([
      api<Iperf3RunSummary[]>('/api/v1/tools/iperf3/runs?limit=40', { nodeId: 'local', silentError: true }).catch(() => []),
      api<NodeItem[]>('/api/v1/nodes', { nodeId: 'local', silentError: true }).catch(() => []),
      api<SSHHostItem[]>('/api/v1/ssh/hosts', { nodeId: 'local', silentError: true }).catch(() => []),
      api<Iperf3PublicNodesState>('/api/v1/tools/iperf3/public-nodes', { nodeId: 'local', silentError: true }).catch(() => null),
    ])
    const runArr = Array.isArray(rList) ? rList : []
    const nodeArr = Array.isArray(nList) ? nList : []
    const hostArr = Array.isArray(hList) ? hList : []
    const pubArr = Array.isArray(pubSt?.nodes) ? pubSt.nodes : []
    setRuns(runArr)
    setNodes(nodeArr)
    setSshHosts(hostArr)
    if (pubSt) setPublicState(pubSt)

    if (!selectedRunId && runArr.length > 0) {
      setSelectedRunId(runArr[0].id)
    }

    if (!initializedPeerRef.current) {
      initializedPeerRef.current = true
      const remotes = nodeArr.filter((n) => !n.is_local)
      if (remotes.length > 0) {
        const picked = remotes.find((n) => n.status === 'online') || remotes[0]
        setPeerMode('node')
        setPeerNodeId(picked.id)
        setPeerHost(picked.public_ip || '')
        setPeerName(picked.name || '')
      } else if (hostArr.length > 0) {
        setPeerMode('ssh_host')
        setPeerSSHHostId(hostArr[0].id)
        setPeerHost(hostArr[0].host || '')
        setPeerName(hostArr[0].name || '')
      } else if (pubArr.length > 0) {
        const picked = pubArr.find((n) => n.status !== 'offline') || pubArr[0]
        setPeerMode('public')
        setPeerPublicId(picked.id)
        setPeerHost(picked.host)
        setPeerPort(String(picked.healthy_port || picked.port_min || 5201))
        setPeerPortMin(picked.port_min || 0)
        setPeerPortMax(picked.port_max || 0)
        setPeerName(picked.name)
      } else {
        setPeerMode('custom')
      }
      if (hostArr.length > 0 && !peerSSHHostId) {
        setPeerSSHHostId(hostArr[0].id)
      }
    }
  }

  const loadDetail = async (id: string, silent = true) => {
    if (!id) {
      setDetail(null)
      return
    }
    if (!silent) setDetailLoading(true)
    try {
      const d = await api<Iperf3RunDetail>(`/api/v1/tools/iperf3/runs/${encodeURIComponent(id)}`, {
        nodeId: 'local',
        silentError: silent,
      })
      setDetail(d)
      setRuns((prev) =>
        prev.map((r) =>
          r.id === d.id
            ? { ...r, status: d.status, summary: d.summary, error_msg: d.error_msg, finished_at: d.finished_at, duration_sec: d.duration_sec }
            : r,
        ),
      )
      if (d.result?.upload && !d.result?.download) {
        setIntervalTab('upload')
      } else if (!d.result?.upload && d.result?.download) {
        setIntervalTab('download')
      }
      if (prevStatusRef.current === 'running' && d.status !== 'running') {
        onChanged()
        loadMetaAndRuns()
      }
      prevStatusRef.current = d.status
    } catch {
      // handled silently during background poll
    } finally {
      if (!silent) setDetailLoading(false)
    }
  }

  useEffect(() => {
    if (!open) return
    setTab(initialTab)
    if (initialRunId) {
      setSelectedRunId(initialRunId)
    }
    loadMetaAndRuns()
    fetchServerStatus(srvTargetKey, false)
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [open, initialTab, initialRunId])

  useEffect(() => {
    if (!open || !selectedRunId) return
    prevStatusRef.current = ''
    loadDetail(selectedRunId, false)
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [open, selectedRunId])

  useEffect(() => {
    if (!open || !selectedRunId || detail?.status !== 'running') return
    const timer = window.setInterval(() => {
      loadDetail(selectedRunId, true)
    }, 1200)
    return () => window.clearInterval(timer)
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [open, selectedRunId, detail?.status])

  const sourceOptions = useMemo(() => {
    const opts: { value: string; label: string }[] = [
      {
        value: 'local:local',
        label: `${t('本机', 'Local')}: ${localNode ? `${localNode.name} (${localNode.public_ip || '127.0.0.1'})` : 'local'}`,
      },
    ]
    for (const n of onlineRemoteNodes) {
      opts.push({
        value: encodeTargetKey('node', n.id),
        label: `${t('节点', 'Node')}: ${n.name} (${n.public_ip || n.id})`,
      })
    }
    for (const h of sshHosts) {
      opts.push({
        value: encodeTargetKey('ssh_host', h.id),
        label: `SSH: ${h.name} (${h.host}:${h.port})`,
      })
    }
    return opts
  }, [localNode, onlineRemoteNodes, sshHosts, t])

  const peerNodeOptions = useMemo(() => {
    const src = decodeTargetKey(sourceKey)
    const opts: { value: string; label: string }[] = []
    if (src.target_type !== 'local') {
      opts.push({
        value: 'local',
        label: `${t('本机', 'Local')}: ${localNode ? `${localNode.name} (${localNode.public_ip || '127.0.0.1'})` : 'local'}`,
      })
    }
    for (const n of allRemoteNodes) {
      if (src.target_type === 'node' && src.target_id === n.id) continue
      const stLabel = n.status === 'online' ? t('在线', 'online') : t('离线', 'offline')
      opts.push({
        value: n.id,
        label: `${n.name} (${n.public_ip || n.id}) · ${stLabel}`,
      })
    }
    return opts
  }, [sourceKey, localNode, allRemoteNodes, t])

  const publicNodes = publicState?.nodes || []
  const onlinePublicCount = useMemo(() => publicNodes.filter((n) => n.status === 'online').length, [publicNodes])
  const offlinePublicCount = useMemo(() => publicNodes.filter((n) => n.status === 'offline').length, [publicNodes])
  const visiblePublicNodes = useMemo(() => {
    if (showOfflinePublic) return publicNodes
    const nonOff = publicNodes.filter((n) => n.status !== 'offline')
    return nonOff.length > 0 ? nonOff : publicNodes
  }, [publicNodes, showOfflinePublic])

  const syncPeerSelection = (
    mode: 'node' | 'ssh_host' | 'public' | 'custom',
    nId = peerNodeId,
    hId = peerSSHHostId,
    pubId = peerPublicId,
  ) => {
    setPeerSrvStatus(null)
    if (mode === 'node') {
      setPeerPortMin(0)
      setPeerPortMax(0)
      const targetId = peerNodeOptions.some((o) => o.value === nId) ? nId : (peerNodeOptions[0]?.value || '')
      setPeerNodeId(targetId)
      if (targetId === 'local') {
        setPeerHost(suggestedHostFor('local', 'local', nodes, sshHosts))
        setPeerName(localNode?.name || 'local')
      } else {
        const nd = nodes.find((n) => n.id === targetId)
        setPeerHost(nd?.public_ip || '')
        setPeerName(nd?.name || '')
      }
    } else if (mode === 'ssh_host') {
      setPeerPortMin(0)
      setPeerPortMax(0)
      const targetId = sshHosts.some((h) => h.id === hId) ? hId : (sshHosts[0]?.id || '')
      setPeerSSHHostId(targetId)
      const sh = sshHosts.find((h) => h.id === targetId)
      setPeerHost(sh?.host || '')
      setPeerName(sh?.name || '')
    } else if (mode === 'public') {
      const target =
        visiblePublicNodes.find((n) => n.id === pubId) ||
        publicNodes.find((n) => n.id === pubId) ||
        visiblePublicNodes[0] ||
        publicNodes[0]
      if (target) {
        setPeerPublicId(target.id)
        setPeerHost(target.host)
        setPeerPort(String(target.healthy_port || target.port_min || 5201))
        setPeerPortMin(target.port_min || 0)
        setPeerPortMax(target.port_max || 0)
        setPeerName(target.name)
      }
    } else {
      setPeerPortMin(0)
      setPeerPortMax(0)
    }
  }

  const refreshPublicNodes = async () => {
    setPublicRefreshing(true)
    try {
      const st = await api<Iperf3PublicNodesState>('/api/v1/tools/iperf3/public-nodes/refresh', {
        method: 'POST',
        nodeId: 'local',
      })
      setPublicState(st)
      const list = Array.isArray(st.nodes) ? st.nodes : []
      const onCnt = list.filter((n) => n.status === 'online').length
      if (peerMode === 'public') {
        const matched = list.find((n) => n.id === peerPublicId && n.status !== 'offline') || list.find((n) => n.status === 'online') || list[0]
        if (matched) {
          setPeerPublicId(matched.id)
          setPeerHost(matched.host)
          setPeerPort(String(matched.healthy_port || matched.port_min || 5201))
          setPeerPortMin(matched.port_min || 0)
          setPeerPortMax(matched.port_max || 0)
          setPeerName(matched.name)
        }
      }
      toast(t(`已排查公益节点：可用 ${onCnt} / ${list.length}`, `Checked public nodes: ${onCnt} / ${list.length} online`))
    } finally {
      setPublicRefreshing(false)
    }
  }

  const toggleManagedServer = async (enabled: boolean, overridePort?: number) => {
    const { target_type, target_id } = decodeTargetKey(srvTargetKey)
    const parsedPort = overridePort ?? (Number(srvPortInput) || 5201)
    if (parsedPort < 1024 || parsedPort > 65535) {
      toast(t('监听端口需在 1024 - 65535 之间', 'Port must be between 1024 and 65535'), true)
      return
    }
    setSrvToggling(true)
    try {
      const st = await api<Iperf3ServerStatus>('/api/v1/tools/iperf3/server', {
        method: 'POST',
        nodeId: 'local',
        body: JSON.stringify({
          target_type,
          target_id,
          enabled,
          port: parsedPort,
          auto_firewall: srvAutoFW,
        }),
      })
      setSrvStatus(st)
      setSrvPortInput(String(st.port || parsedPort))
      setSrvAutoFW(st.auto_firewall)
      toast(
        st.running
          ? t(`iperf3 服务端已在 ${st.target_name}:${st.port} 开启`, `iperf3 server started on ${st.target_name}:${st.port}`)
          : t(`iperf3 服务端已在 ${st.target_name} 关闭`, `iperf3 server stopped on ${st.target_name}`),
      )
      onChanged()
    } finally {
      setSrvToggling(false)
    }
  }

  const managedPeerTarget = useMemo<{ target_type: 'local' | 'node' | 'ssh_host'; target_id: string } | null>(() => {
    if (peerMode === 'node') {
      if (peerNodeId === 'local') return { target_type: 'local', target_id: 'local' }
      const nd = nodes.find((n) => n.id === peerNodeId)
      if (nd && nd.status === 'online') return { target_type: 'node', target_id: nd.id }
      return null
    }
    if (peerMode === 'ssh_host' && peerSSHHostId) {
      return { target_type: 'ssh_host', target_id: peerSSHHostId }
    }
    return null
  }, [peerMode, peerNodeId, peerSSHHostId, nodes])

  const checkPeerServer = async () => {
    if (!managedPeerTarget) return
    setPeerSrvBusy(true)
    try {
      const qs = new URLSearchParams(managedPeerTarget).toString()
      const st = await api<Iperf3ServerStatus>(`/api/v1/tools/iperf3/server?${qs}`, { nodeId: 'local' })
      setPeerSrvStatus(st)
      if (st.running && st.port) {
        setPeerPort(String(st.port))
      }
    } finally {
      setPeerSrvBusy(false)
    }
  }

  const togglePeerServer = async (enabled: boolean) => {
    if (!managedPeerTarget) return
    const p = Number(peerPort) || peerSrvStatus?.port || 5201
    if (p < 1024 || p > 65535) {
      toast(t('端口需在 1024 - 65535 之间', 'Port must be between 1024 and 65535'), true)
      return
    }
    setPeerSrvBusy(true)
    try {
      const st = await api<Iperf3ServerStatus>('/api/v1/tools/iperf3/server', {
        method: 'POST',
        nodeId: 'local',
        body: JSON.stringify({
          ...managedPeerTarget,
          enabled,
          port: p,
          auto_firewall: true,
        }),
      })
      setPeerSrvStatus(st)
      if (st.running && st.port) {
        setPeerPort(String(st.port))
      }
      if (encodeTargetKey(managedPeerTarget.target_type, managedPeerTarget.target_id) === srvTargetKey) {
        setSrvStatus(st)
        setSrvPortInput(String(st.port || p))
      }
      toast(
        st.running
          ? t(`对端 iperf3 服务已开启 (:${st.port})`, `Peer iperf3 server started (:${st.port})`)
          : t('对端 iperf3 服务已关闭', 'Peer iperf3 server stopped'),
      )
      onChanged()
    } finally {
      setPeerSrvBusy(false)
    }
  }

  const startTest = async (e: React.FormEvent) => {
    e.preventDefault()
    const src = decodeTargetKey(sourceKey)
    let pType: 'local' | 'node' | 'ssh_host' | 'public' | 'custom' = peerMode
    let pID = ''
    if (peerMode === 'node') {
      if (!peerNodeId) {
        toast(t('请选择对端测试节点', 'Please select a peer node'), true)
        return
      }
      if (peerNodeId === 'local') {
        pType = 'local'
        pID = 'local'
      } else {
        pType = 'node'
        pID = peerNodeId
      }
    } else if (peerMode === 'ssh_host') {
      if (!peerSSHHostId) {
        toast(t('请选择对端 SSH 主机', 'Please select a peer SSH host'), true)
        return
      }
      pType = 'ssh_host'
      pID = peerSSHHostId
    } else if (peerMode === 'public') {
      pType = 'public'
      pID = peerPublicId
    }
    if (!peerHost.trim()) {
      toast(t('请填写对端 IP 或域名', 'Peer host is required'), true)
      return
    }
    const portNum = Number(peerPort) || 5201
    if (portNum < 1 || portNum > 65535) {
      toast(t('对端端口需在 1 - 65535 之间', 'Peer port must be between 1 and 65535'), true)
      return
    }
    const durNum = Math.min(60, Math.max(1, Number(duration) || 10))
    const parNum = Math.min(32, Math.max(1, Number(parallel) || 1))

    setSubmitting(true)
    try {
      const payload: Record<string, any> = {
        source_type: src.target_type,
        source_id: src.target_id,
        peer_type: pType,
        peer_id: pID,
        peer_name: peerName.trim(),
        peer_host: peerHost.trim(),
        peer_port: portNum,
        options: {
          protocol,
          direction,
          duration: durNum,
          parallel: parNum,
          bitrate: protocol === 'udp' ? bitrate.trim() || '100M' : '',
          ip_version: ipVersion,
        },
      }
      if (peerPortMax > peerPortMin && peerPortMin > 0) {
        payload.peer_port_min = peerPortMin
        payload.peer_port_max = peerPortMax
      }
      const res = await api<{ run: Iperf3RunSummary }>('/api/v1/tools/iperf3/runs', {
        method: 'POST',
        nodeId: 'local',
        body: JSON.stringify(payload),
      })
      toast(t(`已开始测速: ${res.run.source_name} → ${res.run.peer_name}`, `Started iperf3 test: ${res.run.source_name} → ${res.run.peer_name}`))
      setSelectedRunId(res.run.id)
      setTab('result')
      onChanged()
      await loadMetaAndRuns()
      await loadDetail(res.run.id, true)
    } finally {
      setSubmitting(false)
    }
  }

  const cancelRun = async (id: string) => {
    await api(`/api/v1/tools/iperf3/runs/${encodeURIComponent(id)}/cancel`, {
      method: 'POST',
      nodeId: 'local',
    })
    toast(t('已发送停止测速信号', 'Cancellation requested'))
    await loadDetail(id, true)
    onChanged()
  }

  const deleteRun = async (id: string) => {
    await api(`/api/v1/tools/iperf3/runs/${encodeURIComponent(id)}`, {
      method: 'DELETE',
      nodeId: 'local',
    })
    toast(t('已删除测速记录', 'Test run deleted'))
    onChanged()
    const nextRuns = runs.filter((r) => r.id !== id)
    setRuns(nextRuns)
    if (selectedRunId === id) {
      setSelectedRunId(nextRuns[0]?.id || '')
      if (nextRuns.length === 0) {
        setDetail(null)
        setTab('new')
      }
    }
  }

  const retestFromRun = (r: Iperf3RunSummary) => {
    setSourceKey(encodeTargetKey(r.source_type, r.source_id))
    if (r.peer_type === 'local') {
      setPeerMode('node')
      setPeerNodeId('local')
      setPeerPortMin(0)
      setPeerPortMax(0)
    } else if (r.peer_type === 'node') {
      setPeerMode('node')
      setPeerNodeId(r.peer_id)
      setPeerPortMin(0)
      setPeerPortMax(0)
    } else if (r.peer_type === 'ssh_host') {
      setPeerMode('ssh_host')
      setPeerSSHHostId(r.peer_id)
      setPeerPortMin(0)
      setPeerPortMax(0)
    } else if (r.peer_type === 'public') {
      const matched = publicNodes.find((n) => n.host.toLowerCase() === r.peer_host.toLowerCase())
      if (matched) {
        setPeerMode('public')
        setPeerPublicId(matched.id)
        setPeerPortMin(matched.port_min || 0)
        setPeerPortMax(matched.port_max || 0)
      } else {
        setPeerMode('custom')
        setPeerPortMin(0)
        setPeerPortMax(0)
      }
    } else {
      setPeerMode('custom')
      setPeerPortMin(0)
      setPeerPortMax(0)
    }
    setPeerHost(r.peer_host)
    setPeerPort(String(r.peer_port || 5201))
    setPeerName(r.peer_name)
    setDirection(r.options.direction || 'both')
    setProtocol(r.options.protocol || 'tcp')
    setDuration(String(r.options.duration || 10))
    setParallel(String(r.options.parallel || 1))
    setBitrate(r.options.bitrate || '100M')
    setIpVersion(r.options.ip_version || 'auto')
    setTab('new')
  }

  const srvRunning = Boolean(srvStatus?.running)
  const srvCliHost = srvStatus
    ? !isLoopbackHost(srvStatus.host_ip)
      ? srvStatus.host_ip
      : srvStatus.target_type === 'local' && !isLoopbackHost(window.location.hostname)
        ? window.location.hostname
        : '127.0.0.1'
    : '127.0.0.1'
  const srvPortChanged = Boolean(srvStatus && Number(srvPortInput) > 0 && Number(srvPortInput) !== srvStatus.port)

  const activePhaseForIntervals: Iperf3PhaseResult | undefined =
    intervalTab === 'download' ? detail?.result?.download : detail?.result?.upload || detail?.result?.download

  const directionLabel = (dir: string) => {
    if (dir === 'both') return t('上行 + 下行', 'Up + Down')
    if (dir === 'download') return t('仅下行', 'Download')
    return t('仅上行', 'Upload')
  }

  if (!open) return null

  return (
    <Modal title={t('iperf3 网络带宽测试', 'iperf3 Bandwidth Test')} onClose={onClose} widthClass="max-w-4xl">
      <div className="space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <HeroTabs
            value={tab}
            onChange={(k) => setTab(k as typeof tab)}
            items={[
              {
                key: 'new',
                label: (
                  <span className="inline-flex items-center gap-1.5">
                    <Play className="w-3 h-3" />
                    {t('服务端与测速', 'Server & Test')}
                  </span>
                ),
              },
              {
                key: 'result',
                label: (
                  <span className="inline-flex items-center gap-1.5">
                    <Gauge className="w-3 h-3" />
                    {t('测速结果', 'Result')}
                    {detail?.status === 'running' && <Spinner size="sm" color="current" />}
                  </span>
                ),
              },
              {
                key: 'history',
                label: (
                  <span className="inline-flex items-center gap-1.5">
                    <History className="w-3 h-3" />
                    {t(`历史记录 (${runs.length})`, `History (${runs.length})`)}
                  </span>
                ),
              },
            ]}
          />
          {runs.length > 0 && tab === 'result' && (
            <HeroSelect
              key={`${selectedRunId}-${detail?.status || ''}`}
              size="sm"
              className="w-full sm:w-72"
              ariaLabel={t('切换测速记录', 'Switch run')}
              value={selectedRunId}
              onChange={setSelectedRunId}
              options={runs.map((r) => ({
                value: r.id,
                label: `${r.source_name} → ${r.peer_name} · ${r.status}`,
              }))}
            />
          )}
        </div>

        {/* ==================== TAB: SERVER & NEW TEST ==================== */}
        {tab === 'new' && (
          <div className="space-y-4">
            {/* Persistent iperf3 Server Card */}
            <div className="p-3.5 rounded-xl bg-[var(--surface-2)]/70 border border-[var(--border)] space-y-3">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex items-center gap-2 min-w-0">
                  <Server className="w-4 h-4 text-[var(--text-muted)] shrink-0" />
                  <span className="text-[12px] font-semibold">
                    {t('iperf3 服务端 (默认关闭 · 可持续开启)', 'iperf3 Server (Off by Default · Persistent)')}
                  </span>
                </div>
                <div className="flex items-center gap-2.5">
                  <span className="inline-flex items-center gap-1.5 mono text-[11px] text-[var(--text-muted)]">
                    {srvLoading || srvToggling ? (
                      <Spinner size="sm" color="current" />
                    ) : (
                      <StatusDot ok={srvRunning} />
                    )}
                    <span>
                      {srvToggling
                        ? t('切换中...', 'Switching...')
                        : srvLoading
                          ? t('查询中...', 'Checking...')
                          : srvRunning
                            ? t(`监听中 :${srvStatus?.port || 5201}`, `Listening :${srvStatus?.port || 5201}`)
                            : t('已关闭', 'Stopped')}
                    </span>
                  </span>
                  <HeroSwitch
                    checked={srvRunning}
                    isDisabled={srvLoading || srvToggling}
                    onChange={(checked) => toggleManagedServer(checked)}
                    aria-label={t('开关 iperf3 服务端', 'Toggle iperf3 server')}
                  />
                  <Button
                    size="sm"
                    variant="outline"
                    isIconOnly
                    isDisabled={srvLoading || srvToggling}
                    aria-label={t('刷新服务端状态', 'Refresh server status')}
                    onPress={() => fetchServerStatus(srvTargetKey, false)}
                  >
                    <RefreshCw className={`w-3.5 h-3.5 ${srvLoading ? 'animate-spin' : ''}`} />
                  </Button>
                </div>
              </div>

              <div className="grid grid-cols-1 sm:grid-cols-4 gap-2.5 items-end">
                <div className="space-y-1 sm:col-span-2">
                  <Label className="text-[11px] text-[var(--text-muted)]">{t('托管节点', 'Managed Node')}</Label>
                  <HeroSelect
                    size="sm"
                    className="w-full"
                    value={srvTargetKey}
                    onChange={(k) => {
                      setSrvTargetKey(k)
                      fetchServerStatus(k, false)
                    }}
                    options={sourceOptions}
                  />
                </div>
                <div className="space-y-1">
                  <Label className="text-[11px] text-[var(--text-muted)]">{t('监听端口', 'Listen Port')}</Label>
                  <Input
                    type="number"
                    min={1024}
                    max={65535}
                    className="w-full h-7 text-[12px] mono"
                    value={srvPortInput}
                    disabled={srvToggling}
                    onChange={(e) => setSrvPortInput(e.target.value)}
                  />
                </div>
                <div className="flex items-center justify-between gap-2 pb-1">
                  <HeroCheckbox
                    checked={srvAutoFW}
                    onChange={setSrvAutoFW}
                    label={t('放行防火墙', 'Auto Firewall')}
                  />
                  {srvRunning && srvPortChanged && (
                    <Button
                      size="sm"
                      variant="outline"
                      isDisabled={srvToggling}
                      onPress={() => toggleManagedServer(true, Number(srvPortInput) || 5201)}
                    >
                      {t('应用端口', 'Apply')}
                    </Button>
                  )}
                </div>
              </div>

              {srvRunning && srvStatus ? (
                <div className="px-3 py-2 rounded-lg bg-[var(--bg-elevated)] border border-[var(--border)] flex flex-wrap items-center justify-between gap-2 text-[11px] mono">
                  <span className="text-[var(--text-muted)]">
                    {srvStatus.managed_by === 'systemd' ? 'systemd (persistent)' : srvStatus.managed_by}
                    {srvStatus.pid ? ` · PID ${srvStatus.pid}` : ''}
                    {srvStatus.uptime ? ` · UP ${srvStatus.uptime}` : ''}
                  </span>
                  <button
                    type="button"
                    onClick={async () => {
                      const cmd = `iperf3 -c ${srvCliHost} -p ${srvStatus.port}`
                      await copyText(cmd)
                      toast(t('已复制测速命令', 'Copied iperf3 command'))
                    }}
                    className="inline-flex items-center gap-1.5 hover:underline cursor-pointer"
                  >
                    <span>iperf3 -c {srvCliHost} -p {srvStatus.port}</span>
                    <Copy className="w-3 h-3" />
                  </button>
                </div>
              ) : (
                <div className="text-[11px] text-[var(--text-subtle)]">
                  {t(
                    '默认处于关闭状态；开启后会注册为持久服务持续监听（systemd 自动拉起），需要时可随时手动关闭。',
                    'Off by default. Enabling starts a persistent listener (systemd service) until you turn it off.',
                  )}
                </div>
              )}
            </div>

            {/* Client Peer Test Form */}
            <form onSubmit={startTest} className="space-y-4">
              <div className="p-3.5 rounded-xl bg-[var(--surface-2)]/70 border border-[var(--border)] space-y-3">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <span className="text-[12px] font-semibold">{t('1. 选择测速节点与对端', '1. Source & Peer Node')}</span>
                  <HeroTabs
                    variant="secondary"
                    value={peerMode}
                    onChange={(k) => {
                      const next = k as typeof peerMode
                      setPeerMode(next)
                      syncPeerSelection(next)
                    }}
                    items={[
                      ...(peerNodeOptions.length > 0 ? [{ key: 'node', label: t('面板节点', 'Panel Node') }] : []),
                      ...(sshHosts.length > 0 ? [{ key: 'ssh_host', label: t('SSH 主机', 'SSH Host') }] : []),
                      ...(publicNodes.length > 0 ? [{ key: 'public', label: t('公益节点', 'Public') }] : []),
                      { key: 'custom', label: t('自定义对端', 'Custom Peer') },
                    ]}
                  />
                </div>

                <div className="grid grid-cols-1 sm:grid-cols-2 gap-2.5">
                  <div className="space-y-1">
                    <Label className="text-[11px] text-[var(--text-muted)]">{t('发起端 (Client)', 'Source (Client)')}</Label>
                    <HeroSelect
                      className="w-full"
                      value={sourceKey}
                      onChange={(k) => {
                        setSourceKey(k)
                        const src = decodeTargetKey(k)
                        if (peerMode === 'node') {
                          if ((src.target_type === 'local' && peerNodeId === 'local') || (src.target_type === 'node' && src.target_id === peerNodeId)) {
                            const fallback = allRemoteNodes.find((n) => n.id !== src.target_id)?.id || (src.target_type !== 'local' ? 'local' : '')
                            syncPeerSelection('node', fallback, peerSSHHostId)
                          }
                        }
                      }}
                      options={sourceOptions}
                    />
                  </div>

                  {peerMode === 'node' && (
                    <div className="space-y-1">
                      <Label className="text-[11px] text-[var(--text-muted)]">{t('对端节点 (Server)', 'Peer Node (Server)')}</Label>
                      <HeroSelect
                        className="w-full"
                        value={peerNodeId}
                        onChange={(v) => syncPeerSelection('node', v, peerSSHHostId)}
                        options={peerNodeOptions}
                      />
                    </div>
                  )}

                  {peerMode === 'ssh_host' && (
                    <div className="space-y-1">
                      <Label className="text-[11px] text-[var(--text-muted)]">{t('对端 SSH 主机 (Server)', 'Peer SSH Host (Server)')}</Label>
                      <HeroSelect
                        className="w-full"
                        value={peerSSHHostId}
                        onChange={(v) => syncPeerSelection('ssh_host', peerNodeId, v)}
                        options={sshHosts.map((h) => ({
                          value: h.id,
                          label: `${h.name} (${h.host}:${h.port})`,
                        }))}
                      />
                    </div>
                  )}

                  {peerMode === 'public' && (
                    <div className="space-y-1">
                      <Label className="text-[11px] text-[var(--text-muted)]">{t('公益测速节点 (Server)', 'Public iperf3 Node (Server)')}</Label>
                      <HeroSelect
                        className="w-full"
                        value={peerPublicId}
                        onChange={(v) => syncPeerSelection('public', peerNodeId, peerSSHHostId, v)}
                        options={visiblePublicNodes.map((n) => {
                          const portRange = n.port_min === n.port_max ? `${n.port_min}` : `${n.port_min}-${n.port_max}`
                          const stStr =
                            n.status === 'online'
                              ? ` · ${n.latency_ms}ms`
                              : n.status === 'offline'
                                ? ` · ${t('离线', 'offline')}`
                                : ''
                          return {
                            value: n.id,
                            label: `[${n.region}] ${n.name} (${portRange})${stStr}`,
                          }
                        })}
                      />
                    </div>
                  )}

                  {peerMode === 'custom' && (
                    <div className="space-y-1">
                      <Label className="text-[11px] text-[var(--text-muted)]">{t('对端别名 (可选)', 'Peer Alias (optional)')}</Label>
                      <Input
                        className="w-full mono"
                        placeholder="HK-BGP / public-iperf"
                        value={peerName}
                        onChange={(e) => setPeerName(e.target.value)}
                      />
                    </div>
                  )}
                </div>

                <div className="grid grid-cols-1 sm:grid-cols-3 gap-2.5">
                  <div className="space-y-1 sm:col-span-2">
                    <Label className="text-[11px] text-[var(--text-muted)]">{t('对端连接地址 (IP / 域名)', 'Peer Host (IP / Domain)')}</Label>
                    <Input
                      className="w-full mono"
                      placeholder="203.0.113.10"
                      value={peerHost}
                      onChange={(e) => {
                        setPeerHost(e.target.value)
                        setPeerPortMin(0)
                        setPeerPortMax(0)
                      }}
                    />
                  </div>
                  <div className="space-y-1">
                    <Label className="text-[11px] text-[var(--text-muted)]">{t('对端端口', 'Peer Port')}</Label>
                    <Input
                      type="number"
                      min={1}
                      max={65535}
                      className="w-full mono"
                      value={peerPort}
                      onChange={(e) => setPeerPort(e.target.value)}
                    />
                  </div>
                </div>

                {peerMode === 'public' && (
                  <div className="px-3 py-2 rounded-lg bg-[var(--bg-elevated)] border border-[var(--border)] flex flex-wrap items-center justify-between gap-2 text-[11px]">
                    <div className="flex flex-wrap items-center gap-2 text-[var(--text-muted)] mono">
                      {publicRefreshing ? <Spinner size="sm" color="current" /> : <StatusDot ok={onlinePublicCount > 0} />}
                      <span>
                        {t(`可用 ${onlinePublicCount}/${publicNodes.length}`, `Online ${onlinePublicCount}/${publicNodes.length}`)}
                        {' · '}
                        {t('上次排查', 'Last check')}: {publicState?.updated_at ? fmtTime(publicState.updated_at) : t('待排查', 'Pending')}
                        {' · '}
                        {t('每日自动排查', 'Daily auto-check')}
                        {peerPortMax > peerPortMin ? ` · ${t('busy 时自动切换端口', 'Auto-retry ports on busy')}` : ''}
                      </span>
                    </div>
                    <div className="flex items-center gap-2">
                      {offlinePublicCount > 0 && (
                        <HeroCheckbox
                          checked={showOfflinePublic}
                          onChange={setShowOfflinePublic}
                          label={t(`显示离线 (${offlinePublicCount})`, `Show offline (${offlinePublicCount})`)}
                        />
                      )}
                      <Button size="sm" variant="outline" isDisabled={publicRefreshing} onPress={refreshPublicNodes}>
                        <RefreshCw className={`w-3 h-3 ${publicRefreshing ? 'animate-spin' : ''}`} />
                        {t('立即排查', 'Check Now')}
                      </Button>
                    </div>
                  </div>
                )}

                {managedPeerTarget && (
                  <div className="px-3 py-2 rounded-lg bg-[var(--bg-elevated)] border border-[var(--border)] flex flex-wrap items-center justify-between gap-2 text-[11px]">
                    <div className="flex items-center gap-2 text-[var(--text-muted)] mono">
                      {peerSrvBusy ? <Spinner size="sm" color="current" /> : <StatusDot ok={Boolean(peerSrvStatus?.running)} />}
                      <span>
                        {peerSrvStatus
                          ? peerSrvStatus.running
                            ? t(`对端服务端监听中 :${peerSrvStatus.port}`, `Peer server listening :${peerSrvStatus.port}`)
                            : t('对端服务端当前未开启', 'Peer server is currently off')
                          : t('测速前需确保对端已开启 iperf3 服务端', 'Ensure the peer iperf3 server is running before testing')}
                      </span>
                    </div>
                    <div className="flex items-center gap-1.5">
                      <Button size="sm" variant="outline" isDisabled={peerSrvBusy} onPress={checkPeerServer}>
                        {t('检查状态', 'Check')}
                      </Button>
                      <Button
                        size="sm"
                        variant={peerSrvStatus?.running ? 'outline' : 'primary'}
                        isDisabled={peerSrvBusy}
                        onPress={() => togglePeerServer(!peerSrvStatus?.running)}
                      >
                        {peerSrvStatus?.running ? t('关闭对端服务', 'Stop Peer') : t('开启对端服务', 'Start Peer')}
                      </Button>
                    </div>
                  </div>
                )}
              </div>

              <div className="p-3.5 rounded-xl bg-[var(--surface-2)]/70 border border-[var(--border)] space-y-3">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <span className="text-[12px] font-semibold">{t('2. 测速参数', '2. Test Parameters')}</span>
                  <HeroTabs
                    variant="secondary"
                    value={direction}
                    onChange={(k) => setDirection(k as typeof direction)}
                    items={[
                      { key: 'both', label: t('上行 + 下行', 'Up + Down') },
                      { key: 'upload', label: t('仅上行 (↑)', 'Upload (↑)') },
                      { key: 'download', label: t('仅下行 (↓)', 'Download (↓)') },
                    ]}
                  />
                </div>

                <div className="grid grid-cols-2 sm:grid-cols-4 gap-2.5">
                  <div className="space-y-1">
                    <Label className="text-[11px] text-[var(--text-muted)]">{t('协议', 'Protocol')}</Label>
                    <HeroSelect
                      className="w-full"
                      value={protocol}
                      onChange={(v) => setProtocol(v as 'tcp' | 'udp')}
                      options={[
                        { value: 'tcp', label: 'TCP' },
                        { value: 'udp', label: 'UDP' },
                      ]}
                    />
                  </div>
                  <div className="space-y-1">
                    <Label className="text-[11px] text-[var(--text-muted)]">{t('单向时长 (1-60s)', 'Duration / dir (s)')}</Label>
                    <Input
                      type="number"
                      min={1}
                      max={60}
                      className="w-full mono"
                      value={duration}
                      onChange={(e) => setDuration(e.target.value)}
                    />
                  </div>
                  <div className="space-y-1">
                    <Label className="text-[11px] text-[var(--text-muted)]">{t('并发流 (-P)', 'Streams (-P)')}</Label>
                    <Input
                      type="number"
                      min={1}
                      max={32}
                      className="w-full mono"
                      value={parallel}
                      onChange={(e) => setParallel(e.target.value)}
                    />
                  </div>
                  <div className="space-y-1">
                    <Label className="text-[11px] text-[var(--text-muted)]">{t('IP 栈', 'IP Stack')}</Label>
                    <HeroSelect
                      className="w-full"
                      value={ipVersion}
                      onChange={(v) => setIpVersion(v as 'auto' | 'ipv4' | 'ipv6')}
                      options={[
                        { value: 'auto', label: t('自动', 'Auto') },
                        { value: 'ipv4', label: 'IPv4 (-4)' },
                        { value: 'ipv6', label: 'IPv6 (-6)' },
                      ]}
                    />
                  </div>
                </div>

                {protocol === 'udp' && (
                  <div className="grid grid-cols-1 sm:grid-cols-2 gap-2.5">
                    <div className="space-y-1">
                      <Label className="text-[11px] text-[var(--text-muted)]">{t('UDP 目标带宽 (-b)', 'UDP Target Bitrate (-b)')}</Label>
                      <Input
                        className="w-full mono"
                        placeholder="100M"
                        value={bitrate}
                        onChange={(e) => setBitrate(e.target.value)}
                      />
                    </div>
                  </div>
                )}
              </div>

              <div className="flex items-center justify-end gap-2">
                <Button size="sm" variant="outline" onPress={onClose}>
                  {t('关闭', 'Close')}
                </Button>
                <Button size="sm" variant="primary" type="submit" isDisabled={submitting}>
                  {submitting ? <Spinner size="sm" color="current" /> : <Play className="w-3.5 h-3.5" />}
                  {t('开始测速', 'Start Test')}
                </Button>
              </div>
            </form>
          </div>
        )}

        {/* ==================== TAB: RESULT ==================== */}
        {tab === 'result' && (
          <div className="space-y-3">
            {detailLoading && !detail ? (
              <div className="py-12 flex items-center justify-center gap-2 mono text-[12px] text-[var(--text-muted)]">
                <Spinner size="sm" color="current" />
                {t('加载测速详情...', 'Loading test result...')}
              </div>
            ) : !detail ? (
              <div className="py-12 text-center text-[12px] text-[var(--text-muted)]">
                {t('暂无测速记录，请先发起一次 iperf3 测速。', 'No iperf3 runs yet. Start one from the Server & Test tab.')}
              </div>
            ) : (
              <>
                <Card className="bg-[var(--surface-2)]/70 border border-[var(--border)] rounded-xl p-3.5 shadow-none space-y-2.5">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="flex flex-wrap items-center gap-2 min-w-0">
                      <span className="font-semibold text-[13px] truncate">
                        {detail.source_name} → {detail.peer_name}
                      </span>
                      <Chip size="sm" variant="soft" className="mono">
                        {detail.peer_host}:{detail.peer_port}
                      </Chip>
                      <StatusChip status={detail.status} />
                    </div>
                    <div className="flex items-center gap-1.5">
                      {detail.status === 'running' ? (
                        <Button size="sm" variant="danger" onPress={() => cancelRun(detail.id)}>
                          <Square className="w-3 h-3" />
                          {t('停止测速', 'Stop')}
                        </Button>
                      ) : (
                        <Button size="sm" variant="outline" onPress={() => retestFromRun(detail)}>
                          <RotateCcw className="w-3 h-3" />
                          {t('重新测速', 'Retest')}
                        </Button>
                      )}
                    </div>
                  </div>
                  <div className="flex flex-wrap items-center gap-3 mono text-[11px] text-[var(--text-muted)]">
                    <span>{detail.options.protocol.toUpperCase()}</span>
                    <span>· {directionLabel(detail.options.direction)}</span>
                    <span>· {detail.options.duration}s</span>
                    <span>· P={detail.options.parallel}</span>
                    {detail.options.protocol === 'udp' && detail.options.bitrate && <span>· -b {detail.options.bitrate}</span>}
                    <span>· {fmtTime(detail.started_at)}</span>
                    {detail.duration_sec > 0 && <span>· {detail.duration_sec}s</span>}
                  </div>
                </Card>

                {detail.error_msg && (
                  <div className="px-3.5 py-2.5 rounded-xl bg-rose-500/10 border border-rose-500/30 text-[12px] text-rose-500 mono">
                    {detail.error_msg}
                  </div>
                )}

                {detail.status !== 'running' && (detail.result?.upload || detail.result?.download) && (
                  <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                    {detail.result?.upload && (
                      <Card className="bg-[var(--surface-2)]/60 border border-[var(--border)] rounded-xl p-3.5 shadow-none space-y-1.5">
                        <div className="flex items-center justify-between text-[11px] text-[var(--text-muted)]">
                          <span className="inline-flex items-center gap-1 font-medium">
                            <ArrowUp className="w-3.5 h-3.5" />
                            {t('上行速率 (Upload)', 'Upload Speed')}
                          </span>
                          <span className="mono">{fmtBytes(detail.result.upload.bytes)}</span>
                        </div>
                        {detail.result.upload.error ? (
                          <div className="text-[12px] text-rose-500 mono">{detail.result.upload.error}</div>
                        ) : (
                          <>
                            <div className="flex items-baseline gap-2">
                              <span className="text-[20px] font-semibold mono tracking-tight">
                                {fmtBitrate(detail.result.upload.receiver_bps || detail.result.upload.sender_bps)}
                              </span>
                              <span className="text-[11px] text-[var(--text-subtle)] mono">
                                {(((detail.result.upload.receiver_bps || detail.result.upload.sender_bps) || 0) / 8e6).toFixed(1)} MB/s
                              </span>
                            </div>
                            <div className="text-[11px] text-[var(--text-muted)] mono">
                              {t('发送', 'Send')} {fmtBitrate(detail.result.upload.sender_bps)} · {t('接收', 'Recv')} {fmtBitrate(detail.result.upload.receiver_bps)}
                              {detail.options.protocol === 'tcp'
                                ? ` · Retr ${detail.result.upload.retransmits}`
                                : ` · Jitter ${detail.result.upload.jitter_ms.toFixed(2)}ms · Loss ${detail.result.upload.lost_percent.toFixed(2)}%`}
                            </div>
                          </>
                        )}
                      </Card>
                    )}

                    {detail.result?.download && (
                      <Card className="bg-[var(--surface-2)]/60 border border-[var(--border)] rounded-xl p-3.5 shadow-none space-y-1.5">
                        <div className="flex items-center justify-between text-[11px] text-[var(--text-muted)]">
                          <span className="inline-flex items-center gap-1 font-medium">
                            <ArrowDown className="w-3.5 h-3.5" />
                            {t('下行速率 (Download)', 'Download Speed')}
                          </span>
                          <span className="mono">{fmtBytes(detail.result.download.bytes)}</span>
                        </div>
                        {detail.result.download.error ? (
                          <div className="text-[12px] text-rose-500 mono">{detail.result.download.error}</div>
                        ) : (
                          <>
                            <div className="flex items-baseline gap-2">
                              <span className="text-[20px] font-semibold mono tracking-tight">
                                {fmtBitrate(detail.result.download.receiver_bps || detail.result.download.sender_bps)}
                              </span>
                              <span className="text-[11px] text-[var(--text-subtle)] mono">
                                {(((detail.result.download.receiver_bps || detail.result.download.sender_bps) || 0) / 8e6).toFixed(1)} MB/s
                              </span>
                            </div>
                            <div className="text-[11px] text-[var(--text-muted)] mono">
                              {t('发送', 'Send')} {fmtBitrate(detail.result.download.sender_bps)} · {t('接收', 'Recv')} {fmtBitrate(detail.result.download.receiver_bps)}
                              {detail.options.protocol === 'tcp'
                                ? ` · Retr ${detail.result.download.retransmits}`
                                : ` · Jitter ${detail.result.download.jitter_ms.toFixed(2)}ms · Loss ${detail.result.download.lost_percent.toFixed(2)}%`}
                            </div>
                          </>
                        )}
                      </Card>
                    )}
                  </div>
                )}

                {activePhaseForIntervals?.intervals && activePhaseForIntervals.intervals.length > 0 && (
                  <Card className="bg-[var(--surface-2)]/50 border border-[var(--border)] rounded-xl p-3 shadow-none space-y-2">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <span className="text-[12px] font-semibold">{t('每秒吞吐明细', 'Per-Second Intervals')}</span>
                      {detail.result?.upload && detail.result?.download && (
                        <HeroTabs
                          variant="secondary"
                          value={intervalTab}
                          onChange={(k) => setIntervalTab(k as 'upload' | 'download')}
                          items={[
                            { key: 'upload', label: t('上行', 'Upload') },
                            { key: 'download', label: t('下行', 'Download') },
                          ]}
                        />
                      )}
                    </div>
                    <div className="max-h-52 overflow-auto">
                      <table className="panel-table">
                        <thead>
                          <tr>
                            <th>{t('区间 (s)', 'Interval (s)')}</th>
                            <th>{t('传输量', 'Transfer')}</th>
                            <th>{t('速率', 'Bitrate')}</th>
                            <th>{detail.options.protocol === 'udp' ? t('抖动 / 丢包', 'Jitter / Loss') : t('重传', 'Retr')}</th>
                          </tr>
                        </thead>
                        <tbody>
                          {activePhaseForIntervals.intervals.map((iv, idx) => (
                            <tr key={idx}>
                              <td className="mono">{iv.start.toFixed(1)} - {iv.end.toFixed(1)}</td>
                              <td className="mono">{fmtBytes(iv.bytes)}</td>
                              <td className="mono font-medium">{fmtBitrate(iv.bits_per_second)}</td>
                              <td className="mono text-[var(--text-muted)]">
                                {detail.options.protocol === 'udp'
                                  ? `${(iv.jitter_ms || 0).toFixed(2)}ms · ${(iv.lost_percent || 0).toFixed(1)}%`
                                  : iv.retransmits ?? 0}
                              </td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </div>
                  </Card>
                )}

                <div className="space-y-1.5">
                  <div className="flex items-center justify-between">
                    <span className="text-[11px] text-[var(--text-muted)] mono">{t('实时输出日志', 'Live Output Log')}</span>
                    {detail.log_text && (
                      <Button
                        size="sm"
                        variant="ghost"
                        onPress={async () => {
                          await copyText(detail.log_text)
                          toast(t('已复制测速日志', 'Copied log'))
                        }}
                      >
                        <Copy className="w-3 h-3" />
                        {t('复制日志', 'Copy Log')}
                      </Button>
                    )}
                  </div>
                  <AutoScrollPre text={detail.log_text || t('等待输出...', 'Waiting for output...')} className="max-h-56" />
                </div>
              </>
            )}
          </div>
        )}

        {/* ==================== TAB: HISTORY ==================== */}
        {tab === 'history' && (
          <div className="space-y-2">
            {runs.length === 0 ? (
              <div className="py-12 text-center text-[12px] text-[var(--text-muted)]">
                {t('暂无历史测速记录', 'No iperf3 history yet')}
              </div>
            ) : (
              <div className="table-wrap max-h-[60vh] overflow-auto">
                <table className="panel-table">
                  <thead>
                    <tr>
                      <th>{t('链路', 'Path')}</th>
                      <th>{t('参数', 'Params')}</th>
                      <th>{t('速率摘要', 'Throughput')}</th>
                      <th>{t('状态', 'Status')}</th>
                      <th>{t('时间', 'Time')}</th>
                      <th className="text-right">{t('操作', 'Actions')}</th>
                    </tr>
                  </thead>
                  <tbody>
                    {runs.map((r) => (
                      <tr key={r.id}>
                        <td className="mono">
                          <div className="font-medium">{r.source_name} → {r.peer_name}</div>
                          <div className="text-[10px] text-[var(--text-subtle)]">{r.peer_host}:{r.peer_port}</div>
                        </td>
                        <td className="mono text-[11px] text-[var(--text-muted)]">
                          {r.options.protocol.toUpperCase()} · {directionLabel(r.options.direction)} · {r.options.duration}s · P{r.options.parallel}
                        </td>
                        <td className="mono font-medium">
                          {r.summary?.headline || '-'}
                        </td>
                        <td>
                          <StatusChip status={r.status} />
                        </td>
                        <td className="mono text-[11px] text-[var(--text-muted)]">{fmtTime(r.started_at)}</td>
                        <td>
                          <div className="flex items-center justify-end gap-1">
                            <Button
                              size="sm"
                              variant="outline"
                              onPress={() => {
                                setSelectedRunId(r.id)
                                setTab('result')
                              }}
                            >
                              {t('查看', 'View')}
                            </Button>
                            <Button size="sm" variant="outline" isIconOnly aria-label={t('重测', 'Retest')} onPress={() => retestFromRun(r)}>
                              <RotateCcw className="w-3 h-3" />
                            </Button>
                            {r.status !== 'running' && (
                              <Button size="sm" variant="ghost" isIconOnly aria-label={t('删除', 'Delete')} onPress={() => deleteRun(r.id)}>
                                <Trash2 className="w-3 h-3" />
                              </Button>
                            )}
                          </div>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </div>
        )}
      </div>
    </Modal>
  )
}
