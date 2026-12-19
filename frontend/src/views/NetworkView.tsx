import { useEffect, useState } from 'react'
import { Button, Card, Chip, Input, Label, TextArea } from '@heroui/react'
import { api, copyText, fmtBytes, getCached } from '../lib/api'
import { useI18n } from '../lib/i18n'
import { useHashTab } from '../lib/nav'
import { QrCodeSvg } from '../components/QrCodeSvg'
import {
  ConfirmDialog,
  HeroCheckbox,
  HeroProgress,
  HeroSelect,
  HeroSwitch,
  HeroTabs,
  LoadingCard,
  Modal,
  PageShell,
  PageToolbar,
  StatusDot,
  ViewportCard,
  useConfirmDialog,
} from '../components/UiPrimitives'
import { NodeSummary } from '../components/Shell'

interface WGConfig {
  interface: string
  cidr: string
  listen_port: number
  hub_node_id: string
  mtu: number
  enabled: boolean
}

interface WGPeer {
  id: string
  peer_type: string
  node_id: string
  name: string
  overlay_ip: string
  public_key: string
  endpoint: string
  enabled: boolean
}

interface ForwardRule {
  id: string
  entry_node_id: string
  listen_port: number
  protocol: string
  target_node_id: string
  target_addr: string
  target_port: number
  auto_firewall: boolean
  enabled: boolean
  runtime_status?: string
  runtime_error?: string
  rx_bytes: number
  tx_bytes: number
  remark: string
}

interface ExposedPortInfo {
  port: number
  protocols: string[]
  bind_scope: string
  addrs: string[]
  process: string
  labels: string[]
  is_forward_listener: boolean
  is_panel_internal: boolean
}

interface FrontNodeItem {
  id: string
  name: string
  public_ip: string
  status: string
  is_local: boolean
  occupied_ports: number[]
}

interface ExposedPortsMatrix {
  target_node_id: string
  target_online: boolean
  exposed_ports: ExposedPortInfo[]
  front_nodes: FrontNodeItem[]
  checked_rules: ForwardRule[]
  nodes: NodeSummary[]
}

interface ProbeResultItem {
  rule_id: string
  entry_node_id: string
  address: string
  target_port: number
  reachable: boolean
  latency_ms: number
  error?: string
}

interface FirewallRule {
  id: string
  action: string
  proto: string
  port: string
  source: string
  proc: string
  note: string
}

interface ListeningPort {
  proto: string
  addr: string
  port: string
  proc: string
}

interface NetworkOverview {
  interfaces: {
    name: string
    mac: string
    mtu: number
    up: boolean
    addrs: string[]
    bytes_recv: number
    bytes_sent: number
  }[]
  gateway: string
  conn_stats: {
    established: number
    time_wait: number
    close_wait: number
    listen: number
    syn_recv: number
    total_tcp: number
    total_udp: number
  }
}

interface TrafficSummary {
  config: {
    enabled: boolean
    reset_day: number
    limit_gb: number
    mode: 'both' | 'tx_only' | 'max_dir'
    warn_80: boolean
    action_pause_forwards: boolean
    action_pause_qb: boolean
  }
  cycle_start: string
  cycle_end: string
  rx_bytes: number
  tx_bytes: number
  counted_bytes: number
  limit_bytes: number
  used_pct: number
  quota_exceeded: boolean
  daily: { day_date: string; rx_bytes: number; tx_bytes: number }[]
}

export function NetworkView({ toast, role = 'admin' }: { toast: (m: string, err?: boolean) => void; role?: 'admin' | 'viewer' }) {
  const isViewer = role === 'viewer'
  const { t } = useI18n()
  const { confirm, confirmDialog } = useConfirmDialog()
  const cachedWG = getCached<{ config: WGConfig; peers: WGPeer[] }>('/api/v1/wg/topology')
  const cachedFwd = getCached<ForwardRule[]>('/api/v1/forwards')
  const cachedFW = getCached<{ driver: string; enabled: boolean; rules: FirewallRule[]; pending_confirm: boolean }>('/api/v1/firewall/status')
  const cachedLP = getCached<ListeningPort[]>('/api/v1/firewall/listening-ports')
  const cachedNodes = getCached<NodeSummary[]>('/api/v1/nodes', 'local')

  const [tab, setTab] = useHashTab<'interfaces' | 'routes' | 'traffic' | 'wg' | 'forward' | 'multi_front' | 'firewall'>('wg', [
    'interfaces',
    'routes',
    'traffic',
    'wg',
    'forward',
    'multi_front',
    'firewall',
  ])
  const [loaded, setLoaded] = useState(() => Boolean(cachedWG))
  const [netInfo, setNetInfo] = useState<NetworkOverview | null>(null)
  const [routesSubTab, setRoutesSubTab] = useState<'conns' | 'routes' | 'neighbors'>('conns')
  const [connProto, setConnProto] = useState('all')
  const [connState, setConnState] = useState('ALL')
  const [connQ, setConnQ] = useState('')
  const [netTables, setNetTables] = useState<{
    routes: { destination: string; gateway: string; dev: string; protocol: string; scope: string; metric: string }[]
    neighbors: { ip: string; dev: string; mac: string; state: string }[]
    connections: { proto: string; state: string; local_addr: string; remote_addr: string; pid: number; process: string }[]
  } | null>(null)
  const [traffic, setTraffic] = useState<TrafficSummary | null>(null)

  // Multi-node Fronting & Load-Balancing state
  const [frontMode, setFrontMode] = useState<'single_front' | 'multi_lb'>('single_front')
  const [originNodeId, setOriginNodeId] = useState<string>(() => {
    const jumped = typeof window !== 'undefined' ? sessionStorage.getItem('panel:front-origin-node') : null
    if (jumped) {
      sessionStorage.removeItem('panel:front-origin-node')
      return jumped
    }
    return 'local'
  })
  const [selectedFrontId, setSelectedFrontId] = useState('')
  const [matrix, setMatrix] = useState<ExposedPortsMatrix | null>(null)
  const [matrixLoading, setMatrixLoading] = useState(false)
  const [portChecks, setPortChecks] = useState<Record<number, { checked: boolean; listenPort: number; protocol: string }>>({})
  const [frontMultiChecked, setFrontMultiChecked] = useState<Record<string, boolean>>({})
  const [frontAutoFW, setFrontAutoFW] = useState(true)
  const [syncingFront, setSyncingFront] = useState(false)
  const [probeResults, setProbeResults] = useState<Record<string, ProbeResultItem>>({})
  const [probing, setProbing] = useState(false)
  const [dnsLBOpen, setDnsLBOpen] = useState(false)
  const [dnsAccounts, setDnsAccounts] = useState<{ id: string; name: string; provider: string }[]>([])
  const [dnsAccId, setDnsAccId] = useState('')
  const [dnsZones, setDnsZones] = useState<{ id: string; name: string }[]>([])
  const [dnsDomain, setDnsDomain] = useState('')
  const [dnsSub, setDnsSub] = useState('edge')
  const [dnsTTL, setDnsTTL] = useState('60')
  const [dnsProxied, setDnsProxied] = useState(false)

  const [wgCfg, setWgCfg] = useState<WGConfig | null>(() => cachedWG?.config ?? null)
  const [wgPeers, setWgPeers] = useState<WGPeer[]>(() => cachedWG?.peers || [])
  const [deploySSHModal, setDeploySSHModal] = useState(false)
  const [sshHost, setSshHost] = useState('')
  const [sshPort, setSshPort] = useState('22')
  const [sshUser, setSshUser] = useState('root')
  const [sshAuthType, setSshAuthType] = useState<'password' | 'key' | 'both'>('password')
  const [sshPass, setSshPass] = useState('')
  const [sshKeys, setSshKeys] = useState<{ id: string; name: string; algorithm: string }[]>([])
  const [sshKeyId, setSshKeyId] = useState('')
  const [sshPrivKey, setSshPrivKey] = useState('')
  const [clientName, setClientName] = useState('')
  const [clientModal, setClientModal] = useState(false)
  const [exportConf, setExportConf] = useState<{ conf: string; qr_matrix?: boolean[][] } | null>(null)

  const [nodes, setNodes] = useState<NodeSummary[]>(() => cachedNodes || [])
  const [forwards, setForwards] = useState<ForwardRule[]>(() => cachedFwd || [])
  const [fwRuleModal, setFwRuleModal] = useState(false)
  const [editingFwdId, setEditingFwdId] = useState<string | null>(null)
  const [fEntry, setFEntry] = useState('local')
  const [fPort, setFPort] = useState(15432)
  const [fProto, setFProto] = useState('TCP+UDP')
  const [fTargetNode, setFTargetNode] = useState('local')
  const [fTargetAddr, setFTargetAddr] = useState('127.0.0.1:5432')
  const [fAutoFW, setFAutoFW] = useState(true)
  const [fRemark, setFRemark] = useState('')

  const [fwDriver, setFwDriver] = useState(() => cachedFW?.driver || 'nftables')
  const [fwEnabled, setFwEnabled] = useState(() => cachedFW?.enabled ?? false)
  const [fwRules, setFwRules] = useState<FirewallRule[]>(() => cachedFW?.rules || [])
  const [fwPending, setFwPending] = useState(() => cachedFW?.pending_confirm ?? false)
  const [ports, setPorts] = useState<ListeningPort[]>(() => cachedLP || [])
  const [addRuleModal, setAddRuleModal] = useState(false)
  const [rAction, setRAction] = useState('ACCEPT')
  const [rProto, setRProto] = useState('TCP')
  const [rPort, setRPort] = useState('')
  const [rSource, setRSource] = useState('')
  const [rNote, setRNote] = useState('')
  const [delForward, setDelForward] = useState<ForwardRule | null>(null)
  const [delFwRule, setDelFwRule] = useState<FirewallRule | null>(null)

  const loadMatrix = async (targetId = originNodeId, preferFrontId = selectedFrontId) => {
    setMatrixLoading(true)
    try {
      const m = await api<ExposedPortsMatrix>(`/api/v1/forwards/exposed-ports?target_node_id=${encodeURIComponent(targetId)}`, {
        nodeId: 'local',
        silentError: true,
      })
      setMatrix(m)
      const fronts = m?.front_nodes || []
      let activeFront = preferFrontId
      if (!activeFront || !fronts.some((f) => f.id === activeFront)) {
        activeFront = fronts[0]?.id || ''
        setSelectedFrontId(activeFront)
      }
      setFrontMultiChecked((prev) => {
        if (Object.keys(prev).length > 0) return prev
        const init: Record<string, boolean> = {}
        fronts.forEach((f) => { init[f.id] = true })
        return init
      })

      // Hydrate checkboxes from existing rules
      const nextChecks: Record<number, { checked: boolean; listenPort: number; protocol: string }> = {}
      const ports = m?.exposed_ports || []
      for (const p of ports) {
        nextChecks[p.port] = {
          checked: false,
          listenPort: p.port,
          protocol: p.protocols.includes('UDP') && p.protocols.includes('TCP') ? 'TCP+UDP' : p.protocols[0] || 'TCP',
        }
      }
      const existingRules = m?.checked_rules || []
      if (activeFront && frontMode === 'single_front') {
        for (const rl of existingRules) {
          if (rl.entry_node_id === activeFront && rl.enabled) {
            const tp = rl.target_port || rl.listen_port
            nextChecks[tp] = {
              checked: true,
              listenPort: rl.listen_port,
              protocol: rl.protocol || 'TCP+UDP',
            }
          }
        }
      } else if (frontMode === 'multi_lb') {
        for (const rl of existingRules) {
          if (rl.enabled) {
            const tp = rl.target_port || rl.listen_port
            nextChecks[tp] = {
              checked: true,
              listenPort: rl.listen_port,
              protocol: rl.protocol || 'TCP+UDP',
            }
          }
        }
      }
      setPortChecks(nextChecks)
    } finally {
      setMatrixLoading(false)
    }
  }

  const loadNetTables = async (p = connProto, st = connState, qStr = connQ) => {
    const qs = new URLSearchParams()
    if (p && p !== 'all') qs.set('proto', p)
    if (st && st !== 'ALL') qs.set('state', st)
    if (qStr.trim()) qs.set('q', qStr.trim())
    const res = await api<typeof netTables>(`/api/v1/network/tables${qs.toString() ? `?${qs.toString()}` : ''}`, { silentError: true }).catch(() => null)
    if (res) setNetTables(res)
  }

  useEffect(() => {
    if (tab === 'multi_front') {
      loadMatrix(originNodeId, selectedFrontId)
    }
    if (tab === 'routes') {
      loadNetTables()
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [tab, originNodeId, selectedFrontId, frontMode])

  const load = async () => {
    try {
      const [wgRes, fwdRes, fwSt, lp, nList, niRes, trRes] = await Promise.all([
        api<{ config: WGConfig; peers: WGPeer[] }>('/api/v1/wg/topology'),
        api<ForwardRule[]>('/api/v1/forwards'),
        api<{ driver: string; enabled: boolean; rules: FirewallRule[]; pending_confirm: boolean }>('/api/v1/firewall/status'),
        api<ListeningPort[]>('/api/v1/firewall/listening-ports'),
        api<NodeSummary[]>('/api/v1/nodes', { nodeId: 'local' }),
        api<NetworkOverview>('/api/v1/network/interfaces', { silentError: true }).catch(() => null),
        api<TrafficSummary>('/api/v1/network/traffic', { silentError: true }).catch(() => null),
      ])
      setWgCfg(wgRes.config)
      setWgPeers(wgRes.peers || [])
      setForwards(fwdRes || [])
      setFwDriver(fwSt.driver)
      setFwEnabled(fwSt.enabled)
      setFwRules(fwSt.rules || [])
      setFwPending(fwSt.pending_confirm)
      setPorts(lp || [])
      setNodes(nList || [])
      if (niRes) setNetInfo(niRes)
      if (trRes) setTraffic(trRes)
      setLoaded(true)
    } catch (e) {
      setLoaded(true)
      toast(e instanceof Error ? e.message : String(e), true)
    }
  }

  useEffect(() => {
    load()
    const onTaskDone = () => load()
    const onNode = () => {
      load()
      setNetTables(null)
      if (tab === 'routes') loadNetTables()
    }
    const onNodesUpdated = (ev: Event) => {
      const list = (ev as CustomEvent<NodeSummary[]>).detail
      if (Array.isArray(list)) setNodes(list)
    }
    window.addEventListener('panel:task-finished', onTaskDone)
    window.addEventListener('panel:node-changed', onNode)
    window.addEventListener('panel:nodes-updated', onNodesUpdated)
    return () => {
      window.removeEventListener('panel:task-finished', onTaskDone)
      window.removeEventListener('panel:node-changed', onNode)
      window.removeEventListener('panel:nodes-updated', onNodesUpdated)
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [])

  return (
    <PageShell>
      <PageToolbar>
        <HeroTabs
          value={tab}
          onChange={(k) => setTab(k as typeof tab)}
          items={[
            { key: 'interfaces', label: t('网卡 & 连接', 'Interfaces & Conns') },
            { key: 'routes', label: t('路由 & 连接', 'Routes & Conns') },
            { key: 'traffic', label: t('月流量配额', 'Traffic & Quota') },
            { key: 'wg', label: t('WireGuard 组网', 'WireGuard Mesh') },
            { key: 'forward', label: t('端口转发', 'Port Forwards') },
            { key: 'multi_front', label: t('多点前置 / 负载均衡', 'Multi-Node Fronting') },
            { key: 'firewall', label: t('主机防火墙', 'Firewall') },
          ]}
        />

        <div className="flex flex-wrap items-center gap-2">
          {tab === 'multi_front' && (
            <>
              <Button size="sm" variant="outline" onPress={() => loadMatrix(originNodeId, selectedFrontId)} isDisabled={matrixLoading}>
                {matrixLoading ? t('扫描中...', 'Scanning...') : t('刷新扫描端口', 'Rescan Ports')}
              </Button>
              {!isViewer && (
                <Button
                  size="sm"
                  variant="primary"
                  isDisabled={syncingFront || !matrix}
                  onPress={async () => {
                    const targetEntries =
                      frontMode === 'single_front'
                        ? (selectedFrontId ? [selectedFrontId] : [])
                        : (matrix?.front_nodes || []).filter((f) => frontMultiChecked[f.id]).map((f) => f.id)
                    if (targetEntries.length === 0) {
                      toast(t('请先选择至少一个前置节点', 'Select at least one front node'), true)
                      return
                    }
                    const selections = Object.entries(portChecks)
                      .filter(([, v]) => v.checked)
                      .map(([tp, v]) => ({
                        target_port: Number(tp),
                        listen_port: Number(v.listenPort) || Number(tp),
                        protocol: v.protocol || 'TCP+UDP',
                      }))
                    setSyncingFront(true)
                    try {
                      await api('/api/v1/forwards/sync-subscriptions', {
                        method: 'POST',
                        nodeId: 'local',
                        body: JSON.stringify({
                          target_node_id: originNodeId,
                          entry_node_ids: targetEntries,
                          auto_firewall: frontAutoFW,
                          replace_for_entries: true,
                          selections,
                        }),
                      })
                      toast(t('已同步下发至 {n} 个前置节点', 'Synced to {n} front node(s)', { n: targetEntries.length }))
                      await loadMatrix(originNodeId, selectedFrontId)
                      load()
                    } finally {
                      setSyncingFront(false)
                    }
                  }}
                >
                  {syncingFront
                    ? t('同步下发中...', 'Syncing...')
                    : frontMode === 'single_front'
                      ? t('保存勾选并同步到前置节点', 'Save & Sync Front Node')
                      : t('批量下发到全部所选前置节点', 'Sync All Selected Fronts')}
                </Button>
              )}
            </>
          )}
          {tab === 'traffic' && !isViewer && (
            <Button
              size="sm"
              variant="outline"
              onPress={() => {
                confirm({
                  title: t('重置计费周期流量', 'Reset Traffic Counter'),
                  message: t('确认将本计费周期已统计流量清零？', 'Reset current billing cycle traffic counter to 0?'),
                  danger: true,
                  onConfirm: async () => {
                    const res = await api<TrafficSummary>('/api/v1/network/traffic/reset', { method: 'POST' })
                    setTraffic(res)
                    toast(t('当前计费周期流量已清零', 'Current billing cycle traffic reset'))
                  },
                })
              }}
            >
              {t('重置本周期计数', 'Reset Cycle')}
            </Button>
          )}
          {tab === 'routes' && (
            <Button size="sm" variant="outline" onPress={() => loadNetTables()}>
              {t('刷新', 'Refresh')}
            </Button>
          )}

      {tab === 'wg' && !isViewer && (
            <>
              <Button
                size="sm"
                variant="outline"
                onPress={async () => {
                  await api('/api/v1/wg/reconcile', { method: 'POST' })
                  toast(t('wg0 拓扑已同步下发', 'wg0 topology reconciled'))
                  load()
                }}
              >
                {t('重配同步本机', 'Reconcile Local')}
              </Button>
              <Button
                size="sm"
                variant="outline"
                onPress={async () => {
                  await api('/api/v1/wg/sync', { method: 'POST', nodeId: 'local' })
                  toast(t('全节点 WireGuard 已下发同步', 'All WireGuard nodes synced'))
                  load()
                }}
              >
                {t('全网同步 wg0', 'Sync All Nodes')}
              </Button>
              <Button size="sm" variant="outline" onPress={() => setClientModal(true)}>
                {t('+ 管理员客户端', '+ Admin Client')}
              </Button>
              <Button
                size="sm"
                variant="primary"
                onPress={() => {
                  api<{ id: string; name: string; algorithm: string }[]>('/api/v1/ssh/keys', { silentError: true })
                    .then((ks) => {
                      setSshKeys(ks || [])
                      if (ks && ks.length > 0 && !sshKeyId) setSshKeyId(ks[0].id)
                    })
                    .catch(() => {})
                  setDeploySSHModal(true)
                }}
              >
                {t('+ SSH 一键部署节点组网', '+ SSH Deploy Peer')}
              </Button>
            </>
          )}
          {tab === 'forward' && !isViewer && (
            <Button
              size="sm"
              variant="primary"
              onPress={() => {
                setEditingFwdId(null)
                setFEntry('local')
                setFPort(15432)
                setFProto('TCP+UDP')
                setFTargetNode('local')
                setFTargetAddr('127.0.0.1:5432')
                setFAutoFW(true)
                setFRemark('')
                setFwRuleModal(true)
              }}
            >
              {t('+ 新建任意节点转发', '+ New Port Forward')}
            </Button>
          )}
          {tab === 'firewall' && (
            isViewer ? (
              <Chip size="sm" variant="soft" className="mono gap-1.5">
                <StatusDot ok={fwEnabled} />
                <span>
                  {fwEnabled
                    ? t('防火墙已启用 ({drv})', 'Firewall On ({drv})', { drv: fwDriver })
                    : t('防火墙已关闭 (全放行)', 'Firewall Off (Allow All)')}
                </span>
              </Chip>
            ) : (
            <>
              <div className="h-8 px-2.5 rounded-lg border border-[var(--border)] bg-[var(--bg-elevated)] flex items-center">
                <HeroSwitch
                  checked={fwEnabled}
                  onChange={async (checked) => {
                    await api('/api/v1/firewall/toggle', { method: 'POST', body: JSON.stringify({ enabled: checked }) })
                    toast(
                      checked
                        ? t('防火墙已启用 (15 秒内请确认防失联)', 'Firewall enabled (confirm within 15s to keep)')
                        : t('防火墙已关闭 (全部端口放行)', 'Firewall disabled (all ports allowed)'),
                    )
                    load()
                  }}
                  label={
                    fwEnabled
                      ? t('防火墙已启用 ({drv})', 'Firewall On ({drv})', { drv: fwDriver })
                      : t('防火墙已关闭 (全放行)', 'Firewall Off (Allow All)')
                  }
                />
              </div>
              <Button size="sm" variant="primary" onPress={() => setAddRuleModal(true)}>
                {t('+ 放行 / 封禁规则', '+ Add Rule')}
              </Button>
            </>
            )
          )}
        </div>
      </PageToolbar>

      {!loaded ? (
        <LoadingCard rows={6} />
      ) : (
      <>
      {tab === 'interfaces' && (
        <div className="flex-1 min-h-0 flex flex-col gap-3">
          <div className="shrink-0 grid grid-cols-2 sm:grid-cols-5 gap-2.5">
            <Card className="bg-[var(--bg-elevated)] border border-[var(--border)] rounded-2xl p-3 shadow-xs">
              <div className="text-[11px] text-[var(--text-muted)]">ESTABLISHED</div>
              <div className="text-[18px] font-semibold mono mt-0.5">{netInfo?.conn_stats?.established ?? 0}</div>
            </Card>
            <Card className="bg-[var(--bg-elevated)] border border-[var(--border)] rounded-2xl p-3 shadow-xs">
              <div className="text-[11px] text-[var(--text-muted)]">TIME_WAIT</div>
              <div className="text-[18px] font-semibold mono mt-0.5">{netInfo?.conn_stats?.time_wait ?? 0}</div>
            </Card>
            <Card className="bg-[var(--bg-elevated)] border border-[var(--border)] rounded-2xl p-3 shadow-xs">
              <div className="text-[11px] text-[var(--text-muted)]">LISTEN</div>
              <div className="text-[18px] font-semibold mono mt-0.5">{netInfo?.conn_stats?.listen ?? 0}</div>
            </Card>
            <Card className="bg-[var(--bg-elevated)] border border-[var(--border)] rounded-2xl p-3 shadow-xs">
              <div className="text-[11px] text-[var(--text-muted)]">TCP Total</div>
              <div className="text-[18px] font-semibold mono mt-0.5">{netInfo?.conn_stats?.total_tcp ?? 0}</div>
            </Card>
            <Card className="bg-[var(--bg-elevated)] border border-[var(--border)] rounded-2xl p-3 shadow-xs">
              <div className="text-[11px] text-[var(--text-muted)]">UDP Total</div>
              <div className="text-[18px] font-semibold mono mt-0.5">{netInfo?.conn_stats?.total_udp ?? 0}</div>
            </Card>
          </div>
          {netInfo?.gateway && (
            <Card className="shrink-0 bg-[var(--bg-elevated)] border border-[var(--border)] rounded-xl px-3.5 py-2 mono text-[11px] text-[var(--text-muted)]">
              Default Route: {netInfo.gateway}
            </Card>
          )}
          <ViewportCard header={<span className="font-semibold text-[12px]">{t('宿主机网络接口 (IPv4 / IPv6 / MAC / 累计流量)', 'Host Network Interfaces')}</span>}>
            <div className="table-wrap">
              <table className="panel-table">
                <thead>
                  <tr>
                    <th>{t('接口名', 'Interface')}</th>
                    <th>{t('状态')}</th>
                    <th>IP 地址</th>
                    <th>MAC / MTU</th>
                    <th>{t('累计收 / 发', 'RX / TX')}</th>
                  </tr>
                </thead>
                <tbody>
                  {(netInfo?.interfaces || []).map((inf) => (
                    <tr key={inf.name}>
                      <td className="mono font-medium">{inf.name}</td>
                      <td className="mono"><StatusDot ok={inf.up} /> {inf.up ? 'UP' : 'DOWN'}</td>
                      <td className="mono text-[11px]">{(inf.addrs || []).join(', ') || '-'}</td>
                      <td className="mono text-[11px] text-[var(--text-muted)]">{inf.mac || '-'} / {inf.mtu}</td>
                      <td className="mono text-[11px]">{fmtBytes(inf.bytes_recv)} / {fmtBytes(inf.bytes_sent)}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </ViewportCard>
        </div>
      )}

      {tab === 'routes' && (
        <div className="flex-1 min-h-0 flex flex-col gap-3">
          <div className="shrink-0 flex flex-wrap items-center justify-between gap-2">
            <HeroTabs
              variant="secondary"
              value={routesSubTab}
              onChange={(k) => setRoutesSubTab(k as typeof routesSubTab)}
              items={[
                { key: 'conns', label: `${t('活跃连接', 'Connections')} (${netTables?.connections?.length || 0})` },
                { key: 'routes', label: `${t('路由表', 'Routing Table')} (${netTables?.routes?.length || 0})` },
                { key: 'neighbors', label: `${t('ARP 邻居表', 'ARP Neighbors')} (${netTables?.neighbors?.length || 0})` },
              ]}
            />
            {routesSubTab === 'conns' && (
              <div className="flex flex-wrap items-center gap-2">
                <div className="w-28">
                  <HeroSelect
                    size="sm"
                    value={connProto}
                    onChange={(v) => {
                      setConnProto(v)
                      loadNetTables(v, connState, connQ)
                    }}
                    options={[
                      { value: 'all', label: 'TCP + UDP' },
                      { value: 'tcp', label: 'TCP' },
                      { value: 'udp', label: 'UDP' },
                    ]}
                  />
                </div>
                <div className="w-36">
                  <HeroSelect
                    size="sm"
                    value={connState}
                    onChange={(v) => {
                      setConnState(v)
                      loadNetTables(connProto, v, connQ)
                    }}
                    options={[
                      { value: 'ALL', label: t('全部状态', 'All States') },
                      { value: 'ESTABLISHED', label: 'ESTABLISHED' },
                      { value: 'LISTEN', label: 'LISTEN' },
                      { value: 'TIME_WAIT', label: 'TIME_WAIT' },
                    ]}
                  />
                </div>
                <Input
                  className="mono h-8 w-44"
                  placeholder={t('过滤 IP/端口/进程...', 'Filter IP/port/proc...')}
                  value={connQ}
                  onChange={(e) => setConnQ(e.target.value)}
                  onKeyDown={(e) => e.key === 'Enter' && loadNetTables()}
                />
                <Button size="sm" variant="primary" onPress={() => loadNetTables()}>
                  {t('筛选', 'Filter')}
                </Button>
              </div>
            )}
          </div>

          <ViewportCard>
            {routesSubTab === 'conns' && (
              <div className="table-wrap">
                <table className="panel-table">
                  <thead>
                    <tr>
                      <th>{t('协议', 'Proto')}</th>
                      <th>{t('状态', 'State')}</th>
                      <th>{t('本地地址', 'Local')}</th>
                      <th>{t('对端地址', 'Remote')}</th>
                      <th>PID</th>
                      <th>{t('进程', 'Process')}</th>
                    </tr>
                  </thead>
                  <tbody>
                    {(netTables?.connections || []).map((c, idx) => (
                      <tr key={idx}>
                        <td className="mono uppercase">{c.proto}</td>
                        <td className="mono">{c.state}</td>
                        <td className="mono">{c.local_addr}</td>
                        <td className="mono text-[var(--text-muted)]">{c.remote_addr}</td>
                        <td className="mono text-[11px]">{c.pid || '-'}</td>
                        <td className="mono font-medium">{c.process || '-'}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
            {routesSubTab === 'routes' && (
              <div className="table-wrap">
                <table className="panel-table">
                  <thead>
                    <tr>
                      <th>{t('目标网段', 'Destination')}</th>
                      <th>{t('网关', 'Gateway')}</th>
                      <th>{t('接口', 'Dev')}</th>
                      <th>{t('协议', 'Proto')}</th>
                      <th>{t('作用域', 'Scope')}</th>
                      <th>Metric</th>
                    </tr>
                  </thead>
                  <tbody>
                    {(netTables?.routes || []).map((r, idx) => (
                      <tr key={idx}>
                        <td className="mono font-medium">{r.destination}</td>
                        <td className="mono">{r.gateway}</td>
                        <td className="mono">{r.dev}</td>
                        <td className="mono text-[var(--text-muted)]">{r.protocol}</td>
                        <td className="mono text-[var(--text-muted)]">{r.scope}</td>
                        <td className="mono">{r.metric}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
            {routesSubTab === 'neighbors' && (
              <div className="table-wrap">
                <table className="panel-table">
                  <thead>
                    <tr>
                      <th>IP</th>
                      <th>{t('接口', 'Dev')}</th>
                      <th>MAC</th>
                      <th>{t('状态', 'State')}</th>
                    </tr>
                  </thead>
                  <tbody>
                    {(netTables?.neighbors || []).map((n, idx) => (
                      <tr key={idx}>
                        <td className="mono font-medium">{n.ip}</td>
                        <td className="mono">{n.dev}</td>
                        <td className="mono text-[var(--text-muted)]">{n.mac}</td>
                        <td className="mono">{n.state}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </ViewportCard>
        </div>
      )}

      {tab === 'traffic' && traffic && (
        <div className="flex-1 min-h-0 flex flex-col gap-3">
          <div className="shrink-0 grid grid-cols-1 lg:grid-cols-3 gap-3">
            <Card className="bg-[var(--bg-elevated)] border border-[var(--border)] rounded-2xl p-4 space-y-2.5 shadow-xs">
              <div className="flex items-center justify-between text-[12px] font-semibold">
                <span>{t('本计费周期累计流量', 'Current Cycle Usage')}</span>
                <span className="mono text-[11px] text-[var(--text-subtle)]">{traffic.cycle_start} ~ {traffic.cycle_end}</span>
              </div>
              <div className="grid grid-cols-2 gap-2 mono text-[12px] panel-surface p-2.5">
                <div>RX: <strong>{fmtBytes(traffic.rx_bytes)}</strong></div>
                <div>TX: <strong>{fmtBytes(traffic.tx_bytes)}</strong></div>
              </div>
              <div>
                <div className="flex justify-between mono text-[11px] mb-1">
                  <span>{t('计费口径折算', 'Counted')}: {fmtBytes(traffic.counted_bytes)}</span>
                  <span>{traffic.used_pct.toFixed(1)}% / {traffic.config.limit_gb} GiB</span>
                </div>
                <HeroProgress value={traffic.used_pct} ariaLabel="Monthly Quota" />
              </div>
            </Card>

            <Card className="lg:col-span-2 bg-[var(--bg-elevated)] border border-[var(--border)] rounded-2xl p-4 space-y-3 shadow-xs">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <span className="font-semibold text-[12px]">{t('月流量配额与超额自动保护策略', 'Monthly Quota & Auto-Protection')}</span>
                {isViewer ? (
                  <Chip size="sm" variant="soft" className="mono">
                    {traffic.config.enabled ? t('配额保护已启用', 'Quota Guard On') : t('未启用', 'Disabled')}
                  </Chip>
                ) : (
                  <HeroSwitch
                    checked={traffic.config.enabled}
                    onChange={(c) => setTraffic({ ...traffic, config: { ...traffic.config, enabled: c } })}
                    label={t('启用配额告警与保护', 'Enable Quota Guard')}
                  />
                )}
              </div>
              <div className="grid grid-cols-1 sm:grid-cols-3 gap-2.5">
                <div>
                  <Label className="block text-[11px] text-[var(--text-muted)] mb-1">{t('每月重置日 (1-28)', 'Reset Day')}</Label>
                  <Input
                    type="number"
                    min={1}
                    max={28}
                    disabled={isViewer}
                    className="mono h-8 w-full"
                    value={String(traffic.config.reset_day)}
                    onChange={(e) => setTraffic({ ...traffic, config: { ...traffic.config, reset_day: Number(e.target.value) || 1 } })}
                  />
                </div>
                <div>
                  <Label className="block text-[11px] text-[var(--text-muted)] mb-1">{t('月流量上限 (GiB)', 'Monthly Limit (GiB)')}</Label>
                  <Input
                    type="number"
                    disabled={isViewer}
                    className="mono h-8 w-full"
                    value={String(traffic.config.limit_gb)}
                    onChange={(e) => setTraffic({ ...traffic, config: { ...traffic.config, limit_gb: Number(e.target.value) || 1000 } })}
                  />
                </div>
                <div>
                  <Label className="block text-[11px] text-[var(--text-muted)] mb-1">{t('计费方向', 'Billing Mode')}</Label>
                  {isViewer ? (
                    <div className="panel-surface px-2.5 py-1.5 mono text-[12px]">{traffic.config.mode}</div>
                  ) : (
                    <HeroSelect
                      size="sm"
                      value={traffic.config.mode}
                      onChange={(v) => setTraffic({ ...traffic, config: { ...traffic.config, mode: v as 'both' | 'tx_only' | 'max_dir' } })}
                      options={[
                        { value: 'both', label: t('双向合计 (RX+TX)', 'Both (RX+TX)') },
                        { value: 'tx_only', label: t('仅出站 (TX Only)', 'Outbound (TX Only)') },
                        { value: 'max_dir', label: t('单向取大 (Max(RX,TX))', 'Max Direction') },
                      ]}
                    />
                  )}
                </div>
              </div>
              <div className="flex flex-wrap items-center justify-between gap-3 pt-1">
                <div className="flex flex-wrap items-center gap-4">
                  <HeroCheckbox
                    checked={traffic.config.warn_80}
                    onChange={(c) => {
                      if (!isViewer) setTraffic({ ...traffic, config: { ...traffic.config, warn_80: c } })
                    }}
                    label={t('80% 预警推送', 'Warn at 80%')}
                  />
                  <HeroCheckbox
                    checked={traffic.config.action_pause_forwards}
                    onChange={(c) => {
                      if (!isViewer) setTraffic({ ...traffic, config: { ...traffic.config, action_pause_forwards: c } })
                    }}
                    label={t('95% 自动暂停本机端口转发', 'Pause Forwards at 95%')}
                  />
                  <HeroCheckbox
                    checked={traffic.config.action_pause_qb}
                    onChange={(c) => {
                      if (!isViewer) setTraffic({ ...traffic, config: { ...traffic.config, action_pause_qb: c } })
                    }}
                    label={t('95% 自动停止 qBittorrent', 'Stop qBittorrent at 95%')}
                  />
                </div>
                {!isViewer && (
                  <Button
                    size="sm"
                    variant="primary"
                    onPress={async () => {
                      await api('/api/v1/network/traffic/config', { method: 'PUT', body: JSON.stringify(traffic.config) })
                      toast(t('流量配额策略已保存', 'Traffic quota policy saved'))
                      load()
                    }}
                  >
                    {t('保存配额策略', 'Save Policy')}
                  </Button>
                )}
              </div>
            </Card>
          </div>

          <ViewportCard header={<span className="font-semibold text-[12px]">{t('近 30 天每日流量明细', 'Daily Traffic History (Last 30d)')}</span>}>
            <div className="table-wrap">
              <table className="panel-table">
                <thead>
                  <tr>
                    <th>{t('日期', 'Date')}</th>
                    <th>{t('入站 (RX)', 'Inbound (RX)')}</th>
                    <th>{t('出站 (TX)', 'Outbound (TX)')}</th>
                    <th>{t('合计 (RX+TX)', 'Total')}</th>
                  </tr>
                </thead>
                <tbody>
                  {(traffic.daily || []).length === 0 && (
                    <tr>
                      <td colSpan={4} className="text-center text-[var(--text-subtle)] py-10">
                        {t('正在累计今日流量数据...', 'Accumulating today traffic...')}
                      </td>
                    </tr>
                  )}
                  {(traffic.daily || []).map((d) => (
                    <tr key={d.day_date}>
                      <td className="mono font-medium">{d.day_date}</td>
                      <td className="mono">{fmtBytes(d.rx_bytes)}</td>
                      <td className="mono">{fmtBytes(d.tx_bytes)}</td>
                      <td className="mono font-semibold">{fmtBytes(d.rx_bytes + d.tx_bytes)}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </ViewportCard>
        </div>
      )}

      {tab === 'multi_front' && (() => {
        const fronts = matrix?.front_nodes || []
        const activeFrontObj = fronts.find((f) => f.id === selectedFrontId) || null
        const occupiedSet = new Set<number>(
          frontMode === 'single_front'
            ? (activeFrontObj?.occupied_ports || [])
            : fronts.filter((f) => frontMultiChecked[f.id]).flatMap((f) => f.occupied_ports || []),
        )
        const ruleMapByPort = new Map<number, ForwardRule[]>()
        for (const rl of matrix?.checked_rules || []) {
          const tp = rl.target_port || rl.listen_port
          const arr = ruleMapByPort.get(tp) || []
          arr.push(rl)
          ruleMapByPort.set(tp, arr)
        }
        const nodeMap = new Map<string, NodeSummary>((matrix?.nodes || nodes).map((n) => [n.id, n]))
        const exposed = (matrix?.exposed_ports || []).filter((p) => !p.is_forward_listener)

        return (
          <div className="flex-1 min-h-0 flex flex-col gap-3">
            <Card className="shrink-0 bg-[var(--bg-elevated)] border border-[var(--border)] rounded-2xl p-3.5 space-y-3 shadow-xs">
              <div className="flex flex-wrap items-center justify-between gap-2.5">
                <HeroTabs
                  variant="secondary"
                  value={frontMode}
                  onChange={(k) => setFrontMode(k as 'single_front' | 'multi_lb')}
                  items={[
                    { key: 'single_front', label: t('前置节点自助勾选 (B/C 选 A 端口)', 'Per-Front Checkboxes') },
                    { key: 'multi_lb', label: t('多前置批量负载均衡 (A 前置 B+C)', 'Multi-Front Load Balance') },
                  ]}
                />
                {!isViewer && (
                  <HeroCheckbox
                    checked={frontAutoFW}
                    onChange={setFrontAutoFW}
                    label={t('自动放行前置入口防火墙端口', 'Auto-allow firewall on fronts')}
                  />
                )}
              </div>

              <div className="grid grid-cols-1 md:grid-cols-2 gap-3 items-end">
                <div>
                  <Label className="block text-[11px] text-[var(--text-muted)] mb-1">
                    {t('后端源站节点 (A)', 'Origin Node (A)')}
                  </Label>
                  <HeroSelect
                    value={originNodeId}
                    onChange={(v) => setOriginNodeId(v)}
                    options={(matrix?.nodes || nodes).map((n) => ({
                      value: n.id,
                      label: `${n.status === 'online' ? '●' : '○'} ${n.name} (${n.public_ip || n.id})`,
                    }))}
                  />
                </div>

                {frontMode === 'single_front' ? (
                  <div>
                    <Label className="block text-[11px] text-[var(--text-muted)] mb-1">
                      {t('当前配置的前置入口节点 (B / C)', 'Front Entry Node (B / C)')}
                    </Label>
                    {fronts.length > 0 ? (
                      <HeroSelect
                        value={selectedFrontId}
                        onChange={setSelectedFrontId}
                        options={fronts.map((f) => ({
                          value: f.id,
                          label: `${f.status === 'online' ? '●' : '○'} ${f.name} (${f.public_ip || f.id})`,
                        }))}
                      />
                    ) : (
                      <div className="panel-surface px-3 py-1.5 text-[11px] text-[var(--text-muted)]">
                        {t('暂无其他节点可作为前置入口，请先在「节点」接入节点 B / C。', 'Enroll nodes B / C in Nodes first.')}
                      </div>
                    )}
                  </div>
                ) : (
                  <div>
                    <Label className="block text-[11px] text-[var(--text-muted)] mb-1">
                      {t('勾选参与负载均衡的前置节点 (可多选 B, C...)', 'Select Front Nodes (B, C...)')}
                    </Label>
                    <div className="flex flex-wrap gap-2 panel-surface p-2">
                      {fronts.length === 0 && (
                        <span className="text-[11px] text-[var(--text-muted)]">
                          {t('暂无前置节点，请先在「节点」接入', 'No remote nodes available')}
                        </span>
                      )}
                      {fronts.map((f) => (
                        <HeroCheckbox
                          key={f.id}
                          checked={!!frontMultiChecked[f.id]}
                          onChange={(chk) => setFrontMultiChecked((prev) => ({ ...prev, [f.id]: chk }))}
                          label={
                            <span className="mono text-[11px] flex items-center gap-1">
                              <StatusDot ok={f.status === 'online'} />
                              <span>{f.name}</span>
                            </span>
                          }
                        />
                      ))}
                    </div>
                  </div>
                )}
              </div>
            </Card>

            <div className="flex-1 min-h-0 grid grid-cols-1 xl:grid-cols-3 gap-3">
              <ViewportCard
                className="xl:col-span-2 min-h-[260px] xl:min-h-0"
                header={
                  <>
                    <span className="font-semibold text-[12px]">
                      {t('源站暴露端口自助勾选清单', 'Origin Exposed Ports Checkboxes')} ({exposed.length})
                    </span>
                    <span className="mono text-[11px] text-[var(--text-muted)]">
                      {matrix?.target_online ? t('● 源站实时扫描已连接', '● Live port scan ready') : t('○ 源站离线', '○ Origin offline')}
                    </span>
                  </>
                }
              >
                <div className="table-wrap">
                  <table className="panel-table">
                    <thead>
                      <tr>
                        <th className="w-12">{t('启用', 'On')}</th>
                        <th>{t('源站端口', 'Origin Port')}</th>
                        <th>{t('服务 / 进程', 'Service / Process')}</th>
                        <th>{t('监听范围', 'Scope')}</th>
                        <th>{t('前置映射端口', 'Front Port')}</th>
                        <th>{t('协议', 'Proto')}</th>
                        <th>{t('前置状态', 'Status')}</th>
                      </tr>
                    </thead>
                    <tbody>
                      {exposed.length === 0 && (
                        <tr>
                          <td colSpan={7} className="text-center text-[var(--text-subtle)] py-12">
                            {t('未探测到源站暴露端口，请检查源站是否在线并点击「刷新扫描端口」', 'No exposed ports found on origin node')}
                          </td>
                        </tr>
                      )}
                      {exposed.map((p) => {
                        const chk = portChecks[p.port] || {
                          checked: false,
                          listenPort: p.port,
                          protocol: p.protocols.includes('UDP') && p.protocols.includes('TCP') ? 'TCP+UDP' : p.protocols[0] || 'TCP',
                        }
                        const conflict = occupiedSet.has(chk.listenPort)
                        const activeForPort = (ruleMapByPort.get(p.port) || []).filter((r) =>
                          frontMode === 'single_front' ? r.entry_node_id === selectedFrontId : true,
                        )
                        return (
                          <tr key={p.port}>
                            <td>
                              <HeroCheckbox
                                checked={chk.checked}
                                onChange={(c) => {
                                  if (isViewer) return
                                  setPortChecks((prev) => ({
                                    ...prev,
                                    [p.port]: { ...chk, checked: c },
                                  }))
                                }}
                              />
                            </td>
                            <td className="mono font-semibold">:{p.port}</td>
                            <td className="text-[11px]">
                              <div className="font-medium mono">{(p.labels && p.labels.join(' · ')) || p.process || '-'}</div>
                              {p.is_panel_internal && (
                                <span className="text-[10px] text-[var(--text-subtle)]">{t('面板端口', 'Panel Port')}</span>
                              )}
                            </td>
                            <td className="mono text-[11px]">
                              <Chip size="sm" variant="soft" className="mono text-[10px]">
                                {p.bind_scope === 'loopback'
                                  ? '127.0.0.1 (wg0桥接)'
                                  : p.bind_scope === 'private'
                                    ? t('内网', 'Private')
                                    : t('公网', 'Public')}
                              </Chip>
                            </td>
                            <td>
                              <div className="flex items-center gap-1.5">
                                <Input
                                  type="number"
                                  disabled={isViewer}
                                  className="mono h-7 w-24"
                                  value={String(chk.listenPort)}
                                  onChange={(e) =>
                                    setPortChecks((prev) => ({
                                      ...prev,
                                      [p.port]: { ...chk, listenPort: Number(e.target.value) || p.port },
                                    }))
                                  }
                                />
                                {conflict && (
                                  <span className="mono text-[10px] text-amber-600 whitespace-nowrap" title={t('前置本机原生服务已占用该端口，建议改用其他映射端口如 22022', 'Port already occupied on front node')}>
                                    [!] {t('冲突', 'Busy')}
                                  </span>
                                )}
                              </div>
                            </td>
                            <td>
                              {isViewer ? (
                                <span className="mono text-[11px]">{chk.protocol}</span>
                              ) : (
                                <HeroSelect
                                  size="sm"
                                  className="w-28"
                                  value={chk.protocol}
                                  onChange={(v) =>
                                    setPortChecks((prev) => ({
                                      ...prev,
                                      [p.port]: { ...chk, protocol: v },
                                    }))
                                  }
                                  options={[
                                    { value: 'TCP', label: 'TCP' },
                                    { value: 'UDP', label: 'UDP' },
                                    { value: 'TCP+UDP', label: 'TCP+UDP' },
                                  ]}
                                />
                              )}
                            </td>
                            <td className="mono text-[11px]">
                              {activeForPort.length === 0 ? (
                                <span className="text-[var(--text-subtle)]">-</span>
                              ) : (
                                activeForPort.map((rl) => (
                                  <div key={rl.id} className="flex items-center gap-1">
                                    <StatusDot
                                      ok={rl.runtime_status === 'active'}
                                      warn={rl.runtime_status === 'error' || rl.runtime_status === 'pending_sync'}
                                    />
                                    <span>
                                      {nodeMap.get(rl.entry_node_id)?.name || rl.entry_node_id}:
                                      {rl.runtime_status || 'active'}
                                    </span>
                                  </div>
                                ))
                              )}
                            </td>
                          </tr>
                        )
                      })}
                    </tbody>
                  </table>
                </div>
              </ViewportCard>

              <ViewportCard
                className="min-h-[260px] xl:min-h-0"
                bodyClassName="p-3.5 space-y-3"
                header={
                  <div className="flex flex-wrap items-center justify-between gap-2 w-full">
                    <span className="font-semibold text-[12px]">{t('前置多入口负载均衡矩阵', 'Front LB Endpoints')}</span>
                    {!isViewer && (
                      <div className="flex gap-1.5">
                        <Button
                          size="sm"
                          variant="outline"
                          isDisabled={probing || (matrix?.checked_rules || []).length === 0}
                          onPress={async () => {
                            setProbing(true)
                            try {
                              const res = await api<ProbeResultItem[]>('/api/v1/forwards/probe', {
                                method: 'POST',
                                nodeId: 'local',
                                body: JSON.stringify({ target_node_id: originNodeId }),
                              })
                              const mp: Record<string, ProbeResultItem> = {}
                              ;(res || []).forEach((it) => { mp[it.rule_id] = it })
                              setProbeResults(mp)
                            } finally {
                              setProbing(false)
                            }
                          }}
                        >
                          {probing ? t('测活中...', 'Probing...') : t('一键测活', 'Probe All')}
                        </Button>
                        <Button
                          size="sm"
                          variant="outline"
                          onPress={async () => {
                            const accs = await api<{ id: string; name: string; provider: string }[]>('/api/v1/dns/accounts', {
                              nodeId: 'local',
                              silentError: true,
                            }).catch(() => [])
                            setDnsAccounts(accs || [])
                            if (accs && accs.length > 0 && !dnsAccId) {
                              setDnsAccId(accs[0].id)
                              const zs = await api<{ id: string; name: string }[]>(`/api/v1/dns/accounts/${accs[0].id}/zones`, {
                                nodeId: 'local',
                                silentError: true,
                              }).catch(() => [])
                              setDnsZones(zs || [])
                              if (zs && zs.length > 0) setDnsDomain(zs[0].name)
                            }
                            setDnsLBOpen(true)
                          }}
                        >
                          {t('DNS 轮询', 'DNS LB')}
                        </Button>
                      </div>
                    )}
                  </div>
                }
              >
                {Array.from(ruleMapByPort.entries()).length === 0 ? (
                  <div className="text-center text-[var(--text-subtle)] py-12 text-[12px] mono">
                    {t('在左侧勾选端口并保存后，将在此汇聚 B / C 等多入口访问地址', 'Check ports and save to view multi-front endpoints')}
                  </div>
                ) : (
                  Array.from(ruleMapByPort.entries())
                    .sort((a, b) => a[0] - b[0])
                    .map(([tPort, rls]) => {
                      const endpoints = rls.map((rl) => {
                        const nd = nodeMap.get(rl.entry_node_id)
                        return `${nd?.public_ip || rl.entry_node_id}:${rl.listen_port}`
                      })
                      return (
                        <div key={tPort} className="panel-surface p-2.5 space-y-2">
                          <div className="flex items-center justify-between gap-2">
                            <span className="mono font-semibold text-[12px]">
                              {t('源站', 'Origin')} :{tPort} ({rls.length} {t('个入口', 'fronts')})
                            </span>
                            <Button
                              size="sm"
                              variant="outline"
                              onPress={async () => {
                                await copyText(endpoints.join(','))
                                toast(t('已复制多节点入口列表', 'Copied multi-front endpoints'))
                              }}
                            >
                              {t('复制多入口', 'Copy All')}
                            </Button>
                          </div>
                          <div className="space-y-1">
                            {rls.map((rl) => {
                              const nd = nodeMap.get(rl.entry_node_id)
                              const pr = probeResults[rl.id]
                              return (
                                <div key={rl.id} className="flex items-center justify-between gap-2 text-[11px] mono border-t border-[var(--border)]/60 pt-1">
                                  <span className="flex items-center gap-1.5 truncate">
                                    <StatusDot
                                      ok={pr ? pr.reachable : rl.runtime_status === 'active'}
                                      warn={pr ? !pr.reachable : rl.runtime_status === 'error'}
                                    />
                                    <span className="truncate">
                                      {nd?.name || rl.entry_node_id} ({nd?.public_ip || '-'}:{rl.listen_port})
                                    </span>
                                  </span>
                                  <span className="text-[var(--text-muted)] shrink-0">
                                    {pr
                                      ? pr.reachable
                                        ? `${pr.latency_ms}ms`
                                        : 'ERR'
                                      : `${fmtBytes(rl.rx_bytes + rl.tx_bytes)}`}
                                  </span>
                                </div>
                              )
                            })}
                          </div>
                        </div>
                      )
                    })
                )}
              </ViewportCard>
            </div>
          </div>
        )
      })()}

      {tab === 'wg' && (
        <div className="flex-1 min-h-0 flex flex-col gap-3">
          <Card className="shrink-0 bg-[var(--bg-elevated)] border border-[var(--border)] rounded-2xl p-3.5 flex flex-row flex-wrap items-center justify-between gap-2 text-[12px] mono shadow-xs">
            <div className="flex flex-wrap items-center gap-4">
              <span>
                {t('接口:', 'Interface:')} <strong>{wgCfg?.interface || 'wg0'}</strong>
              </span>
              <span>{t('内网段:', 'CIDR:')} {wgCfg?.cidr || '10.66.0.0/24'}</span>
              <span>{t('UDP 监听:', 'UDP Port:')} :{wgCfg?.listen_port || 51820}</span>
              <span>MTU: {wgCfg?.mtu || 1420}</span>
            </div>
            <Chip size="sm" variant="soft" className="mono gap-1.5">
              <StatusDot ok={wgCfg?.enabled} />
              <span>{wgCfg?.enabled ? t('Mesh 已激活', 'Mesh Active') : t('未激活', 'Inactive')}</span>
            </Chip>
          </Card>

          <ViewportCard>
            <div className="table-wrap">
              <table className="panel-table">
                <thead>
                  <tr>
                    <th>{t('Peer 名称', 'Peer Name')}</th>
                    <th>{t('类型')}</th>
                    <th>{t('虚拟内网 IP', 'Overlay IP')}</th>
                    <th>{t('公网 Endpoint', 'Endpoint')}</th>
                    <th>{t('公钥', 'Public Key')}</th>
                    {!isViewer && <th className="text-right">{t('操作')}</th>}
                  </tr>
                </thead>
                <tbody>
                  {wgPeers.length === 0 && (
                    <tr>
                      <td colSpan={isViewer ? 5 : 6} className="text-center text-[var(--text-subtle)] py-12">
                        {t('暂无 WireGuard Peer', 'No WireGuard peers')}
                      </td>
                    </tr>
                  )}
                  {wgPeers.map((p) => (
                    <tr key={p.id}>
                      <td className="mono font-medium">{p.name}</td>
                      <td className="mono">{p.peer_type}</td>
                      <td className="mono font-semibold">{p.overlay_ip}</td>
                      <td className="mono text-[var(--text-muted)]">{p.endpoint || 'NAT / Relay'}</td>
                      <td className="mono text-[11px] text-[var(--text-subtle)]">{p.public_key.slice(0, 18)}...</td>
                      {!isViewer && (
                        <td className="text-right whitespace-nowrap">
                          <div className="inline-flex items-center gap-1">
                            {p.peer_type === 'client' && (
                              <Button
                                size="sm"
                                variant="primary"
                                onPress={async () => {
                                  const res = await api<{ conf: string; qr_matrix?: boolean[][] }>(`/api/v1/wg/clients/${p.id}/export`)
                                  setExportConf(res)
                                }}
                              >
                                {t('导出 .conf', 'Export .conf')}
                              </Button>
                            )}
                            {p.peer_type !== 'node' && (
                              <Button
                                size="sm"
                                variant="outline"
                                onPress={() => {
                                  confirm({
                                    title: t('移除 WireGuard 客户端', 'Remove WireGuard Peer'),
                                    message: t('确认移除客户端「{name}」({ip})？该客户端将无法继续接入 wg0 Mesh。', 'Remove WireGuard peer "{name}" ({ip})?', { name: p.name, ip: p.overlay_ip }),
                                    danger: true,
                                    onConfirm: async () => {
                                      await api(`/api/v1/wg/clients/${p.id}`, { method: 'DELETE' })
                                      toast(t('已移除 Peer', 'Peer removed'))
                                      load()
                                    },
                                  })
                                }}
                              >
                                {t('移除')}
                              </Button>
                            )}
                          </div>
                        </td>
                      )}
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </ViewportCard>
        </div>
      )}

      {/* Forwards Tab */}
      {tab === 'forward' && (
        <ViewportCard>
          <div className="table-wrap">
            <table className="panel-table">
              <thead>
                <tr>
                  <th>{t('入口节点', 'Entry Node')}</th>
                  <th>{t('监听端口', 'Listen')}</th>
                  <th>{t('协议', 'Proto')}</th>
                  <th>{t('目标节点', 'Target Node')}</th>
                  <th>{t('目标地址', 'Target Addr')}</th>
                  <th>{t('流量 (RX / TX)', 'Traffic (RX / TX)')}</th>
                  <th>{t('备注')}</th>
                  <th>{t('状态')}</th>
                  {!isViewer && <th className="text-right">{t('操作')}</th>}
                </tr>
              </thead>
              <tbody>
                {forwards.length === 0 && (
                  <tr>
                    <td colSpan={isViewer ? 8 : 9} className="text-center text-[var(--text-subtle)] py-12">
                      {t('暂无端口转发规则，支持任意节点转发到任意节点 (自动穿透 wg0)', 'No forwarding rules. Relay traffic across any nodes over wg0.')}
                    </td>
                  </tr>
                )}
                {forwards.map((f) => (
                  <tr key={f.id}>
                    <td className="mono font-medium">{f.entry_node_id}</td>
                    <td className="mono font-semibold">:{f.listen_port}</td>
                    <td className="mono">{f.protocol}</td>
                    <td className="mono">{f.target_node_id}</td>
                    <td className="mono">{f.target_addr}</td>
                    <td className="mono text-[11px] text-[var(--text-muted)]">
                      {fmtBytes(f.rx_bytes)} / {fmtBytes(f.tx_bytes)}
                    </td>
                    <td className="text-[var(--text-muted)]">{f.remark || '-'}</td>
                    <td className="mono">
                      <StatusDot
                        ok={f.enabled && f.runtime_status !== 'error' && f.runtime_status !== 'pending_sync'}
                        warn={f.runtime_status === 'error' || f.runtime_status === 'pending_sync'}
                      />{' '}
                      {!f.enabled
                        ? t('已停用', 'Stopped')
                        : f.runtime_status === 'error'
                          ? t('异常', 'Error')
                          : f.runtime_status === 'pending_sync'
                            ? t('待同步', 'Pending')
                            : t('运行中', 'Active')}
                    </td>
                    {!isViewer && (
                      <td className="text-right whitespace-nowrap">
                        <div className="inline-flex items-center gap-1">
                          <Button
                            size="sm"
                            variant="outline"
                            onPress={() => {
                              setEditingFwdId(f.id)
                              setFEntry(f.entry_node_id)
                              setFPort(f.listen_port)
                              setFProto(f.protocol)
                              setFTargetNode(f.target_node_id || 'local')
                              setFTargetAddr(f.target_addr)
                              setFAutoFW(f.auto_firewall)
                              setFRemark(f.remark || '')
                              setFwRuleModal(true)
                            }}
                          >
                            {t('编辑', 'Edit')}
                          </Button>
                          <Button
                            size="sm"
                            variant="outline"
                            onPress={async () => {
                              await api(`/api/v1/forwards/${f.id}/toggle`, { method: 'POST' })
                              toast(t('已切换转发状态', 'Forward status toggled'))
                              load()
                            }}
                          >
                            {f.enabled ? t('停用') : t('启用')}
                          </Button>
                          <Button
                            size="sm"
                            variant="outline"
                            onPress={() => setDelForward(f)}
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

      {/* Firewall Tab */}
      {tab === 'firewall' && (
        <div className="flex-1 min-h-0 flex flex-col gap-3">
          {!isViewer && fwPending && (
            <Card className="shrink-0 bg-[var(--danger-bg)] border border-[var(--danger-border)] rounded-2xl p-3 flex flex-row flex-wrap items-center justify-between gap-3">
              <span className="text-[12px] font-medium" style={{ color: 'var(--danger-text)' }}>
                {t('[!] 防火墙刚启用，若 15 秒内未确认连通性将自动回滚保护规则防失联！', '[!] Firewall enabled. Confirm connectivity within 15s or rules will auto-rollback.')}
              </span>
              <div className="flex gap-2">
                <Button
                  size="sm"
                  variant="outline"
                  onPress={() => {
                    confirm({
                      title: t('回滚防火墙规则', 'Rollback Firewall'),
                      message: t('确认立即恢复启用前的防火墙保护规则？', 'Roll back firewall rules to previous state?'),
                      danger: true,
                      onConfirm: async () => {
                        await api('/api/v1/firewall/rollback', { method: 'POST' })
                        toast(t('已手动回滚旧规则', 'Rolled back firewall rules'))
                        load()
                      },
                    })
                  }}
                >
                  {t('立即回滚', 'Rollback Now')}
                </Button>
                <Button
                  size="sm"
                  variant="primary"
                  onPress={async () => {
                    await api('/api/v1/firewall/confirm', { method: 'POST' })
                    toast(t('已确认防火墙规则生效', 'Firewall confirmed'))
                    load()
                  }}
                >
                  {t('确认连接正常', 'Confirm Lock-In')}
                </Button>
              </div>
            </Card>
          )}

          <div className="flex-1 min-h-0 grid grid-cols-1 lg:grid-cols-2 gap-3">
            <ViewportCard
              className="min-h-[240px] lg:min-h-0"
              header={<span className="text-[12px] font-semibold">{t('防火墙放行 / 封禁规则', 'Firewall Rules')}</span>}
            >
              <div className="table-wrap">
                <table className="panel-table">
                  <thead>
                    <tr>
                      <th>{t('动作', 'Action')}</th>
                      <th>{t('协议', 'Proto')}</th>
                      <th>{t('端口', 'Port')}</th>
                      <th>{t('来源 IP', 'Source IP')}</th>
                      <th>{t('说明', 'Note')}</th>
                      {!isViewer && <th className="text-right">{t('操作')}</th>}
                    </tr>
                  </thead>
                  <tbody>
                    {fwRules.length === 0 && (
                      <tr>
                        <td colSpan={isViewer ? 5 : 6} className="text-center text-[var(--text-subtle)] py-10">
                          {t('当前未配置自定义规则', 'No custom rules')}
                        </td>
                      </tr>
                    )}
                    {fwRules.map((r) => (
                      <tr key={r.id}>
                        <td className="mono font-semibold">{r.action}</td>
                        <td className="mono">{r.proto}</td>
                        <td className="mono">{r.port}</td>
                        <td className="mono text-[var(--text-muted)]">{r.source || '0.0.0.0/0'}</td>
                        <td className="text-[var(--text-muted)]">{r.note || '-'}</td>
                        {!isViewer && (
                          <td className="text-right whitespace-nowrap">
                            <Button
                              size="sm"
                              variant="outline"
                              onPress={() => setDelFwRule(r)}
                            >
                              {t('删除')}
                            </Button>
                          </td>
                        )}
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </ViewportCard>

            <ViewportCard
              className="min-h-[240px] lg:min-h-0"
              header={<span className="text-[12px] font-semibold">{t('当前系统监听端口', 'Listening Ports')}</span>}
            >
              <div className="table-wrap">
                <table className="panel-table">
                  <thead>
                    <tr>
                      <th>{t('协议', 'Proto')}</th>
                      <th>{t('监听地址', 'Address')}</th>
                      <th>{t('端口', 'Port')}</th>
                      <th>{t('关联进程', 'Process')}</th>
                    </tr>
                  </thead>
                  <tbody>
                    {ports.slice(0, 40).map((p, idx) => (
                      <tr key={idx}>
                        <td className="mono uppercase">{p.proto}</td>
                        <td className="mono">{p.addr}</td>
                        <td className="mono font-semibold">{p.port}</td>
                        <td className="mono text-[var(--text-muted)]">{p.proc || '-'}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </ViewportCard>
          </div>
        </div>
      )}

      </>
      )}

      {deploySSHModal && (
        <Modal title={t('SSH 一键部署节点并加入 wg0 组网', 'SSH Deploy Agent & WireGuard Mesh')} onClose={() => setDeploySSHModal(false)} widthClass="max-w-md">
          <div className="space-y-3">
            <Input className="mono h-8 w-full" placeholder={t('远端服务器公网 IP', 'Remote Server IP')} value={sshHost} onChange={(e) => setSshHost(e.target.value)} />
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-2">
              <Input className="mono h-8 w-full" placeholder={t('SSH 端口 (22)', 'SSH Port (22)')} value={sshPort} onChange={(e) => setSshPort(e.target.value)} />
              <Input className="mono h-8 w-full" placeholder={t('用户名 (root)', 'User (root)')} value={sshUser} onChange={(e) => setSshUser(e.target.value)} />
            </div>
            <HeroTabs
              variant="secondary"
              value={sshAuthType}
              onChange={(k) => setSshAuthType(k as 'password' | 'key' | 'both')}
              items={[
                { key: 'password', label: t('仅密码', 'Password') },
                { key: 'key', label: t('仅密钥', 'Key') },
                { key: 'both', label: t('密码 + 密钥', 'Both') },
              ]}
            />
            {(sshAuthType === 'key' || sshAuthType === 'both') && (
              <div className="space-y-2">
                {sshKeys.length > 0 && (
                  <HeroSelect
                    value={sshKeyId || '__raw__'}
                    onChange={(v) => setSshKeyId(v === '__raw__' ? '' : v)}
                    options={[
                      ...sshKeys.map((k) => ({ value: k.id, label: `${k.name} (${k.algorithm})` })),
                      { value: '__raw__', label: t('-- 手动粘贴私钥 --', '-- Paste Private Key --') },
                    ]}
                  />
                )}
                {(!sshKeyId || sshKeys.length === 0) && (
                  <TextArea
                    aria-label="Private Key"
                    spellCheck={false}
                    className="mono w-full min-h-[90px] text-[11px]"
                    placeholder="-----BEGIN OPENSSH PRIVATE KEY-----"
                    value={sshPrivKey}
                    onChange={(e) => setSshPrivKey(e.target.value)}
                  />
                )}
              </div>
            )}
            {(sshAuthType === 'password' || sshAuthType === 'both') && (
              <Input type="password" className="mono h-8 w-full" placeholder={t('SSH 登录密码', 'SSH Password')} value={sshPass} onChange={(e) => setSshPass(e.target.value)} />
            )}
            <div className="flex justify-end gap-2">
              <Button size="sm" variant="outline" onPress={() => setDeploySSHModal(false)}>
                {t('取消')}
              </Button>
              <Button
                size="sm"
                variant="primary"
                onPress={async () => {
                  await api('/api/v1/wg/deploy-ssh', {
                    method: 'POST',
                    body: JSON.stringify({
                      host: sshHost.trim(),
                      port: sshPort,
                      username: sshUser,
                      auth_type: sshAuthType,
                      password: sshPass,
                      ssh_key_id: sshKeyId,
                      private_key: sshKeyId ? '' : sshPrivKey,
                    }),
                  })
                  toast(t('已提交一键 SSH 组网部署后台任务', 'SSH deployment task started'))
                  setDeploySSHModal(false)
                }}
              >
                {t('立即 SSH 部署并组网', 'Deploy via SSH')}
              </Button>
            </div>
          </div>
        </Modal>
      )}

      {clientModal && (
        <Modal title={t('新增管理员 WireGuard 客户端', 'Add Admin WireGuard Client')} onClose={() => setClientModal(false)} widthClass="max-w-sm">
          <div className="space-y-3">
            <Input className="h-8 w-full" placeholder={t('设备名称 e.g. Windows-PC', 'Device name e.g. Windows-PC')} value={clientName} onChange={(e) => setClientName(e.target.value)} />
            <div className="flex justify-end gap-2">
              <Button size="sm" variant="outline" onPress={() => setClientModal(false)}>
                {t('取消')}
              </Button>
              <Button
                size="sm"
                variant="primary"
                onPress={async () => {
                  await api('/api/v1/wg/clients', { method: 'POST', body: JSON.stringify({ name: clientName.trim() }) })
                  toast(t('已创建 WireGuard 客户端 Peer', 'WireGuard client peer created'))
                  setClientModal(false)
                  load()
                }}
              >
                {t('创建', 'Create')}
              </Button>
            </div>
          </div>
        </Modal>
      )}

      {exportConf && (
        <Modal title={t('WireGuard 客户端配置 (.conf)', 'WireGuard Config (.conf)')} onClose={() => setExportConf(null)} widthClass="max-w-md">
          <div className="space-y-3">
            {exportConf.qr_matrix && (
              <div className="flex justify-center p-2 panel-surface rounded-xl">
                <QrCodeSvg matrix={exportConf.qr_matrix} size={180} alt="WireGuard QR" />
              </div>
            )}
            <pre className="mono text-[11px] bg-[var(--surface)] border border-[var(--border)] rounded p-3 overflow-x-auto">{exportConf.conf}</pre>
            <div className="flex justify-end">
              <Button
                size="sm"
                variant="primary"
                onPress={async () => {
                  await copyText(exportConf.conf)
                  toast(t('配置已复制到剪贴板', 'Config copied to clipboard'))
                }}
              >
                {t('复制配置', 'Copy Config')}
              </Button>
            </div>
          </div>
        </Modal>
      )}

      {fwRuleModal && (
        <Modal
          title={editingFwdId ? t('编辑端口转发规则', 'Edit Port Forward') : t('新建端口转发 (任意节点 → 任意节点)', 'New Port Forward (Any → Any Node)')}
          onClose={() => setFwRuleModal(false)}
          widthClass="max-w-md"
        >
          <div className="space-y-3">
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-2">
              <div>
                <Label className="block text-[11px] text-[var(--text-muted)] mb-1">{t('入口节点', 'Entry Node')}</Label>
                <HeroSelect
                  value={fEntry}
                  onChange={setFEntry}
                  options={nodes.map((n) => ({ value: n.id, label: n.name }))}
                />
              </div>
              <div>
                <Label className="block text-[11px] text-[var(--text-muted)] mb-1">{t('目标节点', 'Target Node')}</Label>
                <HeroSelect
                  value={fTargetNode}
                  onChange={setFTargetNode}
                  options={nodes.map((n) => ({ value: n.id, label: n.name }))}
                />
              </div>
            </div>
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-2">
              <Input type="number" className="mono h-8 w-full" placeholder={t('入口监听端口', 'Listen Port')} value={String(fPort)} onChange={(e) => setFPort(Number(e.target.value))} />
              <HeroSelect
                value={fProto}
                onChange={setFProto}
                options={[
                  { value: 'TCP+UDP', label: 'TCP+UDP' },
                  { value: 'TCP', label: 'TCP' },
                  { value: 'UDP', label: 'UDP' },
                ]}
              />
            </div>
            <Input className="mono h-8 w-full" placeholder={t('目标地址 e.g. 10.66.0.2:5432 或 127.0.0.1:8080', 'Target e.g. 10.66.0.2:5432 or 127.0.0.1:8080')} value={fTargetAddr} onChange={(e) => setFTargetAddr(e.target.value)} />
            <Input className="h-8 w-full" placeholder={t('备注')} value={fRemark} onChange={(e) => setFRemark(e.target.value)} />
            <HeroCheckbox checked={fAutoFW} onChange={setFAutoFW} label={t('自动在入口防火墙放行该监听端口', 'Auto-allow port in entry firewall')} />
            <div className="flex justify-end gap-2">
              <Button size="sm" variant="outline" onPress={() => setFwRuleModal(false)}>
                {t('取消')}
              </Button>
              <Button
                size="sm"
                variant="primary"
                onPress={async () => {
                  const body = JSON.stringify({
                    entry_node_id: fEntry,
                    listen_port: fPort,
                    protocol: fProto,
                    target_node_id: fTargetNode,
                    target_addr: fTargetAddr.trim(),
                    auto_firewall: fAutoFW,
                    remark: fRemark,
                  })
                  if (editingFwdId) {
                    await api(`/api/v1/forwards/${editingFwdId}`, { method: 'PUT', body })
                    toast(t('端口转发规则已更新并热重载', 'Forward rule updated'))
                  } else {
                    await api('/api/v1/forwards', { method: 'POST', body })
                    toast(t('端口转发规则已创建并启动', 'Forward rule started'))
                  }
                  setFwRuleModal(false)
                  setEditingFwdId(null)
                  load()
                }}
              >
                {editingFwdId ? t('保存并重载', 'Save & Reload') : t('确认启动', 'Create & Start')}
              </Button>
            </div>
          </div>
        </Modal>
      )}

      {addRuleModal && (
        <Modal title={t('添加防火墙规则', 'Add Firewall Rule')} onClose={() => setAddRuleModal(false)} widthClass="max-w-md">
          <div className="space-y-3">
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-2">
              <HeroSelect
                value={rAction}
                onChange={setRAction}
                options={[
                  { value: 'ACCEPT', label: t('ACCEPT (放行)', 'ACCEPT (Allow)') },
                  { value: 'DROP', label: t('DROP (封禁)', 'DROP (Block)') },
                ]}
              />
              <HeroSelect
                value={rProto}
                onChange={setRProto}
                options={[
                  { value: 'TCP', label: 'TCP' },
                  { value: 'UDP', label: 'UDP' },
                  { value: 'TCP+UDP', label: 'TCP+UDP' },
                ]}
              />
            </div>
            <Input className="mono h-8 w-full" placeholder={t('端口或范围 e.g. 443 或 8000-8100', 'Port or range e.g. 443 or 8000-8100')} value={rPort} onChange={(e) => setRPort(e.target.value)} />
            <Input className="mono h-8 w-full" placeholder={t('来源 IP (留空表示全部)', 'Source IP (blank = any)')} value={rSource} onChange={(e) => setRSource(e.target.value)} />
            <Input className="h-8 w-full" placeholder={t('备注')} value={rNote} onChange={(e) => setRNote(e.target.value)} />
            <div className="flex justify-end gap-2">
              <Button size="sm" variant="outline" onPress={() => setAddRuleModal(false)}>
                {t('取消')}
              </Button>
              <Button
                size="sm"
                variant="primary"
                onPress={async () => {
                  await api('/api/v1/firewall/rules', {
                    method: 'POST',
                    body: JSON.stringify({ action: rAction, proto: rProto, port: rPort.trim(), source: rSource.trim(), note: rNote }),
                  })
                  toast(t('防火墙规则已写入', 'Firewall rule added'))
                  setAddRuleModal(false)
                  load()
                }}
              >
                {t('添加规则', 'Add Rule')}
              </Button>
            </div>
          </div>
        </Modal>
      )}

      {dnsLBOpen && (
        <Modal title={t('同步前置节点到 DNS 轮询负载均衡 (多 A 记录)', 'Sync Front Nodes to DNS Round-Robin LB')} onClose={() => setDnsLBOpen(false)} widthClass="max-w-md">
          <div className="space-y-3">
            <p className="text-[11px] text-[var(--text-muted)]">
              {t(
                '将所选前置节点 (B、C...) 的公网 IP 一键写入同一子域名的多条 A 记录，客户端访问该域名时自动均衡分发至各前置节点。',
                'Creates multiple A records pointing to your active front nodes for round-robin DNS load balancing.',
              )}
            </p>
            <div>
              <Label className="block text-[11px] text-[var(--text-muted)] mb-1">{t('DNS 接口账号', 'DNS Account')}</Label>
              {dnsAccounts.length > 0 ? (
                <HeroSelect
                  value={dnsAccId}
                  onChange={async (id) => {
                    setDnsAccId(id)
                    const zs = await api<{ id: string; name: string }[]>(`/api/v1/dns/accounts/${id}/zones`, {
                      nodeId: 'local',
                      silentError: true,
                    }).catch(() => [])
                    setDnsZones(zs || [])
                    if (zs && zs.length > 0) setDnsDomain(zs[0].name)
                  }}
                  options={dnsAccounts.map((a) => ({ value: a.id, label: `${a.name} (${a.provider})` }))}
                />
              ) : (
                <div className="panel-surface p-2 text-[11px] text-[var(--text-muted)]">
                  {t('暂无 DNS 接口账号，请先在「网站 → DNS 解析与接口」添加 Cloudflare / DNSPod / 阿里云凭据。', 'Add a DNS account in Websites first.')}
                </div>
              )}
            </div>
            <div>
              <Label className="block text-[11px] text-[var(--text-muted)] mb-1">{t('主域名', 'Domain')}</Label>
              {dnsZones.length > 0 ? (
                <HeroSelect value={dnsDomain} onChange={setDnsDomain} options={dnsZones.map((z) => ({ value: z.name, label: z.name }))} />
              ) : (
                <Input className="mono w-full h-8" placeholder="example.com" value={dnsDomain} onChange={(e) => setDnsDomain(e.target.value)} />
              )}
            </div>
            <div className="grid grid-cols-2 gap-2">
              <div>
                <Label className="block text-[11px] text-[var(--text-muted)] mb-1">{t('主机记录', 'Subdomain')}</Label>
                <Input className="mono w-full h-8" placeholder="db" value={dnsSub} onChange={(e) => setDnsSub(e.target.value)} />
              </div>
              <div>
                <Label className="block text-[11px] text-[var(--text-muted)] mb-1">TTL (s)</Label>
                <Input type="number" className="mono w-full h-8" value={dnsTTL} onChange={(e) => setDnsTTL(e.target.value)} />
              </div>
            </div>
            <HeroCheckbox checked={dnsProxied} onChange={setDnsProxied} label={t('Cloudflare 代理 (仅 HTTP/HTTPS 反代适用)', 'Cloudflare Proxied')} />
            <Button
              size="sm"
              variant="primary"
              fullWidth
              isDisabled={!dnsAccId || !dnsDomain.trim()}
              onPress={async () => {
                const entryIds = (matrix?.front_nodes || []).filter((f) => frontMultiChecked[f.id]).map((f) => f.id)
                const res = await api<{ fqdn: string; ips: string[] }>('/api/v1/forwards/dns-lb', {
                  method: 'POST',
                  nodeId: 'local',
                  body: JSON.stringify({
                    dns_account_id: dnsAccId,
                    domain: dnsDomain.trim(),
                    record_name: dnsSub.trim() || '@',
                    entry_node_ids: entryIds.length > 0 ? entryIds : (matrix?.front_nodes || []).map((f) => f.id),
                    ttl: Number(dnsTTL) || 60,
                    proxied: dnsProxied,
                  }),
                })
                toast(t('已同步 {n} 条 A 记录到 {fqdn}', 'Synced {n} A records to {fqdn}', { n: res.ips?.length || 0, fqdn: res.fqdn }))
                setDnsLBOpen(false)
              }}
            >
                {t('一键同步多节点 DNS 轮询', 'Sync Multi-Node DNS Records')}
              </Button>
            </div>
          </Modal>
        )}

      <ConfirmDialog
        open={!!delForward}
        danger
        title={t('删除端口转发规则', 'Delete Port Forward')}
        message={t('确认删除端口转发规则 :{port} ({proto})？', 'Delete port forward :{port} ({proto})?', {
          port: delForward?.listen_port || 0,
          proto: delForward?.protocol || '',
        })}
        onCancel={() => setDelForward(null)}
        onConfirm={async () => {
          if (!delForward) return
          await api(`/api/v1/forwards/${delForward.id}`, { method: 'DELETE', confirm: true })
          toast(t('已删除转发规则', 'Forward deleted'))
          setDelForward(null)
          load()
        }}
      />

      <ConfirmDialog
        open={!!delFwRule}
        danger
        title={t('删除防火墙规则', 'Delete Firewall Rule')}
        message={t('确认移除防火墙规则 ({action} {proto}/{port})？', 'Remove firewall rule ({action} {proto}/{port})?', {
          action: delFwRule?.action || '',
          proto: delFwRule?.proto || '',
          port: delFwRule?.port || '',
        })}
        onCancel={() => setDelFwRule(null)}
        onConfirm={async () => {
          if (!delFwRule) return
          await api(`/api/v1/firewall/rules?id=${encodeURIComponent(delFwRule.id)}`, { method: 'DELETE', confirm: true })
          toast(t('已删除规则', 'Rule deleted'))
          setDelFwRule(null)
          load()
        }}
      />
      {confirmDialog}
    </PageShell>
  )
}
