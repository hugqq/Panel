import { useEffect, useState } from 'react'
import { Button, Card, Chip, Input, Label, TextArea } from '@heroui/react'
import { Server, Terminal } from 'lucide-react'
import { api, copyText, fmtBps, fmtTime, getActiveNodeId, getCached, setActiveNodeId } from '../lib/api'
import { useVisibilityInterval } from '../hooks/useVisibilityInterval'
import { useI18n } from '../lib/i18n'
import { useHashTab, navigateTo } from '../lib/nav'
import { NodeFlagIcon } from '../components/CountryFlag'
import {
  ConfirmDialog,
  HeroCheckbox,
  HeroProgress,
  HeroSelect,
  HeroTabs,
  LoadingCard,
  Modal,
  PageShell,
  PageToolbar,
  StatusDot,
  ViewportCard,
} from '../components/UiPrimitives'

interface NodeOverview {
  id: string
  name: string
  is_local: boolean
  public_ip: string
  region_mode: string
  os: string
  arch: string
  kernel_version: string
  agent_version: string
  status: string
  latency_ms: number
  tags: string[]
  last_seen_at: number
  cpu_pct: number
  mem_pct: number
  disk_pct: number
  load1: number
  net_rx_bps: number
  net_tx_bps: number
  uptime_text: string
  country_code?: string
  country_name?: string
}

interface BatchExecRes {
  node_id: string
  node_name: string
  ok: boolean
  exit_code: number
  output: string
  duration_ms: number
}

interface BatchFileRes {
  node_id: string
  ok: boolean
  error?: string
}

export function NodesView({
  toast,
  role = 'admin',
  onOpenTerminal,
}: {
  toast: (m: string, err?: boolean) => void
  role?: 'admin' | 'viewer'
  onOpenTerminal?: () => void
}) {
  const { t } = useI18n()
  const isViewer = role === 'viewer'
  const [tab, setTab] = useHashTab<'wall' | 'batch' | 'enroll'>('wall', ['wall', 'batch', 'enroll'])
  const cached = getCached<NodeOverview[]>('/api/v1/nodes/overview', 'local')
  const [nodes, setNodes] = useState<NodeOverview[]>(() => cached || [])
  const [loaded, setLoaded] = useState(() => Boolean(cached))
  const [tagFilter, setTagFilter] = useState('__all__')
  const [geoProvider, setGeoProvider] = useState('ipinfo')

  const [editNode, setEditNode] = useState<NodeOverview | null>(null)
  const [eName, setEName] = useState('')
  const [eIP, setEIP] = useState('')
  const [eRegion, setERegion] = useState('inherit')
  const [eTags, setETags] = useState('')

  const [addModal, setAddModal] = useState(false)
  const [nName, setNName] = useState('')
  const [nIP, setNIP] = useState('')
  const [installCmd, setInstallCmd] = useState('')
  const [delNode, setDelNode] = useState<NodeOverview | null>(null)

  const [sshModal, setSshModal] = useState(false)
  const [sshHost, setSshHost] = useState('')
  const [sshPort, setSshPort] = useState('22')
  const [sshUser, setSshUser] = useState('root')
  const [sshAuthType, setSshAuthType] = useState<'password' | 'key' | 'both'>('password')
  const [sshPass, setSshPass] = useState('')
  const [sshKeys, setSshKeys] = useState<{ id: string; name: string; algorithm: string }[]>([])
  const [sshKeyId, setSshKeyId] = useState('')
  const [sshPrivKey, setSshPrivKey] = useState('')

  const [selectedIds, setSelectedIds] = useState<Record<string, boolean>>({ local: true })
  const [batchCmd, setBatchCmd] = useState('uname -a && uptime')
  const [snippets, setSnippets] = useState<{ id: string; name: string; category: string; content: string }[]>([])
  const [batchRunning, setBatchRunning] = useState(false)
  const [batchResults, setBatchResults] = useState<BatchExecRes[]>([])
  const [pushPath, setPushPath] = useState('/tmp/panel-script.sh')
  const [pushContent, setPushContent] = useState('#!/usr/bin/env bash\necho "hello from panel"\n')
  const [pushResults, setPushResults] = useState<BatchFileRes[]>([])
  const [rotateTarget, setRotateTarget] = useState<NodeOverview | null>(null)
  const [rotatedTokenRes, setRotatedTokenRes] = useState<{ name: string; token: string; install_cmd?: string } | null>(null)

  const load = async (silent = false) => {
    try {
      const list = await api<NodeOverview[]>('/api/v1/nodes/overview', { nodeId: 'local', silentError: silent })
      setNodes(list || [])
      setLoaded(true)
    } catch {
      setLoaded(true)
    }
  }

  useEffect(() => {
    if (isViewer && (tab === 'batch' || tab === 'enroll')) {
      setTab('wall')
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [isViewer, tab])

  useEffect(() => {
    load(false)
    if (!isViewer) {
      api<{ id: string; name: string; category: string; content: string }[]>('/api/v1/snippets', {
        nodeId: 'local',
        silentError: true,
      })
        .then((d) => setSnippets(d || []))
        .catch(() => {})
      api<Record<string, string>>('/api/v1/settings', { nodeId: 'local', silentError: true })
        .then((st) => {
          if (st?.geoip_provider) setGeoProvider(st.geoip_provider)
        })
        .catch(() => {})
    }
    const applyDraft = () => {
      const draft = sessionStorage.getItem('panel:batch-cmd-draft')
      if (draft) {
        sessionStorage.removeItem('panel:batch-cmd-draft')
        setBatchCmd(draft)
      }
    }
    applyDraft()
    const onUpdated = () => load(true)
    window.addEventListener('panel:nodes-updated', onUpdated)
    window.addEventListener('panel:batch-cmd-draft', applyDraft)
    return () => {
      window.removeEventListener('panel:nodes-updated', onUpdated)
      window.removeEventListener('panel:batch-cmd-draft', applyDraft)
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [])

  useVisibilityInterval(() => load(true), 6000)

  const allTags = Array.from(new Set(nodes.flatMap((n) => n.tags || [])))
  const visibleNodes = nodes.filter((n) => tagFilter === '__all__' || (n.tags || []).includes(tagFilter))

  const onlineCount = nodes.filter((n) => n.status === 'online').length
  const avgCpu = nodes.length > 0 ? nodes.reduce((s, n) => s + (n.cpu_pct || 0), 0) / nodes.length : 0
  const avgMem = nodes.length > 0 ? nodes.reduce((s, n) => s + (n.mem_pct || 0), 0) / nodes.length : 0

  const switchToNode = (n: NodeOverview) => {
    setActiveNodeId(n.id)
    window.dispatchEvent(new CustomEvent('panel:node-changed', { detail: n.id }))
    toast(t('已切换当前节点: {name}', 'Switched node: {name}', { name: n.name }))
  }

  const openEdit = (n: NodeOverview) => {
    setEditNode(n)
    setEName(n.name)
    setEIP(n.public_ip || '')
    setERegion(n.region_mode || 'inherit')
    setETags((n.tags || []).join(', '))
  }

  const saveEdit = async () => {
    if (!editNode) return
    const tags = eTags
      .split(',')
      .map((s) => s.trim())
      .filter(Boolean)
    await api(`/api/v1/nodes/${encodeURIComponent(editNode.id)}`, {
      method: 'PUT',
      nodeId: 'local',
      body: JSON.stringify({
        name: eName.trim(),
        public_ip: eIP.trim(),
        region_mode: eRegion,
        tags,
      }),
    })
    toast(t('节点配置已保存', 'Node updated'))
    setEditNode(null)
    load()
    const fresh = await api<NodeOverview[]>('/api/v1/nodes', { nodeId: 'local', silentError: true }).catch(() => null)
    if (fresh) window.dispatchEvent(new CustomEvent('panel:nodes-updated', { detail: fresh }))
  }

  const chosenIds = nodes.filter((n) => selectedIds[n.id]).map((n) => n.id)

  return (
    <PageShell>
      <PageToolbar>
        <HeroTabs
          value={tab}
          onChange={(k) => setTab(k as typeof tab)}
          items={[
            { key: 'wall', label: t('节点状态墙', 'Status Wall') },
            ...(isViewer
              ? []
              : [
                  { key: 'batch', label: t('批量指令 & 分发', 'Batch Exec & Push') },
                  { key: 'enroll', label: t('接入与升级', 'Enroll & Upgrade') },
                ]),
          ]}
        />
        <div className="flex flex-wrap items-center gap-2">
          {tab === 'wall' && !isViewer && (
            <HeroSelect
              size="sm"
              className="w-32"
              ariaLabel={t('IP 归属地解析源', 'GeoIP Provider')}
              value={geoProvider}
              onChange={async (v) => {
                setGeoProvider(v)
                await api('/api/v1/settings', {
                  method: 'PUT',
                  nodeId: 'local',
                  body: JSON.stringify({ geoip_provider: v }),
                })
                toast(v === 'none' ? t('已关闭节点 IP 国旗解析', 'GeoIP disabled') : t('已切换 IP 解析源为 {p}', 'GeoIP provider: {p}', { p: v }))
                load(true)
                if (v !== 'none') {
                  window.setTimeout(() => load(true), 1800)
                }
              }}
              options={[
                { value: 'none', label: t('无', 'None') },
                { value: 'ipinfo', label: 'ipinfo.io' },
                { value: 'ip-api', label: 'ip-api.com' },
                { value: 'geojs', label: 'geojs.io' },
              ]}
            />
          )}
          {tab === 'wall' && allTags.length > 0 && (
            <HeroSelect
              size="sm"
              className="w-36"
              ariaLabel={t('标签筛选', 'Filter by tag')}
              value={tagFilter}
              onChange={setTagFilter}
              options={[
                { value: '__all__', label: t('全部标签', 'All Tags') },
                ...allTags.map((tg) => ({ value: tg, label: `#${tg}` })),
              ]}
            />
          )}
          {!isViewer && (
            <>
              <Button size="sm" variant="primary" onPress={() => { setInstallCmd(''); setAddModal(true) }}>
                {t('+ 接入远程节点', '+ Enroll Node')}
              </Button>
              <Button
                size="sm"
                variant="outline"
                onPress={() => {
                  api<{ id: string; name: string; algorithm: string }[]>('/api/v1/ssh/keys', { silentError: true })
                    .then((ks) => {
                      setSshKeys(ks || [])
                      if (ks && ks.length > 0 && !sshKeyId) setSshKeyId(ks[0].id)
                    })
                    .catch(() => {})
                  setSshModal(true)
                }}
              >
                {t('SSH 一键部署', 'SSH Auto Deploy')}
              </Button>
            </>
          )}
        </div>
      </PageToolbar>

      {tab === 'wall' && (!loaded ? <LoadingCard rows={5} /> : (
        <div className="flex-1 min-h-0 flex flex-col gap-3 overflow-y-auto">
          <div className="shrink-0 grid grid-cols-2 lg:grid-cols-4 gap-3">
            <Card className="bg-[var(--bg-elevated)] border border-[var(--border)] rounded-2xl p-3.5 shadow-xs">
              <div className="text-[11px] text-[var(--text-muted)]">{t('节点总数 / 在线', 'Total / Online')}</div>
              <div className="text-[20px] font-semibold mono mt-1">{onlineCount} / {nodes.length}</div>
            </Card>
            <Card className="bg-[var(--bg-elevated)] border border-[var(--border)] rounded-2xl p-3.5 shadow-xs">
              <div className="text-[11px] text-[var(--text-muted)]">{t('集群平均 CPU', 'Cluster Avg CPU')}</div>
              <div className="text-[20px] font-semibold mono mt-1">{avgCpu.toFixed(1)}%</div>
            </Card>
            <Card className="bg-[var(--bg-elevated)] border border-[var(--border)] rounded-2xl p-3.5 shadow-xs">
              <div className="text-[11px] text-[var(--text-muted)]">{t('集群平均内存', 'Cluster Avg Memory')}</div>
              <div className="text-[20px] font-semibold mono mt-1">{avgMem.toFixed(1)}%</div>
            </Card>
            <Card className="bg-[var(--bg-elevated)] border border-[var(--border)] rounded-2xl p-3.5 shadow-xs">
              <div className="text-[11px] text-[var(--text-muted)]">{t('标签分组数', 'Tag Groups')}</div>
              <div className="text-[20px] font-semibold mono mt-1">{allTags.length}</div>
            </Card>
          </div>

          <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-3 gap-3">
            {visibleNodes.map((n) => (
              <Card key={n.id} className="bg-[var(--bg-elevated)] border border-[var(--border)] rounded-2xl p-4 space-y-3 shadow-xs">
                <div className="flex items-start justify-between gap-2">
                  <div className="min-w-0">
                    <div className="flex items-center gap-2 font-semibold text-[13px]">
                      <NodeFlagIcon code={n.country_code} name={n.country_name} online={n.status === 'online'} />
                      <span className="truncate">{n.name}</span>
                      {n.is_local && (
                        <Chip size="sm" variant="soft" className="mono text-[10px]">
                          MASTER
                        </Chip>
                      )}
                    </div>
                    <div className="mono text-[11px] text-[var(--text-muted)] mt-0.5 truncate">
                      {n.public_ip || '-'} · {n.os}/{n.arch} · {n.agent_version || '-'}
                    </div>
                  </div>
                  <div className="mono text-[11px] text-[var(--text-subtle)] shrink-0">
                    {n.region_mode === 'cn' ? 'CN' : n.region_mode === 'global' ? 'GLOBAL' : 'AUTO'}
                  </div>
                </div>

                <div className="space-y-2 text-[11px]">
                  <div>
                    <div className="flex justify-between mono mb-1">
                      <span>CPU · Load {n.load1.toFixed(2)}</span>
                      <span>{(n.cpu_pct || 0).toFixed(1)}%</span>
                    </div>
                    <HeroProgress value={n.cpu_pct || 0} ariaLabel={`${n.name} CPU`} />
                  </div>
                  <div>
                    <div className="flex justify-between mono mb-1">
                      <span>{t('内存', 'Memory')}</span>
                      <span>{(n.mem_pct || 0).toFixed(1)}%</span>
                    </div>
                    <HeroProgress value={n.mem_pct || 0} ariaLabel={`${n.name} Memory`} />
                  </div>
                  <div>
                    <div className="flex justify-between mono mb-1">
                      <span>{t('磁盘', 'Disk')}</span>
                      <span>{(n.disk_pct || 0).toFixed(1)}%</span>
                    </div>
                    <HeroProgress value={n.disk_pct || 0} ariaLabel={`${n.name} Disk`} />
                  </div>
                </div>

                <div className="flex items-center justify-between text-[11px] mono text-[var(--text-muted)] pt-1 border-t border-[var(--border)]">
                  <span>RX {fmtBps(n.net_rx_bps)} · TX {fmtBps(n.net_tx_bps)}</span>
                  <span>{n.uptime_text || fmtTime(n.last_seen_at)}</span>
                </div>

                {(n.tags || []).length > 0 && (
                  <div className="flex flex-wrap gap-1">
                    {n.tags.map((tg) => (
                      <Chip key={tg} size="sm" variant="soft" className="mono text-[10px]">
                        #{tg}
                      </Chip>
                    ))}
                  </div>
                )}

                <div className="flex flex-wrap justify-end gap-1.5 pt-1">
                  <Button size="sm" variant="outline" onPress={() => switchToNode(n)}>
                    {t('设为当前', 'Use Node')}
                  </Button>
                  {!isViewer && (
                    <>
                      <Button
                        size="sm"
                        variant="outline"
                        onPress={() => {
                          switchToNode(n)
                          onOpenTerminal?.()
                        }}
                      >
                        <Terminal className="w-3 h-3" />
                        <span>SSH</span>
                      </Button>
                      <Button
                        size="sm"
                        variant="outline"
                        onPress={() => {
                          sessionStorage.setItem('panel:front-origin-node', n.id)
                          navigateTo('network', 'multi_front')
                        }}
                      >
                        {t('前置反代', 'Fronting')}
                      </Button>
                      <Button size="sm" variant="outline" onPress={() => openEdit(n)}>
                        {t('编辑', 'Edit')}
                      </Button>
                      {!n.is_local && (
                        <>
                          <Button size="sm" variant="outline" onPress={() => setRotateTarget(n)}>
                            {t('轮换令牌', 'Rotate Token')}
                          </Button>
                          <Button
                            size="sm"
                            variant="outline"
                            className="text-red-600 dark:text-red-400"
                            onPress={() => setDelNode(n)}
                          >
                            {t('删除', 'Delete')}
                          </Button>
                        </>
                      )}
                    </>
                  )}
                </div>
              </Card>
            ))}
          </div>
        </div>
      ))}

      {tab === 'batch' && !isViewer && (
        <div className="flex-1 min-h-0 grid grid-cols-1 lg:grid-cols-3 gap-3">
          <ViewportCard
            className="min-h-[240px] lg:min-h-0"
            bodyClassName="p-3.5 space-y-2"
            header={
              <>
                <span className="font-semibold text-[12px]">{t('选择目标节点', 'Target Nodes')} ({chosenIds.length})</span>
                <div className="flex gap-1.5">
                  <Button
                    size="sm"
                    variant="outline"
                    onPress={() => {
                      const next: Record<string, boolean> = {}
                      nodes.filter((n) => n.status === 'online').forEach((n) => { next[n.id] = true })
                      setSelectedIds(next)
                    }}
                  >
                    {t('全选在线', 'All Online')}
                  </Button>
                  <Button size="sm" variant="outline" onPress={() => setSelectedIds({})}>
                    {t('清空', 'Clear')}
                  </Button>
                </div>
              </>
            }
          >
            {nodes.map((n) => (
              <div key={n.id} className="panel-surface p-2.5 flex items-center justify-between gap-2">
                <HeroCheckbox
                  checked={!!selectedIds[n.id]}
                  onChange={(chk) => setSelectedIds((p) => ({ ...p, [n.id]: chk }))}
                  label={
                    <span className="flex items-center gap-1.5 text-[12px]">
                      <StatusDot ok={n.status === 'online'} />
                      <span className="font-medium">{n.name}</span>
                    </span>
                  }
                />
                <span className="mono text-[10px] text-[var(--text-subtle)]">{n.public_ip}</span>
              </div>
            ))}
          </ViewportCard>

          <ViewportCard
            className="lg:col-span-2 min-h-[340px] lg:min-h-0"
            bodyClassName="p-4 space-y-4"
            header={<span className="font-semibold text-[12px]">{t('并发命令执行 & 文件下发', 'Concurrent Command & File Push')}</span>}
          >
            <div className="space-y-2">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <Label className="block text-[11px] text-[var(--text-muted)]">{t('批量执行 Shell 命令', 'Batch Shell Command')}</Label>
                <div className="flex items-center gap-1.5">
                  {snippets.length > 0 && (
                    <div className="w-48">
                      <HeroSelect
                        size="sm"
                        ariaLabel={t('从脚本库插入', 'Insert from Snippets')}
                        value=""
                        onChange={(id) => {
                          const found = snippets.find((s) => s.id === id)
                          if (found) setBatchCmd(found.content)
                        }}
                        options={[
                          { value: '', label: t('从脚本库插入...', 'Insert snippet...') },
                          ...snippets.map((s) => ({ value: s.id, label: `${s.name} (${s.category})` })),
                        ]}
                      />
                    </div>
                  )}
                  <Button size="sm" variant="outline" onPress={() => navigateTo('ssh', 'snippets')}>
                    {t('管理脚本库 →', 'Snippets →')}
                  </Button>
                </div>
              </div>
              <div className="flex gap-2">
                <Input
                  className="mono flex-1 h-8"
                  value={batchCmd}
                  onChange={(e) => setBatchCmd(e.target.value)}
                  placeholder="uptime && df -h /"
                />
                <Button
                  size="sm"
                  variant="primary"
                  isDisabled={batchRunning || chosenIds.length === 0 || !batchCmd.trim()}
                  onPress={async () => {
                    setBatchRunning(true)
                    try {
                      const res = await api<BatchExecRes[]>('/api/v1/nodes/batch-exec', {
                        method: 'POST',
                        nodeId: 'local',
                        confirm: true,
                        body: JSON.stringify({ node_ids: chosenIds, command: batchCmd, timeout_sec: 30 }),
                      })
                      setBatchResults(res || [])
                    } finally {
                      setBatchRunning(false)
                    }
                  }}
                >
                  {batchRunning ? t('执行中...', 'Running...') : t('并发执行', 'Run on Selected')}
                </Button>
              </div>
              {batchResults.length > 0 && (
                <div className="space-y-2 pt-1">
                  {batchResults.map((r) => (
                    <div key={r.node_id} className="panel-surface p-2.5 space-y-1.5">
                      <div className="flex items-center justify-between text-[11px] mono">
                        <span className="flex items-center gap-1.5 font-semibold">
                          <StatusDot ok={r.ok} warn={!r.ok} />
                          {r.node_name || r.node_id}
                        </span>
                        <span className="text-[var(--text-subtle)]">exit={r.exit_code} · {r.duration_ms}ms</span>
                      </div>
                      <pre className="term-log-box p-2 max-h-40 overflow-auto whitespace-pre-wrap text-[11px]">{r.output || '(empty)'}</pre>
                    </div>
                  ))}
                </div>
              )}
            </div>

            <div className="border-t border-[var(--border)] pt-3 space-y-2">
              <Label className="block text-[11px] text-[var(--text-muted)]">{t('批量文本 / 脚本下发', 'Push File / Script to Selected Nodes')}</Label>
              <div className="flex gap-2">
                <Input className="mono flex-1 h-8" value={pushPath} onChange={(e) => setPushPath(e.target.value)} placeholder="/opt/script.sh" />
                <Button
                  size="sm"
                  variant="outline"
                  isDisabled={chosenIds.length === 0 || !pushPath.trim()}
                  onPress={async () => {
                    const res = await api<BatchFileRes[]>('/api/v1/nodes/batch-file', {
                      method: 'POST',
                      nodeId: 'local',
                      confirm: true,
                      body: JSON.stringify({ node_ids: chosenIds, dest_path: pushPath.trim(), content: pushContent }),
                    })
                    setPushResults(res || [])
                    toast(t('批量分发完成', 'Batch file push completed'))
                  }}
                >
                  {t('下发文件', 'Push File')}
                </Button>
              </div>
              <TextArea
                aria-label="Push content"
                className="mono w-full min-h-[110px] text-[12px]"
                value={pushContent}
                onChange={(e) => setPushContent(e.target.value)}
              />
              {pushResults.length > 0 && (
                <div className="flex flex-wrap gap-2 text-[11px] mono">
                  {pushResults.map((r) => (
                    <Chip key={r.node_id} size="sm" variant="soft">
                      <StatusDot ok={r.ok} warn={!r.ok} /> {r.node_id}: {r.ok ? 'OK' : r.error}
                    </Chip>
                  ))}
                </div>
              )}
            </div>
          </ViewportCard>
        </div>
      )}

      {tab === 'enroll' && !isViewer && (
        <ViewportCard
          header={
            <>
              <span className="font-semibold text-[12px] flex items-center gap-2">
                <Server className="w-4 h-4" />
                {t('Agent 节点清单与一键升级', 'Cluster Agents & One-Click Upgrade')}
              </span>
              <Button
                size="sm"
                variant="primary"
                onPress={async () => {
                  await api('/api/v1/nodes/upgrade-all', { method: 'POST', nodeId: 'local' })
                  toast(t('已下发在线节点批量升级任务', 'Batch agent upgrade started'))
                }}
              >
                {t('批量升级全部在线 Agent', 'Upgrade All Online Agents')}
              </Button>
            </>
          }
        >
          <div className="table-wrap">
            <table className="panel-table">
              <thead>
                <tr>
                  <th>{t('节点名', 'Name')}</th>
                  <th>{t('公网 IP', 'Public IP')}</th>
                  <th>{t('系统 / 架构', 'OS / Arch')}</th>
                  <th>{t('Agent 版本', 'Agent')}</th>
                  <th>{t('区域策略', 'Region')}</th>
                  <th>{t('状态')}</th>
                  <th className="text-right">{t('操作')}</th>
                </tr>
              </thead>
              <tbody>
                {nodes.map((n) => (
                  <tr key={n.id}>
                    <td className="font-medium">{n.name}</td>
                    <td className="mono">{n.public_ip || '-'}</td>
                    <td className="mono text-[var(--text-muted)]">{n.os}/{n.arch}</td>
                    <td className="mono">{n.agent_version || '-'}</td>
                    <td className="mono">{n.region_mode}</td>
                    <td className="mono">
                      <StatusDot ok={n.status === 'online'} /> {n.status}
                    </td>
                    <td className="text-right whitespace-nowrap">
                      <div className="inline-flex gap-1.5">
                        <Button size="sm" variant="outline" onPress={() => openEdit(n)}>
                          {t('编辑', 'Edit')}
                        </Button>
                        {!n.is_local && (
                          <Button size="sm" variant="outline" onPress={() => setDelNode(n)}>
                            {t('解绑', 'Unbind')}
                          </Button>
                        )}
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </ViewportCard>
      )}

      {editNode && (
        <Modal title={t('编辑节点 · {name}', 'Edit Node · {name}', { name: editNode.name })} onClose={() => setEditNode(null)} widthClass="max-w-md">
          <div className="space-y-3">
            <div>
              <Label className="block text-[11px] text-[var(--text-muted)] mb-1">{t('节点显示名称', 'Display Name')}</Label>
              <Input className="w-full h-8 mono" value={eName} onChange={(e) => setEName(e.target.value)} />
            </div>
            <div>
              <Label className="block text-[11px] text-[var(--text-muted)] mb-1">{t('公网入口 IP', 'Public IP')}</Label>
              <Input className="w-full h-8 mono" value={eIP} onChange={(e) => setEIP(e.target.value)} />
            </div>
            <div>
              <Label className="block text-[11px] text-[var(--text-muted)] mb-1">{t('节点镜像区域', 'Region Override')}</Label>
              <HeroSelect
                value={eRegion}
                onChange={setERegion}
                options={[
                  { value: 'inherit', label: t('继承全局设置 (inherit)', 'Inherit Global') },
                  { value: 'global', label: t('国际官方源 (global)', 'Global Direct') },
                  { value: 'cn', label: t('国内镜像加速 (cn)', 'China Mirrors') },
                ]}
              />
            </div>
            <div>
              <Label className="block text-[11px] text-[var(--text-muted)] mb-1">{t('标签 (逗号分隔)', 'Tags (comma separated)')}</Label>
              <Input className="w-full h-8 mono" placeholder="prod, hk, pt" value={eTags} onChange={(e) => setETags(e.target.value)} />
            </div>
            <div className="flex justify-end gap-2 pt-2">
              <Button size="sm" variant="outline" onPress={() => setEditNode(null)}>{t('取消')}</Button>
              <Button size="sm" variant="primary" onPress={saveEdit}>{t('保存')}</Button>
            </div>
          </div>
        </Modal>
      )}

      {addModal && (
        <Modal title={t('接入远程节点 (panel-agent)', 'Enroll Remote Node (panel-agent)')} onClose={() => setAddModal(false)} widthClass="max-w-lg">
          <div className="space-y-3">
            <div>
              <Label className="block text-[11px] text-[var(--text-muted)] mb-1">{t('节点名称', 'Node Name')}</Label>
              <Input className="w-full h-8" placeholder="hk-node-01" value={nName} onChange={(e) => setNName(e.target.value)} />
            </div>
            <div>
              <Label className="block text-[11px] text-[var(--text-muted)] mb-1">{t('公网 IP', 'Public IP')}</Label>
              <Input className="w-full h-8 mono" placeholder="203.0.113.20" value={nIP} onChange={(e) => setNIP(e.target.value)} />
            </div>
            <Button
              size="sm"
              variant="primary"
              fullWidth
              onPress={async () => {
                const res = await api<{ install_cmd: string }>('/api/v1/nodes', {
                  method: 'POST',
                  nodeId: 'local',
                  body: JSON.stringify({ name: nName, public_ip: nIP }),
                })
                setInstallCmd(res.install_cmd)
                load()
              }}
            >
              {t('生成一次性安装命令', 'Generate Install Command')}
            </Button>
            {installCmd && (
              <div className="panel-surface p-3 space-y-2">
                <div className="text-[11px] text-[var(--text-muted)]">{t('在目标 Linux 机器执行：', 'Run on target Linux host:')}</div>
                <pre className="term-log-box p-2 text-[11px] whitespace-pre-wrap break-all">{installCmd}</pre>
                <Button size="sm" variant="outline" onPress={async () => { await copyText(installCmd); toast(t('安装命令已复制', 'Command copied')) }}>
                  {t('复制命令', 'Copy Command')}
                </Button>
              </div>
            )}
          </div>
        </Modal>
      )}

      {sshModal && (
        <Modal title={t('SSH 一键部署节点 Agent', 'SSH Auto Deploy Agent')} onClose={() => setSshModal(false)} widthClass="max-w-md">
          <div className="space-y-3">
            <Input className="mono w-full h-8" placeholder={t('目标公网 IP', 'Target Public IP')} value={sshHost} onChange={(e) => setSshHost(e.target.value)} />
            <div className="grid grid-cols-2 gap-2">
              <Input className="mono h-8" placeholder="22" value={sshPort} onChange={(e) => setSshPort(e.target.value)} />
              <Input className="mono h-8" placeholder="root" value={sshUser} onChange={(e) => setSshUser(e.target.value)} />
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
              <Input type="password" className="mono w-full h-8" placeholder={t('SSH 密码', 'SSH Password')} value={sshPass} onChange={(e) => setSshPass(e.target.value)} />
            )}
            <Button
              size="sm"
              variant="primary"
              fullWidth
              onPress={async () => {
                await api('/api/v1/wg/deploy-ssh', {
                  method: 'POST',
                  nodeId: 'local',
                  body: JSON.stringify({
                    host: sshHost,
                    port: sshPort,
                    username: sshUser,
                    auth_type: sshAuthType,
                    password: sshPass,
                    ssh_key_id: sshKeyId,
                    private_key: sshKeyId ? '' : sshPrivKey,
                  }),
                })
                toast(t('已发起远程 SSH 部署任务', 'Remote SSH deploy started'))
                setSshModal(false)
              }}
            >
              {t('立即连接并部署', 'Deploy Now')}
            </Button>
          </div>
        </Modal>
      )}

      <ConfirmDialog
        open={!!delNode}
        danger
        title={t('解绑并吊销节点', 'Unbind & Revoke Node')}
        message={t('确认删除节点「{name}」并吊销其接入令牌？', 'Confirm removing node "{name}" and revoking its token?', { name: delNode?.name || '' })}
        onCancel={() => setDelNode(null)}
        onConfirm={async () => {
          if (!delNode) return
          const removedId = delNode.id
          await api(`/api/v1/nodes/${removedId}`, { method: 'DELETE', confirm: true, nodeId: 'local' })
          toast(t('节点已解绑', 'Node unbound'))
          setDelNode(null)
          if (getActiveNodeId() === removedId) {
            setActiveNodeId('local')
            window.dispatchEvent(new CustomEvent('panel:node-changed', { detail: 'local' }))
          }
          load(true)
          const fresh = await api<NodeOverview[]>('/api/v1/nodes', { nodeId: 'local', silentError: true }).catch(() => null)
          if (fresh) window.dispatchEvent(new CustomEvent('panel:nodes-updated', { detail: fresh }))
        }}
      />
      <ConfirmDialog
        open={!!rotateTarget}
        danger
        title={t('轮换节点接入令牌', 'Rotate Node Token')}
        message={t('确认轮换节点 {name} 的接入令牌？旧令牌将立即失效，需使用新令牌重启远端 panel-agent。', 'Rotate token for {name}? Old token will be invalidated immediately.', { name: rotateTarget?.name || '' })}
        onCancel={() => setRotateTarget(null)}
        onConfirm={async () => {
          if (!rotateTarget) return
          const res = await api<{ enroll_token?: string; token?: string; install_cmd?: string }>(`/api/v1/nodes/${encodeURIComponent(rotateTarget.id)}/rotate-token`, {
            method: 'POST',
            nodeId: 'local',
            confirm: true,
          })
          setRotatedTokenRes({ name: rotateTarget.name, token: res.enroll_token || res.token || '', install_cmd: res.install_cmd })
          setRotateTarget(null)
          load(true)
        }}
      />

      {rotatedTokenRes && (
        <Modal title={t('新节点接入令牌 · {name}', 'New Node Token · {name}', { name: rotatedTokenRes.name })} onClose={() => setRotatedTokenRes(null)} widthClass="max-w-lg">
          <div className="space-y-3">
            <div className="panel-surface p-3 mono text-[12px] break-all">{rotatedTokenRes.token}</div>
            {rotatedTokenRes.install_cmd && (
              <pre className="term-log-box p-3 text-[11px] overflow-auto whitespace-pre-wrap break-all">{rotatedTokenRes.install_cmd}</pre>
            )}
            <div className="flex justify-end gap-2">
              <Button
                size="sm"
                variant="outline"
                onPress={async () => {
                  await copyText(rotatedTokenRes.install_cmd || rotatedTokenRes.token)
                  toast(t('已复制', 'Copied'))
                }}
              >
                {t('复制')}
              </Button>
              <Button size="sm" variant="primary" onPress={() => setRotatedTokenRes(null)}>{t('关闭')}</Button>
            </div>
          </div>
        </Modal>
      )}
    </PageShell>
  )
}
