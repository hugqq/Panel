import React, { useEffect, useMemo, useRef, useState } from 'react'
import { Button, Card, Chip, Input, Label, Spinner } from '@heroui/react'
import {
  Activity,
  Copy,
  Download,
  History,
  Play,
  RefreshCw,
  RotateCcw,
  Square,
  Trash2,
} from 'lucide-react'
import { api, copyText, fmtTime, getActiveNodeId } from '../lib/api'
import { useI18n } from '../lib/i18n'
import {
  AutoScrollPre,
  HeroCheckbox,
  HeroSelect,
  HeroTabs,
  Modal,
  StatusChip,
  StatusDot,
} from './UiPrimitives'

export interface NQOptions {
  hardware: boolean
  hardware_mode: 'fast' | 'standard' | 'verbose'
  ip: boolean
  net: boolean
  net_low_data: boolean
  backroute: boolean
  backroute_province: string
  ip_version: 'auto' | 'ipv4' | 'ipv6'
  lang: 'cn' | 'en'
  privacy: boolean
  show_full_ip: boolean
}

export interface NQProgress {
  modules: Record<string, string>
  current: string
  completed: number
  total: number
}

export interface NQSummary {
  headline: string
  ip?: string
  asn?: string
  location?: string
  ip_type?: string
  os?: string
  cpu_model?: string
  memory?: string
  avg_delay_ct?: string
  avg_delay_cu?: string
  avg_delay_cm?: string
  port25?: boolean | null
  media_unlocked: number
  media_total: number
  risk_highlight?: string
  modules_ok: number
  modules_failed: number
  modules_total: number
}

export interface NQRunSummary {
  id: string
  task_id: string
  target_type: 'local' | 'ssh_host' | 'ssh_custom' | 'node'
  target_id: string
  target_name: string
  target_host: string
  options: NQOptions
  status: string
  progress: NQProgress
  summary: NQSummary
  error_msg: string
  started_at: number
  finished_at: number
  duration_sec: number
}

interface NQFactorStat {
  flagged: number
  total: number
  sources?: string[]
}

interface NQMediaItem {
  name: string
  status: string
  region: string
  type: string
}

interface NQIPReport {
  version: string
  head: { ip: string; time: string; version: string }
  info: Record<string, string>
  type_usage: Record<string, string>
  type_company: Record<string, string>
  scores: Record<string, string>
  factors: Record<string, NQFactorStat>
  country_codes?: string[]
  media: NQMediaItem[]
  mail: {
    port25?: boolean | null
    providers?: Record<string, boolean | null>
    dnsbl?: { total: number; clean: number; marked: number; blacklisted: number }
  }
}

interface NQNetReport {
  version: string
  head: { ip: string; time: string; version: string }
  bgp: Record<string, string>
  local: Record<string, string>
  connectivity: { id: number; asn: string; org: string; is_target: boolean; is_tier1: boolean; is_upstream: boolean }[]
  delay: { code: string; name: string; ct: string; cu: string; cm: string }[]
  delay_avg: { ct: string; cu: string; cm: string }
  speedtest: { city: string; provider: string; id: string; send_speed: string; send_delay: string; receive_speed: string; receive_delay: string }[]
  transfer: { city: string; send_speed: string; send_retransmits: string; receive_speed: string; receive_retransmits: string; delay_avg: string }[]
}

interface NQHardwareReport {
  head: { ip: string; time: string; version: string }
  os: Record<string, string>
  cpu: Record<string, any>
  memory: Record<string, any>
  disk: Record<string, any>
  fio?: { mode: string; block_size: string; iops?: number; bw_kbps?: number }[]
  benchmark: Record<string, any>
}

interface NQReport {
  host_info?: Record<string, string>
  modules: Record<string, { status: string; exit_code: number; duration_sec: number; error?: string }>
  hardware?: NQHardwareReport
  ip?: NQIPReport[]
  net?: NQNetReport[]
  backroute?: { province?: string; summary_lines?: string[]; raw_text: string }
  logs?: Record<string, string>
  raw_json?: Record<string, unknown>
}

export interface NQRunDetail extends NQRunSummary {
  report?: NQReport
  markdown_report: string
  log_text: string
}

interface SSHHostItem {
  id: string
  name: string
  host: string
  port: number
  username: string
}

interface SSHKeyItem {
  id: string
  name: string
  algorithm: string
}

interface NodeItem {
  id: string
  name: string
  is_local: boolean
  public_ip: string
  os: string
  status: string
}

const MOD_LABELS: Record<string, { zh: string; en: string }> = {
  ip: { zh: 'IP 质量', en: 'IP Quality' },
  net: { zh: '网络质量', en: 'Net Quality' },
  backroute: { zh: '回程路由', en: 'Backroute' },
  hardware: { zh: '硬件质量', en: 'Hardware' },
}

function downloadTextFile(filename: string, content: string, mime = 'text/plain;charset=utf-8') {
  const blob = new Blob([content], { type: mime })
  const url = URL.createObjectURL(blob)
  const a = document.createElement('a')
  a.href = url
  a.download = filename
  document.body.appendChild(a)
  a.click()
  document.body.removeChild(a)
  URL.revokeObjectURL(url)
}

function scoreColor(val: string): 'default' | 'success' | 'warning' | 'danger' {
  const num = Number.parseFloat(val)
  if (!Number.isFinite(num)) return 'default'
  if (num >= 70) return 'danger'
  if (num >= 35) return 'warning'
  return 'success'
}

function mediaColor(status: string): 'default' | 'success' | 'warning' | 'danger' {
  const s = (status || '').toLowerCase()
  if (s.includes('yes') || s.includes('unlock') || s.includes('原生') || s.includes('解锁')) return 'success'
  if (s.includes('org') || s.includes('仅自制') || s.includes('app')) return 'warning'
  if (s.includes('no') || s.includes('fail') || s.includes('block') || s.includes('未解锁') || s.includes('屏蔽')) return 'danger'
  return 'default'
}

export function NodeQualityModal({
  open,
  initialTab = 'new',
  initialRunId = '',
  onClose,
  onRunsChanged,
  toast,
}: {
  open: boolean
  initialTab?: 'new' | 'result' | 'history'
  initialRunId?: string
  onClose: () => void
  onRunsChanged: () => void
  toast: (m: string, err?: boolean) => void
}) {
  const { lang, t } = useI18n()

  const [tab, setTab] = useState<'new' | 'result' | 'history'>(initialTab)
  const [runs, setRuns] = useState<NQRunSummary[]>([])
  const [selectedRunId, setSelectedRunId] = useState<string>(initialRunId)
  const [detail, setDetail] = useState<NQRunDetail | null>(null)
  const [detailLoading, setDetailLoading] = useState(false)
  const [subTab, setSubTab] = useState<'all' | 'ip' | 'net' | 'backroute' | 'hardware' | 'logs'>('all')
  const [logMod, setLogMod] = useState<string>('combined')

  // Targets
  const [nodes, setNodes] = useState<NodeItem[]>([])
  const [sshHosts, setSshHosts] = useState<SSHHostItem[]>([])
  const [sshKeys, setSshKeys] = useState<SSHKeyItem[]>([])
  const [targetType, setTargetType] = useState<'local' | 'ssh_host' | 'ssh_custom' | 'node'>('local')
  const [targetNodeId, setTargetNodeId] = useState('')
  const [targetSSHHostId, setTargetSSHHostId] = useState('')

  // Custom SSH form
  const [customAlias, setCustomAlias] = useState('')
  const [customHost, setCustomHost] = useState('')
  const [customPort, setCustomPort] = useState('22')
  const [customUser, setCustomUser] = useState('root')
  const [customAuth, setCustomAuth] = useState<'password' | 'key' | 'saved_key'>('password')
  const [customPass, setCustomPass] = useState('')
  const [customKey, setCustomKey] = useState('')
  const [customKeyPass, setCustomKeyPass] = useState('')
  const [customKeyId, setCustomKeyId] = useState('')

  // Module options
  const [optIP, setOptIP] = useState(true)
  const [optNet, setOptNet] = useState(true)
  const [optNetLow, setOptNetLow] = useState(true)
  const [optBackroute, setOptBackroute] = useState(true)
  const [optProvince, setOptProvince] = useState('')
  const [optHW, setOptHW] = useState(false)
  const [optHWMode, setOptHWMode] = useState<'fast' | 'standard' | 'verbose'>('fast')
  const [optIPVer, setOptIPVer] = useState<'auto' | 'ipv4' | 'ipv6'>('auto')
  const [optLang, setOptLang] = useState<'cn' | 'en'>(lang === 'en' ? 'en' : 'cn')
  const [optPrivacy, setOptPrivacy] = useState(true)
  const [optFullIP, setOptFullIP] = useState(false)
  const [submitting, setSubmitting] = useState(false)

  const prevStatusRef = useRef<string>('')

  const loadMetaAndRuns = async () => {
    const [rList, nList, hList, kList] = await Promise.all([
      api<NQRunSummary[]>('/api/v1/tools/nodequality/runs?limit=40', { nodeId: 'local', silentError: true }).catch(() => []),
      api<NodeItem[]>('/api/v1/nodes', { nodeId: 'local', silentError: true }).catch(() => []),
      api<SSHHostItem[]>('/api/v1/ssh/hosts', { nodeId: 'local', silentError: true }).catch(() => []),
      api<SSHKeyItem[]>('/api/v1/ssh/keys', { nodeId: 'local', silentError: true }).catch(() => []),
    ])
    const runArr = Array.isArray(rList) ? rList : []
    const nodeArr = Array.isArray(nList) ? nList : []
    const hostArr = Array.isArray(hList) ? hList : []
    const keyArr = Array.isArray(kList) ? kList : []

    setRuns(runArr)
    setNodes(nodeArr)
    setSshHosts(hostArr)
    setSshKeys(keyArr)

    if (!targetSSHHostId && hostArr.length > 0) setTargetSSHHostId(hostArr[0].id)
    if (!customKeyId && keyArr.length > 0) setCustomKeyId(keyArr[0].id)

    const remoteNodes = nodeArr.filter((n) => !n.is_local)
    if (!targetNodeId && remoteNodes.length > 0) {
      const online = remoteNodes.find((n) => n.status === 'online')
      setTargetNodeId((online || remoteNodes[0]).id)
    }

    const active = getActiveNodeId()
    const activeRemote = remoteNodes.find((n) => n.id === active && n.status === 'online')
    if (activeRemote && !initialRunId && initialTab === 'new') {
      setTargetType('node')
      setTargetNodeId(activeRemote.id)
    }

    if (!selectedRunId && runArr.length > 0) {
      setSelectedRunId(runArr[0].id)
    }
  }

  const loadDetail = async (id: string, silent = true) => {
    if (!id) {
      setDetail(null)
      return
    }
    if (!silent) setDetailLoading(true)
    try {
      const d = await api<NQRunDetail>(`/api/v1/tools/nodequality/runs/${encodeURIComponent(id)}`, {
        nodeId: 'local',
        silentError: silent,
      })
      setDetail(d)
      if (prevStatusRef.current === 'running' && d.status !== 'running') {
        onRunsChanged()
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
    setOptLang(lang === 'en' ? 'en' : 'cn')
    loadMetaAndRuns()
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [open, initialTab, initialRunId])

  useEffect(() => {
    if (!open || !selectedRunId) return
    prevStatusRef.current = ''
    setSubTab('all')
    setLogMod('combined')
    loadDetail(selectedRunId, false)
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [open, selectedRunId])

  useEffect(() => {
    if (!open || !selectedRunId || detail?.status !== 'running') return
    const timer = window.setInterval(() => {
      loadDetail(selectedRunId, true)
    }, 1500)
    return () => window.clearInterval(timer)
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [open, selectedRunId, detail?.status])

  const remoteNodes = useMemo(() => nodes.filter((n) => !n.is_local), [nodes])
  const localNode = useMemo(() => nodes.find((n) => n.is_local), [nodes])

  const startTest = async (e: React.FormEvent) => {
    e.preventDefault()
    if (!optIP && !optNet && !optBackroute && !optHW) {
      toast(t('请至少勾选一项测试模块', 'Please select at least one test module'), true)
      return
    }
    if (targetType === 'ssh_host' && !targetSSHHostId) {
      toast(t('请先选择一个已保存的 SSH 主机', 'Please select a saved SSH host'), true)
      return
    }
    if (targetType === 'node' && !targetNodeId) {
      toast(t('请先选择一个在线 Agent 节点', 'Please select an Agent node'), true)
      return
    }
    if (targetType === 'ssh_custom' && !customHost.trim()) {
      toast(t('请填写目标主机 IP 或域名', 'Target host is required'), true)
      return
    }

    setSubmitting(true)
    try {
      const payload: Record<string, any> = {
        target_type: targetType,
        target_id: targetType === 'ssh_host' ? targetSSHHostId : targetType === 'node' ? targetNodeId : 'local',
        target_name: targetType === 'ssh_custom' ? customAlias.trim() : '',
        options: {
          hardware: optHW,
          hardware_mode: optHWMode,
          ip: optIP,
          net: optNet,
          net_low_data: optNetLow,
          backroute: optBackroute,
          backroute_province: optProvince.trim(),
          ip_version: optIPVer,
          lang: optLang,
          privacy: optPrivacy,
          show_full_ip: optFullIP,
        },
      }
      if (targetType === 'ssh_custom') {
        payload.ssh = {
          host: customHost.trim(),
          port: Number(customPort) || 22,
          username: customUser.trim() || 'root',
          auth_type: customAuth,
          password: customAuth === 'password' ? customPass : '',
          private_key: customAuth === 'key' ? customKey : '',
          passphrase: customAuth === 'key' || customAuth === 'saved_key' ? customKeyPass : '',
          ssh_key_id: customAuth === 'saved_key' ? customKeyId : '',
        }
      }

      const res = await api<{ run: NQRunSummary }>('/api/v1/tools/nodequality/runs', {
        method: 'POST',
        nodeId: 'local',
        body: JSON.stringify(payload),
      })
      toast(t(`已开始测试: ${res.run.target_name}`, `Started test for ${res.run.target_name}`))
      setSelectedRunId(res.run.id)
      setTab('result')
      onRunsChanged()
      await loadMetaAndRuns()
      await loadDetail(res.run.id, true)
    } finally {
      setSubmitting(false)
    }
  }

  const cancelRun = async (id: string) => {
    await api(`/api/v1/tools/nodequality/runs/${encodeURIComponent(id)}/cancel`, {
      method: 'POST',
      nodeId: 'local',
    })
    toast(t('已发送停止测试信号', 'Cancellation requested'))
    await loadDetail(id, true)
    onRunsChanged()
  }

  const deleteRun = async (id: string) => {
    await api(`/api/v1/tools/nodequality/runs/${encodeURIComponent(id)}`, {
      method: 'DELETE',
      nodeId: 'local',
    })
    toast(t('已删除测试记录', 'Test run deleted'))
    onRunsChanged()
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

  const retestFromRun = (r: NQRunSummary) => {
    setOptIP(r.options.ip)
    setOptNet(r.options.net)
    setOptNetLow(r.options.net_low_data)
    setOptBackroute(r.options.backroute)
    setOptProvince(r.options.backroute_province || '')
    setOptHW(r.options.hardware)
    setOptHWMode(r.options.hardware_mode || 'fast')
    setOptIPVer(r.options.ip_version || 'auto')
    setOptLang(r.options.lang || 'cn')
    setOptPrivacy(r.options.privacy)
    setOptFullIP(r.options.show_full_ip)
    if (r.target_type === 'ssh_host' && sshHosts.some((h) => h.id === r.target_id)) {
      setTargetType('ssh_host')
      setTargetSSHHostId(r.target_id)
    } else if (r.target_type === 'node' && remoteNodes.some((n) => n.id === r.target_id)) {
      setTargetType('node')
      setTargetNodeId(r.target_id)
    } else if (r.target_type === 'local') {
      setTargetType('local')
    }
    setTab('new')
  }

  const copyMarkdownForRun = async (id: string) => {
    const d = detail?.id === id ? detail : await api<NQRunDetail>(`/api/v1/tools/nodequality/runs/${encodeURIComponent(id)}`, { nodeId: 'local' })
    await copyText(d.markdown_report || d.log_text || '')
    toast(t('已复制整理后的 Markdown 报告', 'Markdown report copied'))
  }

  if (!open) return null

  const targetTypeOptions = [
    { key: 'local', label: t('本机节点', 'Local Host') },
    { key: 'ssh_host', label: t('已保存 SSH', 'Saved SSH') },
    { key: 'ssh_custom', label: t('临时 SSH', 'Custom SSH') },
    ...(remoteNodes.length > 0 ? [{ key: 'node', label: t('Agent 节点', 'Agent Node') }] : []),
  ]

  const report = detail?.report
  const ranModules = detail
    ? (['ip', 'net', 'backroute', 'hardware'] as const).filter((m) => detail.options[m])
    : []

  return (
    <Modal title="NodeQuality · 节点质量检测" onClose={onClose} widthClass="max-w-5xl">
      <div className="space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <HeroTabs
            value={tab}
            onChange={(k) => setTab(k as 'new' | 'result' | 'history')}
            items={[
              {
                key: 'new',
                label: (
                  <span className="inline-flex items-center gap-1.5">
                    <Play className="w-3 h-3" />
                    {t('新建测试', 'New Test')}
                  </span>
                ),
              },
              {
                key: 'result',
                label: (
                  <span className="inline-flex items-center gap-1.5">
                    <Activity className="w-3 h-3" />
                    {t('测试结果', 'Result')}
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
              size="sm"
              className="w-full sm:w-72"
              ariaLabel={t('切换测试记录', 'Switch run')}
              value={selectedRunId}
              onChange={setSelectedRunId}
              options={runs.map((r) => ({
                value: r.id,
                label: `${r.target_name} · ${r.status} · ${fmtTime(r.started_at)}`,
              }))}
            />
          )}
        </div>

        {/* ==================== TAB: NEW TEST ==================== */}
        {tab === 'new' && (
          <form onSubmit={startTest} className="space-y-4">
            {/* Step 1: Target Node */}
            <div className="p-3.5 rounded-xl bg-[var(--surface-2)]/70 border border-[var(--border)] space-y-3">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <span className="text-[12px] font-semibold">{t('1. 选择测试节点', '1. Target Node')}</span>
                <HeroTabs
                  variant="secondary"
                  value={targetType}
                  onChange={(k) => setTargetType(k as typeof targetType)}
                  items={targetTypeOptions}
                />
              </div>

              {targetType === 'local' && (
                <div className="px-3 py-2 rounded-lg bg-[var(--bg-elevated)] border border-[var(--border)] flex flex-wrap items-center justify-between gap-2 text-[12px]">
                  <span className="mono font-medium">
                    {localNode ? `${localNode.name} (${localNode.public_ip || '127.0.0.1'})` : 'local-master'}
                  </span>
                  <span className="text-[11px] text-[var(--text-muted)]">
                    {t('将在本机临时目录运行，测完自动清理（仅支持 Linux）', 'Runs locally in a temp dir with auto-cleanup (Linux only)')}
                  </span>
                </div>
              )}

              {targetType === 'ssh_host' && (
                sshHosts.length === 0 ? (
                  <div className="px-3 py-2.5 rounded-lg bg-[var(--bg-elevated)] border border-[var(--border)] text-[12px] text-[var(--text-muted)]">
                    {t('暂无已保存的 SSH 主机，可先在「SSH」菜单中添加，或直接切换为「临时 SSH」。', 'No saved SSH hosts found. Add one in SSH or use Custom SSH.')}
                  </div>
                ) : (
                  <HeroSelect
                    value={targetSSHHostId}
                    onChange={setTargetSSHHostId}
                    className="w-full"
                    options={sshHosts.map((h) => ({
                      value: h.id,
                      label: `${h.name} (${h.username}@${h.host}:${h.port})`,
                    }))}
                  />
                )
              )}

              {targetType === 'node' && (
                <HeroSelect
                  value={targetNodeId}
                  onChange={setTargetNodeId}
                  className="w-full"
                  options={remoteNodes.map((n) => ({
                    value: n.id,
                    label: `${n.name} (${n.public_ip || n.id}) · ${n.status === 'online' ? t('在线', 'online') : t('离线', 'offline')}`,
                  }))}
                />
              )}

              {targetType === 'ssh_custom' && (
                <div className="space-y-2.5">
                  <div className="grid grid-cols-1 sm:grid-cols-4 gap-2.5">
                    <div className="space-y-1">
                      <Label className="text-[11px] text-[var(--text-muted)]">{t('节点别名 (可选)', 'Alias (optional)')}</Label>
                      <Input className="w-full mono" placeholder="JP-Tokyo" value={customAlias} onChange={(e) => setCustomAlias(e.target.value)} />
                    </div>
                    <div className="space-y-1 sm:col-span-2">
                      <Label className="text-[11px] text-[var(--text-muted)]">{t('主机 IP / 域名', 'Host / IP')}</Label>
                      <Input className="w-full mono" placeholder="203.0.113.10" value={customHost} onChange={(e) => setCustomHost(e.target.value)} />
                    </div>
                    <div className="grid grid-cols-2 gap-2">
                      <div className="space-y-1">
                        <Label className="text-[11px] text-[var(--text-muted)]">{t('端口', 'Port')}</Label>
                        <Input className="w-full mono" type="number" min={1} max={65535} value={customPort} onChange={(e) => setCustomPort(e.target.value)} />
                      </div>
                      <div className="space-y-1">
                        <Label className="text-[11px] text-[var(--text-muted)]">{t('用户名', 'User')}</Label>
                        <Input className="w-full mono" value={customUser} onChange={(e) => setCustomUser(e.target.value)} />
                      </div>
                    </div>
                  </div>

                  <div className="grid grid-cols-1 sm:grid-cols-3 gap-2.5">
                    <div className="space-y-1">
                      <Label className="text-[11px] text-[var(--text-muted)]">{t('认证方式', 'Auth Type')}</Label>
                      <HeroSelect
                        value={customAuth}
                        onChange={(v) => setCustomAuth(v as typeof customAuth)}
                        className="w-full"
                        options={[
                          { value: 'password', label: t('密码认证', 'Password') },
                          { value: 'key', label: t('粘贴私钥', 'Private Key') },
                          ...(sshKeys.length > 0 ? [{ value: 'saved_key', label: t('已保存密钥', 'Saved Key') }] : []),
                        ]}
                      />
                    </div>
                    {customAuth === 'password' && (
                      <div className="space-y-1 sm:col-span-2">
                        <Label className="text-[11px] text-[var(--text-muted)]">{t('SSH 密码', 'SSH Password')}</Label>
                        <Input className="w-full mono" type="password" value={customPass} onChange={(e) => setCustomPass(e.target.value)} />
                      </div>
                    )}
                    {customAuth === 'saved_key' && (
                      <>
                        <div className="space-y-1">
                          <Label className="text-[11px] text-[var(--text-muted)]">{t('选择密钥', 'Select Key')}</Label>
                          <HeroSelect
                            value={customKeyId}
                            onChange={setCustomKeyId}
                            className="w-full"
                            options={sshKeys.map((k) => ({ value: k.id, label: `${k.name} (${k.algorithm})` }))}
                          />
                        </div>
                        <div className="space-y-1">
                          <Label className="text-[11px] text-[var(--text-muted)]">{t('密钥口令 (可选)', 'Passphrase (optional)')}</Label>
                          <Input className="w-full mono" type="password" value={customKeyPass} onChange={(e) => setCustomKeyPass(e.target.value)} />
                        </div>
                      </>
                    )}
                    {customAuth === 'key' && (
                      <div className="space-y-1 sm:col-span-2">
                        <Label className="text-[11px] text-[var(--text-muted)]">{t('密钥口令 (如私钥已加密)', 'Passphrase (optional)')}</Label>
                        <Input className="w-full mono" type="password" value={customKeyPass} onChange={(e) => setCustomKeyPass(e.target.value)} />
                      </div>
                    )}
                  </div>

                  {customAuth === 'key' && (
                    <div className="space-y-1">
                      <Label className="text-[11px] text-[var(--text-muted)]">{t('私钥内容 (PEM / OpenSSH)', 'Private Key (PEM / OpenSSH)')}</Label>
                      <textarea
                        rows={4}
                        value={customKey}
                        onChange={(e) => setCustomKey(e.target.value)}
                        placeholder="-----BEGIN OPENSSH PRIVATE KEY-----"
                        className="w-full p-2.5 rounded-lg bg-[var(--field-background)] text-[var(--field-foreground)] border border-[var(--border)] mono text-[11px] outline-none focus:border-[var(--border-strong)]"
                      />
                    </div>
                  )}

                  <div className="text-[11px] text-[var(--text-subtle)]">
                    {t('临时凭据仅在当前测试期间于内存中使用，不会保存到数据库或日志。', 'Temporary credentials stay in memory only and are never saved to DB or logs.')}
                  </div>
                </div>
              )}
            </div>

            {/* Step 2: Checkable Test Modules */}
            <div className="p-3.5 rounded-xl bg-[var(--surface-2)]/70 border border-[var(--border)] space-y-3">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <span className="text-[12px] font-semibold">{t('2. 勾选测试项目 (提取自 NodeQuality / Check.Place)', '2. Select Test Modules')}</span>
                <div className="flex items-center gap-1.5">
                  <Button
                    size="sm"
                    variant="outline"
                    onPress={() => {
                      setOptIP(true)
                      setOptNet(true)
                      setOptBackroute(true)
                      setOptHW(true)
                    }}
                  >
                    {t('全选', 'All')}
                  </Button>
                  <Button
                    size="sm"
                    variant="outline"
                    onPress={() => {
                      setOptIP(true)
                      setOptNet(true)
                      setOptBackroute(true)
                      setOptHW(false)
                    }}
                  >
                    {t('网络与 IP', 'Net & IP')}
                  </Button>
                  <Button
                    size="sm"
                    variant="outline"
                    onPress={() => {
                      setOptIP(false)
                      setOptNet(false)
                      setOptBackroute(false)
                      setOptHW(false)
                    }}
                  >
                    {t('清空', 'Clear')}
                  </Button>
                </div>
              </div>

              <div className="grid grid-cols-1 sm:grid-cols-2 gap-2.5">
                <div className="p-3 rounded-xl bg-[var(--bg-elevated)] border border-[var(--border)] space-y-2">
                  <HeroCheckbox
                    checked={optIP}
                    onChange={setOptIP}
                    label={<span className="font-semibold">{t('IP 质量检测 (IP.Check.Place)', 'IP Quality')}</span>}
                  />
                  <div className="text-[11px] text-[var(--text-muted)] pl-6 leading-relaxed">
                    {t('检测 ASN/原生广播、多库风控评分、流媒体与 ChatGPT 解锁、25 端口及 DNSBL。', 'Checks ASN, risk scores, streaming/AI unlock, Port 25 & DNSBL.')}
                  </div>
                </div>

                <div className="p-3 rounded-xl bg-[var(--bg-elevated)] border border-[var(--border)] space-y-2">
                  <HeroCheckbox
                    checked={optNet}
                    onChange={setOptNet}
                    label={<span className="font-semibold">{t('网络质量检测 (Net.Check.Place)', 'Network Quality')}</span>}
                  />
                  <div className="text-[11px] text-[var(--text-muted)] pl-6 leading-relaxed">
                    {t('检测 BGP 信息、NAT/TCP 栈、上游连通性、大陆三网延迟与节点测速。', 'Checks BGP, NAT/TCP stack, upstream connectivity, latency & speed.')}
                  </div>
                  {optNet && (
                    <div className="pl-6 pt-1">
                      <HeroCheckbox
                        checked={optNetLow}
                        onChange={setOptNetLow}
                        label={<span className="text-[11px] text-[var(--text-muted)]">{t('低流量模式 (-L，跳过大流量测速)', 'Low-data mode (-L, skip speedtest)')}</span>}
                      />
                    </div>
                  )}
                </div>

                <div className="p-3 rounded-xl bg-[var(--bg-elevated)] border border-[var(--border)] space-y-2">
                  <HeroCheckbox
                    checked={optBackroute}
                    onChange={setOptBackroute}
                    label={<span className="font-semibold">{t('三网回程路由 (Backroute Trace)', 'Backroute Trace')}</span>}
                  />
                  <div className="text-[11px] text-[var(--text-muted)] pl-6 leading-relaxed">
                    {t('使用 NextTrace 追踪电信 / 联通 / 移动回程线路，自动识别 CN2 / CMIN2 / 9929 / 4837。', 'Traces CT/CU/CM return routes via NextTrace.')}
                  </div>
                  {optBackroute && (
                    <div className="pl-6 pt-1 flex items-center gap-2">
                      <Input
                        className="w-full h-7 mono text-[11px]"
                        placeholder={t('指定省份（可选，如 广东 / 上海）', 'Province (optional, e.g. 广东)')}
                        value={optProvince}
                        onChange={(e) => setOptProvince(e.target.value)}
                      />
                    </div>
                  )}
                </div>

                <div className="p-3 rounded-xl bg-[var(--bg-elevated)] border border-[var(--border)] space-y-2">
                  <HeroCheckbox
                    checked={optHW}
                    onChange={setOptHW}
                    label={<span className="font-semibold">{t('硬件质量检测 (Hardware.Check.Place)', 'Hardware Quality')}</span>}
                  />
                  <div className="text-[11px] text-[var(--text-muted)] pl-6 leading-relaxed">
                    {t('采集 OS / CPU / 内存 / 磁盘型号，可选 Sysbench / Geekbench5 / FIO 跑分。', 'Collects OS/CPU/RAM/Disk info and optional benchmarks.')}
                  </div>
                  {optHW && (
                    <div className="pl-6 pt-1">
                      <HeroSelect
                        size="sm"
                        value={optHWMode}
                        onChange={(v) => setOptHWMode(v as typeof optHWMode)}
                        className="w-full"
                        options={[
                          { value: 'fast', label: t('快速模式 (-F，仅硬件信息)', 'Fast (-F, info only)') },
                          { value: 'standard', label: t('标准模式 (含 Sysbench/FIO)', 'Standard (with benchmarks)') },
                          { value: 'verbose', label: t('深度模式 (-V，全部详情)', 'Verbose (-V, full details)') },
                        ]}
                      />
                    </div>
                  )}
                </div>
              </div>
            </div>

            {/* Step 3: General Options */}
            <div className="p-3.5 rounded-xl bg-[var(--surface-2)]/70 border border-[var(--border)] space-y-3">
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                <div className="space-y-1">
                  <Label className="text-[11px] text-[var(--text-muted)]">{t('IP 协议栈', 'IP Stack')}</Label>
                  <HeroSelect
                    size="sm"
                    value={optIPVer}
                    onChange={(v) => setOptIPVer(v as typeof optIPVer)}
                    className="w-full"
                    options={[
                      { value: 'auto', label: t('自动 (双栈/系统默认)', 'Auto (Dual-stack)') },
                      { value: 'ipv4', label: t('仅 IPv4 (-4)', 'IPv4 Only (-4)') },
                      { value: 'ipv6', label: t('仅 IPv6 (-6)', 'IPv6 Only (-6)') },
                    ]}
                  />
                </div>
                <div className="space-y-1">
                  <Label className="text-[11px] text-[var(--text-muted)]">{t('脚本输出语言', 'Script Language')}</Label>
                  <HeroSelect
                    size="sm"
                    value={optLang}
                    onChange={(v) => setOptLang(v as typeof optLang)}
                    className="w-full"
                    options={[
                      { value: 'cn', label: '中文 (CN)' },
                      { value: 'en', label: 'English (EN)' },
                    ]}
                  />
                </div>
              </div>
              <div className="flex flex-wrap items-center gap-5">
                <HeroCheckbox
                  checked={optPrivacy}
                  onChange={setOptPrivacy}
                  label={<span className="text-[12px]">{t('隐私模式 (-p，不上传外部网页报告)', 'Privacy mode (-p, no external upload)')}</span>}
                />
                <HeroCheckbox
                  checked={optFullIP}
                  onChange={setOptFullIP}
                  label={<span className="text-[12px]">{t('报告中显示完整 IP (-f)', 'Show full IP (-f)')}</span>}
                />
              </div>
            </div>

            <div className="flex justify-end gap-2 pt-1">
              <Button size="sm" variant="outline" onPress={onClose}>
                {t('关闭', 'Close')}
              </Button>
              <Button size="sm" variant="primary" type="submit" isDisabled={submitting}>
                <Play className="w-3.5 h-3.5" />
                {t('开始执行测试', 'Start Test')}
              </Button>
            </div>
          </form>
        )}

        {/* ==================== TAB: RESULT ==================== */}
        {tab === 'result' && (
          !detail ? (
            detailLoading ? (
              <div className="py-12 flex items-center justify-center gap-2 mono text-[12px] text-[var(--text-muted)]">
                <Spinner size="sm" color="current" />
                <span>{t('加载测试报告中...', 'Loading report...')}</span>
              </div>
            ) : (
              <div className="py-12 flex flex-col items-center justify-center text-center gap-3">
                <div className="text-[13px] text-[var(--text-muted)]">{t('暂无测试结果，请先发起一次节点检测。', 'No test result selected yet.')}</div>
                <Button size="sm" variant="primary" onPress={() => setTab('new')}>
                  {t('去新建测试', 'New Test')}
                </Button>
              </div>
            )
          ) : (
            <div className="space-y-3.5">
              {/* Run Header */}
              <div className="p-3 rounded-xl bg-[var(--surface-2)] border border-[var(--border)] flex flex-wrap items-center justify-between gap-2.5">
                <div className="flex flex-wrap items-center gap-2 min-w-0">
                  <StatusChip status={detail.status} />
                  <span className="text-[13px] font-semibold truncate">{detail.target_name}</span>
                  {detail.target_host && <span className="mono text-[11px] text-[var(--text-muted)]">{detail.target_host}</span>}
                  <Chip size="sm" variant="soft" className="mono">{detail.target_type}</Chip>
                  <span className="mono text-[11px] text-[var(--text-subtle)]">
                    {fmtTime(detail.started_at)}{detail.duration_sec > 0 ? ` · ${detail.duration_sec}s` : ''}
                  </span>
                </div>
                <div className="flex flex-wrap items-center gap-1.5">
                  {detail.status === 'running' ? (
                    <>
                      <Button size="sm" variant="outline" onPress={() => loadDetail(detail.id, false)}>
                        <RefreshCw className="w-3.5 h-3.5" />
                        {t('刷新', 'Refresh')}
                      </Button>
                      <Button size="sm" variant="danger" onPress={() => cancelRun(detail.id)}>
                        <Square className="w-3 h-3" />
                        {t('停止测试', 'Stop')}
                      </Button>
                    </>
                  ) : (
                    <>
                      <Button size="sm" variant="outline" onPress={() => copyMarkdownForRun(detail.id)}>
                        <Copy className="w-3.5 h-3.5" />
                        {t('复制 Markdown', 'Copy MD')}
                      </Button>
                      <Button
                        size="sm"
                        variant="outline"
                        onPress={() => downloadTextFile(`nodequality-${detail.target_name}-${detail.id}.md`, detail.markdown_report || detail.log_text, 'text/markdown;charset=utf-8')}
                      >
                        <Download className="w-3.5 h-3.5" />
                        .md
                      </Button>
                      <Button
                        size="sm"
                        variant="outline"
                        onPress={() => downloadTextFile(`nodequality-${detail.target_name}-${detail.id}.json`, JSON.stringify(detail.report || {}, null, 2), 'application/json;charset=utf-8')}
                      >
                        <Download className="w-3.5 h-3.5" />
                        JSON
                      </Button>
                      <Button size="sm" variant="outline" onPress={() => retestFromRun(detail)}>
                        <RotateCcw className="w-3.5 h-3.5" />
                        {t('重测', 'Retest')}
                      </Button>
                      <Button size="sm" variant="danger" onPress={() => deleteRun(detail.id)}>
                        <Trash2 className="w-3.5 h-3.5" />
                      </Button>
                    </>
                  )}
                </div>
              </div>

              {/* Running Live View */}
              {detail.status === 'running' ? (
                <div className="space-y-3">
                  <div className="flex flex-wrap items-center gap-2">
                    {ranModules.map((m) => {
                      const st = detail.progress?.modules?.[m] || 'pending'
                      return (
                        <Chip
                          key={m}
                          size="sm"
                          variant="soft"
                          color={st === 'done' ? 'success' : st === 'failed' ? 'danger' : st === 'running' ? 'warning' : 'default'}
                          className="mono gap-1.5"
                        >
                          {st === 'running' ? <Spinner size="sm" color="current" /> : <StatusDot ok={st === 'done'} warn={st === 'failed'} />}
                          <span>{lang === 'en' ? MOD_LABELS[m].en : MOD_LABELS[m].zh}: {st}</span>
                        </Chip>
                      )
                    })}
                  </div>
                  <AutoScrollPre text={detail.log_text || t('正在建立连接并下发测试脚本...', 'Connecting and launching test script...')} className="max-h-[55vh]" />
                </div>
              ) : (
                /* Finished Report View */
                <div className="space-y-3.5">
                  {detail.error_msg && (
                    <div className="px-3 py-2 rounded-xl border text-[12px] mono" style={{ background: 'var(--danger-bg)', color: 'var(--danger-text)', borderColor: 'var(--danger-border)' }}>
                      {detail.error_msg}
                    </div>
                  )}

                  {/* Summary KPI Cards */}
                  <div className="grid grid-cols-2 sm:grid-cols-4 gap-2.5">
                    <Card className="p-3 bg-[var(--surface-2)]/60 border border-[var(--border)] rounded-xl shadow-none gap-0.5">
                      <div className="text-[11px] text-[var(--text-muted)]">{t('节点 IP / 归属', 'IP / ASN')}</div>
                      <div className="mono text-[13px] font-semibold truncate">{detail.summary?.ip || detail.target_host || '-'}</div>
                      <div className="mono text-[11px] text-[var(--text-subtle)] truncate">
                        {[detail.summary?.asn, detail.summary?.location].filter(Boolean).join(' · ') || '-'}
                      </div>
                    </Card>

                    <Card className="p-3 bg-[var(--surface-2)]/60 border border-[var(--border)] rounded-xl shadow-none gap-0.5">
                      <div className="text-[11px] text-[var(--text-muted)]">{t('IP 属性 / 流媒体', 'Type / Media')}</div>
                      <div className="mono text-[13px] font-semibold truncate">{detail.summary?.ip_type || '-'}</div>
                      <div className="mono text-[11px] text-[var(--text-subtle)] truncate">
                        {detail.summary?.media_total > 0
                          ? t(`流媒体 ${detail.summary.media_unlocked}/${detail.summary.media_total}`, `Media ${detail.summary.media_unlocked}/${detail.summary.media_total}`)
                          : (detail.summary?.risk_highlight || '-')}
                        {detail.summary?.port25 !== undefined && detail.summary?.port25 !== null
                          ? ` · P25:${detail.summary.port25 ? 'OK' : 'Ban'}`
                          : ''}
                      </div>
                    </Card>

                    <Card className="p-3 bg-[var(--surface-2)]/60 border border-[var(--border)] rounded-xl shadow-none gap-0.5">
                      <div className="text-[11px] text-[var(--text-muted)]">{t('三网平均延迟', 'CT / CU / CM Latency')}</div>
                      <div className="mono text-[13px] font-semibold truncate">
                        {detail.summary?.avg_delay_ct || detail.summary?.avg_delay_cu || detail.summary?.avg_delay_cm
                          ? `${detail.summary?.avg_delay_ct || '-'} / ${detail.summary?.avg_delay_cu || '-'} / ${detail.summary?.avg_delay_cm || '-'}`
                          : '-'}
                      </div>
                      <div className="mono text-[11px] text-[var(--text-subtle)] truncate">CT / CU / CM</div>
                    </Card>

                    <Card className="p-3 bg-[var(--surface-2)]/60 border border-[var(--border)] rounded-xl shadow-none gap-0.5">
                      <div className="text-[11px] text-[var(--text-muted)]">{t('系统 / 完成度', 'System / Modules')}</div>
                      <div className="mono text-[13px] font-semibold truncate">{detail.summary?.os || `${detail.summary?.modules_ok || 0}/${detail.summary?.modules_total || 0}`}</div>
                      <div className="mono text-[11px] text-[var(--text-subtle)] truncate">
                        {detail.summary?.cpu_model || t(`完成 ${detail.summary?.modules_ok || 0}/${detail.summary?.modules_total || 0} 项`, `${detail.summary?.modules_ok || 0}/${detail.summary?.modules_total || 0} OK`)}
                      </div>
                    </Card>
                  </div>

                  {/* Report Sub-tabs */}
                  <HeroTabs
                    variant="secondary"
                    value={subTab}
                    onChange={(k) => setSubTab(k as typeof subTab)}
                    items={[
                      { key: 'all', label: t('全部汇总', 'All Summary') },
                      ...(ranModules.includes('ip') ? [{ key: 'ip', label: t('IP 质量', 'IP') }] : []),
                      ...(ranModules.includes('net') ? [{ key: 'net', label: t('网络质量', 'Net') }] : []),
                      ...(ranModules.includes('backroute') ? [{ key: 'backroute', label: t('回程路由', 'Backroute') }] : []),
                      ...(ranModules.includes('hardware') ? [{ key: 'hardware', label: t('硬件质量', 'Hardware') }] : []),
                      { key: 'logs', label: t('原始日志', 'Logs') },
                    ]}
                  />

                  {/* IP Quality Section */}
                  {(subTab === 'all' || subTab === 'ip') && ranModules.includes('ip') && (
                    <div className="space-y-3">
                      {report?.modules?.ip?.status !== 'done' && (
                        <div className="px-3 py-2 rounded-xl border border-amber-500/40 bg-amber-500/10 text-[12px] mono">
                          {t('IP 质量检测未完全成功：', 'IP module warning: ')}{report?.modules?.ip?.error || report?.modules?.ip?.status}
                        </div>
                      )}
                      {(report?.ip || []).map((ip, idx) => (
                        <Card key={idx} className="p-3.5 bg-[var(--surface-2)]/40 border border-[var(--border)] rounded-xl shadow-none space-y-3">
                          <div className="flex flex-wrap items-center justify-between gap-2">
                            <div className="flex items-center gap-2">
                              <Chip size="sm" variant="soft" className="mono font-semibold">{ip.version}</Chip>
                              <span className="mono text-[13px] font-semibold">{ip.head?.ip || '-'}</span>
                            </div>
                            <span className="mono text-[11px] text-[var(--text-subtle)]">{ip.info?.type || ''}</span>
                          </div>

                          <div className="grid grid-cols-2 sm:grid-cols-3 gap-2 text-[12px] rounded-xl border border-[var(--border)] p-2.5 bg-[var(--bg-elevated)]">
                            <div><span className="text-[var(--text-muted)]">ASN: </span><span className="mono">{ip.info?.asn || '-'}</span></div>
                            <div className="truncate"><span className="text-[var(--text-muted)]">{t('组织: ', 'Org: ')}</span><span className="mono">{ip.info?.org || '-'}</span></div>
                            <div><span className="text-[var(--text-muted)]">{t('地区: ', 'Location: ')}</span><span className="mono">{[ip.info?.region_name, ip.info?.city].filter(Boolean).join(' ') || '-'}</span></div>
                            <div><span className="text-[var(--text-muted)]">{t('注册地: ', 'Registered: ')}</span><span className="mono">{ip.info?.reg_region_name || ip.info?.reg_region_code || '-'}</span></div>
                            <div><span className="text-[var(--text-muted)]">{t('时区: ', 'TZ: ')}</span><span className="mono">{ip.info?.timezone || '-'}</span></div>
                            <div><span className="text-[var(--text-muted)]">{t('邮局 25 端口: ', 'Port 25: ')}</span><span className="mono">{ip.mail?.port25 === true ? t('开放', 'Open') : ip.mail?.port25 === false ? t('阻断', 'Blocked') : '-'}</span></div>
                          </div>

                          {/* Risk Scores & Factors */}
                          {(Object.keys(ip.scores || {}).length > 0 || Object.keys(ip.factors || {}).length > 0) && (
                            <div className="space-y-2">
                              <div className="text-[11px] font-medium text-[var(--text-muted)]">{t('风控评分与风险因子', 'Risk Scores & Factors')}</div>
                              <div className="flex flex-wrap gap-1.5">
                                {Object.entries(ip.scores || {}).map(([k, v]) => (
                                  <Chip key={k} size="sm" variant="soft" color={scoreColor(v)} className="mono">{k}: {v}</Chip>
                                ))}
                                {Object.entries(ip.factors || {}).map(([k, st]) => (
                                  <Chip
                                    key={k}
                                    size="sm"
                                    variant="soft"
                                    color={st.flagged > 0 ? 'warning' : 'success'}
                                    className="mono"
                                  >
                                    {k}: {st.flagged}/{st.total}
                                  </Chip>
                                ))}
                              </div>
                            </div>
                          )}

                          {/* Streaming & AI Unlock */}
                          {ip.media && ip.media.length > 0 && (
                            <div className="space-y-2">
                              <div className="text-[11px] font-medium text-[var(--text-muted)]">{t('流媒体及 AI 解锁', 'Streaming & AI Unlock')}</div>
                              <div className="grid grid-cols-2 sm:grid-cols-4 gap-2">
                                {ip.media.map((m) => (
                                  <div key={m.name} className="p-2 rounded-lg border border-[var(--border)] bg-[var(--bg-elevated)] flex flex-col gap-1">
                                    <div className="flex items-center justify-between gap-1">
                                      <span className="mono text-[11px] font-semibold truncate">{m.name}</span>
                                      {m.region && <span className="mono text-[10px] text-[var(--text-subtle)]">{m.region}</span>}
                                    </div>
                                    <div className="flex items-center justify-between gap-1">
                                      <Chip size="sm" variant="soft" color={mediaColor(m.status)} className="mono text-[10px]">
                                        {m.status || '-'}
                                      </Chip>
                                      {m.type && <span className="mono text-[10px] text-[var(--text-subtle)] truncate">{m.type}</span>}
                                    </div>
                                  </div>
                                ))}
                              </div>
                            </div>
                          )}

                          {/* Mail & DNSBL */}
                          {ip.mail?.dnsbl && (
                            <div className="text-[11px] mono text-[var(--text-muted)]">
                              DNSBL: Clean {ip.mail.dnsbl.clean} / Marked {ip.mail.dnsbl.marked} / Blacklisted {ip.mail.dnsbl.blacklisted} (Total {ip.mail.dnsbl.total})
                            </div>
                          )}
                        </Card>
                      ))}
                    </div>
                  )}

                  {/* Net Quality Section */}
                  {(subTab === 'all' || subTab === 'net') && ranModules.includes('net') && (
                    <div className="space-y-3">
                      {report?.modules?.net?.status !== 'done' && (
                        <div className="px-3 py-2 rounded-xl border border-amber-500/40 bg-amber-500/10 text-[12px] mono">
                          {t('网络质量检测未完全成功：', 'Net module warning: ')}{report?.modules?.net?.error || report?.modules?.net?.status}
                        </div>
                      )}
                      {(report?.net || []).map((net, idx) => (
                        <Card key={idx} className="p-3.5 bg-[var(--surface-2)]/40 border border-[var(--border)] rounded-xl shadow-none space-y-3">
                          <div className="flex flex-wrap items-center justify-between gap-2">
                            <div className="flex items-center gap-2">
                              <Chip size="sm" variant="soft" className="mono font-semibold">{net.version}</Chip>
                              <span className="mono text-[13px] font-semibold">{net.head?.ip || '-'}</span>
                            </div>
                            <span className="mono text-[11px] text-[var(--text-muted)]">
                              {net.bgp?.ASN ? `AS${net.bgp.ASN.replace(/^AS/i, '')}` : ''} {net.bgp?.Organization || ''}
                            </span>
                          </div>

                          <div className="grid grid-cols-2 sm:grid-cols-4 gap-2 text-[12px] rounded-xl border border-[var(--border)] p-2.5 bg-[var(--bg-elevated)]">
                            <div><span className="text-[var(--text-muted)]">TCP CC: </span><span className="mono">{net.local?.TCPCongestionControl || '-'}</span></div>
                            <div><span className="text-[var(--text-muted)]">Qdisc: </span><span className="mono">{net.local?.QueueDiscipline || '-'}</span></div>
                            <div className="truncate"><span className="text-[var(--text-muted)]">NAT: </span><span className="mono">{net.local?.NATDescribe || net.local?.NAT || '-'}</span></div>
                            <div><span className="text-[var(--text-muted)]">IX / Up / Peer: </span><span className="mono">{net.bgp?.IXCount || '-'}/{net.bgp?.UpstreamsCount || '-'}/{net.bgp?.PeersCount || '-'}</span></div>
                          </div>

                          {net.connectivity && net.connectivity.length > 0 && (
                            <div className="flex flex-wrap gap-1.5">
                              {net.connectivity.map((c) => (
                                <Chip key={`${c.id}-${c.asn}`} size="sm" variant="soft" color={c.is_tier1 ? 'success' : c.is_upstream ? 'warning' : 'default'} className="mono">
                                  AS{c.asn} {c.org}
                                </Chip>
                              ))}
                            </div>
                          )}

                          {net.delay && net.delay.length > 0 && (
                            <div className="space-y-1.5">
                              <div className="flex flex-wrap items-center justify-between gap-2 text-[11px] text-[var(--text-muted)]">
                                <span>{t('大陆三网延迟 (ms)', 'China Mainland Latency')}</span>
                                <span className="mono">CT {net.delay_avg?.ct || '-'} · CU {net.delay_avg?.cu || '-'} · CM {net.delay_avg?.cm || '-'}</span>
                              </div>
                              <div className="max-h-64 overflow-auto rounded-xl border border-[var(--border)] bg-[var(--bg-elevated)]">
                                <table className="w-full text-[11px] mono">
                                  <thead className="sticky top-0 bg-[var(--surface-2)] border-b border-[var(--border)] text-left">
                                    <tr>
                                      <th className="px-2.5 py-1.5">{t('省份/地区', 'Region')}</th>
                                      <th className="px-2.5 py-1.5">{t('电信 CT', 'CT')}</th>
                                      <th className="px-2.5 py-1.5">{t('联通 CU', 'CU')}</th>
                                      <th className="px-2.5 py-1.5">{t('移动 CM', 'CM')}</th>
                                    </tr>
                                  </thead>
                                  <tbody className="divide-y divide-[var(--border)]">
                                    {net.delay.map((row) => (
                                      <tr key={row.code + row.name}>
                                        <td className="px-2.5 py-1">{row.name || row.code}</td>
                                        <td className="px-2.5 py-1">{row.ct || '-'}</td>
                                        <td className="px-2.5 py-1">{row.cu || '-'}</td>
                                        <td className="px-2.5 py-1">{row.cm || '-'}</td>
                                      </tr>
                                    ))}
                                  </tbody>
                                </table>
                              </div>
                            </div>
                          )}

                          {net.speedtest && net.speedtest.length > 0 && (
                            <div className="overflow-x-auto rounded-xl border border-[var(--border)] bg-[var(--bg-elevated)]">
                              <table className="w-full text-[11px] mono">
                                <thead className="bg-[var(--surface-2)] border-b border-[var(--border)] text-left">
                                  <tr>
                                    <th className="px-2.5 py-1.5">{t('测速节点', 'City')}</th>
                                    <th className="px-2.5 py-1.5">{t('运营商', 'Provider')}</th>
                                    <th className="px-2.5 py-1.5">{t('上传', 'Upload')}</th>
                                    <th className="px-2.5 py-1.5">{t('下行', 'Download')}</th>
                                    <th className="px-2.5 py-1.5">{t('延迟', 'Latency')}</th>
                                  </tr>
                                </thead>
                                <tbody className="divide-y divide-[var(--border)]">
                                  {net.speedtest.map((sp, sIdx) => (
                                    <tr key={sIdx}>
                                      <td className="px-2.5 py-1">{sp.city || '-'}</td>
                                      <td className="px-2.5 py-1">{sp.provider || '-'}</td>
                                      <td className="px-2.5 py-1">{sp.send_speed || '-'}</td>
                                      <td className="px-2.5 py-1">{sp.receive_speed || '-'}</td>
                                      <td className="px-2.5 py-1">{sp.receive_delay || sp.send_delay || '-'}</td>
                                    </tr>
                                  ))}
                                </tbody>
                              </table>
                            </div>
                          )}

                          {net.transfer && net.transfer.length > 0 && (
                            <div className="overflow-x-auto rounded-xl border border-[var(--border)] bg-[var(--bg-elevated)]">
                              <table className="w-full text-[11px] mono">
                                <thead className="bg-[var(--surface-2)] border-b border-[var(--border)] text-left">
                                  <tr>
                                    <th className="px-2.5 py-1.5">iPerf3</th>
                                    <th className="px-2.5 py-1.5">{t('发送', 'Send')}</th>
                                    <th className="px-2.5 py-1.5">{t('接收', 'Receive')}</th>
                                    <th className="px-2.5 py-1.5">{t('延迟', 'Delay')}</th>
                                  </tr>
                                </thead>
                                <tbody className="divide-y divide-[var(--border)]">
                                  {net.transfer.map((tr, tIdx) => (
                                    <tr key={tIdx}>
                                      <td className="px-2.5 py-1">{tr.city || '-'}</td>
                                      <td className="px-2.5 py-1">{tr.send_speed || '-'}</td>
                                      <td className="px-2.5 py-1">{tr.receive_speed || '-'}</td>
                                      <td className="px-2.5 py-1">{tr.delay_avg || '-'}</td>
                                    </tr>
                                  ))}
                                </tbody>
                              </table>
                            </div>
                          )}
                        </Card>
                      ))}
                    </div>
                  )}

                  {/* Backroute Section */}
                  {(subTab === 'all' || subTab === 'backroute') && ranModules.includes('backroute') && (
                    <Card className="p-3.5 bg-[var(--surface-2)]/40 border border-[var(--border)] rounded-xl shadow-none space-y-2.5">
                      <div className="flex items-center justify-between gap-2">
                        <span className="text-[12px] font-semibold">
                          {t('三网回程路由追踪', 'Backroute Trace')}
                          {report?.backroute?.province ? ` (${report.backroute.province})` : ''}
                        </span>
                        {report?.backroute?.raw_text && (
                          <Button
                            size="sm"
                            variant="outline"
                            onPress={async () => {
                              await copyText(report.backroute?.raw_text || '')
                              toast(t('已复制回程路由文本', 'Backroute trace copied'))
                            }}
                          >
                            <Copy className="w-3 h-3" />
                            {t('复制', 'Copy')}
                          </Button>
                        )}
                      </div>
                      {report?.backroute?.summary_lines && report.backroute.summary_lines.length > 0 && (
                        <div className="space-y-1 p-2.5 rounded-lg bg-[var(--bg-elevated)] border border-[var(--border)] mono text-[11px]">
                          {report.backroute.summary_lines.map((line, i) => (
                            <div key={i} className="truncate">{line}</div>
                          ))}
                        </div>
                      )}
                      <pre className="term-log-box p-2.5 max-h-80 overflow-auto whitespace-pre-wrap break-words text-[11px] mono">
                        {report?.backroute?.raw_text || report?.logs?.backroute || t('(无回程输出)', '(No backroute output)')}
                      </pre>
                    </Card>
                  )}

                  {/* Hardware Section */}
                  {(subTab === 'all' || subTab === 'hardware') && ranModules.includes('hardware') && (
                    <Card className="p-3.5 bg-[var(--surface-2)]/40 border border-[var(--border)] rounded-xl shadow-none space-y-3">
                      <div className="text-[12px] font-semibold">{t('硬件质量', 'Hardware Quality')}</div>
                      {report?.modules?.hardware?.status !== 'done' && (
                        <div className="px-3 py-2 rounded-xl border border-amber-500/40 bg-amber-500/10 text-[12px] mono">
                          {t('硬件检测未完全成功：', 'Hardware module warning: ')}{report?.modules?.hardware?.error || report?.modules?.hardware?.status}
                        </div>
                      )}
                      {report?.hardware && (
                        <>
                          <div className="grid grid-cols-1 sm:grid-cols-2 gap-2 text-[12px] rounded-xl border border-[var(--border)] p-2.5 bg-[var(--bg-elevated)]">
                            <div><span className="text-[var(--text-muted)]">OS: </span><span className="mono">{report.hardware.os?.name || '-'}</span></div>
                            <div><span className="text-[var(--text-muted)]">Kernel: </span><span className="mono">{report.hardware.os?.kernel || '-'}</span></div>
                            <div className="truncate"><span className="text-[var(--text-muted)]">CPU: </span><span className="mono">{String(report.hardware.cpu?.model || '-')}</span></div>
                            <div><span className="text-[var(--text-muted)]">Arch / Virt: </span><span className="mono">{report.hardware.os?.architecture || '-'} · {report.hardware.os?.virtualization || '-'}</span></div>
                            <div><span className="text-[var(--text-muted)]">{t('内存: ', 'RAM: ')}</span><span className="mono">{String(report.hardware.memory?.summary?.total || '-')}</span></div>
                            <div><span className="text-[var(--text-muted)]">Sysbench: </span><span className="mono">{String(report.hardware.cpu?.benchmarks?.sysbench?.single ?? '-')} / {String(report.hardware.cpu?.benchmarks?.sysbench?.multi ?? '-')}</span></div>
                          </div>
                          {report.hardware.fio && report.hardware.fio.length > 0 && (
                            <div className="overflow-x-auto rounded-xl border border-[var(--border)] bg-[var(--bg-elevated)]">
                              <table className="w-full text-[11px] mono">
                                <thead className="bg-[var(--surface-2)] border-b border-[var(--border)] text-left">
                                  <tr>
                                    <th className="px-2.5 py-1.5">{t('模式', 'Mode')}</th>
                                    <th className="px-2.5 py-1.5">{t('块大小', 'Block')}</th>
                                    <th className="px-2.5 py-1.5">{t('带宽 (KB/s)', 'BW (KB/s)')}</th>
                                    <th className="px-2.5 py-1.5">IOPS</th>
                                  </tr>
                                </thead>
                                <tbody className="divide-y divide-[var(--border)]">
                                  {report.hardware.fio.map((f, i) => (
                                    <tr key={i}>
                                      <td className="px-2.5 py-1">{f.mode}</td>
                                      <td className="px-2.5 py-1">{f.block_size}</td>
                                      <td className="px-2.5 py-1">{f.bw_kbps != null ? f.bw_kbps.toFixed(1) : '-'}</td>
                                      <td className="px-2.5 py-1">{f.iops != null ? Math.round(f.iops) : '-'}</td>
                                    </tr>
                                  ))}
                                </tbody>
                              </table>
                            </div>
                          )}
                        </>
                      )}
                    </Card>
                  )}

                  {/* Raw Logs Section */}
                  {subTab === 'logs' && (
                    <div className="space-y-2.5">
                      <div className="flex flex-wrap items-center gap-2">
                        <HeroSelect
                          size="sm"
                          className="w-48"
                          value={logMod}
                          onChange={setLogMod}
                          options={[
                            { value: 'combined', label: t('完整执行流日志', 'Combined Stream Log') },
                            ...ranModules.map((m) => ({
                              value: m,
                              label: lang === 'en' ? MOD_LABELS[m].en : MOD_LABELS[m].zh,
                            })),
                          ]}
                        />
                      </div>
                      <AutoScrollPre
                        text={
                          logMod === 'combined'
                            ? detail.log_text || t('(暂无日志)', '(No logs)')
                            : report?.logs?.[logMod] || t('(该模块无独立日志)', '(No module log)')
                        }
                        className="max-h-[55vh]"
                      />
                    </div>
                  )}
                </div>
              )}
            </div>
          )
        )}

        {/* ==================== TAB: HISTORY ==================== */}
        {tab === 'history' && (
          runs.length === 0 ? (
            <div className="py-12 flex flex-col items-center justify-center text-center gap-3">
              <div className="text-[13px] text-[var(--text-muted)]">{t('暂无 NodeQuality 历史测试记录', 'No NodeQuality test history yet')}</div>
              <Button size="sm" variant="primary" onPress={() => setTab('new')}>
                {t('发起首次测试', 'Start First Test')}
              </Button>
            </div>
          ) : (
            <div className="overflow-x-auto rounded-xl border border-[var(--border)]">
              <table className="w-full text-[12px]">
                <thead className="bg-[var(--surface-2)] border-b border-[var(--border)] text-left text-[11px] text-[var(--text-muted)]">
                  <tr>
                    <th className="px-3 py-2">{t('节点', 'Target')}</th>
                    <th className="px-3 py-2">{t('测试项', 'Modules')}</th>
                    <th className="px-3 py-2">{t('状态', 'Status')}</th>
                    <th className="px-3 py-2">{t('摘要', 'Summary')}</th>
                    <th className="px-3 py-2">{t('时间', 'Time')}</th>
                    <th className="px-3 py-2 text-right">{t('操作', 'Actions')}</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[var(--border)]">
                  {runs.map((r) => (
                    <tr key={r.id} className="hover:bg-[var(--surface-2)]/40">
                      <td className="px-3 py-2">
                        <div className="font-medium">{r.target_name}</div>
                        <div className="mono text-[11px] text-[var(--text-subtle)]">{r.target_host || r.target_type}</div>
                      </td>
                      <td className="px-3 py-2">
                        <div className="flex flex-wrap gap-1">
                          {(['ip', 'net', 'backroute', 'hardware'] as const)
                            .filter((m) => r.options?.[m])
                            .map((m) => (
                              <Chip key={m} size="sm" variant="soft" className="mono text-[10px]">
                                {lang === 'en' ? MOD_LABELS[m].en : MOD_LABELS[m].zh}
                              </Chip>
                            ))}
                        </div>
                      </td>
                      <td className="px-3 py-2">
                        <StatusChip status={r.status} />
                      </td>
                      <td className="px-3 py-2 max-w-[240px]">
                        <div className="mono text-[11px] truncate">{r.summary?.headline || '-'}</div>
                      </td>
                      <td className="px-3 py-2 mono text-[11px] text-[var(--text-muted)] whitespace-nowrap">
                        {fmtTime(r.started_at)}
                        {r.duration_sec > 0 ? ` (${r.duration_sec}s)` : ''}
                      </td>
                      <td className="px-3 py-2 text-right">
                        <div className="inline-flex items-center gap-1">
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
                          {r.status !== 'running' && (
                            <>
                              <Button size="sm" variant="outline" isIconOnly aria-label={t('复制 Markdown', 'Copy MD')} onPress={() => copyMarkdownForRun(r.id)}>
                                <Copy className="w-3 h-3" />
                              </Button>
                              <Button size="sm" variant="danger" isIconOnly aria-label={t('删除', 'Delete')} onPress={() => deleteRun(r.id)}>
                                <Trash2 className="w-3 h-3" />
                              </Button>
                            </>
                          )}
                        </div>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )
        )}
      </div>
    </Modal>
  )
}
