import { useEffect, useRef, useState } from 'react'
import { Button, Chip, Input, Label, Spinner } from '@heroui/react'
import { api, copyText, fmtBytes, getCached } from '../lib/api'
import { useVisibilityInterval } from '../hooks/useVisibilityInterval'
import { useI18n } from '../lib/i18n'
import { useHashTab } from '../lib/nav'
import {
  AutoScrollPre,
  ConfirmDialog,
  HeroCheckbox,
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

interface ProcItem {
  pid: number
  ppid: number
  name: string
  user: string
  cpu_pct: number
  rss: number
  cmdline: string
}

interface ServiceItem {
  name: string
  desc: string
  active: boolean
  enabled: boolean
  active_state?: string
  sub_state?: string
  unit_file_state?: string
  mem?: string
  custom: boolean
}

export function ProcessesView({ toast, role = 'admin' }: { toast: (m: string, err?: boolean) => void; role?: 'admin' | 'viewer' }) {
  const isViewer = role === 'viewer'
  const { t } = useI18n()
  const { confirm, confirmDialog } = useConfirmDialog()
  const cachedProcs = getCached<ProcItem[]>('/api/v1/processes?q=')
  const cachedSvcs = getCached<ServiceItem[]>('/api/v1/services')
  const [tab, setTab] = useHashTab<'procs' | 'services' | 'journal' | 'logs'>('procs', [
    'procs',
    'services',
    'journal',
    'logs',
  ])
  const tabRef = useRef(tab)
  tabRef.current = tab
  const [loaded, setLoaded] = useState(() => Boolean(cachedProcs))
  const [q, setQ] = useState('')
  const [procs, setProcs] = useState<ProcItem[]>(() => cachedProcs || [])
  const [services, setServices] = useState<ServiceItem[]>(() => cachedSvcs || [])
  const [svcQ, setSvcQ] = useState('')
  const [svcState, setSvcState] = useState<'all' | 'active' | 'inactive' | 'failed'>('all')
  const [svcAll, setSvcAll] = useState(false)
  const [svcLoading, setSvcLoading] = useState(false)

  const [killProc, setKillProc] = useState<ProcItem | null>(null)
  const [unitView, setUnitView] = useState<{ name: string; content: string } | null>(null)

  const [jUnit, setJUnit] = useState('')
  const [jPriority, setJPriority] = useState('')
  const [jSince, setJSince] = useState('1h')
  const [jLines, setJLines] = useState('200')
  const [jGrep, setJGrep] = useState('')
  const [jReverse, setJReverse] = useState(true)
  const [jLogs, setJLogs] = useState('')
  const [jLoading, setJLoading] = useState(false)

  const [customOpen, setCustomOpen] = useState(false)
  const [sName, setSName] = useState('')
  const [sDir, setSDir] = useState('/opt/apps/demo')
  const [sExec, setSExec] = useState('/opt/apps/demo/.venv/bin/python main.py')
  const [sUser, setSUser] = useState('root')

  interface LogFileEntry {
    name: string
    path: string
    size: number
    mod_time: number
    kind: 'file' | 'command'
  }
  const [logFiles, setLogFiles] = useState<LogFileEntry[]>([])
  const [selectedLog, setSelectedLog] = useState('')
  const [logLines, setLogLines] = useState('200')
  const [logGrep, setLogGrep] = useState('')
  const [logContent, setLogContent] = useState('')
  const [logLoading, setLogLoading] = useState(false)
  const [logAutoRefresh, setLogAutoRefresh] = useState(false)

  const readSelectedLog = async (pathOverride?: string) => {
    const target = pathOverride ?? selectedLog
    if (!target) return
    setLogLoading(true)
    try {
      const qs = new URLSearchParams({ path: target, lines: logLines })
      if (logGrep.trim()) qs.set('grep', logGrep.trim())
      const res = await api<{ path: string; content: string }>(`/api/v1/host/logs/read?${qs.toString()}`)
      setLogContent(res.content || '')
    } catch {
      // handled globally
    } finally {
      setLogLoading(false)
    }
  }

  const loadLogList = async () => {
    if (isViewer) return
    try {
      const files = await api<LogFileEntry[]>('/api/v1/host/logs')
      setLogFiles(files || [])
      if (files && files.length > 0) {
        const first = files[0].path
        setSelectedLog(first)
        await readSelectedLog(first)
      }
    } catch {
      // handled globally
    }
  }

  const loadServices = async (overrideAll = svcAll, overrideQ = svcQ, overrideState = svcState) => {
    setSvcLoading(true)
    try {
      const qs = new URLSearchParams()
      if (overrideAll) qs.set('all', '1')
      if (overrideQ.trim()) qs.set('q', overrideQ.trim())
      if (overrideState && overrideState !== 'all') qs.set('state', overrideState)
      const sList = await api<ServiceItem[]>(`/api/v1/services${qs.toString() ? `?${qs.toString()}` : ''}`)
      setServices(sList || [])
    } catch (e) {
      toast(e instanceof Error ? e.message : String(e), true)
    } finally {
      setSvcLoading(false)
    }
  }

  const load = async () => {
    try {
      const [pList] = await Promise.all([
        api<ProcItem[]>(`/api/v1/processes?q=${encodeURIComponent(q)}`),
        loadServices(),
      ])
      setProcs(pList || [])
      setLoaded(true)
    } catch (e) {
      setLoaded(true)
      toast(e instanceof Error ? e.message : String(e), true)
    }
  }

  const loadJournal = async (overrideUnit?: string) => {
    setJLoading(true)
    try {
      const u = overrideUnit !== undefined ? overrideUnit : jUnit
      const qs = new URLSearchParams()
      if (u.trim()) qs.set('unit', u.trim())
      if (jPriority) qs.set('priority', jPriority)
      if (jSince) qs.set('since', jSince)
      if (jLines) qs.set('lines', jLines)
      if (jGrep.trim()) qs.set('grep', jGrep.trim())
      if (jReverse) qs.set('reverse', '1')
      const res = await api<{ logs: string }>(`/api/v1/journal?${qs.toString()}`)
      setJLogs(res.logs || '')
    } catch (e) {
      toast(e instanceof Error ? e.message : String(e), true)
    } finally {
      setJLoading(false)
    }
  }

  useEffect(() => {
    if (isViewer && tab === 'logs') {
      setTab('procs')
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [isViewer, tab])

  useEffect(() => {
    load()
    const onNode = () => {
      setJLogs('')
      setLogFiles([])
      setSelectedLog('')
      setLogContent('')
      load()
      if (tabRef.current === 'journal') {
        loadJournal('')
      } else if (tabRef.current === 'logs') {
        loadLogList()
      }
    }
    window.addEventListener('panel:node-changed', onNode)
    return () => window.removeEventListener('panel:node-changed', onNode)
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [])

  useEffect(() => {
    if (tab === 'journal' && jLogs === '') {
      loadJournal()
    }
    if (tab === 'logs' && logFiles.length === 0 && !isViewer) {
      loadLogList()
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [tab])

  const pollSelectedLog = tab === 'logs' && logAutoRefresh && !!selectedLog && !isViewer
  useVisibilityInterval(() => {
    if (selectedLog) readSelectedLog(selectedLog)
  }, pollSelectedLog ? 5000 : null, false)

  return (
    <PageShell>
      <PageToolbar>
        <HeroTabs
          value={tab}
          onChange={(k) => setTab(k as typeof tab)}
          items={[
            { key: 'procs', label: t('进程管理', 'Processes') },
            { key: 'services', label: t('Systemd 服务', 'Systemd Services') },
            { key: 'journal', label: t('Journald 日志', 'Journal Logs') },
            ...(isViewer ? [] : [{ key: 'logs', label: t('日志中心 (/var/log)', 'Log Center') }]),
          ]}
        />

        {tab === 'procs' && (
          <div className="flex flex-wrap gap-2 w-full sm:w-auto">
            <Input
              className="mono h-8 w-full sm:w-56"
              placeholder={t('过滤进程名...', 'Filter process...')}
              value={q}
              onChange={(e) => setQ(e.target.value)}
              onKeyDown={(e) => e.key === 'Enter' && load()}
            />
            <Button size="sm" variant="outline" onPress={load}>
              {t('刷新')}
            </Button>
          </div>
        )}

        {tab === 'services' && (
          <div className="flex flex-wrap items-center gap-2 w-full sm:w-auto">
            <Input
              className="mono h-8 w-full sm:w-44"
              placeholder={t('过滤服务名/描述...', 'Filter unit...')}
              value={svcQ}
              onChange={(e) => setSvcQ(e.target.value)}
              onKeyDown={(e) => e.key === 'Enter' && loadServices()}
            />
            <HeroSelect
              size="sm"
              className="w-28"
              value={svcState}
              onChange={(v) => {
                const next = v as typeof svcState
                setSvcState(next)
                loadServices(svcAll, svcQ, next)
              }}
              options={[
                { value: 'all', label: t('全部状态', 'All States') },
                { value: 'active', label: 'active' },
                { value: 'inactive', label: 'inactive' },
                { value: 'failed', label: 'failed' },
              ]}
            />
            <HeroCheckbox
              checked={svcAll}
              onChange={(c) => {
                setSvcAll(c)
                loadServices(c, svcQ, svcState)
              }}
              label={t('全部 Unit', 'All Units')}
            />
            <Button size="sm" variant="outline" isDisabled={svcLoading} onPress={() => loadServices()}>
              {svcLoading ? <Spinner size="sm" color="current" /> : t('刷新')}
            </Button>
            {!isViewer && (
              <>
                <Button
                  size="sm"
                  variant="outline"
                  onPress={async () => {
                    await api('/api/v1/services/daemon-reload', { method: 'POST' })
                    toast(t('已执行 systemctl daemon-reload', 'daemon-reload executed'))
                    loadServices()
                  }}
                >
                  daemon-reload
                </Button>
                <Button size="sm" variant="primary" onPress={() => setCustomOpen(true)}>
                  {t('+ 创建 .service', '+ Create .service')}
                </Button>
              </>
            )}
          </div>
        )}

        {tab === 'journal' && (
          <div className="flex flex-wrap items-center gap-2">
            <Button size="sm" variant="outline" isDisabled={jLoading} onPress={() => loadJournal()}>
              {jLoading ? <Spinner size="sm" color="current" /> : t('查询 / 刷新', 'Query / Refresh')}
            </Button>
            <Button
              size="sm"
              variant="outline"
              onPress={async () => {
                await copyText(jLogs)
                toast(t('日志已复制', 'Logs copied'))
              }}
            >
              {t('复制日志', 'Copy')}
            </Button>
          </div>
        )}
        {tab === 'logs' && !isViewer && (
          <div className="flex flex-wrap items-center gap-2">
            <HeroSwitch checked={logAutoRefresh} onChange={setLogAutoRefresh} label={t('5s 实时刷新', 'Auto 5s')} />
            <Button size="sm" variant="outline" isDisabled={logLoading || !selectedLog} onPress={() => readSelectedLog()}>
              {logLoading ? <Spinner size="sm" color="current" /> : t('刷新', 'Refresh')}
            </Button>
            <Button
              size="sm"
              variant="outline"
              onPress={async () => {
                await copyText(logContent)
                toast(t('日志已复制', 'Logs copied'))
              }}
            >
              {t('复制', 'Copy')}
            </Button>
          </div>
        )}
      </PageToolbar>

      {!loaded ? (
        <LoadingCard rows={8} />
      ) : (
        <>
          {tab === 'procs' && (
            <ViewportCard>
              <div className="table-wrap">
                <table className="panel-table">
                  <thead>
                    <tr>
                      <th>PID</th>
                      <th>{t('名称')}</th>
                      <th>{t('用户', 'User')}</th>
                      <th>CPU</th>
                      <th>{t('RSS 内存', 'RSS')}</th>
                      <th>{t('命令行', 'Command')}</th>
                      {!isViewer && <th className="text-right">{t('操作')}</th>}
                    </tr>
                  </thead>
                  <tbody>
                    {procs.slice(0, 80).map((p) => (
                      <tr key={p.pid}>
                        <td className="mono">{p.pid}</td>
                        <td className="mono font-medium">{p.name}</td>
                        <td className="mono text-[var(--text-muted)]">{p.user}</td>
                        <td className="mono">{p.cpu_pct.toFixed(1)}%</td>
                        <td className="mono">{fmtBytes(p.rss)}</td>
                        <td className="mono text-[11px] text-[var(--text-muted)] max-w-xs truncate">{p.cmdline || '-'}</td>
                        {!isViewer && (
                          <td className="text-right whitespace-nowrap">
                            <Button size="sm" variant="outline" onPress={() => setKillProc(p)}>
                              {t('结束', 'Kill')}
                            </Button>
                          </td>
                        )}
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </ViewportCard>
          )}

          {tab === 'services' && (
            <ViewportCard>
              <div className="table-wrap">
                <table className="panel-table">
                  <thead>
                    <tr>
                      <th>{t('服务 Unit', 'Service Unit')}</th>
                      <th>{t('状态', 'State')}</th>
                      <th>{t('开机自启', 'Boot')}</th>
                      <th>{t('描述', 'Description')}</th>
                      <th className="text-right">{t('操作')}</th>
                    </tr>
                  </thead>
                  <tbody>
                    {services.map((s) => (
                      <tr key={s.name}>
                        <td className="mono font-medium">{s.name}</td>
                        <td className="mono">
                          <div className="inline-flex items-center gap-1.5">
                            <StatusDot ok={s.active} warn={s.active_state === 'failed'} />
                            <span>{s.active_state ? `${s.active_state}${s.sub_state ? ` (${s.sub_state})` : ''}` : s.active ? 'active' : 'inactive'}</span>
                          </div>
                        </td>
                        <td className="mono">
                          <Chip size="sm" variant="soft" color={s.enabled ? 'success' : 'default'} className="mono text-[10px]">
                            {s.unit_file_state || (s.enabled ? 'enabled' : 'disabled')}
                          </Chip>
                        </td>
                        <td className="text-[var(--text-muted)] max-w-sm truncate">{s.desc}</td>
                        <td className="text-right whitespace-nowrap">
                          <div className="inline-flex items-center gap-1">
                            {!isViewer && (
                              <>
                                <Button
                                  size="sm"
                                  variant="outline"
                                  onPress={async () => {
                                    await api(`/api/v1/services/${s.name}/${s.active ? 'restart' : 'start'}`, { method: 'POST' })
                                    toast(`${s.active ? 'Restarted' : 'Started'} ${s.name}`)
                                    loadServices()
                                  }}
                                >
                                  {s.active ? t('重启') : t('启动')}
                                </Button>
                                {s.active && (
                                  <>
                                    <Button
                                      size="sm"
                                      variant="outline"
                                      onPress={async () => {
                                        await api(`/api/v1/services/${s.name}/reload`, { method: 'POST' })
                                        toast(`Reloaded ${s.name}`)
                                        loadServices()
                                      }}
                                    >
                                      {t('重载', 'Reload')}
                                    </Button>
                                    <Button
                                      size="sm"
                                      variant="outline"
                                      onPress={async () => {
                                        await api(`/api/v1/services/${s.name}/stop`, { method: 'POST' })
                                        toast(t('已停止 {name}', 'Stopped {name}', { name: s.name }))
                                        loadServices()
                                      }}
                                    >
                                      {t('停止')}
                                    </Button>
                                  </>
                                )}
                                <Button
                                  size="sm"
                                  variant="outline"
                                  onPress={async () => {
                                    const act = s.enabled ? 'disable' : 'enable'
                                    await api(`/api/v1/services/${s.name}/${act}`, { method: 'POST' })
                                    toast(`${act} ${s.name}`)
                                    loadServices()
                                  }}
                                >
                                  {s.enabled ? t('禁用自启', 'Disable') : t('开机自启', 'Enable')}
                                </Button>
                              </>
                            )}
                            <Button
                              size="sm"
                              variant="outline"
                              onPress={async () => {
                                const res = await api<{ content: string }>(`/api/v1/services/${s.name}/unit`)
                                setUnitView({ name: s.name, content: res.content || '' })
                              }}
                            >
                              Unit
                            </Button>
                            <Button
                              size="sm"
                              variant="outline"
                              onPress={() => {
                                setJUnit(s.name)
                                setTab('journal')
                                loadJournal(s.name)
                              }}
                            >
                              {t('日志')}
                            </Button>
                            {!isViewer && s.custom && (
                              <Button
                                size="sm"
                                variant="outline"
                                onPress={() => {
                                  confirm({
                                    title: t('卸载自定义服务', 'Delete Custom Service'),
                                    message: t('确认卸载自定义 Systemd 服务 {name}？', 'Remove custom systemd service {name}?', { name: s.name }),
                                    danger: true,
                                    onConfirm: async () => {
                                      await api(`/api/v1/services/custom/${s.name}`, { method: 'DELETE' })
                                      toast(t('已卸载自定义守护服务', 'Custom service removed'))
                                      loadServices()
                                    },
                                  })
                                }}
                              >
                                {t('删除')}
                              </Button>
                            )}
                          </div>
                        </td>
                      </tr>
                    ))}
                    {services.length === 0 && (
                      <tr>
                        <td colSpan={5} className="text-center text-[var(--text-subtle)] py-12 mono text-[12px]">
                          {t('无匹配的 Systemd 服务', 'No matching systemd units')}
                        </td>
                      </tr>
                    )}
                  </tbody>
                </table>
              </div>
            </ViewportCard>
          )}

          {tab === 'journal' && (
            <ViewportCard
              header={
                <div className="w-full grid grid-cols-1 sm:grid-cols-12 gap-2 items-end">
                  <div className="sm:col-span-3">
                    <Label className="block text-[10px] text-[var(--text-muted)] mb-1">Unit</Label>
                    <Input
                      className="mono h-8 w-full"
                      placeholder={t('留空查系统全局，如 nginx.service', 'Blank = all units')}
                      value={jUnit}
                      onChange={(e) => setJUnit(e.target.value)}
                      onKeyDown={(e) => e.key === 'Enter' && loadJournal()}
                    />
                  </div>
                  <div className="sm:col-span-2">
                    <Label className="block text-[10px] text-[var(--text-muted)] mb-1">{t('级别', 'Priority')}</Label>
                    <HeroSelect
                      size="sm"
                      value={jPriority || '__all__'}
                      onChange={(v) => setJPriority(v === '__all__' ? '' : v)}
                      options={[
                        { value: '__all__', label: t('全部级别', 'All') },
                        { value: 'err', label: 'err' },
                        { value: 'warning', label: 'warning' },
                        { value: 'info', label: 'info' },
                        { value: 'debug', label: 'debug' },
                      ]}
                    />
                  </div>
                  <div className="sm:col-span-2">
                    <Label className="block text-[10px] text-[var(--text-muted)] mb-1">{t('时间范围', 'Since')}</Label>
                    <HeroSelect
                      size="sm"
                      value={jSince}
                      onChange={setJSince}
                      options={[
                        { value: '15m', label: t('15 分钟', '15 min') },
                        { value: '1h', label: t('1 小时', '1 hour') },
                        { value: '6h', label: t('6 小时', '6 hours') },
                        { value: '24h', label: t('24 小时', '24 hours') },
                        { value: '7d', label: t('7 天', '7 days') },
                      ]}
                    />
                  </div>
                  <div className="sm:col-span-2">
                    <Label className="block text-[10px] text-[var(--text-muted)] mb-1">{t('行数', 'Lines')}</Label>
                    <HeroSelect
                      size="sm"
                      value={jLines}
                      onChange={setJLines}
                      options={['100', '200', '500', '1000'].map((n) => ({ value: n, label: n }))}
                    />
                  </div>
                  <div className="sm:col-span-3 flex items-center gap-2">
                    <Input
                      className="mono h-8 flex-1"
                      placeholder={t('关键字过滤 grep...', 'Filter keyword...')}
                      value={jGrep}
                      onChange={(e) => setJGrep(e.target.value)}
                      onKeyDown={(e) => e.key === 'Enter' && loadJournal()}
                    />
                    <HeroCheckbox checked={jReverse} onChange={setJReverse} label={t('倒序', 'Desc')} />
                  </div>
                </div>
              }
              bodyClassName="p-3 flex flex-col"
            >
              <AutoScrollPre text={jLogs || t('(无日志输出，点击右上角查询)', '(No log output, click Query)')} className="flex-1 min-h-[320px] max-h-none" />
            </ViewportCard>
          )}

          {tab === 'logs' && !isViewer && (
            <div className="flex-1 min-h-0 grid grid-cols-1 lg:grid-cols-4 gap-3">
              <ViewportCard
                className="min-h-[220px] lg:min-h-0"
                bodyClassName="p-2.5 space-y-1 overflow-y-auto"
                header={
                  <>
                    <span className="font-semibold text-[12px]">{t('系统与面板日志源', 'Log Sources')}</span>
                    <Button size="sm" variant="outline" onPress={loadLogList}>
                      {t('重载列表', 'Reload')}
                    </Button>
                  </>
                }
              >
                {logFiles.length === 0 && (
                  <div className="text-center text-[var(--text-subtle)] py-10 text-[11px] mono">
                    {t('未发现可读日志文件', 'No readable log files')}
                  </div>
                )}
                {logFiles.map((lf) => (
                  <button
                    key={lf.path}
                    type="button"
                    onClick={() => {
                      setSelectedLog(lf.path)
                      readSelectedLog(lf.path)
                    }}
                    className={`w-full text-left px-2.5 py-2 rounded-lg text-[11px] mono transition-colors cursor-pointer ${
                      selectedLog === lf.path
                        ? 'bg-[var(--accent-bg)] text-[var(--accent-fg)]'
                        : 'hover:bg-[var(--surface-hover)] text-[var(--text-muted)]'
                    }`}
                  >
                    <div className="truncate font-medium">{lf.name}</div>
                    <div className="text-[10px] opacity-75 truncate">
                      {lf.kind === 'command' ? lf.path : fmtBytes(lf.size)}
                    </div>
                  </button>
                ))}
              </ViewportCard>

              <ViewportCard
                className="lg:col-span-3 min-h-[320px] lg:min-h-0"
                bodyClassName="p-3 flex flex-col gap-2"
                header={
                  <div className="flex flex-wrap items-center gap-2 w-full">
                    <span className="mono text-[11px] font-semibold truncate max-w-xs">{selectedLog || '-'}</span>
                    <div className="ml-auto flex flex-wrap items-center gap-2">
                      <div className="w-24">
                        <HeroSelect
                          size="sm"
                          value={logLines}
                          onChange={setLogLines}
                          options={['100', '200', '500', '1000'].map((n) => ({ value: n, label: `${n} 行` }))}
                        />
                      </div>
                      <Input
                        className="mono h-7 w-44"
                        placeholder={t('关键词 grep...', 'Filter grep...')}
                        value={logGrep}
                        onChange={(e) => setLogGrep(e.target.value)}
                        onKeyDown={(e) => e.key === 'Enter' && readSelectedLog()}
                      />
                      <Button size="sm" variant="primary" isDisabled={logLoading || !selectedLog} onPress={() => readSelectedLog()}>
                        {t('查询', 'Load')}
                      </Button>
                    </div>
                  </div>
                }
              >
                <AutoScrollPre text={logContent || t('(暂无日志内容)', '(Empty log output)')} className="flex-1 min-h-[320px] max-h-none" />
              </ViewportCard>
            </div>
          )}
        </>
      )}

      {customOpen && (
        <Modal title={t('轻量 Systemd 服务生成器', 'Systemd Service Generator')} onClose={() => setCustomOpen(false)} widthClass="max-w-md">
          <div className="space-y-3">
            <Input className="mono h-8 w-full" placeholder={t('服务名称 (自动加 panel-app- 前缀)', 'Service name (panel-app- prefix added)')} value={sName} onChange={(e) => setSName(e.target.value)} />
            <Input className="mono h-8 w-full" placeholder={t('工作目录 WorkingDirectory', 'WorkingDirectory')} value={sDir} onChange={(e) => setSDir(e.target.value)} />
            <Input className="mono h-8 w-full" placeholder={t('启动命令 ExecStart', 'ExecStart command')} value={sExec} onChange={(e) => setSExec(e.target.value)} />
            <Input className="mono h-8 w-full" placeholder={t('运行用户', 'User')} value={sUser} onChange={(e) => setSUser(e.target.value)} />
            <div className="flex justify-end gap-2">
              <Button size="sm" variant="outline" onPress={() => setCustomOpen(false)}>
                {t('取消')}
              </Button>
              <Button
                size="sm"
                variant="primary"
                onPress={async () => {
                  await api('/api/v1/services/custom', {
                    method: 'POST',
                    body: JSON.stringify({ name: sName.trim(), work_dir: sDir.trim(), exec_start: sExec.trim(), user: sUser.trim() }),
                  })
                  toast(t('Systemd .service 已生成并拉起', 'Systemd service created and started'))
                  setCustomOpen(false)
                  loadServices()
                }}
              >
                {t('生成并启动', 'Create & Start')}
              </Button>
            </div>
          </div>
        </Modal>
      )}

      {unitView && (
        <Modal title={`systemctl cat · ${unitView.name}`} onClose={() => setUnitView(null)} widthClass="max-w-3xl">
          <pre className="mono text-[11px] bg-[var(--surface)] border border-[var(--border)] rounded p-3 max-h-[65vh] overflow-auto whitespace-pre-wrap">
            {unitView.content}
          </pre>
        </Modal>
      )}

      <ConfirmDialog
        open={!!killProc}
        danger
        title={t('终止进程 (SIGKILL)', 'Kill Process (SIGKILL)')}
        message={t('确认强制终止 PID {pid} ({name})？', 'Force kill PID {pid} ({name})?', { pid: killProc?.pid || 0, name: killProc?.name || '' })}
        onCancel={() => setKillProc(null)}
        onConfirm={async () => {
          if (!killProc) return
          await api(`/api/v1/processes/${killProc.pid}/kill?force=1`, { method: 'POST', confirm: true })
          toast(t('已终止 PID {pid}', 'Killed PID {pid}', { pid: killProc.pid }))
          setKillProc(null)
          load()
        }}
      />
      {confirmDialog}
    </PageShell>
  )
}
