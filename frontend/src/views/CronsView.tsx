import { useEffect, useState } from 'react'
import { Button, Chip, Input, Label, TextArea } from '@heroui/react'
import { api, fmtTime, getActiveNodeId, getCached } from '../lib/api'
import { useActiveNodeId } from '../hooks/useVisibilityInterval'
import { useI18n } from '../lib/i18n'
import { useHashTab } from '../lib/nav'
import {
  AutoScrollPre,
  ConfirmDialog,
  HeroCheckbox,
  HeroSelect,
  HeroTabs,
  LoadingCard,
  Modal,
  PageShell,
  PageToolbar,
  StatusChip,
  StatusDot,
  ViewportCard,
  useConfirmDialog,
} from '../components/UiPrimitives'

interface CronJob {
  id: string
  name: string
  job_type: string
  cron_expr: string
  payload_json: string
  storage_id?: string
  retention_count: number
  timeout_sec?: number
  alert_on_fail?: boolean
  enabled: boolean
  last_run_at: number
  last_status: string
  next_run_at?: number
}

interface CronRun {
  id: string
  trigger_type: string
  started_at: number
  duration_ms: number
  exit_code: number
  status: string
  output_log: string
}

interface TaskHistoryItem {
  id: string
  node_id: string
  task_type: string
  title: string
  status: string
  log_text: string
  started_at: number
  finished_at: number
}

export function CronsView({ toast, role = 'admin' }: { toast: (m: string, err?: boolean) => void; role?: 'admin' | 'viewer' }) {
  const isViewer = role === 'viewer'
  const activeNodeId = useActiveNodeId()
  const isLocalNode = activeNodeId === 'local'
  const { t } = useI18n()
  const { confirm, confirmDialog } = useConfirmDialog()
  const [tab, setTab] = useHashTab<'crons' | 'history'>('crons', ['crons', 'history'])
  const cachedJobs = getCached<CronJob[]>('/api/v1/crons')
  const [loaded, setLoaded] = useState(() => Boolean(cachedJobs))
  const [jobs, setJobs] = useState<CronJob[]>(() => cachedJobs || [])
  const [modalOpen, setModalOpen] = useState(false)
  const [editCronId, setEditCronId] = useState('')
  const [name, setName] = useState('')
  const [jobType, setJobType] = useState<'shell' | 'url_check' | 'disk_clean' | 'log_rotate' | 'panel_backup' | 'db_backup' | 'site_backup' | 'dir_backup'>('shell')
  const [expr, setExpr] = useState('0 3 * * *')
  const [cmd, setCmd] = useState('echo "[ok] $(date)"')
  const [checkURL, setCheckURL] = useState('https://')
  const [logPath, setLogPath] = useState('/var/log/nginx/*.log')
  const [logMaxMB, setLogMaxMB] = useState('50')
  const [logKeep, setLogKeep] = useState('5')
  const [timeoutSec, setTimeoutSec] = useState('1800')
  const [alertOnFail, setAlertOnFail] = useState(true)
  const [runsModal, setRunsModal] = useState<{ title: string; runs: CronRun[] } | null>(null)
  const [delCron, setDelCron] = useState<CronJob | null>(null)
  const [dbServers, setDbServers] = useState<{ id: string; name: string; engine: string }[]>([])
  const [websites, setWebsites] = useState<{ id: string; name: string }[]>([])
  const [storages, setStorages] = useState<{ id: string; name: string; type: string }[]>([])
  const [bkServerId, setBkServerId] = useState('')
  const [bkSiteId, setBkSiteId] = useState('')
  const [bkPath, setBkPath] = useState('/opt/panel/data')
  const [bkStorageId, setBkStorageId] = useState('__default__')
  const [bkEncrypt, setBkEncrypt] = useState(false)

  const loadBackupTargets = () => {
    if (isViewer) return
    api<{ id: string; name: string; engine: string }[]>('/api/v1/databases/servers', { silentError: true })
      .then((d) => setDbServers(d || []))
      .catch(() => {})
    api<{ items: { id: string; name: string }[] }>('/api/v1/websites', { silentError: true })
      .then((w) => setWebsites(w?.items || []))
      .catch(() => {})
    api<{ id: string; name: string; type: string }[]>('/api/v1/storages', { nodeId: 'local', silentError: true })
      .then((s) => setStorages(s || []))
      .catch(() => {})
  }

  const [histTasks, setHistTasks] = useState<TaskHistoryItem[]>([])
  const [histNodes, setHistNodes] = useState<{ id: string; name: string }[]>([])
  const [hNode, setHNode] = useState('all')
  const [hStatus, setHStatus] = useState('all')
  const [hType, setHType] = useState('all')
  const [hQ, setHQ] = useState('')
  const [histLoaded, setHistLoaded] = useState(false)
  const [histLogTask, setHistLogTask] = useState<TaskHistoryItem | null>(null)

  const loadHistory = async () => {
    const qs = new URLSearchParams({ limit: '200' })
    if (hNode !== 'all') qs.set('node_id', hNode)
    if (hStatus !== 'all') qs.set('status', hStatus)
    if (hType !== 'all') qs.set('task_type', hType)
    if (hQ.trim()) qs.set('q', hQ.trim())
    const [tList, nList] = await Promise.all([
      api<TaskHistoryItem[]>(`/api/v1/tasks?${qs.toString()}`, { nodeId: 'local' }),
      api<{ id: string; name: string }[]>('/api/v1/nodes', { nodeId: 'local', silentError: true }).catch(() => []),
    ])
    setHistTasks(tList || [])
    if (Array.isArray(nList)) setHistNodes(nList)
    setHistLoaded(true)
  }

  const load = async () => {
    try {
      const list = await api<CronJob[]>('/api/v1/crons')
      setJobs(list || [])
      setLoaded(true)
    } catch (e) {
      setLoaded(true)
      toast(e instanceof Error ? e.message : String(e), true)
    }
  }

  useEffect(() => {
    load()
    const onNode = () => load()
    const onTaskDone = () => {
      if (tab === 'history') loadHistory()
    }
    window.addEventListener('panel:node-changed', onNode)
    window.addEventListener('panel:task-finished', onTaskDone)
    return () => {
      window.removeEventListener('panel:node-changed', onNode)
      window.removeEventListener('panel:task-finished', onTaskDone)
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [tab])

  useEffect(() => {
    if (tab === 'history') {
      loadHistory()
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [tab, hNode, hStatus, hType])

  const taskTypes = Array.from(new Set(histTasks.map((x) => x.task_type).filter(Boolean))).sort()
  const nodeNameMap = new Map(histNodes.map((n) => [n.id, n.name]))

  return (
    <PageShell>
      <PageToolbar>
        <HeroTabs
          value={tab}
          onChange={(k) => setTab(k as typeof tab)}
          items={[
            { key: 'crons', label: t('计划任务', 'Cron Jobs') },
            { key: 'history', label: t('任务历史', 'Task History') },
          ]}
        />
        {tab === 'crons' && !isViewer && (
          <Button
            size="sm"
            variant="primary"
            onPress={() => {
              setEditCronId('')
              setName('')
              setJobType('shell')
              setExpr('0 3 * * *')
              setCmd('echo "[ok] $(date)"')
              setCheckURL('https://')
              setTimeoutSec('1800')
              setAlertOnFail(true)
              setBkServerId('')
              setBkSiteId('')
              setBkPath('/opt/panel/data')
              setBkStorageId('__default__')
              setBkEncrypt(false)
              loadBackupTargets()
              setModalOpen(true)
            }}
          >
            {t('+ 新建计划任务', '+ New Cron Job')}
          </Button>
        )}
        {tab === 'history' && (
          <div className="flex flex-wrap items-center gap-2">
            <Button size="sm" variant="outline" onPress={loadHistory}>
              {t('刷新')}
            </Button>
            {!isViewer && (
              <Button
                size="sm"
                variant="outline"
                onPress={() => {
                  confirm({
                    title: t('清空已完成任务历史', 'Clear Task History'),
                    message: t('确认清空所有已结束的异步任务历史记录？', 'Clear all finished async task history?'),
                    danger: true,
                    onConfirm: async () => {
                      await api('/api/v1/tasks', { method: 'DELETE', nodeId: 'local' })
                      toast(t('已清空已完成任务历史', 'Finished task history cleared'))
                      loadHistory()
                    },
                  })
                }}
              >
                {t('清空已完成', 'Clear Finished')}
              </Button>
            )}
          </div>
        )}
      </PageToolbar>

      {tab === 'crons' && (!loaded ? (
        <LoadingCard rows={5} />
      ) : (
      <ViewportCard>
        <div className="table-wrap">
          <table className="panel-table">
            <thead>
              <tr>
                <th>{t('名称')}</th>
                <th>{t('类型')}</th>
                <th>{t('Cron 表达式', 'Schedule')}</th>
                <th>{t('上次 / 下次执行', 'Last / Next Run')}</th>
                <th>{t('状态')}</th>
                <th className="text-right">{t('操作')}</th>
              </tr>
            </thead>
            <tbody>
              {jobs.length === 0 && (
                <tr>
                  <td colSpan={6} className="text-center text-[var(--text-subtle)] py-12">
                    {t('暂无计划任务', 'No scheduled jobs')}
                  </td>
                </tr>
              )}
              {jobs.map((j) => (
                <tr key={j.id}>
                  <td className="font-medium">{j.name}</td>
                  <td className="mono">{j.job_type}</td>
                  <td className="mono">{j.cron_expr}</td>
                  <td className="mono text-[var(--text-muted)]">
                    <div>{fmtTime(j.last_run_at)} {j.last_status ? `(${j.last_status})` : ''}</div>
                    {j.next_run_at ? <div className="text-[10px] text-[var(--text-subtle)]">{t('下次', 'Next')}: {fmtTime(j.next_run_at)}</div> : null}
                  </td>
                  <td className="mono">
                    <StatusDot ok={j.enabled} /> {j.enabled ? t('启用') : t('暂停')}
                  </td>
                  <td className="text-right whitespace-nowrap">
                    <div className="inline-flex items-center gap-1">
                      {!isViewer && (
                        <Button
                          size="sm"
                          variant="primary"
                          onPress={async () => {
                            await api(`/api/v1/crons/${j.id}/run`, { method: 'POST' })
                            window.dispatchEvent(new CustomEvent('panel:task-started'))
                            toast(t('已提交执行任务，请在右侧任务流查看输出', 'Cron run started'))
                            load()
                          }}
                        >
                          {t('立即执行', 'Run Now')}
                        </Button>
                      )}
                      {!isViewer && (
                        <Button
                          size="sm"
                          variant="outline"
                          onPress={() => {
                            let parsed: Record<string, string> = {}
                            try {
                              parsed = JSON.parse(j.payload_json || '{}')
                            } catch {
                              parsed = {}
                            }
                            setEditCronId(j.id)
                            setName(j.name)
                            const jt = j.job_type === 'clean' ? 'disk_clean' : j.job_type === 'backup' ? 'panel_backup' : j.job_type
                            setJobType(jt as typeof jobType)
                            setExpr(j.cron_expr)
                            setCmd(parsed.command || 'echo "[ok] $(date)"')
                            setCheckURL(parsed.url || 'https://')
                            setLogPath(parsed.path || '/var/log/nginx/*.log')
                            setLogMaxMB(String(parsed.max_size_mb || '50'))
                            setLogKeep(String(parsed.keep || '5'))
                            setTimeoutSec(String(j.timeout_sec || 1800))
                            setAlertOnFail(j.alert_on_fail !== false)
                            setBkServerId(parsed.server_id || '')
                            setBkSiteId(parsed.website_id || '')
                            setBkPath(parsed.source_path || '/opt/panel/data')
                            setBkStorageId(j.storage_id || '__default__')
                            setBkEncrypt(String(parsed.encrypt || '') === 'true')
                            loadBackupTargets()
                            setModalOpen(true)
                          }}
                        >
                          {t('编辑', 'Edit')}
                        </Button>
                      )}
                      <Button
                        size="sm"
                        variant="outline"
                        onPress={async () => {
                          const runs = await api<CronRun[]>(`/api/v1/crons/${j.id}/runs`)
                          setRunsModal({ title: `${t('执行日志', 'Run Logs')} · ${j.name}`, runs: runs || [] })
                        }}
                      >
                        {t('日志')}
                      </Button>
                      {!isViewer && (
                        <>
                          <Button
                            size="sm"
                            variant="outline"
                            onPress={async () => {
                              await api(`/api/v1/crons/${j.id}/toggle`, { method: 'POST' })
                              load()
                            }}
                          >
                            {j.enabled ? t('暂停') : t('启用')}
                          </Button>
                          <Button
                            size="sm"
                            variant="outline"
                            onPress={() => setDelCron(j)}
                          >
                            {t('删除')}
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
      </ViewportCard>
      ))}

      {tab === 'history' && (
        <div className="flex-1 min-h-0 flex flex-col gap-3">
          <div className="shrink-0 flex flex-wrap items-center gap-2">
            <div className="w-40">
              <HeroSelect
                size="sm"
                value={hNode}
                onChange={setHNode}
                options={[
                  { value: 'all', label: t('全部节点', 'All Nodes') },
                  ...histNodes.map((n) => ({ value: n.id, label: n.name })),
                ]}
              />
            </div>
            <div className="w-32">
              <HeroSelect
                size="sm"
                value={hStatus}
                onChange={setHStatus}
                options={[
                  { value: 'all', label: t('全部状态', 'All Status') },
                  { value: 'running', label: 'running' },
                  { value: 'done', label: 'done' },
                  { value: 'failed', label: 'failed' },
                ]}
              />
            </div>
            <div className="w-36">
              <HeroSelect
                size="sm"
                value={hType}
                onChange={setHType}
                options={[
                  { value: 'all', label: t('全部类型', 'All Types') },
                  ...taskTypes.map((tp) => ({ value: tp, label: tp })),
                ]}
              />
            </div>
            <Input
              className="mono h-8 w-52"
              placeholder={t('搜索任务标题/日志...', 'Search title or logs...')}
              value={hQ}
              onChange={(e) => setHQ(e.target.value)}
              onKeyDown={(e) => e.key === 'Enter' && loadHistory()}
            />
            <Button size="sm" variant="outline" onPress={loadHistory}>
              {t('筛选', 'Filter')}
            </Button>
          </div>

          {!histLoaded ? (
            <LoadingCard rows={6} />
          ) : (
            <ViewportCard>
              <div className="table-wrap">
                <table className="panel-table">
                  <thead>
                    <tr>
                      <th>{t('状态')}</th>
                      <th>{t('任务名称', 'Task')}</th>
                      <th>{t('类型')}</th>
                      <th>{t('节点', 'Node')}</th>
                      <th>{t('开始时间', 'Started')}</th>
                      <th>{t('耗时', 'Duration')}</th>
                      <th className="text-right">{t('操作')}</th>
                    </tr>
                  </thead>
                  <tbody>
                    {histTasks.length === 0 && (
                      <tr>
                        <td colSpan={7} className="text-center text-[var(--text-subtle)] py-12">
                          {t('暂无匹配的任务历史记录', 'No matching task history')}
                        </td>
                      </tr>
                    )}
                    {histTasks.map((tk) => (
                      <tr key={tk.id}>
                        <td>
                          <StatusChip status={tk.status} />
                        </td>
                        <td className="font-medium">{tk.title}</td>
                        <td className="mono text-[11px]">{tk.task_type}</td>
                        <td className="mono text-[11px] text-[var(--text-muted)]">{nodeNameMap.get(tk.node_id) || tk.node_id}</td>
                        <td className="mono text-[11px] text-[var(--text-muted)]">{fmtTime(tk.started_at)}</td>
                        <td className="mono text-[11px]">
                          {tk.finished_at > 0 && tk.finished_at >= tk.started_at ? `${tk.finished_at - tk.started_at}s` : tk.status === 'running' ? '...' : '-'}
                        </td>
                        <td className="text-right whitespace-nowrap">
                          <Button size="sm" variant="outline" onPress={() => setHistLogTask(tk)}>
                            {t('查看日志', 'View Logs')}
                          </Button>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </ViewportCard>
          )}
        </div>
      )}

      {histLogTask && (
        <Modal title={`${histLogTask.title} (${histLogTask.status})`} onClose={() => setHistLogTask(null)} widthClass="max-w-4xl">
          <div className="space-y-3">
            <div className="flex flex-wrap items-center justify-between gap-2 text-[11px] mono text-[var(--text-muted)]">
              <span>
                {histLogTask.id} · {nodeNameMap.get(histLogTask.node_id) || histLogTask.node_id} · {fmtTime(histLogTask.started_at)}
              </span>
              <StatusChip status={histLogTask.status} />
            </div>
            <AutoScrollPre text={histLogTask.log_text || '(no logs)'} className="h-[58vh] text-[12px]" />
          </div>
        </Modal>
      )}

      {modalOpen && (
        <Modal title={editCronId ? t('编辑计划任务', 'Edit Cron Job') : t('新建计划任务', 'New Cron Job')} onClose={() => setModalOpen(false)} widthClass="max-w-lg">
          <div className="space-y-3">
            <Input className="h-8 w-full" placeholder={t('任务名称 e.g. 凌晨清理日志', 'Job name e.g. Nightly Log Cleanup')} value={name} onChange={(e) => setName(e.target.value)} />
            <HeroSelect
              value={jobType}
              onChange={(v) => setJobType(v as typeof jobType)}
              options={[
                { value: 'shell', label: t('Shell 脚本', 'Shell Script') },
                { value: 'url_check', label: t('URL 健康探测', 'URL Health Check') },
                { value: 'disk_clean', label: t('垃圾回收', 'Disk Cleanup') },
                { value: 'log_rotate', label: t('日志轮转切割', 'Log Rotate') },
                ...(isLocalNode
                  ? [
                      { value: 'panel_backup', label: t('面板核心备份', 'Panel Backup') },
                      { value: 'db_backup', label: t('数据库备份', 'Database Backup') },
                      { value: 'site_backup', label: t('网站站点备份', 'Website Backup') },
                      { value: 'dir_backup', label: t('自定义目录备份', 'Directory Backup') },
                    ]
                  : []),
              ]}
            />
            {!isLocalNode && (
              <div className="text-[11px] text-[var(--text-muted)]">
                {t('注：备份类计划任务统一由主控节点调度（请先切换回 local-master）。', 'Note: Backup cron jobs are scheduled on the Master node.')}
              </div>
            )}
            <div>
              <div className="flex flex-wrap gap-1.5 mb-2">
                {[
                  ['0 3 * * *', t('每日 03:00', 'Daily 03:00')],
                  ['*/10 * * * *', t('每 10 分钟', 'Every 10m')],
                  ['0 4 * * 0', t('每周日 04:00', 'Weekly Sun 04:00')],
                ].map(([v, l]) => (
                  <button key={v} className="cursor-pointer" onClick={() => setExpr(v)}>
                    <Chip size="sm" variant="soft" className="mono hover:bg-[var(--surface-hover)]">
                      {l}
                    </Chip>
                  </button>
                ))}
              </div>
              <Input className="mono h-8 w-full" value={expr} onChange={(e) => setExpr(e.target.value)} placeholder="0 3 * * *" />
            </div>
            {jobType === 'shell' && (
              <TextArea spellCheck={false} className="mono w-full min-h-[160px] text-[12px] leading-relaxed resize-y" value={cmd} onChange={(e) => setCmd(e.target.value)} placeholder="bash script" />
            )}
            {jobType === 'url_check' && (
              <Input className="mono h-8 w-full" value={checkURL} onChange={(e) => setCheckURL(e.target.value)} placeholder="https://example.com/health" />
            )}
            {jobType === 'log_rotate' && (
              <div className="space-y-2.5">
                <div>
                  <Label className="block text-[11px] text-[var(--text-muted)] mb-1">{t('日志路径 / 通配符 (限 /var/log 或面板日志目录)', 'Log Path / Glob (/var/log or panel logs)')}</Label>
                  <Input className="mono h-8 w-full" value={logPath} onChange={(e) => setLogPath(e.target.value)} placeholder="/var/log/nginx/*.log" />
                </div>
                <div className="grid grid-cols-2 gap-2">
                  <div>
                    <Label className="block text-[11px] text-[var(--text-muted)] mb-1">{t('切割阈值 (MB)', 'Max Size (MB)')}</Label>
                    <Input type="number" className="mono h-8 w-full" value={logMaxMB} onChange={(e) => setLogMaxMB(e.target.value)} />
                  </div>
                  <div>
                    <Label className="block text-[11px] text-[var(--text-muted)] mb-1">{t('保留历史份数', 'Keep Rotations')}</Label>
                    <Input type="number" className="mono h-8 w-full" value={logKeep} onChange={(e) => setLogKeep(e.target.value)} />
                  </div>
                </div>
              </div>
            )}
            {jobType === 'db_backup' && (
              <div>
                <Label className="block text-[11px] text-[var(--text-muted)] mb-1">{t('选择数据库实例 (必选)', 'Database Server (required)')}</Label>
                <HeroSelect
                  value={bkServerId}
                  onChange={setBkServerId}
                  placeholder={t('请选择数据库实例', 'Select database server')}
                  options={dbServers.map((d) => ({ value: d.id, label: `${d.name} (${d.engine})` }))}
                />
              </div>
            )}
            {jobType === 'site_backup' && (
              <div>
                <Label className="block text-[11px] text-[var(--text-muted)] mb-1">{t('选择网站站点 (必选)', 'Website (required)')}</Label>
                <HeroSelect
                  value={bkSiteId}
                  onChange={setBkSiteId}
                  placeholder={t('请选择网站站点', 'Select website')}
                  options={websites.map((w) => ({ value: w.id, label: w.name }))}
                />
              </div>
            )}
            {jobType === 'dir_backup' && (
              <div>
                <Label className="block text-[11px] text-[var(--text-muted)] mb-1">{t('宿主机目录路径 (必选)', 'Directory Path (required)')}</Label>
                <Input className="mono h-8 w-full" value={bkPath} onChange={(e) => setBkPath(e.target.value)} placeholder="/opt/apps/data" />
              </div>
            )}
            {(jobType === 'panel_backup' || jobType === 'db_backup' || jobType === 'site_backup' || jobType === 'dir_backup') && (
              <div className="space-y-2.5">
                <div>
                  <Label className="block text-[11px] text-[var(--text-muted)] mb-1">{t('目标存储源', 'Storage Target')}</Label>
                  <HeroSelect
                    value={bkStorageId}
                    onChange={setBkStorageId}
                    options={[
                      { value: '__default__', label: t('默认存储源', 'Default Storage') },
                      ...storages.map((s) => ({ value: s.id, label: `${s.name} (${s.type})` })),
                    ]}
                  />
                </div>
                <HeroCheckbox checked={bkEncrypt} onChange={setBkEncrypt} label={t('启用 AES-256-GCM 分块加密备份', 'Encrypt archive (AES-256-GCM)')} />
              </div>
            )}
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-2 items-center">
              <div>
                <Label className="block text-[11px] text-[var(--text-muted)] mb-1">{t('超时 (秒)', 'Timeout (sec)')}</Label>
                <Input type="number" className="mono h-8 w-full" value={timeoutSec} onChange={(e) => setTimeoutSec(e.target.value)} />
              </div>
              <div className="pt-4">
                <HeroCheckbox checked={alertOnFail} onChange={setAlertOnFail} label={t('失败时发送告警通知', 'Alert on failure')} />
              </div>
            </div>
            <div className="flex justify-end gap-2">
              <Button size="sm" variant="outline" onPress={() => setModalOpen(false)}>
                {t('取消')}
              </Button>
              <Button
                size="sm"
                variant="primary"
                onPress={async () => {
                  const isBackupJob = jobType === 'panel_backup' || jobType === 'db_backup' || jobType === 'site_backup' || jobType === 'dir_backup'
                  if (isBackupJob && getActiveNodeId() !== 'local') {
                    toast(t('备份类计划任务仅支持在主控节点创建', 'Backup cron jobs can only be created on Master'), true)
                    return
                  }
                  let payload: Record<string, unknown> = { command: cmd }
                  if (jobType === 'url_check') {
                    payload = { url: checkURL.trim() }
                  } else if (jobType === 'log_rotate') {
                    if (!logPath.trim()) {
                      toast(t('请输入日志路径', 'Please enter log path'), true)
                      return
                    }
                    payload = {
                      path: logPath.trim(),
                      max_size_mb: Number(logMaxMB) || 50,
                      keep: Number(logKeep) || 5,
                    }
                  } else if (jobType === 'db_backup') {
                    if (!bkServerId) {
                      toast(t('请选择数据库实例', 'Please select a database server'), true)
                      return
                    }
                    const srv = dbServers.find((d) => d.id === bkServerId)
                    payload = { server_id: bkServerId, source_name: srv?.name || bkServerId, encrypt: bkEncrypt ? 'true' : 'false' }
                  } else if (jobType === 'site_backup') {
                    if (!bkSiteId) {
                      toast(t('请选择网站站点', 'Please select a website'), true)
                      return
                    }
                    const ws = websites.find((w) => w.id === bkSiteId)
                    payload = { website_id: bkSiteId, source_name: ws?.name || bkSiteId, encrypt: bkEncrypt ? 'true' : 'false' }
                  } else if (jobType === 'dir_backup') {
                    if (!bkPath.trim()) {
                      toast(t('请输入要备份的目录路径', 'Please enter a directory path'), true)
                      return
                    }
                    payload = { source_path: bkPath.trim(), source_name: bkPath.trim().split('/').filter(Boolean).pop() || 'dir', encrypt: bkEncrypt ? 'true' : 'false' }
                  } else if (jobType === 'panel_backup') {
                    payload = { source_name: 'panel.db', encrypt: bkEncrypt ? 'true' : 'false' }
                  }
                  const body = JSON.stringify({
                    name: name.trim() || `${jobType}-job`,
                    job_type: jobType,
                    cron_expr: expr.trim(),
                    storage_id: bkStorageId === '__default__' ? '' : bkStorageId,
                    payload_json: JSON.stringify(payload),
                    timeout_sec: Number(timeoutSec) || 1800,
                    alert_on_fail: alertOnFail,
                    enabled: true,
                  })
                  if (editCronId) {
                    await api(`/api/v1/crons/${editCronId}`, { method: 'PUT', body })
                    toast(t('计划任务已更新', 'Cron job updated'))
                  } else {
                    await api('/api/v1/crons', { method: 'POST', body })
                    toast(t('计划任务已创建并注册', 'Cron job created'))
                  }
                  setModalOpen(false)
                  load()
                }}
              >
                {t('保存')}
              </Button>
            </div>
          </div>
        </Modal>
      )}

      {runsModal && (
        <Modal title={runsModal.title} onClose={() => setRunsModal(null)} widthClass="max-w-2xl">
          <div className="space-y-2">
            {runsModal.runs.length === 0 && <div className="text-[12px] text-[var(--text-subtle)]">{t('暂无执行历史', 'No execution logs')}</div>}
            {runsModal.runs.map((r) => (
              <div key={r.id} className="panel-surface p-2.5 space-y-1">
                <div className="flex justify-between mono text-[11px]">
                  <span>
                    {fmtTime(r.started_at)} · {r.trigger_type} · {r.duration_ms}ms
                  </span>
                  <span>
                    {r.status} (exit {r.exit_code})
                  </span>
                </div>
                <pre className="mono text-[10px] bg-[var(--bg)] border border-[var(--border)] rounded p-2 max-h-36 overflow-auto whitespace-pre-wrap">
                  {r.output_log || '(no output)'}
                </pre>
              </div>
            ))}
          </div>
        </Modal>
      )}

      <ConfirmDialog
        open={!!delCron}
        danger
        title={t('删除计划任务', 'Delete Cron Job')}
        message={t('确认删除计划任务「{name}」？历史执行记录也会清理。', 'Delete cron job "{name}"?', { name: delCron?.name || '' })}
        onCancel={() => setDelCron(null)}
        onConfirm={async () => {
          if (!delCron) return
          await api(`/api/v1/crons/${delCron.id}`, { method: 'DELETE', confirm: true })
          toast(t('已删除计划任务', 'Cron job deleted'))
          setDelCron(null)
          load()
        }}
      />
      {confirmDialog}
    </PageShell>
  )
}
