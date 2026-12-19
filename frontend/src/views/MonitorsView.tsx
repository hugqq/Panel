import { useEffect, useState } from 'react'
import { Button, Card, Chip, Input, Label, TextArea } from '@heroui/react'
import { api, copyText, fmtTime, getCached } from '../lib/api'
import { useI18n } from '../lib/i18n'
import { useHashTab } from '../lib/nav'
import {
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

interface UptimeMonitor {
  id: string
  name: string
  monitor_type: 'http' | 'tcp' | 'ping'
  target: string
  interval_sec: number
  timeout_sec: number
  method?: string
  headers_json?: string
  body?: string
  expect_code: number
  expect_codes?: string
  expect_keyword: string
  enabled: boolean
  last_status: string
  last_latency_ms: number
  last_error: string
  last_checked_at: number
  total_checks: number
  success_checks: number
  cert_days_left?: number
}

interface AlertRule {
  id: string
  node_id: string
  metric_type: 'cpu' | 'mem' | 'disk' | 'load'
  threshold: number
  duration_sec: number
  cooldown_sec: number
  enabled: boolean
  last_triggered_at: number
}

interface AlertEvent {
  id: number
  node_id: string
  category: string
  level: string
  title: string
  message: string
  created_at: number
}

interface NotifyChannel {
  id: string
  name: string
  channel_type: string
  enabled: boolean
}

export function MonitorsView({ toast, role = 'admin' }: { toast: (m: string, err?: boolean) => void; role?: 'admin' | 'viewer' }) {
  const { t } = useI18n()
  const { confirm, confirmDialog } = useConfirmDialog()
  const isViewer = role === 'viewer'
  const [tab, setTab] = useHashTab<'uptime' | 'rules' | 'events' | 'channels' | 'statuspage'>('uptime', [
    'uptime',
    'rules',
    'events',
    'channels',
    'statuspage',
  ])

  const [monitors, setMonitors] = useState<UptimeMonitor[]>([])
  const [rules, setRules] = useState<AlertRule[]>([])
  const [events, setEvents] = useState<AlertEvent[]>([])
  const [channels, setChannels] = useState<NotifyChannel[]>([])
  const [nodes, setNodes] = useState<{ id: string; name: string }[]>([])
  const [settings, setSettings] = useState<Record<string, string>>(() => getCached<Record<string, string>>('/api/v1/settings') || {})
  const [loaded, setLoaded] = useState(false)

  const [monModal, setMonModal] = useState(false)
  const [mName, setMName] = useState('')
  const [mType, setMType] = useState<'http' | 'tcp' | 'ping'>('http')
  const [mTarget, setMTarget] = useState('')
  const [mInterval, setMInterval] = useState('60')
  const [mMethod, setMMethod] = useState('GET')
  const [mCode, setMCode] = useState('200')
  const [mExpectCodes, setMExpectCodes] = useState('')
  const [mHeadersJSON, setMHeadersJSON] = useState('{}')
  const [mBody, setMBody] = useState('')
  const [mKw, setMKw] = useState('')
  const [histModal, setHistModal] = useState<{ title: string; items: { id: number; status: string; latency_ms: number; status_code: number; error_msg: string; checked_at: number }[] } | null>(null)

  const [ruleModal, setRuleModal] = useState(false)
  const [rNode, setRNode] = useState('*')
  const [rMetric, setRMetric] = useState<'cpu' | 'mem' | 'disk' | 'load'>('cpu')
  const [rThreshold, setRThreshold] = useState('85')
  const [rCooldown, setRCooldown] = useState('900')

  const [chModal, setChModal] = useState(false)
  const [chName, setChName] = useState('Ops Bot')
  const [chType, setChType] = useState<'telegram' | 'bark' | 'email' | 'webhook'>('telegram')
  const [chCfg, setChCfg] = useState<Record<string, string>>({})
  const [chEvents, setChEvents] = useState<Record<string, boolean>>({})

  interface StatusPageItem {
    id: string
    slug: string
    title: string
    description: string
    monitor_ids: string[]
    enabled: boolean
    show_targets: boolean
    created_at: number
    updated_at: number
  }
  const [statusPages, setStatusPages] = useState<StatusPageItem[]>([])
  const [spModal, setSpModal] = useState(false)
  const [spEditId, setSpEditId] = useState('')
  const [spSlug, setSpSlug] = useState('status')
  const [spTitle, setSpTitle] = useState('Service Status')
  const [spDesc, setSpDesc] = useState('')
  const [spEnabled, setSpEnabled] = useState(true)
  const [spShowTargets, setSpShowTargets] = useState(false)
  const [spMonitorIds, setSpMonitorIds] = useState<Record<string, boolean>>({})

  const load = async () => {
    try {
      const [mList, rList, evList, nList, spList] = await Promise.all([
        api<UptimeMonitor[]>('/api/v1/monitors/uptime', { nodeId: 'local' }),
        api<AlertRule[]>('/api/v1/monitors/rules', { nodeId: 'local' }),
        api<AlertEvent[]>('/api/v1/monitors/events?limit=100', { nodeId: 'local' }),
        api<{ id: string; name: string }[]>('/api/v1/nodes', { nodeId: 'local', silentError: true }).catch(() => []),
        api<StatusPageItem[]>('/api/v1/monitors/status-pages', { nodeId: 'local', silentError: true }).catch(() => []),
      ])
      setMonitors(mList || [])
      setRules(rList || [])
      setEvents(evList || [])
      setNodes(nList || [])
      setStatusPages(spList || [])
      if (!isViewer) {
        const [chList, st] = await Promise.all([
          api<NotifyChannel[]>('/api/v1/notifications/channels', { nodeId: 'local', silentError: true }).catch(() => []),
          api<Record<string, string>>('/api/v1/settings', { nodeId: 'local', silentError: true }).catch(() => ({})),
        ])
        setChannels(chList || [])
        setSettings(st || {})
      }
      setLoaded(true)
    } catch {
      setLoaded(true)
    }
  }

  useEffect(() => {
    if (isViewer && tab === 'channels') {
      setTab('uptime')
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [isViewer, tab])

  useEffect(() => {
    load()
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [isViewer])

  const saveGlobalPolicy = async () => {
    await api('/api/v1/settings', {
      method: 'PUT',
      nodeId: 'local',
      body: JSON.stringify({
        alert_enabled: settings.alert_enabled || 'false',
        alert_cpu_threshold: settings.alert_cpu_threshold || '90',
        alert_mem_threshold: settings.alert_mem_threshold || '90',
        alert_disk_threshold: settings.alert_disk_threshold || '90',
        alert_consec_count: settings.alert_consec_count || '3',
        alert_cert_days: settings.alert_cert_days || '14',
        alert_panel_cert_days: settings.alert_panel_cert_days || '2',
        alert_notify_recovery: settings.alert_notify_recovery !== 'false' ? 'true' : 'false',
        alert_container_exit: settings.alert_container_exit || 'false',
      }),
    })
    toast(t('告警策略已保存', 'Alert policy saved'))
  }

  return (
    <PageShell>
      <PageToolbar>
        <HeroTabs
          value={tab}
          onChange={(k) => setTab(k as typeof tab)}
          items={[
            { key: 'uptime', label: t('站点 & 端口拨测', 'Uptime Monitors') },
            { key: 'rules', label: t('告警规则', 'Alert Rules') },
            { key: 'events', label: t('告警事件历史', 'Alert Events') },
            ...(isViewer ? [] : [{ key: 'channels', label: t('推送通道', 'Notification Channels') }]),
            { key: 'statuspage', label: t('公开状态页', 'Status Page') },
          ]}
        />
        <div className="flex flex-wrap gap-2">
          {!isViewer && tab === 'uptime' && (
            <Button size="sm" variant="primary" onPress={() => setMonModal(true)}>
              {t('+ 新增拨测项', '+ Add Monitor')}
            </Button>
          )}
          {!isViewer && tab === 'rules' && (
            <Button size="sm" variant="primary" onPress={() => setRuleModal(true)}>
              {t('+ 新增自定义规则', '+ Add Rule')}
            </Button>
          )}
          {!isViewer && tab === 'events' && (
            <Button
              size="sm"
              variant="outline"
              onPress={() => {
                confirm({
                  title: t('清空告警事件历史', 'Clear Alert Events'),
                  message: t('确认清空所有历史告警事件记录？', 'Clear all alert event history?'),
                  danger: true,
                  onConfirm: async () => {
                    await api('/api/v1/monitors/events', { method: 'DELETE', nodeId: 'local' })
                    toast(t('告警历史已清空', 'Alert events cleared'))
                    load()
                  },
                })
              }}
            >
              {t('清空历史', 'Clear Events')}
            </Button>
          )}
          {!isViewer && tab === 'channels' && (
            <Button size="sm" variant="primary" onPress={() => { setChCfg({}); setChModal(true) }}>
              {t('+ 新增推送通道', '+ Add Channel')}
            </Button>
          )}
          {!isViewer && tab === 'statuspage' && (
            <Button
              size="sm"
              variant="primary"
              onPress={() => {
                setSpEditId('')
                setSpSlug('main')
                setSpTitle('Service Status')
                setSpDesc('')
                setSpEnabled(true)
                setSpShowTargets(false)
                const init: Record<string, boolean> = {}
                monitors.forEach((m) => { init[m.id] = true })
                setSpMonitorIds(init)
                setSpModal(true)
              }}
            >
              {t('+ 新建状态页', '+ New Status Page')}
            </Button>
          )}
        </div>
      </PageToolbar>

      {tab === 'uptime' && (!loaded ? <LoadingCard rows={4} /> : (
        <ViewportCard>
          <div className="table-wrap">
            <table className="panel-table">
              <thead>
                <tr>
                  <th>{t('名称')}</th>
                  <th>{t('类型')}</th>
                  <th>{t('监控目标', 'Target')}</th>
                  <th>{t('状态')}</th>
                  <th>{t('延迟', 'Latency')}</th>
                  <th>{t('可用率', 'Uptime')}</th>
                  <th>{t('证书剩余', 'SSL')}</th>
                  <th className="text-right">{t('操作')}</th>
                </tr>
              </thead>
              <tbody>
                {monitors.length === 0 && (
                  <tr>
                    <td colSpan={8} className="text-center text-[var(--text-subtle)] py-12">
                      {t('暂无拨测监控，点击右上角「+ 新增拨测项」添加 HTTP / TCP / Ping 检测', 'No uptime monitors yet')}
                    </td>
                  </tr>
                )}
                {monitors.map((m) => {
                  const pct = m.total_checks > 0 ? ((m.success_checks / m.total_checks) * 100).toFixed(1) + '%' : '-'
                  return (
                    <tr key={m.id}>
                      <td className="font-medium">{m.name}</td>
                      <td className="mono uppercase">{m.monitor_type}</td>
                      <td className="mono text-[var(--text-muted)]">{m.target}</td>
                      <td className="mono">
                        <StatusDot ok={m.last_status === 'up'} warn={m.last_status === 'down'} /> {m.last_status}
                      </td>
                      <td className="mono">{m.last_checked_at ? `${m.last_latency_ms} ms` : '-'}</td>
                      <td className="mono">{pct}</td>
                      <td className="mono">
                        {m.cert_days_left != null ? (
                          <Chip size="sm" variant="soft" color={m.cert_days_left <= 14 ? 'warning' : 'default'} className="mono">
                            {m.cert_days_left}d
                          </Chip>
                        ) : '-'}
                      </td>
                      <td className="text-right whitespace-nowrap">
                        <div className="inline-flex gap-1.5">
                          <Button
                            size="sm"
                            variant="outline"
                            onPress={async () => {
                              const items = await api<{ id: number; status: string; latency_ms: number; status_code: number; error_msg: string; checked_at: number }[]>(
                                `/api/v1/monitors/uptime/${m.id}/history?limit=50`,
                                { nodeId: 'local' },
                              )
                              setHistModal({ title: m.name, items: items || [] })
                            }}
                          >
                            {t('历史记录', 'History')}
                          </Button>
                          {!isViewer && (
                            <>
                              <Button
                                size="sm"
                                variant="outline"
                                onPress={async () => {
                                  await api(`/api/v1/monitors/uptime/${m.id}/probe`, { method: 'POST', nodeId: 'local' })
                                  toast(t('已完成一次拨测', 'Probe completed'))
                                  load()
                                }}
                              >
                                {t('立即检测', 'Probe')}
                              </Button>
                              <Button
                                size="sm"
                                variant="outline"
                                onPress={() => {
                                  confirm({
                                    title: t('删除拨测监控项', 'Delete Uptime Monitor'),
                                    message: t('确认删除拨测项「{name}」及其历史记录？', 'Delete monitor "{name}"?', { name: m.name }),
                                    danger: true,
                                    onConfirm: async () => {
                                      await api(`/api/v1/monitors/uptime/${m.id}`, { method: 'DELETE', nodeId: 'local' })
                                      load()
                                    },
                                  })
                                }}
                              >
                                {t('删除')}
                              </Button>
                            </>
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
      ))}

      {tab === 'rules' && (
        <div className="flex-1 min-h-0 flex flex-col gap-3">
          {!isViewer && (
            <Card className="shrink-0 bg-[var(--bg-elevated)] border border-[var(--border)] rounded-2xl p-4 space-y-3 shadow-xs">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <span className="font-semibold text-[12px]">{t('全局自动阈值告警守护（30s 检测 / 连续防抖 / 恢复与证书到期通知）', 'Global Threshold Alert Daemon')}</span>
                <HeroSwitch
                  checked={settings.alert_enabled === 'true'}
                  onChange={(checked) => setSettings({ ...settings, alert_enabled: checked ? 'true' : 'false' })}
                  label={t('启用自动监控告警', 'Enable Auto Alerts')}
                />
              </div>
              <div className="grid grid-cols-2 sm:grid-cols-6 gap-2.5 items-end">
                <div>
                  <Label className="block text-[11px] text-[var(--text-muted)] mb-1">CPU (%)</Label>
                  <Input type="number" className="mono h-8 w-full" value={settings.alert_cpu_threshold || '90'} onChange={(e) => setSettings({ ...settings, alert_cpu_threshold: e.target.value })} />
                </div>
                <div>
                  <Label className="block text-[11px] text-[var(--text-muted)] mb-1">{t('内存 (%)', 'Memory (%)')}</Label>
                  <Input type="number" className="mono h-8 w-full" value={settings.alert_mem_threshold || '90'} onChange={(e) => setSettings({ ...settings, alert_mem_threshold: e.target.value })} />
                </div>
                <div>
                  <Label className="block text-[11px] text-[var(--text-muted)] mb-1">{t('磁盘 (%)', 'Disk (%)')}</Label>
                  <Input type="number" className="mono h-8 w-full" value={settings.alert_disk_threshold || '90'} onChange={(e) => setSettings({ ...settings, alert_disk_threshold: e.target.value })} />
                </div>
                <div>
                  <Label className="block text-[11px] text-[var(--text-muted)] mb-1">{t('连续次数', 'Consec Hits')}</Label>
                  <Input type="number" className="mono h-8 w-full" value={settings.alert_consec_count || '3'} onChange={(e) => setSettings({ ...settings, alert_consec_count: e.target.value })} />
                </div>
                <div>
                  <Label className="block text-[11px] text-[var(--text-muted)] mb-1">{t('常规证书(天)', 'Cert (d)')}</Label>
                  <Input type="number" className="mono h-8 w-full" value={settings.alert_cert_days || '14'} onChange={(e) => setSettings({ ...settings, alert_cert_days: e.target.value })} />
                </div>
                <div>
                  <Label className="block text-[11px] text-[var(--text-muted)] mb-1">{t('短效/IP(天)', 'Short Cert (d)')}</Label>
                  <Input type="number" className="mono h-8 w-full" value={settings.alert_panel_cert_days || '2'} onChange={(e) => setSettings({ ...settings, alert_panel_cert_days: e.target.value })} />
                </div>
              </div>
              <div className="flex flex-wrap items-center justify-between gap-3 pt-1">
                <div className="flex flex-wrap items-center gap-4">
                  <HeroSwitch
                    checked={settings.alert_notify_recovery !== 'false'}
                    onChange={(checked) => setSettings({ ...settings, alert_notify_recovery: checked ? 'true' : 'false' })}
                    label={t('恢复正常通知 (5% 迟滞)', 'Notify Recovery (5% hysteresis)')}
                  />
                  <HeroSwitch
                    checked={settings.alert_container_exit === 'true'}
                    onChange={(checked) => setSettings({ ...settings, alert_container_exit: checked ? 'true' : 'false' })}
                    label={t('容器非正常退出告警', 'Container Exit Alerts')}
                  />
                </div>
                <Button size="sm" variant="primary" onPress={saveGlobalPolicy}>{t('保存全局策略', 'Save Policy')}</Button>
              </div>
            </Card>
          )}

          <ViewportCard header={<span className="font-semibold text-[12px]">{t('按节点自定义告警规则', 'Custom Per-Node Alert Rules')}</span>}>
            <div className="table-wrap">
              <table className="panel-table">
                <thead>
                  <tr>
                    <th>{t('节点', 'Node')}</th>
                    <th>{t('指标', 'Metric')}</th>
                    <th>{t('阈值', 'Threshold')}</th>
                    <th>{t('冷却(秒)', 'Cooldown')}</th>
                    <th>{t('上次触发', 'Last Triggered')}</th>
                    <th className="text-right">{t('操作')}</th>
                  </tr>
                </thead>
                <tbody>
                  {rules.length === 0 && (
                    <tr>
                      <td colSpan={6} className="text-center text-[var(--text-subtle)] py-10">
                        {t('暂无自定义节点规则', 'No custom alert rules')}
                      </td>
                    </tr>
                  )}
                  {rules.map((r) => (
                    <tr key={r.id}>
                      <td className="mono">{r.node_id}</td>
                      <td className="mono uppercase font-medium">{r.metric_type}</td>
                      <td className="mono">{r.threshold}{r.metric_type === 'load' ? '' : '%'}</td>
                      <td className="mono">{r.cooldown_sec}s</td>
                      <td className="mono text-[var(--text-muted)]">{fmtTime(r.last_triggered_at)}</td>
                      <td className="text-right">
                        {!isViewer && (
                          <Button
                            size="sm"
                            variant="outline"
                            onPress={() => {
                              confirm({
                                title: t('删除告警规则', 'Delete Alert Rule'),
                                message: t('确认删除规则 {metric} ({node})？', 'Delete alert rule {metric} ({node})?', { metric: r.metric_type, node: r.node_id }),
                                danger: true,
                                onConfirm: async () => {
                                  await api(`/api/v1/monitors/rules/${r.id}`, { method: 'DELETE', nodeId: 'local' })
                                  load()
                                },
                              })
                            }}
                          >
                            {t('删除')}
                          </Button>
                        )}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </ViewportCard>
        </div>
      )}

      {tab === 'events' && (
        <ViewportCard>
          <div className="table-wrap">
            <table className="panel-table">
              <thead>
                <tr>
                  <th>{t('时间', 'Time')}</th>
                  <th>{t('节点', 'Node')}</th>
                  <th>{t('分类', 'Category')}</th>
                  <th>{t('级别', 'Level')}</th>
                  <th>{t('标题', 'Title')}</th>
                  <th>{t('详情', 'Message')}</th>
                </tr>
              </thead>
              <tbody>
                {events.length === 0 && (
                  <tr>
                    <td colSpan={6} className="text-center text-[var(--text-subtle)] py-12">
                      {t('暂无历史告警事件', 'No alert events yet')}
                    </td>
                  </tr>
                )}
                {events.map((ev) => (
                  <tr key={ev.id}>
                    <td className="mono text-[var(--text-muted)] whitespace-nowrap">{fmtTime(ev.created_at)}</td>
                    <td className="mono">{ev.node_id}</td>
                    <td className="mono">{ev.category}</td>
                    <td className="mono">
                      <StatusDot ok={ev.level === 'recovery'} warn={ev.level !== 'recovery'} /> {ev.level}
                    </td>
                    <td className="font-medium">{ev.title}</td>
                    <td className="text-[11px] text-[var(--text-muted)]">{ev.message}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </ViewportCard>
      )}

      {tab === 'channels' && !isViewer && (
        <ViewportCard bodyClassName="p-4">
          {channels.length === 0 ? (
            <div className="text-center text-[var(--text-subtle)] py-12 mono text-[12px]">
              {t('暂无告警推送通道，点击右上角「+ 新增推送通道」配置', 'No notification channels configured')}
            </div>
          ) : (
            <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-3">
              {channels.map((c) => (
                <Card key={c.id} className="bg-[var(--surface-2)]/60 border border-[var(--border)] rounded-xl p-3.5 space-y-2.5 shadow-none">
                  <div className="flex items-center justify-between">
                    <span className="font-semibold text-[13px]">{c.name}</span>
                    <Chip size="sm" variant="soft" className="mono uppercase">{c.channel_type}</Chip>
                  </div>
                  <div className="flex justify-end gap-1.5">
                    <Button
                      size="sm"
                      variant="outline"
                      onPress={async () => {
                        await api(`/api/v1/notifications/channels/${c.id}/test`, { method: 'POST', nodeId: 'local' })
                        toast(t('测试消息已发送', 'Test push sent'))
                      }}
                    >
                      {t('测试推送', 'Send Test')}
                    </Button>
                    <Button
                      size="sm"
                      variant="outline"
                      onPress={() => {
                        confirm({
                          title: t('删除通知通道', 'Delete Notification Channel'),
                          message: t('确认删除通知通道「{name}」？', 'Delete notification channel "{name}"?', { name: c.name }),
                          danger: true,
                          onConfirm: async () => {
                            await api(`/api/v1/notifications/channels/${c.id}`, { method: 'DELETE', nodeId: 'local' })
                            load()
                          },
                        })
                      }}
                    >
                      {t('删除')}
                    </Button>
                  </div>
                </Card>
              ))}
            </div>
          )}
        </ViewportCard>
      )}

      {tab === 'statuspage' && (
        <ViewportCard>
          <div className="table-wrap">
            <table className="panel-table">
              <thead>
                <tr>
                  <th>{t('状态页标题', 'Title')}</th>
                  <th>{t('公开路径', 'Public URL')}</th>
                  <th>{t('关联拨测项', 'Monitors')}</th>
                  <th>{t('显示目标地址', 'Show Targets')}</th>
                  <th>{t('状态')}</th>
                  <th className="text-right">{t('操作')}</th>
                </tr>
              </thead>
              <tbody>
                {statusPages.length === 0 && (
                  <tr>
                    <td colSpan={6} className="text-center text-[var(--text-subtle)] py-12">
                      {t('暂无公开状态页，点击右上角创建免登录状态页面 (/status/slug)', 'No public status pages yet')}
                    </td>
                  </tr>
                )}
                {statusPages.map((sp) => {
                  const pubPath = `/status/${sp.slug}`
                  return (
                    <tr key={sp.id}>
                      <td>
                        <div className="font-medium">{sp.title}</div>
                        {sp.description && <div className="text-[11px] text-[var(--text-subtle)]">{sp.description}</div>}
                      </td>
                      <td className="mono">
                        <a href={pubPath} target="_blank" rel="noopener noreferrer" className="underline hover:text-[var(--text)]">
                          {pubPath}
                        </a>
                      </td>
                      <td className="mono">{(sp.monitor_ids || []).length}</td>
                      <td className="mono">{sp.show_targets ? t('是', 'Yes') : t('隐藏', 'Hidden')}</td>
                      <td className="mono">
                        <StatusDot ok={sp.enabled} /> {sp.enabled ? t('已启用') : t('停用')}
                      </td>
                      <td className="text-right whitespace-nowrap">
                        <div className="inline-flex items-center gap-1">
                          <Button
                            size="sm"
                            variant="outline"
                            onPress={() => window.open(pubPath, '_blank', 'noopener,noreferrer')}
                          >
                            {t('访问', 'Open')}
                          </Button>
                          <Button
                            size="sm"
                            variant="outline"
                            onPress={async () => {
                              await copyText(`${window.location.origin}${pubPath}`)
                              toast(t('已复制状态页地址', 'Status page URL copied'))
                            }}
                          >
                            {t('复制链接', 'Copy Link')}
                          </Button>
                          {!isViewer && (
                            <>
                              <Button
                                size="sm"
                                variant="outline"
                                onPress={() => {
                                  setSpEditId(sp.id)
                                  setSpSlug(sp.slug)
                                  setSpTitle(sp.title)
                                  setSpDesc(sp.description || '')
                                  setSpEnabled(sp.enabled)
                                  setSpShowTargets(sp.show_targets)
                                  const mp: Record<string, boolean> = {}
                                  ;(sp.monitor_ids || []).forEach((id) => { mp[id] = true })
                                  setSpMonitorIds(mp)
                                  setSpModal(true)
                                }}
                              >
                                {t('编辑', 'Edit')}
                              </Button>
                              <Button
                                size="sm"
                                variant="outline"
                                onPress={() => {
                                  confirm({
                                    title: t('删除公开状态页', 'Delete Status Page'),
                                    message: t('确认删除状态页「{title}」？', 'Delete status page "{title}"?', { title: sp.title }),
                                    danger: true,
                                    onConfirm: async () => {
                                      await api(`/api/v1/monitors/status-pages/${sp.id}`, { method: 'DELETE', nodeId: 'local' })
                                      toast(t('状态页已删除', 'Status page deleted'))
                                      load()
                                    },
                                  })
                                }}
                              >
                                {t('删除')}
                              </Button>
                            </>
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

      {spModal && (
        <Modal title={spEditId ? t('编辑公开状态页', 'Edit Status Page') : t('新建公开状态页', 'New Status Page')} onClose={() => setSpModal(false)} widthClass="max-w-lg">
          <div className="space-y-3">
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-2">
              <div>
                <Label className="block text-[11px] text-[var(--text-muted)] mb-1">{t('状态页标题', 'Title')}</Label>
                <Input className="h-8 w-full" value={spTitle} onChange={(e) => setSpTitle(e.target.value)} />
              </div>
              <div>
                <Label className="block text-[11px] text-[var(--text-muted)] mb-1">Slug (/status/slug)</Label>
                <Input className="mono h-8 w-full" value={spSlug} onChange={(e) => setSpSlug(e.target.value)} />
              </div>
            </div>
            <div>
              <Label className="block text-[11px] text-[var(--text-muted)] mb-1">{t('描述 (可选)', 'Description (optional)')}</Label>
              <Input className="h-8 w-full" value={spDesc} onChange={(e) => setSpDesc(e.target.value)} />
            </div>
            <div className="flex flex-wrap gap-4">
              <HeroSwitch checked={spEnabled} onChange={setSpEnabled} label={t('启用公开访问', 'Enabled')} />
              <HeroSwitch checked={spShowTargets} onChange={setSpShowTargets} label={t('公开展示目标地址', 'Show Targets')} />
            </div>
            <div>
              <Label className="block text-[11px] text-[var(--text-muted)] mb-1">{t('选择公开展示的拨测项', 'Select Monitors')}</Label>
              <div className="max-h-44 overflow-y-auto panel-surface p-2.5 space-y-1.5">
                {monitors.length === 0 && (
                  <div className="text-[11px] text-[var(--text-subtle)]">{t('暂无拨测监控项', 'No monitors available')}</div>
                )}
                {monitors.map((m) => (
                  <HeroCheckbox
                    key={m.id}
                    checked={!!spMonitorIds[m.id]}
                    onChange={(chk) => setSpMonitorIds((prev) => ({ ...prev, [m.id]: chk }))}
                    label={<span className="text-[12px]">{m.name} <span className="mono text-[10px] text-[var(--text-subtle)]">({m.monitor_type})</span></span>}
                  />
                ))}
              </div>
            </div>
            <Button
              size="sm"
              variant="primary"
              fullWidth
              isDisabled={!spTitle.trim() || !spSlug.trim()}
              onPress={async () => {
                await api('/api/v1/monitors/status-pages', {
                  method: 'POST',
                  nodeId: 'local',
                  body: JSON.stringify({
                    id: spEditId,
                    slug: spSlug.trim().toLowerCase(),
                    title: spTitle.trim(),
                    description: spDesc.trim(),
                    monitor_ids: Object.entries(spMonitorIds).filter(([, v]) => v).map(([k]) => k),
                    enabled: spEnabled,
                    show_targets: spShowTargets,
                  }),
                })
                toast(t('公开状态页已保存', 'Status page saved'))
                setSpModal(false)
                load()
              }}
            >
              {t('保存状态页', 'Save Status Page')}
            </Button>
          </div>
        </Modal>
      )}

      {monModal && (
        <Modal title={t('新增拨测监控', 'Add Uptime Monitor')} onClose={() => setMonModal(false)} widthClass="max-w-md">
          <div className="space-y-3">
            <div>
              <Label className="block text-[11px] text-[var(--text-muted)] mb-1">{t('监控名称', 'Name')}</Label>
              <Input className="w-full h-8" placeholder="Main Website" value={mName} onChange={(e) => setMName(e.target.value)} />
            </div>
            <div>
              <Label className="block text-[11px] text-[var(--text-muted)] mb-1">{t('探测类型', 'Type')}</Label>
              <HeroSelect
                value={mType}
                onChange={(v) => setMType(v as typeof mType)}
                options={[
                  { value: 'http', label: 'HTTP / HTTPS (含证书检测)' },
                  { value: 'tcp', label: 'TCP 端口连通' },
                  { value: 'ping', label: 'ICMP Ping' },
                ]}
              />
            </div>
            <div>
              <Label className="block text-[11px] text-[var(--text-muted)] mb-1">{t('目标地址', 'Target')}</Label>
              <Input
                className="mono w-full h-8"
                placeholder={mType === 'http' ? 'https://example.com' : mType === 'tcp' ? '1.2.3.4:443' : '1.1.1.1'}
                value={mTarget}
                onChange={(e) => setMTarget(e.target.value)}
              />
            </div>
            <div className="grid grid-cols-2 gap-2">
              <div>
                <Label className="block text-[11px] text-[var(--text-muted)] mb-1">{t('间隔 (秒)', 'Interval (s)')}</Label>
                <Input type="number" className="mono h-8 w-full" value={mInterval} onChange={(e) => setMInterval(e.target.value)} />
              </div>
              {mType === 'http' && (
                <div>
                  <Label className="block text-[11px] text-[var(--text-muted)] mb-1">{t('HTTP 方法', 'Method')}</Label>
                  <HeroSelect
                    value={mMethod}
                    onChange={setMMethod}
                    options={[
                      { value: 'GET', label: 'GET' },
                      { value: 'HEAD', label: 'HEAD' },
                      { value: 'POST', label: 'POST' },
                      { value: 'PUT', label: 'PUT' },
                    ]}
                  />
                </div>
              )}
            </div>
            {mType === 'http' && (
              <>
                <div className="grid grid-cols-2 gap-2">
                  <div>
                    <Label className="block text-[11px] text-[var(--text-muted)] mb-1">{t('主期望状态码', 'Expect Status')}</Label>
                    <Input type="number" className="mono h-8 w-full" value={mCode} onChange={(e) => setMCode(e.target.value)} />
                  </div>
                  <div>
                    <Label className="block text-[11px] text-[var(--text-muted)] mb-1">{t('状态码范围 (可选)', 'Expect Codes (opt)')}</Label>
                    <Input className="mono h-8 w-full" placeholder="200,201,200-299" value={mExpectCodes} onChange={(e) => setMExpectCodes(e.target.value)} />
                  </div>
                </div>
                <div>
                  <Label className="block text-[11px] text-[var(--text-muted)] mb-1">{t('响应关键字 (可选)', 'Expect Keyword (optional)')}</Label>
                  <Input className="mono w-full h-8" value={mKw} onChange={(e) => setMKw(e.target.value)} />
                </div>
                <div>
                  <Label className="block text-[11px] text-[var(--text-muted)] mb-1">{t('请求头 JSON (可选)', 'Headers JSON')}</Label>
                  <Input className="mono w-full h-8" value={mHeadersJSON} onChange={(e) => setMHeadersJSON(e.target.value)} placeholder='{"Accept":"application/json"}' />
                </div>
                {(mMethod === 'POST' || mMethod === 'PUT') && (
                  <div>
                    <Label className="block text-[11px] text-[var(--text-muted)] mb-1">{t('请求体 (可选)', 'Request Body')}</Label>
                    <TextArea className="mono w-full min-h-[70px] text-[11px]" value={mBody} onChange={(e) => setMBody(e.target.value)} />
                  </div>
                )}
              </>
            )}
            <Button
              size="sm"
              variant="primary"
              fullWidth
              onPress={async () => {
                await api('/api/v1/monitors/uptime', {
                  method: 'POST',
                  nodeId: 'local',
                  body: JSON.stringify({
                    name: mName.trim(),
                    monitor_type: mType,
                    target: mTarget.trim(),
                    interval_sec: Number(mInterval) || 60,
                    method: mMethod,
                    headers_json: mHeadersJSON.trim() || '{}',
                    body: mBody,
                    expect_code: Number(mCode) || 200,
                    expect_codes: mExpectCodes.trim(),
                    expect_keyword: mKw.trim(),
                    enabled: true,
                  }),
                })
                toast(t('拨测监控已添加', 'Monitor added'))
                setMonModal(false)
                setMName('')
                setMTarget('')
                setMExpectCodes('')
                setMHeadersJSON('{}')
                setMBody('')
                load()
              }}
            >
              {t('保存并启用', 'Save & Enable')}
            </Button>
          </div>
        </Modal>
      )}

      {ruleModal && (
        <Modal title={t('新增自定义告警规则', 'Add Custom Alert Rule')} onClose={() => setRuleModal(false)} widthClass="max-w-md">
          <div className="space-y-3">
            <div>
              <Label className="block text-[11px] text-[var(--text-muted)] mb-1">{t('作用节点', 'Target Node')}</Label>
              <HeroSelect
                value={rNode}
                onChange={setRNode}
                options={[
                  { value: '*', label: t('全部节点 (*)', 'All Nodes (*)') },
                  ...nodes.map((n) => ({ value: n.id, label: `${n.name} (${n.id})` })),
                ]}
              />
            </div>
            <div className="grid grid-cols-2 gap-2">
              <div>
                <Label className="block text-[11px] text-[var(--text-muted)] mb-1">{t('监控指标', 'Metric')}</Label>
                <HeroSelect
                  value={rMetric}
                  onChange={(v) => setRMetric(v as typeof rMetric)}
                  options={[
                    { value: 'cpu', label: 'CPU (%)' },
                    { value: 'mem', label: t('内存 (%)', 'Memory (%)') },
                    { value: 'disk', label: t('磁盘 (%)', 'Disk (%)') },
                    { value: 'load', label: 'Load 1m' },
                  ]}
                />
              </div>
              <div>
                <Label className="block text-[11px] text-[var(--text-muted)] mb-1">{t('触发阈值', 'Threshold')}</Label>
                <Input type="number" className="mono h-8 w-full" value={rThreshold} onChange={(e) => setRThreshold(e.target.value)} />
              </div>
            </div>
            <div>
              <Label className="block text-[11px] text-[var(--text-muted)] mb-1">{t('冷却时间 (秒)', 'Cooldown (s)')}</Label>
              <Input type="number" className="mono h-8 w-full" value={rCooldown} onChange={(e) => setRCooldown(e.target.value)} />
            </div>
            <Button
              size="sm"
              variant="primary"
              fullWidth
              onPress={async () => {
                await api('/api/v1/monitors/rules', {
                  method: 'POST',
                  nodeId: 'local',
                  body: JSON.stringify({
                    node_id: rNode,
                    metric_type: rMetric,
                    threshold: Number(rThreshold) || 85,
                    cooldown_sec: Number(rCooldown) || 900,
                    enabled: true,
                  }),
                })
                toast(t('告警规则已保存', 'Alert rule saved'))
                setRuleModal(false)
                load()
              }}
            >
              {t('保存规则', 'Save Rule')}
            </Button>
          </div>
        </Modal>
      )}

      {chModal && (
        <Modal title={t('新增告警推送通道', 'Add Notification Channel')} onClose={() => setChModal(false)} widthClass="max-w-md">
          <div className="space-y-3">
            <Input className="w-full h-8" placeholder={t('通道名称', 'Channel Name')} value={chName} onChange={(e) => setChName(e.target.value)} />
            <HeroSelect
              value={chType}
              onChange={(v) => { setChType(v as typeof chType); setChCfg({}) }}
              options={[
                { value: 'telegram', label: 'Telegram Bot' },
                { value: 'bark', label: 'Bark (iOS)' },
                { value: 'email', label: 'Email (SMTP)' },
                { value: 'webhook', label: 'Webhook (HTTP POST)' },
              ]}
            />
            {chType === 'telegram' && (
              <>
                <Input className="mono w-full h-8" placeholder="Bot Token (123456:ABC...)" value={chCfg.bot_token || ''} onChange={(e) => setChCfg({ ...chCfg, bot_token: e.target.value })} />
                <Input className="mono w-full h-8" placeholder="Chat ID (-100...)" value={chCfg.chat_id || ''} onChange={(e) => setChCfg({ ...chCfg, chat_id: e.target.value })} />
              </>
            )}
            {chType === 'bark' && (
              <>
                <Input className="mono w-full h-8" placeholder="Bark Server (https://api.day.app)" value={chCfg.server || chCfg.server_url || ''} onChange={(e) => setChCfg({ ...chCfg, server: e.target.value })} />
                <Input className="mono w-full h-8" placeholder="Device Key" value={chCfg.device_key || ''} onChange={(e) => setChCfg({ ...chCfg, device_key: e.target.value })} />
              </>
            )}
            {chType === 'email' && (
              <>
                <Input className="mono w-full h-8" placeholder="SMTP Host:Port (smtp.qq.com:465)" value={chCfg.smtp_host || chCfg.smtp_addr || ''} onChange={(e) => setChCfg({ ...chCfg, smtp_host: e.target.value })} />
                <Input className="mono w-full h-8" placeholder="Username / From" value={chCfg.user || chCfg.username || ''} onChange={(e) => setChCfg({ ...chCfg, user: e.target.value })} />
                <Input type="password" className="mono w-full h-8" placeholder="SMTP Password / Auth Code" value={chCfg.password || ''} onChange={(e) => setChCfg({ ...chCfg, password: e.target.value })} />
                <Input className="mono w-full h-8" placeholder="To Email" value={chCfg.to || ''} onChange={(e) => setChCfg({ ...chCfg, to: e.target.value })} />
              </>
            )}
            {chType === 'webhook' && (
              <>
                <Input className="mono w-full h-8" placeholder="https://example.com/hook" value={chCfg.url || ''} onChange={(e) => setChCfg({ ...chCfg, url: e.target.value })} />
                <Input type="password" className="mono w-full h-8" placeholder={t('签名密钥 Secret (可选，用于 Authorization 与 HMAC-SHA256)', 'Signing Secret (optional, HMAC-SHA256)')} value={chCfg.secret || ''} onChange={(e) => setChCfg({ ...chCfg, secret: e.target.value })} />
              </>
            )}
            <div className="space-y-1.5">
              <div className="text-[11px] text-[var(--text-muted)]">
                {t('订阅事件类型（不勾选默认接收全部事件）', 'Subscribed Events (none checked = all)')}
              </div>
              <div className="flex flex-wrap gap-2">
                {(['alert', 'uptime', 'cert', 'backup', 'security', 'cron', 'ddns'] as const).map((ev) => (
                  <HeroCheckbox
                    key={ev}
                    checked={Boolean(chEvents[ev])}
                    onChange={(v) => setChEvents((prev) => ({ ...prev, [ev]: v }))}
                    label={ev}
                  />
                ))}
              </div>
            </div>
            <Button
              size="sm"
              variant="primary"
              fullWidth
              onPress={async () => {
                const subscribed = Object.entries(chEvents)
                  .filter(([, checked]) => checked)
                  .map(([ev]) => ev)
                await api('/api/v1/notifications/channels', {
                  method: 'POST',
                  nodeId: 'local',
                  body: JSON.stringify({ name: chName, channel_type: chType, config: chCfg, subscribed_events: subscribed, enabled: true }),
                })
                toast(t('推送通道已保存', 'Channel saved'))
                setChModal(false)
                load()
              }}
            >
              {t('保存并加密凭据', 'Save Encrypted')}
            </Button>
          </div>
        </Modal>
      )}

      {histModal && (
        <Modal title={`${t('历史记录', 'History')} · ${histModal.title}`} onClose={() => setHistModal(null)} widthClass="max-w-2xl">
          <div className="table-wrap max-h-[60vh]">
            <table className="panel-table">
              <thead>
                <tr>
                  <th>{t('时间', 'Time')}</th>
                  <th>{t('状态')}</th>
                  <th>{t('延迟', 'Latency')}</th>
                  <th>{t('状态码', 'Code')}</th>
                  <th>{t('错误信息', 'Error')}</th>
                </tr>
              </thead>
              <tbody>
                {histModal.items.length === 0 && (
                  <tr>
                    <td colSpan={5} className="text-center text-[var(--text-subtle)] py-8">{t('暂无记录', 'No check records')}</td>
                  </tr>
                )}
                {histModal.items.map((h) => (
                  <tr key={h.id}>
                    <td className="mono text-[11px] text-[var(--text-muted)]">{fmtTime(h.checked_at)}</td>
                    <td className="mono"><StatusDot ok={h.status === 'up'} warn={h.status === 'down'} /> {h.status}</td>
                    <td className="mono">{h.latency_ms} ms</td>
                    <td className="mono">{h.status_code || '-'}</td>
                    <td className="mono text-[11px] text-[var(--text-muted)] max-w-xs truncate">{h.error_msg || '-'}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </Modal>
      )}
      {confirmDialog}
    </PageShell>
  )
}
