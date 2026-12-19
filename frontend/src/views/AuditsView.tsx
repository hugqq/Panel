import { useEffect, useState } from 'react'
import { Button, Card, Chip, Input, Label } from '@heroui/react'
import { api, fmtTime, getActiveNodeId, getCached } from '../lib/api'
import { useI18n } from '../lib/i18n'
import { navigateTo, useHashTab } from '../lib/nav'
import { TablePagination } from '../components/TablePagination'
import { HeroSelect, HeroSwitch, HeroTabs, LoadingCard, Modal, PageShell, PageToolbar, StatusDot, ViewportCard, useConfirmDialog } from '../components/UiPrimitives'

interface CVEFinding {
  id: string
  scope: string
  package: string
  version: string
  fixed_version?: string
  candidate_version?: string
  upgradable?: boolean
  urgency?: string
  summary: string
  severity: string
}

interface SecurityUpdate {
  package: string
  current_version: string
  candidate_version: string
  suite: string
}

interface ScanReport {
  panel_go_version: string
  panel_modules: number
  panel_findings: CVEFinding[]
  os_package_count: number
  os_findings: CVEFinding[]
  security_updates?: SecurityUpdate[]
  upgradable_total?: number
  scanned_at: number
}

interface AuditLog {
  id: number
  username: string
  category: string
  node_id: string
  module: string
  action: string
  target: string
  ip: string
  status_code: number
  latency_ms: number
  created_at: number
}

function severityColor(sev: string): 'danger' | 'warning' | 'default' {
  switch ((sev || '').toUpperCase()) {
    case 'CRITICAL':
    case 'HIGH':
      return 'danger'
    case 'MEDIUM':
      return 'warning'
    default:
      return 'default'
  }
}

interface SSHGuardStatus {
  config: { enabled: boolean; window_sec: number; max_fails: number; ban_hours: number; whitelist: string[] }
  bans: { ip: string; fail_count: number; target_user: string; reason: string; banned_at: number; banned_until: number }[]
  ssh_port: number
}

interface IPBanItem {
  ip: string
  failed_attempts: number
  banned_until: number
  reason: string
}

interface BaselineItem {
  id: string
  category: string
  title: string
  status: 'pass' | 'warn' | 'fail'
  detail: string
  nav_key: string
  nav_tab: string
}

interface BaselineReport {
  node_id: string
  score: number
  passed: number
  warn: number
  fail: number
  checked_at: number
  items: BaselineItem[]
}

interface AuditPage {
  items: AuditLog[]
  total: number
  page: number
  page_size: number
}

export function AuditsView({
  toast,
  role = 'admin',
  onAskAI,
}: {
  toast: (m: string, err?: boolean) => void
  role?: 'admin' | 'viewer'
  onAskAI?: (prompt: string) => void
}) {
  const { lang, t } = useI18n()
  const { confirm, confirmDialog } = useConfirmDialog()
  const isViewer = role === 'viewer'
  const cachedRep = getCached<ScanReport>('/api/v1/security/cve/latest')
  const cachedAudit = getCached<AuditPage | AuditLog[]>('/api/v1/audits?category=all&page=1&page_size=50')
  const initialLogs = Array.isArray(cachedAudit) ? cachedAudit : cachedAudit?.items || []
  const initialTotal = Array.isArray(cachedAudit) ? cachedAudit.length : cachedAudit?.total || 0
  const [tab, setTab] = useHashTab<'cve' | 'baseline' | 'sshguard' | 'blacklist' | 'logs'>('cve', [
    'cve',
    'baseline',
    'sshguard',
    'blacklist',
    'logs',
  ])
  const [baseline, setBaseline] = useState<BaselineReport | null>(null)
  const [baselineLoading, setBaselineLoading] = useState(false)
  const [severityFilter, setSeverityFilter] = useState<'actionable' | 'upgradable' | 'all'>('actionable')
  const [loaded, setLoaded] = useState(() => Boolean(cachedRep || cachedAudit))
  const [report, setReport] = useState<ScanReport | null>(() => cachedRep ?? null)
  const [scanning, setScanning] = useState(false)
  const [upgradeAllOpen, setUpgradeAllOpen] = useState(false)
  const [upgradingAll, setUpgradingAll] = useState(false)
  const [secUpgradeOpen, setSecUpgradeOpen] = useState(false)
  const [upgradingSec, setUpgradingSec] = useState(false)
  const [category, setCategory] = useState('all')
  const [auditQuery, setAuditQuery] = useState('')
  const [auditPage, setAuditPage] = useState(1)
  const [auditPageSize, setAuditPageSize] = useState(50)
  const [auditTotal, setAuditTotal] = useState(initialTotal)
  const [logs, setLogs] = useState<AuditLog[]>(initialLogs)

  const [sshGuard, setSshGuard] = useState<SSHGuardStatus | null>(null)
  const [sgWhitelist, setSgWhitelist] = useState('127.0.0.1, ::1')
  const [sgManualIP, setSgManualIP] = useState('')
  const [blacklist, setBlacklist] = useState<IPBanItem[]>([])
  const [banIPInput, setBanIPInput] = useState('')

  const loadBaseline = async () => {
    setBaselineLoading(true)
    try {
      const bRes = await api<BaselineReport>(`/api/v1/security/baseline?node_id=${encodeURIComponent(getActiveNodeId())}`, {
        nodeId: 'local',
        silentError: true,
      }).catch(() => null)
      if (bRes) setBaseline(bRes)
    } finally {
      setBaselineLoading(false)
    }
  }

  const load = async (pageArg = auditPage, sizeArg = auditPageSize, catArg = category, qArg = auditQuery) => {
    try {
      const qs = new URLSearchParams({
        category: catArg,
        page: String(pageArg),
        page_size: String(sizeArg),
      })
      if (qArg.trim()) qs.set('q', qArg.trim())
      const [rep, lRes, sg, bl, bRes] = await Promise.all([
        api<ScanReport>('/api/v1/security/cve/latest'),
        api<AuditPage | AuditLog[]>(`/api/v1/audits?${qs.toString()}`),
        isViewer ? Promise.resolve(null) : api<SSHGuardStatus>('/api/v1/security/ssh-guard', { silentError: true }).catch(() => null),
        isViewer ? Promise.resolve([]) : api<IPBanItem[]>('/api/v1/security/ip-blacklist', { nodeId: 'local', silentError: true }).catch(() => []),
        api<BaselineReport>(`/api/v1/security/baseline?node_id=${encodeURIComponent(getActiveNodeId())}`, {
          nodeId: 'local',
          silentError: true,
        }).catch(() => null),
      ])
      setReport(rep)
      if (Array.isArray(lRes)) {
        setLogs(lRes)
        setAuditTotal(lRes.length)
      } else if (lRes) {
        setLogs(lRes.items || [])
        setAuditTotal(lRes.total || 0)
      } else {
        setLogs([])
        setAuditTotal(0)
      }
      if (sg) {
        setSshGuard(sg)
        setSgWhitelist((sg.config.whitelist || []).join(', '))
      }
      setBlacklist(bl || [])
      if (bRes) setBaseline(bRes)
    } catch {
      // ignore initial empty report
    } finally {
      setLoaded(true)
    }
  }

  useEffect(() => {
    if (isViewer && (tab === 'sshguard' || tab === 'blacklist')) {
      setTab('cve')
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [isViewer, tab])

  useEffect(() => {
    load()
    const onTaskDone = () => load()
    const onNode = () => {
      setReport(null)
      setSshGuard(null)
      setBaseline(null)
      load()
    }
    window.addEventListener('panel:task-finished', onTaskDone)
    window.addEventListener('panel:node-changed', onNode)
    return () => {
      window.removeEventListener('panel:task-finished', onTaskDone)
      window.removeEventListener('panel:node-changed', onNode)
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [category, auditPage, auditPageSize])

  const scanNow = async () => {
    setScanning(true)
    try {
      const rep = await api<ScanReport>('/api/v1/security/cve/scan', { method: 'POST' })
      setReport(rep)
      toast(
        t('CVE 扫描完成: 面板 {p} 项, 系统 {o} 项', 'CVE scan complete: Panel {p}, OS {o}', {
          p: rep.panel_findings?.length || 0,
          o: rep.os_findings?.length || 0,
        }),
      )
    } catch (e) {
      toast(e instanceof Error ? e.message : String(e), true)
    } finally {
      setScanning(false)
    }
  }

  const secUpdates = report?.security_updates || []
  const allFindings = [...(report?.panel_findings || []), ...(report?.os_findings || [])]
  const actionableFindings = allFindings.filter((f) => f.upgradable || f.severity !== 'UNIMPORTANT')
  const upgradableFindings = allFindings.filter((f) => f.scope === 'os' && f.upgradable)
  const upgradableOSPkgs = Array.from(new Set(upgradableFindings.map((f) => f.package).filter(Boolean))).sort()
  const visibleFindings =
    severityFilter === 'upgradable'
      ? upgradableFindings
      : severityFilter === 'all'
        ? allFindings
        : actionableFindings

  return (
    <PageShell>
      <PageToolbar>
        <HeroTabs
          value={tab}
          onChange={(k) => setTab(k as typeof tab)}
          items={[
            { key: 'cve', label: t('CVE 漏洞扫描', 'CVE Scan') },
            { key: 'baseline', label: t('安全基线', 'Baseline') },
            ...(isViewer
              ? []
              : [
                  { key: 'sshguard', label: t('SSH 防爆破', 'SSH Guard') },
                  { key: 'blacklist', label: t('Web 登录黑名单', 'Web Blacklist') },
                ]),
            { key: 'logs', label: t('操作审计日志', 'Audit Logs') },
          ]}
        />

        {tab === 'cve' && !isViewer && (
          <div className="flex flex-wrap items-center gap-2">
            {onAskAI && (
              <Button
                size="sm"
                variant="outline"
                onPress={() =>
                  onAskAI(
                    lang === 'en'
                      ? `Assess these host CVE findings and provide hardening advice: Go=${report?.panel_go_version}, security_updates=${secUpdates.length}, findings=${actionableFindings
                          .slice(0, 8)
                          .map((f) => `${f.id}(${f.package} ${f.version} ${f.severity})`)
                          .join(', ')}`
                      : `请评估以下主机 CVE 扫描结果并提供加固建议：Go=${report?.panel_go_version}, security_updates=${secUpdates.length}, findings=${actionableFindings
                          .slice(0, 8)
                          .map((f) => `${f.id}(${f.package} ${f.version} ${f.severity})`)
                          .join(', ')}`,
                  )
                }
              >
                {t('✦ AI 评估风险', '✦ AI Risk Assessment')}
              </Button>
            )}
            <Button size="sm" variant="primary" onPress={scanNow} isDisabled={scanning}>
              {scanning ? t('正在查询 OSV.dev...', 'Querying OSV.dev...') : t('立即全面扫描 CVE', 'Scan CVEs Now')}
            </Button>
          </div>
        )}
        {tab === 'baseline' && (
          <Button size="sm" variant="primary" isDisabled={baselineLoading} onPress={loadBaseline}>
            {baselineLoading ? t('体检中...', 'Checking...') : t('重新体检', 'Re-check')}
          </Button>
        )}
        {tab === 'sshguard' && !isViewer && (
          <div className="flex flex-wrap items-center gap-2">
            <Button
              size="sm"
              variant="primary"
              onPress={async () => {
                const res = await api<{ banned: string[]; status: SSHGuardStatus }>('/api/v1/security/ssh-guard/scan', { method: 'POST' })
                setSshGuard(res.status)
                toast(
                  res.banned?.length
                    ? t('扫描完成，新封禁 {n} 个暴力破解 IP', 'Scan done, banned {n} IPs', { n: res.banned.length })
                    : t('扫描完成，未发现新的暴力破解 IP', 'Scan done, no new offending IPs'),
                )
              }}
            >
              {t('立即扫描 SSH 日志', 'Scan SSH Logs Now')}
            </Button>
          </div>
        )}
        {tab === 'blacklist' && !isViewer && blacklist.length > 0 && (
          <Button
            size="sm"
            variant="outline"
            onPress={() => {
              confirm({
                title: t('清空 24 小时 IP 黑名单', 'Clear IP Blacklist'),
                message: t('确认清空当前全部 {n} 个被封禁的登录 IP？', 'Clear all {n} banned login IPs?', { n: blacklist.length }),
                danger: true,
                onConfirm: async () => {
                  await api('/api/v1/security/ip-blacklist', { method: 'DELETE', nodeId: 'local', confirm: true })
                  toast(t('已清空 24 小时 IP 黑名单', 'IP blacklist cleared'))
                  load()
                },
              })
            }}
          >
            {t('清空全部黑名单', 'Clear All')}
          </Button>
        )}
        {tab === 'logs' && (
          <div className="flex flex-wrap items-center gap-2">
            <Input
              className="mono h-8 w-44"
              placeholder={t('搜索操作/IP/用户...', 'Search action/IP/actor...')}
              value={auditQuery}
              onChange={(e) => setAuditQuery(e.target.value)}
              onKeyDown={(e) => {
                if (e.key === 'Enter') {
                  setAuditPage(1)
                  load(1, auditPageSize, category, auditQuery)
                }
              }}
            />
            <Button
              size="sm"
              variant="outline"
              onPress={() => {
                setAuditPage(1)
                load(1, auditPageSize, category, auditQuery)
              }}
            >
              {t('搜索', 'Search')}
            </Button>
            {auditQuery && (
              <Button
                size="sm"
                variant="outline"
                onPress={() => {
                  setAuditQuery('')
                  setAuditPage(1)
                  load(1, auditPageSize, category, '')
                }}
              >
                {t('清空', 'Clear')}
              </Button>
            )}
            <HeroSelect
              size="sm"
              className="w-full sm:w-44"
              value={category}
              onChange={(v) => {
                setAuditPage(1)
                setCategory(v)
              }}
              options={[
                { value: 'all', label: t('全部类别', 'All Categories') },
                { value: 'operation', label: t('运维操作', 'Operations') },
                { value: 'auth', label: t('登录与鉴权', 'Auth & Login') },
                { value: 'security', label: t('安全事件', 'Security Events') },
              ]}
            />
          </div>
        )}
      </PageToolbar>

      {tab === 'cve' && (
        <div className="flex-1 min-h-0 flex flex-col gap-3">
          <div className="shrink-0 grid grid-cols-1 sm:grid-cols-3 gap-3">
            <Card className="bg-[var(--bg-elevated)] border border-[var(--border)] rounded-2xl p-4 shadow-xs">
              <div className="text-[11px] text-[var(--text-muted)]">{t('Panel 构建内核', 'Panel Build')}</div>
              <div className="mono font-semibold text-[14px] mt-1">{report?.panel_go_version || '-'}</div>
              <div className="mono text-[11px] text-[var(--text-subtle)] mt-1">
                {t('已审计 Go 依赖模块: {m} · 风险: {f}', 'Audited Go modules: {m} · Findings: {f}', {
                  m: report?.panel_modules || 0,
                  f: report?.panel_findings?.length || 0,
                })}
              </div>
            </Card>
            <Card className="bg-[var(--bg-elevated)] border border-[var(--border)] rounded-2xl p-4 shadow-xs">
              <div className="text-[11px] text-[var(--text-muted)]">{t('操作系统包盘点', 'OS Packages')}</div>
              <div className="mono font-semibold text-[14px] mt-1">
                {report?.os_package_count || 0} {t('个软件包', 'packages')}
              </div>
              <div className="mono text-[11px] text-[var(--text-subtle)] mt-1">
                {t('系统 CVE: {c} · 可更新安全包: {s}', 'OS CVEs: {c} · Security updates: {s}', {
                  c: report?.os_findings?.length || 0,
                  s: secUpdates.length,
                })}
              </div>
            </Card>
            <Card className="bg-[var(--bg-elevated)] border border-[var(--border)] rounded-2xl p-4 shadow-xs">
              <div className="text-[11px] text-[var(--text-muted)]">{t('最近扫描时间', 'Last Scan')}</div>
              <div className="mono font-semibold text-[14px] mt-1">{fmtTime(report?.scanned_at)}</div>
            </Card>
          </div>

          {!loaded ? (
            <LoadingCard rows={6} />
          ) : (
            <ViewportCard
              header={
                <>
                  <HeroTabs
                    value={severityFilter}
                    onChange={(k) => setSeverityFilter(k as typeof severityFilter)}
                    items={[
                      { key: 'actionable', label: `${t('需关注', 'Actionable')} (${actionableFindings.length})` },
                      { key: 'upgradable', label: `${t('可升级', 'Upgradable')} (${upgradableFindings.length})` },
                      { key: 'all', label: `${t('全部', 'All')} (${allFindings.length})` },
                    ]}
                  />
                  {!isViewer && (
                    <div className="flex flex-wrap items-center gap-2">
                      {upgradableOSPkgs.length > 0 ? (
                        <Button
                          size="sm"
                          variant={secUpdates.length > 0 ? 'outline' : 'primary'}
                          onPress={() => setUpgradeAllOpen(true)}
                          isDisabled={upgradingAll}
                        >
                          {t('一键升级 CVE ({n})', 'Patch CVEs ({n})', { n: upgradableOSPkgs.length })}
                        </Button>
                      ) : (
                        allFindings.length > 0 && (
                          <Chip size="sm" variant="soft" className="mono">
                            {t('CVE 项均已是最新', 'CVE pkgs up to date')}
                          </Chip>
                        )
                      )}
                      {secUpdates.length > 0 && (
                        <Button size="sm" variant="primary" onPress={() => setSecUpgradeOpen(true)} isDisabled={upgradingSec}>
                          {t('升级全部安全包 ({n})', 'Upgrade Security ({n})', { n: secUpdates.length })}
                        </Button>
                      )}
                    </div>
                  )}
                </>
              }
            >
              <div className="table-wrap">
                <table className="panel-table">
                  <thead>
                    <tr>
                      <th>{t('漏洞编号', 'CVE ID')}</th>
                      <th>{t('作用域', 'Scope')}</th>
                      <th>{t('受影响组件', 'Package')}</th>
                      <th>{t('当前版本', 'Version')}</th>
                      <th>{t('级别', 'Severity')}</th>
                      <th>{t('摘要', 'Summary')}</th>
                      {!isViewer && <th className="text-right">{t('修复', 'Fix')}</th>}
                    </tr>
                  </thead>
                  <tbody>
                    {visibleFindings.length === 0 && (
                      <tr>
                        <td colSpan={isViewer ? 6 : 7} className="text-center text-[var(--text-subtle)] py-12">
                          {allFindings.length > 0 && severityFilter !== 'all' ? (
                            <div className="flex flex-col items-center gap-2.5">
                              <span>
                                {t(
                                  '当前筛选下无条目（共有 {n} 条 unimportant / 暂无补丁记录）',
                                  'No items in this view ({n} unimportant / no-patch entries hidden)',
                                  { n: allFindings.length },
                                )}
                              </span>
                              <Button size="sm" variant="outline" onPress={() => setSeverityFilter('all')}>
                                {t('查看全部', 'Show All')}
                              </Button>
                            </div>
                          ) : report?.scanned_at ? (
                            t('未检出已知 CVE 漏洞 ✓', 'No known CVEs detected ✓')
                          ) : (
                            t('点击右上角「立即全面扫描 CVE」开始实时排查', 'Click "Scan CVEs Now" to start scanning')
                          )}
                        </td>
                      </tr>
                    )}
                    {visibleFindings.map((f, i) => (
                      <tr key={`${f.id}-${i}`}>
                        <td className="mono font-semibold whitespace-nowrap">{f.id}</td>
                        <td className="mono uppercase">{f.scope}</td>
                        <td className="mono">{f.package}</td>
                        <td className="mono text-[var(--text-muted)]">
                          <div>{f.version}</div>
                          {f.upgradable && f.candidate_version ? (
                            <div className="text-[10px] text-[var(--text)]">→ {f.candidate_version}</div>
                          ) : (
                            f.fixed_version && <div className="text-[10px] text-[var(--text-subtle)]">fixed: {f.fixed_version}</div>
                          )}
                        </td>
                        <td className="mono whitespace-nowrap">
                          <Chip size="sm" variant="soft" color={severityColor(f.severity)} className="mono">
                            {f.severity || 'UNKNOWN'}
                          </Chip>
                        </td>
                        <td className="text-[11px] text-[var(--text-muted)] max-w-md truncate" title={f.summary}>
                          {f.summary}
                        </td>
                        {!isViewer && (
                          <td className="text-right whitespace-nowrap">
                            {f.scope === 'os' && f.upgradable ? (
                              <Button
                                size="sm"
                                variant="primary"
                                onPress={async () => {
                                  await api('/api/v1/security/cve/fix', { method: 'POST', body: JSON.stringify({ package: f.package }) })
                                  toast(t('已提交 apt 升级任务 ({pkg})', 'Submitted apt upgrade for {pkg}', { pkg: f.package }))
                                }}
                              >
                                {t('安全升级', 'Patch')}
                              </Button>
                            ) : f.scope === 'os' ? (
                              <span className="mono text-[11px] text-[var(--text-subtle)]">
                                {f.fixed_version ? t('已是最新', 'Up to date') : t('暂无补丁', 'No patch')}
                              </span>
                            ) : (
                              <span className="mono text-[11px] text-[var(--text-subtle)]">—</span>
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
        </div>
      )}

      {tab === 'baseline' && (
        <div className="flex-1 min-h-0 flex flex-col gap-3">
          <div className="shrink-0 grid grid-cols-2 lg:grid-cols-4 gap-3">
            <Card className="bg-[var(--bg-elevated)] border border-[var(--border)] rounded-2xl p-4 shadow-xs">
              <div className="text-[11px] text-[var(--text-muted)]">{t('安全基线评分', 'Baseline Score')}</div>
              <div className="mono font-semibold text-[18px] mt-1">{baseline ? `${baseline.score} / 100` : '-'}</div>
              <div className="mono text-[10px] text-[var(--text-subtle)] mt-1">{fmtTime(baseline?.checked_at)}</div>
            </Card>
            <Card className="bg-[var(--bg-elevated)] border border-[var(--border)] rounded-2xl p-4 shadow-xs">
              <div className="text-[11px] text-[var(--text-muted)]">{t('通过项', 'Passed')}</div>
              <div className="mono font-semibold text-[18px] mt-1">{baseline?.passed ?? 0}</div>
            </Card>
            <Card className="bg-[var(--bg-elevated)] border border-[var(--border)] rounded-2xl p-4 shadow-xs">
              <div className="text-[11px] text-[var(--text-muted)]">{t('建议加固', 'Warnings')}</div>
              <div className="mono font-semibold text-[18px] mt-1">{baseline?.warn ?? 0}</div>
            </Card>
            <Card className="bg-[var(--bg-elevated)] border border-[var(--border)] rounded-2xl p-4 shadow-xs">
              <div className="text-[11px] text-[var(--text-muted)]">{t('高风险项', 'Failed')}</div>
              <div className="mono font-semibold text-[18px] mt-1">{baseline?.fail ?? 0}</div>
            </Card>
          </div>

          {!baseline ? (
            <LoadingCard rows={6} />
          ) : (
            <ViewportCard>
              <div className="table-wrap">
                <table className="panel-table">
                  <thead>
                    <tr>
                      <th>{t('状态')}</th>
                      <th>{t('作用域', 'Scope')}</th>
                      <th>{t('检查项', 'Check')}</th>
                      <th>{t('当前详情', 'Detail')}</th>
                      {!isViewer && <th className="text-right">{t('操作')}</th>}
                    </tr>
                  </thead>
                  <tbody>
                    {baseline.items.map((it) => (
                      <tr key={it.id}>
                        <td className="mono whitespace-nowrap">
                          <div className="inline-flex items-center gap-1.5">
                            <StatusDot ok={it.status === 'pass'} warn={it.status === 'warn'} />
                            <Chip
                              size="sm"
                              variant="soft"
                              color={it.status === 'pass' ? 'success' : it.status === 'warn' ? 'warning' : 'danger'}
                              className="mono uppercase text-[10px]"
                            >
                              {it.status}
                            </Chip>
                          </div>
                        </td>
                        <td className="mono uppercase text-[11px] text-[var(--text-muted)]">{it.category}</td>
                        <td className="font-medium">{it.title}</td>
                        <td className="text-[12px] text-[var(--text-muted)]">{it.detail}</td>
                        {!isViewer && (
                          <td className="text-right whitespace-nowrap">
                            <Button
                              size="sm"
                              variant="outline"
                              onPress={() => navigateTo(it.nav_key, it.nav_tab || undefined)}
                            >
                              {t('去处理 →', 'Fix →')}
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
        </div>
      )}

      {tab === 'sshguard' && !isViewer && (
        <div className="flex-1 min-h-0 flex flex-col gap-3">
          <Card className="shrink-0 bg-[var(--bg-elevated)] border border-[var(--border)] rounded-2xl p-4 space-y-3 shadow-xs">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div>
                <div className="font-semibold text-[12px]">
                  {t('宿主机 SSH 防爆破联动（读取 journalctl / auth.log 自动通过防火墙封禁端口 :{p}）', 'Host SSH Brute-Force Guard (Port :{p})', {
                    p: sshGuard?.ssh_port || 22,
                  })}
                </div>
                <div className="text-[11px] text-[var(--text-muted)]">
                  {t('每 30 秒巡检一次 SSH 登录失败记录，超阈值自动下发防火墙 DROP 规则并记录告警事件。', 'Scans SSH auth failures every 30s and drops offending IPs in host firewall.')}
                </div>
              </div>
              <HeroSwitch
                checked={!!sshGuard?.config?.enabled}
                onChange={(checked) =>
                  setSshGuard((prev) =>
                    prev ? { ...prev, config: { ...prev.config, enabled: checked } } : prev,
                  )
                }
                label={t('启用自动防爆破守护', 'Enable SSH Guard')}
              />
            </div>

            {sshGuard && (
              <div className="grid grid-cols-1 sm:grid-cols-5 gap-2.5 items-end">
                <div>
                  <Label className="block text-[11px] text-[var(--text-muted)] mb-1">{t('统计窗口 (秒)', 'Window (s)')}</Label>
                  <Input
                    type="number"
                    className="mono h-8 w-full"
                    value={String(sshGuard.config.window_sec)}
                    onChange={(e) => setSshGuard({ ...sshGuard, config: { ...sshGuard.config, window_sec: Number(e.target.value) || 600 } })}
                  />
                </div>
                <div>
                  <Label className="block text-[11px] text-[var(--text-muted)] mb-1">{t('失败阈值 (次)', 'Max Fails')}</Label>
                  <Input
                    type="number"
                    className="mono h-8 w-full"
                    value={String(sshGuard.config.max_fails)}
                    onChange={(e) => setSshGuard({ ...sshGuard, config: { ...sshGuard.config, max_fails: Number(e.target.value) || 5 } })}
                  />
                </div>
                <div>
                  <Label className="block text-[11px] text-[var(--text-muted)] mb-1">{t('封禁时长 (小时, 0=永久)', 'Ban Hours (0=perm)')}</Label>
                  <Input
                    type="number"
                    className="mono h-8 w-full"
                    value={String(sshGuard.config.ban_hours)}
                    onChange={(e) => setSshGuard({ ...sshGuard, config: { ...sshGuard.config, ban_hours: Number(e.target.value) || 0 } })}
                  />
                </div>
                <div>
                  <Label className="block text-[11px] text-[var(--text-muted)] mb-1">{t('白名单 IP/CIDR', 'Whitelist')}</Label>
                  <Input className="mono h-8 w-full" value={sgWhitelist} onChange={(e) => setSgWhitelist(e.target.value)} />
                </div>
                <Button
                  size="sm"
                  variant="primary"
                  onPress={async () => {
                    const wl = sgWhitelist
                      .split(',')
                      .map((x) => x.trim())
                      .filter(Boolean)
                    await api('/api/v1/security/ssh-guard/config', {
                      method: 'PUT',
                      body: JSON.stringify({ ...sshGuard.config, whitelist: wl }),
                    })
                    toast(t('SSH 防爆破策略已保存', 'SSH Guard config saved'))
                    load()
                  }}
                >
                  {t('保存策略', 'Save Policy')}
                </Button>
              </div>
            )}
          </Card>

          <ViewportCard
            header={
              <>
                <span className="font-semibold text-[12px]">{t('当前 SSH 防火墙封禁列表', 'SSH Firewall Ban List')} ({sshGuard?.bans?.length || 0})</span>
                <div className="flex gap-2">
                  <Input
                    className="mono h-7 w-44"
                    placeholder="203.0.113.10"
                    value={sgManualIP}
                    onChange={(e) => setSgManualIP(e.target.value)}
                  />
                  <Button
                    size="sm"
                    variant="outline"
                    onPress={async () => {
                      if (!sgManualIP.trim()) return
                      await api('/api/v1/security/ssh-guard/bans', {
                        method: 'POST',
                        body: JSON.stringify({ ip: sgManualIP.trim(), hours: 24, reason: 'manual' }),
                      })
                      toast(t('已通过防火墙封禁 {ip}', 'Banned {ip}', { ip: sgManualIP.trim() }))
                      setSgManualIP('')
                      load()
                    }}
                  >
                    {t('手动封禁 24h', 'Ban 24h')}
                  </Button>
                </div>
              </>
            }
          >
            <div className="table-wrap">
              <table className="panel-table">
                <thead>
                  <tr>
                    <th>IP</th>
                    <th>{t('目标用户', 'User')}</th>
                    <th>{t('失败次数', 'Fails')}</th>
                    <th>{t('原因', 'Reason')}</th>
                    <th>{t('封禁时间', 'Banned At')}</th>
                    <th>{t('到期时间', 'Expires')}</th>
                    <th className="text-right">{t('操作')}</th>
                  </tr>
                </thead>
                <tbody>
                  {(!sshGuard?.bans || sshGuard.bans.length === 0) && (
                    <tr>
                      <td colSpan={7} className="text-center text-[var(--text-subtle)] py-12">
                        {t('当前无被 SSH 防爆破拦截的 IP', 'No SSH-banned IPs')}
                      </td>
                    </tr>
                  )}
                  {(sshGuard?.bans || []).map((b) => (
                    <tr key={b.ip}>
                      <td className="mono font-medium">{b.ip}</td>
                      <td className="mono">{b.target_user || '-'}</td>
                      <td className="mono">{b.fail_count}</td>
                      <td className="mono text-[11px] text-[var(--text-muted)]">{b.reason}</td>
                      <td className="mono text-[11px] text-[var(--text-muted)]">{fmtTime(b.banned_at)}</td>
                      <td className="mono text-[11px] text-[var(--text-muted)]">{b.banned_until ? fmtTime(b.banned_until) : t('永久', 'Permanent')}</td>
                      <td className="text-right">
                        <Button
                          size="sm"
                          variant="outline"
                          onPress={() => {
                            confirm({
                              title: t('解封 SSH 防爆破 IP', 'Unban SSHGuard IP'),
                              message: t('确认解除对 {ip} 的 SSH 封禁？', 'Unban {ip} from SSHGuard?', { ip: b.ip }),
                              danger: true,
                              onConfirm: async () => {
                                await api(`/api/v1/security/ssh-guard/bans/${encodeURIComponent(b.ip)}`, { method: 'DELETE' })
                                toast(t('已解封 {ip}', 'Unbanned {ip}', { ip: b.ip }))
                                load()
                              },
                            })
                          }}
                        >
                          {t('解封', 'Unban')}
                        </Button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </ViewportCard>
        </div>
      )}

      {tab === 'blacklist' && !isViewer && (
        <ViewportCard
          header={
            <>
              <span className="font-semibold text-[12px]">{t('Panel Web 登录 IP 黑名单（连续 5 次错误自动封禁 24h）', 'Web Login IP Blacklist')}</span>
              <div className="flex gap-2">
                <Input
                  className="mono h-7 w-44"
                  placeholder="203.0.113.5"
                  value={banIPInput}
                  onChange={(e) => setBanIPInput(e.target.value)}
                />
                <Button
                  size="sm"
                  variant="primary"
                  onPress={async () => {
                    if (!banIPInput.trim()) return
                    await api('/api/v1/security/ip-blacklist', {
                      method: 'POST',
                      nodeId: 'local',
                      body: JSON.stringify({ ip: banIPInput.trim(), hours: 24, reason: 'manual' }),
                    })
                    toast(t('已拉黑 {ip} (24小时)', 'Banned {ip} for 24h', { ip: banIPInput.trim() }))
                    setBanIPInput('')
                    load()
                  }}
                >
                  {t('拉黑 24h', 'Ban 24h')}
                </Button>
              </div>
            </>
          }
        >
          <div className="table-wrap">
            <table className="panel-table">
              <thead>
                <tr>
                  <th>IP</th>
                  <th>{t('失败次数', 'Attempts')}</th>
                  <th>{t('原因', 'Reason')}</th>
                  <th>{t('解封时间', 'Expires')}</th>
                  <th className="text-right">{t('操作')}</th>
                </tr>
              </thead>
              <tbody>
                {blacklist.length === 0 && (
                  <tr>
                    <td colSpan={5} className="text-center text-[var(--text-subtle)] py-12">
                      {t('当前无活跃 Web 登录黑名单 IP', 'No active Web login banned IPs')}
                    </td>
                  </tr>
                )}
                {blacklist.map((b) => (
                  <tr key={b.ip}>
                    <td className="mono font-medium">{b.ip}</td>
                    <td className="mono">{b.failed_attempts}</td>
                    <td className="mono text-[11px] text-[var(--text-muted)]">{b.reason}</td>
                    <td className="mono text-[11px] text-[var(--text-muted)]">{fmtTime(b.banned_until)}</td>
                    <td className="text-right">
                      <Button
                        size="sm"
                        variant="outline"
                        onPress={() => {
                          confirm({
                            title: t('移除黑名单 IP', 'Unban Blacklisted IP'),
                            message: t('确认将 {ip} 移出登录黑名单？', 'Remove {ip} from login blacklist?', { ip: b.ip }),
                            danger: true,
                            onConfirm: async () => {
                              await api(`/api/v1/security/ip-blacklist/${encodeURIComponent(b.ip)}`, { method: 'DELETE', nodeId: 'local' })
                              toast(t('已解封 {ip}', 'Unbanned {ip}', { ip: b.ip }))
                              load()
                            },
                          })
                        }}
                      >
                        {t('解封', 'Unban')}
                      </Button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </ViewportCard>
      )}

      {tab === 'logs' &&
        (!loaded ? (
          <LoadingCard rows={6} />
        ) : (
          <ViewportCard
            footer={
              <TablePagination
                page={auditPage}
                pageSize={auditPageSize}
                total={auditTotal}
                onPageChange={setAuditPage}
                onPageSizeChange={(sz) => {
                  setAuditPageSize(sz)
                  setAuditPage(1)
                }}
              />
            }
          >
            <div className="table-wrap">
              <table className="panel-table">
                <thead>
                  <tr>
                    <th>{t('时间', 'Time')}</th>
                    <th>{t('操作者', 'Actor')}</th>
                    <th>{t('方法 / 路径', 'Method / Target')}</th>
                    <th>{t('来源 IP', 'Source IP')}</th>
                    <th>{t('状态码', 'Status')}</th>
                    <th>{t('耗时', 'Latency')}</th>
                  </tr>
                </thead>
                <tbody>
                  {logs.map((l) => (
                    <tr key={l.id}>
                      <td className="mono text-[11px] text-[var(--text-muted)]">{fmtTime(l.created_at)}</td>
                      <td className="mono font-medium">{l.username}</td>
                      <td className="mono">
                        {l.action} {l.target}
                      </td>
                      <td className="mono text-[var(--text-muted)]">{l.ip}</td>
                      <td className="mono">{l.status_code}</td>
                      <td className="mono text-[var(--text-muted)]">{l.latency_ms}ms</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </ViewportCard>
        ))}

      {upgradeAllOpen && (
        <Modal
          title={t('确认一键升级 CVE 软件包', 'Confirm CVE Package Upgrade')}
          onClose={() => setUpgradeAllOpen(false)}
          widthClass="max-w-md"
        >
          <div className="space-y-3.5">
            <p className="text-[12px] text-[var(--text-muted)] leading-relaxed">
              {t(
                '将通过 apt-get --only-upgrade 一次性升级以下 {n} 个存在更新候选版本的 CVE 相关软件包（自动保留已有自定义配置文件），完成后自动重新扫描 CVE：',
                'Upgrades the following {n} CVE-affected packages with newer apt candidates via apt-get --only-upgrade (keeping modified configs), followed by an automatic CVE rescan:',
                { n: upgradableOSPkgs.length },
              )}
            </p>
            <div className="max-h-44 overflow-y-auto p-2.5 rounded-xl bg-[var(--surface-2)] border border-[var(--border)] flex flex-wrap gap-1.5">
              {upgradableOSPkgs.map((pkg) => (
                <Chip key={pkg} size="sm" variant="soft" className="mono">
                  {pkg}
                </Chip>
              ))}
            </div>
            <div className="flex justify-end gap-2 pt-1">
              <Button size="sm" variant="outline" onPress={() => setUpgradeAllOpen(false)} isDisabled={upgradingAll}>
                {t('取消', 'Cancel')}
              </Button>
              <Button
                size="sm"
                variant="primary"
                isDisabled={upgradingAll}
                onPress={async () => {
                  setUpgradingAll(true)
                  try {
                    await api('/api/v1/security/cve/fix-all', {
                      method: 'POST',
                      confirm: true,
                      body: JSON.stringify({ packages: upgradableOSPkgs }),
                    })
                    setUpgradeAllOpen(false)
                    toast(
                      t('已提交一键升级任务 ({n} 个包)', 'Submitted batch upgrade ({n} packages)', {
                        n: upgradableOSPkgs.length,
                      }),
                    )
                  } finally {
                    setUpgradingAll(false)
                  }
                }}
              >
                {t('确认升级', 'Upgrade Now')}
              </Button>
            </div>
          </div>
        </Modal>
      )}

      {secUpgradeOpen && (
        <Modal
          title={t('确认升级全部可更新安全包', 'Confirm Security Package Upgrades')}
          onClose={() => setSecUpgradeOpen(false)}
          widthClass="max-w-lg"
        >
          <div className="space-y-3.5">
            <p className="text-[12px] text-[var(--text-muted)] leading-relaxed">
              {t(
                '将通过 apt-get --only-upgrade 升级以下 {n} 个来自系统安全源（*-security）的软件包（自动保留已有自定义配置文件），完成后自动重扫 CVE：',
                'Upgrades {n} packages from *-security repositories via apt-get --only-upgrade (keeping existing modified configs), followed by an automatic CVE rescan:',
                { n: secUpdates.length },
              )}
            </p>
            <div className="max-h-56 overflow-y-auto rounded-xl border border-[var(--border)] bg-[var(--surface-2)] divide-y divide-[var(--border)] text-[11px] mono">
              {secUpdates.map((u) => (
                <div key={u.package} className="px-3 py-1.5 flex items-center justify-between gap-2">
                  <span className="font-medium truncate">{u.package}</span>
                  <span className="text-[var(--text-muted)] shrink-0">
                    {u.current_version} → {u.candidate_version}
                  </span>
                </div>
              ))}
            </div>
            <div className="flex justify-end gap-2 pt-1">
              <Button size="sm" variant="outline" onPress={() => setSecUpgradeOpen(false)} isDisabled={upgradingSec}>
                {t('取消', 'Cancel')}
              </Button>
              <Button
                size="sm"
                variant="primary"
                isDisabled={upgradingSec}
                onPress={async () => {
                  setUpgradingSec(true)
                  try {
                    await api('/api/v1/security/cve/fix-security', {
                      method: 'POST',
                      confirm: true,
                    })
                    setSecUpgradeOpen(false)
                    toast(
                      t('已提交安全包全量升级任务 ({n} 个包)', 'Submitted *-security upgrade ({n} packages)', {
                        n: secUpdates.length,
                      }),
                    )
                  } finally {
                    setUpgradingSec(false)
                  }
                }}
              >
                {t('确认升级', 'Upgrade Now')}
              </Button>
            </div>
          </div>
        </Modal>
      )}
      {confirmDialog}
    </PageShell>
  )
}
