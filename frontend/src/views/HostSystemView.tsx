import { useEffect, useState } from 'react'
import { Button, Card, Chip, Input, Label, TextArea } from '@heroui/react'
import { api, getCached } from '../lib/api'
import { useI18n } from '../lib/i18n'
import { useHashTab } from '../lib/nav'
import {
  ConfirmDialog,
  HeroCheckbox,
  HeroSwitch,
  HeroTabs,
  LoadingCard,
  Modal,
  PageShell,
  PageToolbar,
  ViewportCard,
} from '../components/UiPrimitives'

interface HostSystemInfo {
  hostname: string
  os: string
  platform: string
  kernel: string
  arch: string
  timezone: string
  ntp_enabled: boolean
  local_time: string
}

interface PackageItem {
  name: string
  version: string
  new_version: string
  arch: string
  status: string
  description: string
}

interface PackageResp {
  manager: string
  upgradable_count: number
  installed_count: number
  items: PackageItem[]
}

interface OSUserItem {
  username: string
  uid: number
  gid: number
  comment: string
  home: string
  shell: string
  groups: string[]
  is_sudo: boolean
  locked: boolean
  is_system: boolean
}

interface OSGroupItem {
  name: string
  gid: number
  members: string[]
}

interface LoginRecItem {
  user: string
  tty: string
  from: string
  time: string
  raw: string
}

interface UsersOverviewResp {
  users: OSUserItem[]
  groups: OSGroupItem[]
  active_logins: LoginRecItem[]
  recent_logins: LoginRecItem[]
}

const PROTECTED_OS_USERS = new Set(['root', 'nobody', 'sync', 'shutdown', 'halt', 'www-data', 'daemon'])

export function HostSystemView({ toast }: { toast: (m: string, err?: boolean) => void }) {
  const { t } = useI18n()
  const [tab, setTab] = useHashTab<'tuning' | 'identity' | 'netfiles' | 'packages' | 'users' | 'power'>('tuning', [
    'tuning',
    'identity',
    'netfiles',
    'packages',
    'users',
    'power',
  ])

  const [tuning, setTuning] = useState<{ bbr: boolean; ip_forward: boolean; ulimit: boolean; timezone: string; swappiness: number }>(
    () => getCached<{ bbr: boolean; ip_forward: boolean; ulimit: boolean; timezone: string; swappiness: number }>('/api/v1/host/tuning') || {
      bbr: false,
      ip_forward: false,
      ulimit: true,
      timezone: 'Asia/Shanghai',
      swappiness: 60,
    },
  )
  const [sysInfo, setSysInfo] = useState<HostSystemInfo>({
    hostname: '',
    os: '',
    platform: '',
    kernel: '',
    arch: '',
    timezone: 'Asia/Shanghai',
    ntp_enabled: true,
    local_time: '',
  })
  const [netFiles, setNetFiles] = useState<{ resolv_path: string; resolv: string; hosts_path: string; hosts: string }>({
    resolv_path: '/etc/resolv.conf',
    resolv: '',
    hosts_path: '/etc/hosts',
    hosts: '',
  })
  const [powerConfirm, setPowerConfirm] = useState<'reboot' | 'poweroff' | null>(null)

  // Packages state
  const [pkgMode, setPkgMode] = useState<'upgradable' | 'installed' | 'search'>('upgradable')
  const [pkgQ, setPkgQ] = useState('')
  const [pkgResp, setPkgResp] = useState<PackageResp | null>(null)
  const [pkgLoading, setPkgLoading] = useState(false)
  const [pkgConfirm, setPkgConfirm] = useState<{ action: 'remove' | 'upgrade_all'; pkg?: string } | null>(null)

  // Users & Groups state
  const [usersOv, setUsersOv] = useState<UsersOverviewResp | null>(null)
  const [usersLoading, setUsersLoading] = useState(false)
  const [showSysUsers, setShowSysUsers] = useState(false)
  const [userSubTab, setUserSubTab] = useState<'logins' | 'groups'>('logins')
  const [createUserModal, setCreateUserModal] = useState(false)
  const [nuName, setNuName] = useState('')
  const [nuPass, setNuPass] = useState('')
  const [nuComment, setNuComment] = useState('')
  const [nuShell, setNuShell] = useState('/bin/bash')
  const [nuSudo, setNuSudo] = useState(false)
  const [editUserTarget, setEditUserTarget] = useState<OSUserItem | null>(null)
  const [euPass, setEuPass] = useState('')
  const [euShell, setEuShell] = useState('/bin/bash')
  const [euSudo, setEuSudo] = useState(false)
  const [euLocked, setEuLocked] = useState(false)
  const [delUserTarget, setDelUserTarget] = useState<OSUserItem | null>(null)
  const [delUserRemoveHome, setDelUserRemoveHome] = useState(false)

  const loadPackages = async (m = pkgMode, qStr = pkgQ) => {
    if (m === 'search' && qStr.trim().length < 2) {
      toast(t('搜索软件包至少需要 2 个字符', 'Search requires >= 2 characters'), true)
      return
    }
    setPkgLoading(true)
    try {
      const qs = new URLSearchParams({ mode: m })
      if (qStr.trim()) qs.set('q', qStr.trim())
      const res = await api<PackageResp>(`/api/v1/host/packages?${qs.toString()}`)
      setPkgResp(res)
    } catch {
      // handled globally
    } finally {
      setPkgLoading(false)
    }
  }

  const loadUsers = async () => {
    setUsersLoading(true)
    try {
      const res = await api<UsersOverviewResp>('/api/v1/host/users')
      setUsersOv(res)
    } catch {
      // handled globally
    } finally {
      setUsersLoading(false)
    }
  }

  const runPkgAction = async (action: string, pkg = '', confirm = false) => {
    await api('/api/v1/host/packages/action', {
      method: 'POST',
      confirm,
      body: JSON.stringify({ action, package: pkg }),
    })
    toast(t('已提交软件包任务 ({act})', 'Package task started ({act})', { act: action }))
  }

  const load = async () => {
    const [tu, sy, nf] = await Promise.all([
      api<typeof tuning>('/api/v1/host/tuning').catch(() => null),
      api<HostSystemInfo>('/api/v1/host/system').catch(() => null),
      api<typeof netFiles>('/api/v1/host/network-files').catch(() => null),
    ])
    if (tu) setTuning({ ...tu, swappiness: tu.swappiness ?? 60 })
    if (sy) setSysInfo(sy)
    if (nf) setNetFiles(nf)
  }

  useEffect(() => {
    load()
    const onNode = () => {
      load()
      setPkgResp(null)
      setUsersOv(null)
      if (tab === 'packages') loadPackages()
      if (tab === 'users') loadUsers()
    }
    const onTaskDone = () => {
      if (tab === 'packages') loadPackages()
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
    if (tab === 'packages' && !pkgResp && pkgMode !== 'search') {
      loadPackages()
    }
    if (tab === 'users' && !usersOv) {
      loadUsers()
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [tab])

  return (
    <PageShell>
      <PageToolbar>
        <HeroTabs
          value={tab}
          onChange={(k) => setTab(k as typeof tab)}
          items={[
            { key: 'tuning', label: t('内核调优', 'Kernel Tuning') },
            { key: 'identity', label: t('主机名 & 时间', 'Hostname & Time') },
            { key: 'netfiles', label: t('系统 DNS & Hosts', 'DNS & Hosts') },
            { key: 'packages', label: t('软件包', 'Packages') },
            { key: 'users', label: t('用户与组', 'Users & Groups') },
            { key: 'power', label: t('电源控制', 'Power Control') },
          ]}
        />
      </PageToolbar>

      {tab === 'tuning' && (
        <div className="flex-1 min-h-0 grid grid-cols-1 lg:grid-cols-2 gap-3">
          <ViewportCard
            className="min-h-[280px] lg:min-h-0"
            bodyClassName="p-4 sm:p-5 space-y-3"
            header={<span className="font-semibold text-[12px]">{t('单机内核参数调优 (随顶栏所选节点)', 'Host Kernel Tuning (Active Node)')}</span>}
          >
            <div className="flex items-center justify-between panel-surface p-3">
              <span className="text-[12px] font-medium">{t('TCP BBR + FQ 队列拥塞控制', 'TCP BBR + FQ Congestion Control')}</span>
              <HeroSwitch checked={tuning.bbr} onChange={(checked) => setTuning({ ...tuning, bbr: checked })} />
            </div>
            <div className="flex items-center justify-between panel-surface p-3">
              <span className="text-[12px] font-medium">{t('IPv4 路由转发 (net.ipv4.ip_forward = 1)', 'IPv4 Forwarding (net.ipv4.ip_forward = 1)')}</span>
              <HeroSwitch checked={tuning.ip_forward} onChange={(checked) => setTuning({ ...tuning, ip_forward: checked })} />
            </div>
            <div className="flex items-center justify-between panel-surface p-3">
              <span className="text-[12px] font-medium">{t('高并发文件句柄优化 (fs.file-max = 1048576)', 'High Concurrency File Descriptors')}</span>
              <HeroSwitch checked={tuning.ulimit} onChange={(checked) => setTuning({ ...tuning, ulimit: checked })} />
            </div>
            <div className="flex items-center justify-between panel-surface p-3 gap-3">
              <span className="text-[12px] font-medium">vm.swappiness (0-100)</span>
              <Input
                type="number"
                min={0}
                max={100}
                className="mono w-28 h-8"
                value={String(tuning.swappiness)}
                onChange={(e) => setTuning({ ...tuning, swappiness: Number(e.target.value) || 0 })}
              />
            </div>
            <Button
              size="sm"
              variant="primary"
              onPress={async () => {
                await api('/api/v1/host/tuning', { method: 'PUT', body: JSON.stringify(tuning) })
                toast(t('内核调优已应用', 'Kernel tuning applied'))
              }}
            >
              {t('应用内核调优', 'Apply Kernel Tuning')}
            </Button>
          </ViewportCard>

          <ViewportCard
            className="min-h-[240px] lg:min-h-0"
            bodyClassName="p-4 sm:p-5 space-y-2.5 text-[12px] mono"
            header={<span className="font-semibold text-[12px]">{t('CLI 救援指令速查', 'CLI Rescue Commands')}</span>}
          >
            <div className="panel-surface p-2.5">panel info</div>
            <div className="panel-surface p-2.5">panel reset-password [新密码]</div>
            <div className="panel-surface p-2.5">panel reset-2fa</div>
            <div className="panel-surface p-2.5">panel reset-whitelist</div>
            <div className="panel-surface p-2.5">panel reset-blacklist [ip]</div>
            <div className="panel-surface p-2.5">panel reset-https</div>
          </ViewportCard>
        </div>
      )}

      {tab === 'identity' && (
        <ViewportCard
          bodyClassName="p-5 space-y-4 max-w-xl"
          header={<span className="font-semibold text-[12px]">{t('主机名、时区与 NTP 时间同步', 'Hostname, Timezone & NTP')}</span>}
        >
          <div className="grid grid-cols-2 gap-3 text-[11px] mono panel-surface p-3">
            <div>OS: {sysInfo.platform || sysInfo.os} ({sysInfo.arch})</div>
            <div>Kernel: {sysInfo.kernel || '-'}</div>
            <div className="col-span-2">{t('当前系统时间', 'System Time')}: {sysInfo.local_time}</div>
          </div>
          <div>
            <Label className="block text-[11px] text-[var(--text-muted)] mb-1">{t('主机名 (Hostname)', 'Hostname')}</Label>
            <Input className="mono w-full h-8" value={sysInfo.hostname} onChange={(e) => setSysInfo({ ...sysInfo, hostname: e.target.value })} />
          </div>
          <div>
            <Label className="block text-[11px] text-[var(--text-muted)] mb-1">{t('系统时区 (Timezone)', 'Timezone')}</Label>
            <div className="flex gap-2">
              <Input className="mono flex-1 h-8" value={sysInfo.timezone} onChange={(e) => setSysInfo({ ...sysInfo, timezone: e.target.value })} />
              <Button size="sm" variant="outline" onPress={() => setSysInfo({ ...sysInfo, timezone: 'Asia/Shanghai' })}>Asia/Shanghai</Button>
              <Button size="sm" variant="outline" onPress={() => setSysInfo({ ...sysInfo, timezone: 'UTC' })}>UTC</Button>
            </div>
          </div>
          <div className="flex items-center justify-between panel-surface p-3">
            <span className="text-[12px] font-medium">{t('启用 NTP 网络时间自动同步', 'Enable NTP Time Sync')}</span>
            <HeroSwitch checked={sysInfo.ntp_enabled} onChange={(checked) => setSysInfo({ ...sysInfo, ntp_enabled: checked })} />
          </div>
          <Button
            size="sm"
            variant="primary"
            onPress={async () => {
              const updated = await api<HostSystemInfo>('/api/v1/host/system', {
                method: 'PUT',
                body: JSON.stringify({ hostname: sysInfo.hostname, timezone: sysInfo.timezone, ntp_enabled: sysInfo.ntp_enabled }),
              })
              setSysInfo(updated)
              toast(t('主机系统设置已更新', 'Host system settings updated'))
            }}
          >
            {t('保存主机配置', 'Save Host Settings')}
          </Button>
        </ViewportCard>
      )}

      {tab === 'netfiles' && (
        <div className="flex-1 min-h-0 grid grid-cols-1 lg:grid-cols-2 gap-3">
          <ViewportCard
            className="min-h-[280px] lg:min-h-0"
            bodyClassName="flex flex-col overflow-hidden"
            header={
              <>
                <span className="font-semibold text-[12px] mono">{netFiles.resolv_path}</span>
                <div className="flex gap-1.5">
                  <Button
                    size="sm"
                    variant="outline"
                    onPress={() => setNetFiles({ ...netFiles, resolv: 'nameserver 1.1.1.1\nnameserver 8.8.8.8\n' })}
                  >
                    1.1.1.1 / 8.8.8.8
                  </Button>
                  <Button
                    size="sm"
                    variant="outline"
                    onPress={() => setNetFiles({ ...netFiles, resolv: 'nameserver 223.5.5.5\nnameserver 119.29.29.29\n' })}
                  >
                    223.5.5.5
                  </Button>
                  <Button
                    size="sm"
                    variant="primary"
                    onPress={async () => {
                      await api('/api/v1/host/network-files', {
                        method: 'PUT',
                        body: JSON.stringify({ kind: 'resolv', content: netFiles.resolv }),
                      })
                      toast(t('resolv.conf 已保存（并生成历史快照）', 'resolv.conf saved'))
                    }}
                  >
                    {t('保存')}
                  </Button>
                </div>
              </>
            }
          >
            <TextArea
              aria-label="resolv.conf"
              spellCheck={false}
              className="flex-1 w-full h-full mono text-[12px] leading-relaxed p-4 border-0 rounded-none resize-none bg-transparent shadow-none outline-none"
              value={netFiles.resolv}
              onChange={(e) => setNetFiles({ ...netFiles, resolv: e.target.value })}
            />
          </ViewportCard>

          <ViewportCard
            className="min-h-[280px] lg:min-h-0"
            bodyClassName="flex flex-col overflow-hidden"
            header={
              <>
                <span className="font-semibold text-[12px] mono">{netFiles.hosts_path}</span>
                <Button
                  size="sm"
                  variant="primary"
                  onPress={async () => {
                    await api('/api/v1/host/network-files', {
                      method: 'PUT',
                      body: JSON.stringify({ kind: 'hosts', content: netFiles.hosts }),
                    })
                    toast(t('/etc/hosts 已保存（并生成历史快照）', 'hosts saved'))
                  }}
                >
                  {t('保存')}
                </Button>
              </>
            }
          >
            <TextArea
              aria-label="hosts"
              spellCheck={false}
              className="flex-1 w-full h-full mono text-[12px] leading-relaxed p-4 border-0 rounded-none resize-none bg-transparent shadow-none outline-none"
              value={netFiles.hosts}
              onChange={(e) => setNetFiles({ ...netFiles, hosts: e.target.value })}
            />
          </ViewportCard>
        </div>
      )}

      {tab === 'packages' && (
        <div className="flex-1 min-h-0 flex flex-col gap-3">
          <div className="shrink-0 flex flex-wrap items-center justify-between gap-2">
            <div className="flex flex-wrap items-center gap-2">
              <Chip size="sm" variant="soft" className="mono">
                {pkgResp?.manager || 'pkg'} · {t('可升级', 'Upgradable')}: {pkgResp?.upgradable_count ?? 0}
              </Chip>
              <HeroTabs
                variant="secondary"
                value={pkgMode}
                onChange={(k) => {
                  const next = k as typeof pkgMode
                  setPkgMode(next)
                  if (next !== 'search') loadPackages(next, pkgQ)
                }}
                items={[
                  { key: 'upgradable', label: t('可更新', 'Upgradable') },
                  { key: 'installed', label: t('已安装', 'Installed') },
                  { key: 'search', label: t('搜索安装', 'Search') },
                ]}
              />
              <Input
                className="mono h-8 w-48"
                placeholder={pkgMode === 'search' ? t('包名 (>=2 字符)...', 'Package name...') : t('过滤包名/描述...', 'Filter...')}
                value={pkgQ}
                onChange={(e) => setPkgQ(e.target.value)}
                onKeyDown={(e) => e.key === 'Enter' && loadPackages(pkgMode, pkgQ)}
              />
              <Button size="sm" variant="outline" isDisabled={pkgLoading} onPress={() => loadPackages(pkgMode, pkgQ)}>
                {t('查询', 'Query')}
              </Button>
            </div>
            <div className="flex flex-wrap items-center gap-2">
              <Button size="sm" variant="outline" onPress={() => runPkgAction('refresh', '', true)}>
                {t('刷新软件源', 'Refresh Index')}
              </Button>
              <Button
                size="sm"
                variant="primary"
                isDisabled={(pkgResp?.upgradable_count ?? 0) === 0}
                onPress={() => setPkgConfirm({ action: 'upgrade_all' })}
              >
                {t('全部升级', 'Upgrade All')}
              </Button>
            </div>
          </div>

          {pkgLoading && !pkgResp ? (
            <LoadingCard rows={6} />
          ) : (
            <ViewportCard>
              <div className="table-wrap">
                <table className="panel-table">
                  <thead>
                    <tr>
                      <th>{t('软件包', 'Package')}</th>
                      <th>{t('当前版本', 'Version')}</th>
                      <th>{t('可用版本', 'Candidate')}</th>
                      <th>{t('架构', 'Arch')}</th>
                      <th>{t('摘要', 'Description')}</th>
                      <th className="text-right">{t('操作')}</th>
                    </tr>
                  </thead>
                  <tbody>
                    {(!pkgResp?.items || pkgResp.items.length === 0) && (
                      <tr>
                        <td colSpan={6} className="text-center text-[var(--text-subtle)] py-12">
                          {pkgMode === 'search'
                            ? t('输入至少 2 个字符并点击「查询」搜索系统软件源', 'Enter >= 2 chars and click Query')
                            : t('暂无符合条件的软件包', 'No packages')}
                        </td>
                      </tr>
                    )}
                    {(pkgResp?.items || []).map((p) => (
                      <tr key={`${p.name}-${p.arch}`}>
                        <td className="mono font-medium">{p.name}</td>
                        <td className="mono text-[11px] text-[var(--text-muted)]">{p.version || '-'}</td>
                        <td className="mono text-[11px]">{p.new_version || '-'}</td>
                        <td className="mono text-[11px] text-[var(--text-muted)]">{p.arch || '-'}</td>
                        <td className="text-[11px] text-[var(--text-muted)] max-w-md truncate" title={p.description}>
                          {p.description || '-'}
                        </td>
                        <td className="text-right whitespace-nowrap">
                          <div className="inline-flex items-center gap-1">
                            {p.status === 'upgradable' && (
                              <Button size="sm" variant="primary" onPress={() => runPkgAction('upgrade', p.name, true)}>
                                {t('升级', 'Upgrade')}
                              </Button>
                            )}
                            {p.status === 'available' ? (
                              <Button size="sm" variant="primary" onPress={() => runPkgAction('install', p.name, true)}>
                                {t('安装', 'Install')}
                              </Button>
                            ) : (
                              <Button size="sm" variant="outline" onPress={() => setPkgConfirm({ action: 'remove', pkg: p.name })}>
                                {t('卸载', 'Remove')}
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
        </div>
      )}

      {tab === 'users' && (
        <div className="flex-1 min-h-0 flex flex-col gap-3">
          <div className="shrink-0 flex flex-wrap items-center justify-between gap-2">
            <HeroCheckbox
              checked={showSysUsers}
              onChange={setShowSysUsers}
              label={t('显示系统用户 (UID < 1000)', 'Show system users (UID < 1000)')}
            />
            <div className="flex items-center gap-2">
              <Button size="sm" variant="outline" isDisabled={usersLoading} onPress={loadUsers}>
                {t('刷新')}
              </Button>
              <Button
                size="sm"
                variant="primary"
                onPress={() => {
                  setNuName('')
                  setNuPass('')
                  setNuComment('')
                  setNuShell('/bin/bash')
                  setNuSudo(false)
                  setCreateUserModal(true)
                }}
              >
                {t('+ 新建用户', '+ New User')}
              </Button>
            </div>
          </div>

          <div className="flex-1 min-h-0 grid grid-cols-1 xl:grid-cols-3 gap-3">
            <ViewportCard className="xl:col-span-2 min-h-[260px] xl:min-h-0">
              <div className="table-wrap">
                <table className="panel-table">
                  <thead>
                    <tr>
                      <th>{t('用户名', 'User')}</th>
                      <th>UID/GID</th>
                      <th>{t('家目录', 'Home')}</th>
                      <th>Shell</th>
                      <th>{t('权限 / 组', 'Groups')}</th>
                      <th className="text-right">{t('操作')}</th>
                    </tr>
                  </thead>
                  <tbody>
                    {(usersOv?.users || [])
                      .filter((u) => showSysUsers || !u.is_system)
                      .map((u) => (
                        <tr key={u.username}>
                          <td className="mono font-medium">
                            <div className="inline-flex items-center gap-1.5">
                              <span>{u.username}</span>
                              {u.locked && (
                                <Chip size="sm" variant="soft" color="warning" className="mono text-[9px]">
                                  {t('已锁定', 'Locked')}
                                </Chip>
                              )}
                            </div>
                          </td>
                          <td className="mono text-[11px]">
                            {u.uid}:{u.gid}
                          </td>
                          <td className="mono text-[11px] text-[var(--text-muted)]">{u.home}</td>
                          <td className="mono text-[11px]">{u.shell}</td>
                          <td>
                            <div className="flex flex-wrap items-center gap-1">
                              {u.is_sudo && (
                                <Chip size="sm" variant="soft" color="success" className="mono text-[9px]">
                                  sudo
                                </Chip>
                              )}
                              <span className="mono text-[10px] text-[var(--text-subtle)]">{(u.groups || []).join(', ')}</span>
                            </div>
                          </td>
                          <td className="text-right whitespace-nowrap">
                            <div className="inline-flex items-center gap-1">
                              <Button
                                size="sm"
                                variant="outline"
                                onPress={() => {
                                  setEditUserTarget(u)
                                  setEuPass('')
                                  setEuShell(u.shell || '/bin/bash')
                                  setEuSudo(u.is_sudo)
                                  setEuLocked(u.locked)
                                }}
                              >
                                {t('编辑', 'Edit')}
                              </Button>
                              {!PROTECTED_OS_USERS.has(u.username) && (
                                <Button
                                  size="sm"
                                  variant="outline"
                                  onPress={() => {
                                    setDelUserRemoveHome(false)
                                    setDelUserTarget(u)
                                  }}
                                >
                                  {t('删除')}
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

            <ViewportCard
              className="min-h-[240px] xl:min-h-0"
              header={
                <HeroTabs
                  variant="secondary"
                  value={userSubTab}
                  onChange={(k) => setUserSubTab(k as typeof userSubTab)}
                  items={[
                    { key: 'logins', label: t('登录记录', 'Logins') },
                    { key: 'groups', label: `${t('用户组', 'Groups')} (${usersOv?.groups?.length || 0})` },
                  ]}
                />
              }
            >
              {userSubTab === 'logins' ? (
                <div className="p-3 space-y-3 text-[11px] mono">
                  <div>
                    <div className="text-[var(--text-muted)] mb-1 font-sans font-semibold">{t('当前在线 (who)', 'Active (who)')}</div>
                    {(!usersOv?.active_logins || usersOv.active_logins.length === 0) && (
                      <div className="text-[var(--text-subtle)]">-</div>
                    )}
                    {(usersOv?.active_logins || []).map((lg, idx) => (
                      <div key={idx} className="panel-surface p-2 mb-1">
                        {lg.user} · {lg.tty} · {lg.from} · {lg.time}
                      </div>
                    ))}
                  </div>
                  <div>
                    <div className="text-[var(--text-muted)] mb-1 font-sans font-semibold">{t('最近登录 (last)', 'Recent (last)')}</div>
                    {(!usersOv?.recent_logins || usersOv.recent_logins.length === 0) && (
                      <div className="text-[var(--text-subtle)]">-</div>
                    )}
                    {(usersOv?.recent_logins || []).map((lg, idx) => (
                      <div key={idx} className="border-b border-[var(--border)] py-1 last:border-none truncate" title={lg.raw}>
                        {lg.user} · {lg.from} · {lg.time}
                      </div>
                    ))}
                  </div>
                </div>
              ) : (
                <div className="table-wrap">
                  <table className="panel-table">
                    <thead>
                      <tr>
                        <th>{t('组名', 'Group')}</th>
                        <th>GID</th>
                        <th>{t('成员', 'Members')}</th>
                      </tr>
                    </thead>
                    <tbody>
                      {(usersOv?.groups || []).map((g) => (
                        <tr key={g.name}>
                          <td className="mono font-medium">{g.name}</td>
                          <td className="mono">{g.gid}</td>
                          <td className="mono text-[11px] text-[var(--text-muted)]">{(g.members || []).join(', ') || '-'}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
            </ViewportCard>
          </div>
        </div>
      )}

      {tab === 'power' && (
        <ViewportCard bodyClassName="p-5 space-y-4 max-w-xl" header={<span className="font-semibold text-[12px]">{t('主机电源操作', 'Host Power Actions')}</span>}>
          <Card className="bg-[var(--surface-2)] border border-[var(--border)] rounded-xl p-4 text-[12px] text-[var(--text-muted)]">
            {t('请谨慎执行关机或重启操作。远程受控节点失联期间将无法通过面板唤醒，只能通过服务商控制台恢复供电。', 'Be careful with host power actions. Powered-off remote hosts cannot be woken by Panel.')}
          </Card>
          <div className="flex flex-wrap gap-3">
            <Button size="sm" variant="primary" onPress={() => setPowerConfirm('reboot')}>
              {t('安全重启主机 (reboot)', 'Reboot Host')}
            </Button>
            <Button size="sm" variant="danger" onPress={() => setPowerConfirm('poweroff')}>
              {t('关闭主机电源 (poweroff)', 'Poweroff Host')}
            </Button>
          </div>
        </ViewportCard>
      )}

      <ConfirmDialog
        open={!!pkgConfirm}
        danger
        title={pkgConfirm?.action === 'upgrade_all' ? t('确认全部升级系统软件包', 'Confirm Upgrade All') : t('确认卸载软件包', 'Confirm Remove Package')}
        message={
          pkgConfirm?.action === 'upgrade_all'
            ? t('确认升级当前节点全部可更新软件包？可在右侧任务抽屉实时观察日志。', 'Upgrade all upgradable packages on active node?')
            : t('确认卸载软件包 {pkg}？', 'Remove package {pkg}?', { pkg: pkgConfirm?.pkg || '' })
        }
        onCancel={() => setPkgConfirm(null)}
        onConfirm={async () => {
          const target = pkgConfirm
          setPkgConfirm(null)
          if (!target) return
          await runPkgAction(target.action, target.pkg || '', true)
        }}
      />

      {createUserModal && (
        <Modal title={t('新建 Linux 系统用户', 'New Linux User')} onClose={() => setCreateUserModal(false)} widthClass="max-w-md">
          <div className="space-y-3">
            <Input className="mono h-8 w-full" placeholder={t('用户名 (小写字母/数字/下划线)', 'Username')} value={nuName} onChange={(e) => setNuName(e.target.value)} />
            <Input type="password" className="mono h-8 w-full" placeholder={t('初始密码 (可选)', 'Password (optional)')} value={nuPass} onChange={(e) => setNuPass(e.target.value)} />
            <Input className="h-8 w-full" placeholder={t('备注 / 全名 (可选)', 'Comment (optional)')} value={nuComment} onChange={(e) => setNuComment(e.target.value)} />
            <Input className="mono h-8 w-full" placeholder="/bin/bash" value={nuShell} onChange={(e) => setNuShell(e.target.value)} />
            <HeroSwitch checked={nuSudo} onChange={setNuSudo} label={t('授予 sudo 管理员组权限', 'Grant sudo privileges')} />
            <Button
              size="sm"
              variant="primary"
              fullWidth
              isDisabled={!nuName.trim()}
              onPress={async () => {
                await api('/api/v1/host/users', {
                  method: 'POST',
                  body: JSON.stringify({
                    username: nuName.trim(),
                    password: nuPass,
                    comment: nuComment.trim(),
                    shell: nuShell.trim() || '/bin/bash',
                    sudo: nuSudo,
                  }),
                })
                toast(t('系统用户已创建', 'User created'))
                setCreateUserModal(false)
                loadUsers()
              }}
            >
              {t('创建用户', 'Create User')}
            </Button>
          </div>
        </Modal>
      )}

      {editUserTarget && (
        <Modal title={`${t('编辑系统用户', 'Edit User')} · ${editUserTarget.username}`} onClose={() => setEditUserTarget(null)} widthClass="max-w-md">
          <div className="space-y-3">
            <Input type="password" className="mono h-8 w-full" placeholder={t('新密码 (留空不修改)', 'New password (optional)')} value={euPass} onChange={(e) => setEuPass(e.target.value)} />
            <Input className="mono h-8 w-full" placeholder="/bin/bash" value={euShell} onChange={(e) => setEuShell(e.target.value)} />
            {editUserTarget.username !== 'root' && (
              <HeroSwitch checked={euSudo} onChange={setEuSudo} label={t('加入 sudo 权限组', 'Member of sudo')} />
            )}
            {!PROTECTED_OS_USERS.has(editUserTarget.username) && (
              <HeroSwitch checked={euLocked} onChange={setEuLocked} label={t('锁定账户登录 (usermod -L)', 'Lock account')} />
            )}
            <Button
              size="sm"
              variant="primary"
              fullWidth
              onPress={async () => {
                await api(`/api/v1/host/users/${encodeURIComponent(editUserTarget.username)}`, {
                  method: 'PUT',
                  body: JSON.stringify({
                    password: euPass,
                    shell: euShell.trim(),
                    sudo: editUserTarget.username === 'root' ? undefined : euSudo,
                    locked: PROTECTED_OS_USERS.has(editUserTarget.username) ? undefined : euLocked,
                  }),
                })
                toast(t('用户配置已更新', 'User updated'))
                setEditUserTarget(null)
                loadUsers()
              }}
            >
              {t('保存变更', 'Save Changes')}
            </Button>
          </div>
        </Modal>
      )}

      {delUserTarget && (
        <Modal title={t('删除 Linux 系统用户', 'Delete Linux User')} onClose={() => setDelUserTarget(null)} widthClass="max-w-sm">
          <div className="space-y-3">
            <p className="text-[12px] text-[var(--text-muted)]">
              {t('确认删除宿主机用户 {u}？此操作不可逆。', 'Delete OS user {u}? This cannot be undone.', { u: delUserTarget.username })}
            </p>
            <HeroCheckbox checked={delUserRemoveHome} onChange={setDelUserRemoveHome} label={t('同时删除家目录 (-r)', 'Also remove home directory (-r)')} />
            <div className="flex justify-end gap-2">
              <Button size="sm" variant="outline" onPress={() => setDelUserTarget(null)}>
                {t('取消')}
              </Button>
              <Button
                size="sm"
                variant="danger"
                onPress={async () => {
                  await api(`/api/v1/host/users/${encodeURIComponent(delUserTarget.username)}?remove_home=${delUserRemoveHome ? '1' : '0'}`, {
                    method: 'DELETE',
                    confirm: true,
                  })
                  toast(t('用户已删除', 'User deleted'))
                  setDelUserTarget(null)
                  loadUsers()
                }}
              >
                {t('确认删除', 'Delete User')}
              </Button>
            </div>
          </div>
        </Modal>
      )}

      <ConfirmDialog
        open={!!powerConfirm}
        danger
        title={powerConfirm === 'poweroff' ? t('确认关闭主机电源', 'Confirm Poweroff') : t('确认重启主机', 'Confirm Reboot')}
        message={
          powerConfirm === 'poweroff'
            ? t('确认立即关闭当前所选节点的操作系统电源？', 'Power off the active node now?')
            : t('确认立即重启当前所选节点的操作系统？', 'Reboot the active node now?')
        }
        onCancel={() => setPowerConfirm(null)}
        onConfirm={async () => {
          const act = powerConfirm
          setPowerConfirm(null)
          if (!act) return
          const res = await api<{ message: string }>('/api/v1/host/power', {
            method: 'POST',
            confirm: true,
            body: JSON.stringify({ action: act }),
          })
          toast(res?.message || t('指令已发送', 'Command sent'))
        }}
      />
    </PageShell>
  )
}
