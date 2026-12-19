import { useEffect, useState } from 'react'
import { Button, Card, Input, Label } from '@heroui/react'
import { api, fmtBytes, getCached } from '../lib/api'
import { useI18n } from '../lib/i18n'
import { useHashTab } from '../lib/nav'
import {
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
  useConfirmDialog,
} from '../components/UiPrimitives'

interface MountInfo {
  device: string
  mountpoint: string
  fstype: string
  total: number
  used: number
  free: number
  used_percent: number
}

interface DirUsage {
  path: string
  size: number
}

interface CleanItem {
  id: string
  name: string
  path: string
  size: number
  checked: boolean
}

interface SmartDisk {
  device: string
  model: string
  size: string
  disk_type: string
  health: string
  temp_c: number
  power_on_hours: number
  wear_pct: number
  smartctl_ok: boolean
  raw_output: string
}

interface RemoteMount {
  id: string
  name: string
  mount_type: 'nfs' | 'smb' | 'rclone'
  source_uri: string
  mount_point: string
  auto_mount: boolean
  mounted: boolean
}

interface FstabEntry {
  line_no: number
  device: string
  mountpoint: string
  fstype: string
  options: string
  dump: string
  pass: string
  managed: boolean
}

interface BlockDevice {
  name: string
  path: string
  uuid: string
  fstype: string
  size: string
  mountpoint: string
  label: string
}

interface FstabOverview {
  path: string
  entries: FstabEntry[]
  devices: BlockDevice[]
}

const PROTECTED_FSTAB_MPS = new Set(['/', '/boot', '/boot/efi'])

export function DisksView({ toast, role = 'admin' }: { toast: (m: string, err?: boolean) => void; role?: 'admin' | 'viewer' }) {
  const isViewer = role === 'viewer'
  const { t } = useI18n()
  const { confirm, confirmDialog } = useConfirmDialog()
  const [tab, setTab] = useHashTab<'overview' | 'smart' | 'remotes' | 'fstab'>('overview', [
    'overview',
    'smart',
    'remotes',
    'fstab',
  ])
  const cachedMounts = getCached<{ mounts: MountInfo[]; swap_active: boolean; swap_label: string }>('/api/v1/disks/mounts')
  const [loaded, setLoaded] = useState(() => Boolean(cachedMounts))
  const [mounts, setMounts] = useState<MountInfo[]>(() => cachedMounts?.mounts || [])
  const [swapActive, setSwapActive] = useState(() => cachedMounts?.swap_active ?? false)
  const [swapLabel, setSwapLabel] = useState(() => cachedMounts?.swap_label || '')
  const [swapSize, setSwapSize] = useState(2)
  const [analyzePath, setAnalyzePath] = useState('/')
  const [dirs, setDirs] = useState<DirUsage[]>([])
  const [garbage, setGarbage] = useState<CleanItem[]>([])

  const [smartDisks, setSmartDisks] = useState<SmartDisk[]>([])
  const [hasSmartctl, setHasSmartctl] = useState(true)
  const [installingSmart, setInstallingSmart] = useState(false)
  const [refreshingSmart, setRefreshingSmart] = useState(false)
  const [rawSmart, setRawSmart] = useState<SmartDisk | null>(null)

  const [remotes, setRemotes] = useState<RemoteMount[]>([])
  const [remModal, setRemModal] = useState(false)
  const [remName, setRemName] = useState('')
  const [remType, setRemType] = useState<'nfs' | 'smb' | 'rclone'>('nfs')
  const [remSrc, setRemSrc] = useState('')
  const [remPoint, setRemPoint] = useState('/mnt/remote')
  const [remOpts, setRemOpts] = useState('')

  const [fstabOv, setFstabOv] = useState<FstabOverview | null>(null)
  const [fstabModal, setFstabModal] = useState(false)
  const [fsDevice, setFsDevice] = useState('')
  const [fsMP, setFsMP] = useState('/mnt/data')
  const [fsType, setFsType] = useState('ext4')
  const [fsOpts, setFsOpts] = useState('defaults,nofail')
  const [fsDump, setFsDump] = useState('0')
  const [fsPass, setFsPass] = useState('2')
  const [fsDelLine, setFsDelLine] = useState<FstabEntry | null>(null)
  const [fsMountConfirm, setFsMountConfirm] = useState(false)

  const load = async () => {
    try {
      const mRes = await api<{ mounts: MountInfo[]; swap_active: boolean; swap_label: string }>('/api/v1/disks/mounts')
      setMounts(mRes.mounts || [])
      setSwapActive(mRes.swap_active)
      setSwapLabel(mRes.swap_label)
      setLoaded(true)
      const [gList, smRes, remRes, fsRes] = await Promise.all([
        isViewer ? Promise.resolve([]) : api<CleanItem[]>('/api/v1/disks/clean/scan', { method: 'POST', silentError: true }).catch(() => []),
        api<{ smartctl_installed: boolean; items: SmartDisk[] }>('/api/v1/disks/smart', { silentError: true }).catch(() => null),
        isViewer ? Promise.resolve([]) : api<RemoteMount[]>('/api/v1/disks/remotes', { silentError: true }).catch(() => []),
        isViewer ? Promise.resolve(null) : api<FstabOverview>('/api/v1/disks/fstab', { silentError: true }).catch(() => null),
      ])
      setGarbage(gList || [])
      if (smRes) {
        setHasSmartctl(smRes.smartctl_installed)
        setSmartDisks(smRes.items || [])
      }
      setRemotes(remRes || [])
      if (fsRes) setFstabOv(fsRes)
    } catch (e) {
      setLoaded(true)
      toast(e instanceof Error ? e.message : String(e), true)
    }
  }

  useEffect(() => {
    if (isViewer && (tab === 'remotes' || tab === 'fstab')) {
      setTab('overview')
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [isViewer, tab])

  useEffect(() => {
    load()
    const onNode = () => load()
    const onTaskDone = () => {
      setInstallingSmart(false)
      load()
    }
    window.addEventListener('panel:node-changed', onNode)
    window.addEventListener('panel:task-finished', onTaskDone)
    return () => {
      window.removeEventListener('panel:node-changed', onNode)
      window.removeEventListener('panel:task-finished', onTaskDone)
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
            { key: 'overview', label: t('分区 & 清理', 'Partitions & Cleaner') },
            { key: 'smart', label: t('S.M.A.R.T. 健康', 'S.M.A.R.T. Health') },
            ...(isViewer
              ? []
              : [
                  { key: 'remotes', label: t('远程挂载 (NFS/SMB/Rclone)', 'Remote Mounts') },
                  { key: 'fstab', label: t('fstab 自动挂载', 'fstab Auto-Mount') },
                ]),
          ]}
        />
        {tab === 'remotes' && !isViewer && (
          <Button size="sm" variant="primary" onPress={() => setRemModal(true)}>
            {t('+ 新增远程挂载', '+ Add Remote Mount')}
          </Button>
        )}
        {tab === 'fstab' && !isViewer && (
          <div className="flex flex-wrap items-center gap-2">
            <Button
              size="sm"
              variant="outline"
              onPress={async () => {
                const res = await api<{ output: string }>('/api/v1/disks/fstab/verify', { method: 'POST' })
                toast(res.output || 'mount -a --fake OK')
              }}
            >
              {t('校验语法 (mount -a --fake)', 'Verify')}
            </Button>
            <Button size="sm" variant="outline" onPress={() => setFsMountConfirm(true)}>
              {t('立即挂载 (mount -a)', 'Mount All')}
            </Button>
            <Button
              size="sm"
              variant="primary"
              onPress={() => {
                const firstDev = (fstabOv?.devices || []).find((d) => !d.mountpoint)
                setFsDevice(firstDev ? (firstDev.uuid ? `UUID=${firstDev.uuid}` : firstDev.path) : '')
                setFsMP('/mnt/data')
                setFsType(firstDev?.fstype || 'ext4')
                setFsOpts('defaults,nofail')
                setFsDump('0')
                setFsPass('2')
                setFstabModal(true)
              }}
            >
              {t('+ 添加挂载项', '+ Add Entry')}
            </Button>
          </div>
        )}
      </PageToolbar>

      {tab === 'overview' && (!loaded ? <LoadingCard rows={7} /> : (
      <>
      <div className="shrink-0 grid grid-cols-1 lg:grid-cols-3 gap-3">
        <Card className="bg-[var(--bg-elevated)] border border-[var(--border)] rounded-2xl p-4 lg:col-span-2 space-y-2.5 shadow-xs">
          <div className="font-semibold text-[12px]">{t('挂载分区空间', 'Mounted Partitions')}</div>
          {mounts.map((m) => (
            <div key={m.mountpoint} className="panel-surface p-2.5 space-y-1.5">
              <div className="flex items-center justify-between mono text-[12px]">
                <span className="font-semibold">
                  {m.mountpoint} <span className="text-[var(--text-subtle)] font-normal">({m.fstype})</span>
                </span>
                <span>
                  {fmtBytes(m.used)} / {fmtBytes(m.total)} ({m.used_percent.toFixed(1)}%)
                </span>
              </div>
              <HeroProgress value={m.used_percent} ariaLabel={m.mountpoint} />
            </div>
          ))}
        </Card>

        <Card className="bg-[var(--bg-elevated)] border border-[var(--border)] rounded-2xl p-4 space-y-3 shadow-xs">
          <div className="font-semibold text-[12px]">{t('虚拟内存 (Swap)', 'Virtual Memory (Swap)')}</div>
          <div className="panel-surface p-2.5 mono text-[12px]">
            {t('当前状态:', 'Status:')} <strong>{swapActive ? swapLabel : t('未开启 (0 B)', 'Disabled (0 B)')}</strong>
          </div>
          {!isViewer && (
            <div className="flex items-center gap-2">
              <div className="flex-1 min-w-0">
                <HeroSelect
                  value={String(swapSize)}
                  onChange={(v) => setSwapSize(Number(v))}
                  options={[
                    { value: '1', label: '1 GiB' },
                    { value: '2', label: '2 GiB' },
                    { value: '4', label: '4 GiB' },
                    { value: '8', label: '8 GiB' },
                  ]}
                />
              </div>
              <Button
                size="sm"
                variant="primary"
                onPress={async () => {
                  const res = await api<{ message: string }>('/api/v1/disks/swap', {
                    method: 'POST',
                    body: JSON.stringify({ action: 'create', size_gb: swapSize }),
                  })
                  toast(res.message || t('Swap 已创建激活', 'Swap enabled'))
                  load()
                }}
              >
                {t('一键启用 Swap', 'Enable Swap')}
              </Button>
            </div>
          )}
          {!isViewer && swapActive && (
            <Button
              size="sm"
              variant="outline"
              fullWidth
              onPress={async () => {
                const res = await api<{ message: string }>('/api/v1/disks/swap', {
                  method: 'POST',
                  body: JSON.stringify({ action: 'remove' }),
                })
                toast(res.message || t('Swap 已卸载移除', 'Swap removed'))
                load()
              }}
            >
              {t('移除 /swapfile', 'Remove /swapfile')}
            </Button>
          )}
        </Card>
      </div>

      <div className="flex-1 min-h-0 grid grid-cols-1 lg:grid-cols-2 gap-3">
        <ViewportCard
          className="min-h-[260px] lg:min-h-0"
          bodyClassName="p-3.5 space-y-1"
          header={
            <>
              <span className="font-semibold text-[12px]">{t('大目录空间透视', 'Directory Analyzer')}</span>
              <div className="flex gap-1.5 w-full sm:w-auto">
                <Input className="mono h-7 flex-1 sm:w-44" value={analyzePath} onChange={(e) => setAnalyzePath(e.target.value)} />
                <Button
                  size="sm"
                  variant="primary"
                  onPress={async () => {
                    const res = await api<DirUsage[]>(`/api/v1/disks/analyze?path=${encodeURIComponent(analyzePath)}`)
                    setDirs(res || [])
                  }}
                >
                  {t('分析')}
                </Button>
              </div>
            </>
          }
        >
          {dirs.length === 0 && (
            <div className="text-center text-[var(--text-subtle)] py-12 mono text-[11px]">
              {t('输入路径后点击「分析」查看目录空间占用排行', 'Enter a path and click Analyze')}
            </div>
          )}
          {dirs.map((d) => (
            <div key={d.path} className="flex items-center justify-between mono text-[12px] py-1.5 border-b border-[var(--border)] last:border-none">
              <button className="hover:underline cursor-pointer truncate text-left" onClick={() => setAnalyzePath(d.path)}>
                {d.path}
              </button>
              <span className="shrink-0 font-medium">{fmtBytes(d.size)}</span>
            </div>
          ))}
        </ViewportCard>

        <ViewportCard
          className="min-h-[260px] lg:min-h-0"
          bodyClassName="p-3.5 space-y-2"
          header={
            <>
              <span className="font-semibold text-[12px]">{t('垃圾清理扫描 (apt / journal / 回收站 / 日志)', 'Junk Cleaner')}</span>
              {!isViewer && (
                <Button
                  size="sm"
                  variant="primary"
                  onPress={async () => {
                    const ids = garbage.filter((g) => g.checked).map((g) => g.id)
                    const res = await api<{ freed_bytes: number }>('/api/v1/disks/clean/execute', {
                      method: 'POST',
                      body: JSON.stringify({ ids }),
                    })
                    toast(t('已安全释放 {size}', 'Safely freed {size}', { size: fmtBytes(res.freed_bytes) }))
                    load()
                  }}
                >
                  {t('一键清理勾选项', 'Clean Selected')}
                </Button>
              )}
            </>
          }
        >
          {garbage.map((g) => (
            <div key={g.id} className="panel-surface p-2.5 flex items-center justify-between gap-2 text-[12px]">
              <HeroCheckbox
                checked={g.checked}
                onChange={(checked) => setGarbage((arr) => arr.map((x) => (x.id === g.id ? { ...x, checked } : x)))}
                label={
                  <span className="flex flex-wrap items-center gap-2">
                    <span>{g.name}</span>
                    <span className="mono text-[10px] text-[var(--text-subtle)]">{g.path}</span>
                  </span>
                }
              />
              <span className="mono font-medium shrink-0">{fmtBytes(g.size)}</span>
            </div>
          ))}
        </ViewportCard>
      </div>
      </>
      ))}

      {tab === 'smart' && (
        <ViewportCard
          header={
            <>
              <span className="font-semibold text-[12px]">{t('物理磁盘 S.M.A.R.T. 健康检测', 'Physical Disk S.M.A.R.T. Health')}</span>
              <div className="flex flex-wrap items-center gap-2">
                {!hasSmartctl && (
                  <>
                    <span className="mono text-[11px] text-amber-600">
                      {t('未检测到 smartctl', 'smartctl not installed')}
                    </span>
                    {!isViewer && (
                      <Button
                        size="sm"
                        variant="primary"
                        isDisabled={installingSmart}
                        onPress={async () => {
                          setInstallingSmart(true)
                          try {
                            await api('/api/v1/disks/smart/install', { method: 'POST' })
                            toast(t('已提交 smartmontools 安装任务，可在右侧任务抽屉查看进度', 'smartmontools install task started'))
                          } catch (e) {
                            setInstallingSmart(false)
                            toast(e instanceof Error ? e.message : String(e), true)
                          }
                        }}
                      >
                        {installingSmart ? t('安装中...', 'Installing...') : t('一键安装 smartmontools', 'Install smartmontools')}
                      </Button>
                    )}
                  </>
                )}
                <Button
                  size="sm"
                  variant="outline"
                  isDisabled={refreshingSmart}
                  onPress={async () => {
                    setRefreshingSmart(true)
                    try {
                      const smRes = await api<{ smartctl_installed: boolean; items: SmartDisk[] }>('/api/v1/disks/smart')
                      if (smRes) {
                        setHasSmartctl(smRes.smartctl_installed)
                        setSmartDisks(smRes.items || [])
                      }
                    } finally {
                      setRefreshingSmart(false)
                    }
                  }}
                >
                  {t('刷新', 'Refresh')}
                </Button>
              </div>
            </>
          }
        >
          <div className="table-wrap">
            <table className="panel-table">
              <thead>
                <tr>
                  <th>{t('设备', 'Device')}</th>
                  <th>{t('型号', 'Model')}</th>
                  <th>{t('类型')}</th>
                  <th>{t('容量', 'Size')}</th>
                  <th>{t('健康', 'Health')}</th>
                  <th>{t('温度', 'Temp')}</th>
                  <th>{t('通电时长', 'Power-On')}</th>
                  <th>{t('磨损', 'Wear')}</th>
                  <th className="text-right">{t('操作')}</th>
                </tr>
              </thead>
              <tbody>
                {smartDisks.length === 0 && (
                  <tr>
                    <td colSpan={9} className="text-center text-[var(--text-subtle)] py-12">
                      {t('未检测到物理块设备（部分虚拟化环境不暴露 SMART）', 'No physical block devices detected')}
                    </td>
                  </tr>
                )}
                {smartDisks.map((d) => (
                  <tr key={d.device}>
                    <td className="mono font-medium">{d.device}</td>
                    <td className="mono">{d.model}</td>
                    <td className="mono">{d.disk_type}</td>
                    <td className="mono">{d.size}</td>
                    <td className="mono">
                      <StatusDot ok={d.health === 'PASSED'} warn={d.health === 'FAILED'} /> {d.health}
                    </td>
                    <td className="mono">{d.temp_c > 0 ? `${d.temp_c}°C` : '-'}</td>
                    <td className="mono">{d.power_on_hours > 0 ? `${d.power_on_hours}h` : '-'}</td>
                    <td className="mono">{d.wear_pct > 0 ? `${d.wear_pct}%` : '-'}</td>
                    <td className="text-right">
                      {d.raw_output && (
                        <Button size="sm" variant="outline" onPress={() => setRawSmart(d)}>
                          {t('完整报告', 'Raw Report')}
                        </Button>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </ViewportCard>
      )}

      {tab === 'remotes' && !isViewer && (
        <ViewportCard>
          <div className="table-wrap">
            <table className="panel-table">
              <thead>
                <tr>
                  <th>{t('名称')}</th>
                  <th>{t('协议', 'Type')}</th>
                  <th>{t('远程源', 'Source URI')}</th>
                  <th>{t('本地挂载点', 'Mount Point')}</th>
                  <th>{t('状态')}</th>
                  <th className="text-right">{t('操作')}</th>
                </tr>
              </thead>
              <tbody>
                {remotes.length === 0 && (
                  <tr>
                    <td colSpan={6} className="text-center text-[var(--text-subtle)] py-12">
                      {t('暂无远程挂载配置', 'No remote mounts configured')}
                    </td>
                  </tr>
                )}
                {remotes.map((r) => (
                  <tr key={r.id}>
                    <td className="font-medium">{r.name}</td>
                    <td className="mono uppercase">{r.mount_type}</td>
                    <td className="mono text-[var(--text-muted)]">{r.source_uri}</td>
                    <td className="mono">{r.mount_point}</td>
                    <td className="mono">
                      <StatusDot ok={r.mounted} /> {r.mounted ? t('已挂载', 'Mounted') : t('未挂载', 'Unmounted')}
                    </td>
                    <td className="text-right whitespace-nowrap">
                      <div className="inline-flex gap-1.5">
                        <Button
                          size="sm"
                          variant={r.mounted ? 'outline' : 'primary'}
                          onPress={async () => {
                            await api(`/api/v1/disks/remotes/${r.id}/${r.mounted ? 'unmount' : 'mount'}`, { method: 'POST' })
                            toast(r.mounted ? t('已卸载', 'Unmounted') : t('已挂载', 'Mounted'))
                            load()
                          }}
                        >
                          {r.mounted ? t('卸载', 'Unmount') : t('挂载', 'Mount')}
                        </Button>
                        <Button
                          size="sm"
                          variant="outline"
                          onPress={() => {
                            confirm({
                              title: t('删除远程挂载', 'Delete Remote Mount'),
                              message: t('确认删除远程挂载点「{name}」({mp})？', 'Delete remote mount "{name}" ({mp})?', { name: r.name, mp: r.mount_point }),
                              danger: true,
                              onConfirm: async () => {
                                await api(`/api/v1/disks/remotes/${r.id}`, { method: 'DELETE' })
                                load()
                              },
                            })
                          }}
                        >
                          {t('删除')}
                        </Button>
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </ViewportCard>
      )}

      {rawSmart && (
        <Modal title={`S.M.A.R.T. · ${rawSmart.device}`} onClose={() => setRawSmart(null)} widthClass="max-w-3xl">
          <pre className="term-log-box p-3 max-h-[60vh] overflow-auto text-[11px]">{rawSmart.raw_output}</pre>
        </Modal>
      )}

      {remModal && (
        <Modal title={t('新增远程挂载 (NFS / SMB / Rclone)', 'Add Remote Mount')} onClose={() => setRemModal(false)} widthClass="max-w-md">
          <div className="space-y-3">
            <div>
              <Label className="block text-[11px] text-[var(--text-muted)] mb-1">{t('名称', 'Name')}</Label>
              <Input className="w-full h-8" placeholder="NAS Storage" value={remName} onChange={(e) => setRemName(e.target.value)} />
            </div>
            <div>
              <Label className="block text-[11px] text-[var(--text-muted)] mb-1">{t('协议类型', 'Protocol')}</Label>
              <HeroSelect
                value={remType}
                onChange={(v) => setRemType(v as typeof remType)}
                options={[
                  { value: 'nfs', label: 'NFS (10.66.0.2:/share)' },
                  { value: 'smb', label: 'SMB / CIFS (//10.66.0.2/share)' },
                  { value: 'rclone', label: 'Rclone Remote (r2:bucket)' },
                ]}
              />
            </div>
            <div>
              <Label className="block text-[11px] text-[var(--text-muted)] mb-1">{t('远程源 URI', 'Source URI')}</Label>
              <Input className="mono w-full h-8" placeholder="10.66.0.2:/data" value={remSrc} onChange={(e) => setRemSrc(e.target.value)} />
            </div>
            <div>
              <Label className="block text-[11px] text-[var(--text-muted)] mb-1">{t('本地挂载点', 'Local Mount Point')}</Label>
              <Input className="mono w-full h-8" value={remPoint} onChange={(e) => setRemPoint(e.target.value)} />
            </div>
            <div>
              <Label className="block text-[11px] text-[var(--text-muted)] mb-1">{t('挂载参数 (可选，加密存储)', 'Mount Options (optional, encrypted)')}</Label>
              <Input className="mono w-full h-8" placeholder="username=user,password=pass" value={remOpts} onChange={(e) => setRemOpts(e.target.value)} />
            </div>
            <Button
              size="sm"
              variant="primary"
              fullWidth
              onPress={async () => {
                await api('/api/v1/disks/remotes', {
                  method: 'POST',
                  body: JSON.stringify({
                    name: remName.trim(),
                    mount_type: remType,
                    source_uri: remSrc.trim(),
                    mount_point: remPoint.trim(),
                    options: remOpts.trim(),
                  }),
                })
                toast(t('远程挂载配置已保存', 'Remote mount saved'))
                setRemModal(false)
                load()
              }}
            >
              {t('保存挂载配置', 'Save Mount')}
            </Button>
          </div>
        </Modal>
      )}
      {tab === 'fstab' && !isViewer && (
        <ViewportCard
          header={
            <>
              <span className="font-semibold text-[12px] mono">{fstabOv?.path || '/etc/fstab'}</span>
              <span className="mono text-[11px] text-[var(--text-muted)]">
                {t('变更前自动生成 config_snapshots 快照', 'Auto-snapshots before changes')}
              </span>
            </>
          }
        >
          <div className="table-wrap">
            <table className="panel-table">
              <thead>
                <tr>
                  <th>#</th>
                  <th>{t('设备 / UUID', 'Device / UUID')}</th>
                  <th>{t('挂载点', 'Mountpoint')}</th>
                  <th>{t('文件系统', 'Type')}</th>
                  <th>{t('挂载选项', 'Options')}</th>
                  <th>Dump/Pass</th>
                  <th className="text-right">{t('操作')}</th>
                </tr>
              </thead>
              <tbody>
                {(!fstabOv?.entries || fstabOv.entries.length === 0) && (
                  <tr>
                    <td colSpan={7} className="text-center text-[var(--text-subtle)] py-12">
                      {t('暂无 fstab 挂载条目', 'No fstab entries')}
                    </td>
                  </tr>
                )}
                {(fstabOv?.entries || []).map((e) => (
                  <tr key={e.line_no}>
                    <td className="mono text-[var(--text-muted)]">{e.line_no}</td>
                    <td className="mono font-medium">{e.device}</td>
                    <td className="mono">{e.mountpoint}</td>
                    <td className="mono">{e.fstype}</td>
                    <td className="mono text-[11px] text-[var(--text-muted)]">{e.options}</td>
                    <td className="mono text-[11px]">
                      {e.dump} {e.pass}
                    </td>
                    <td className="text-right whitespace-nowrap">
                      {!PROTECTED_FSTAB_MPS.has(e.mountpoint) ? (
                        <Button size="sm" variant="outline" onPress={() => setFsDelLine(e)}>
                          {t('移除', 'Delete')}
                        </Button>
                      ) : (
                        <span className="mono text-[10px] text-[var(--text-subtle)]">{t('受保护', 'Protected')}</span>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </ViewportCard>
      )}

      {fstabModal && (
        <Modal title={t('添加 /etc/fstab 开机自动挂载', 'Add fstab Entry')} onClose={() => setFstabModal(false)} widthClass="max-w-md">
          <div className="space-y-3">
            {(fstabOv?.devices || []).length > 0 && (
              <div>
                <Label className="block text-[11px] text-[var(--text-muted)] mb-1">{t('从磁盘设备快选 (可选)', 'Quick Pick Device')}</Label>
                <HeroSelect
                  value=""
                  onChange={(val) => {
                    const dev = (fstabOv?.devices || []).find((d) => d.path === val)
                    if (!dev) return
                    setFsDevice(dev.uuid ? `UUID=${dev.uuid}` : dev.path)
                    if (dev.fstype) setFsType(dev.fstype)
                  }}
                  options={[
                    { value: '', label: t('选择块设备...', 'Select device...') },
                    ...(fstabOv?.devices || []).map((d) => ({
                      value: d.path,
                      label: `${d.path} (${d.size || '-'} ${d.fstype || ''}${d.mountpoint ? ` -> ${d.mountpoint}` : ''})`,
                    })),
                  ]}
                />
              </div>
            )}
            <Input className="mono h-8 w-full" placeholder="UUID=... 或 /dev/sdb1" value={fsDevice} onChange={(e) => setFsDevice(e.target.value)} />
            <div className="grid grid-cols-2 gap-2">
              <Input className="mono h-8 w-full" placeholder="/mnt/data" value={fsMP} onChange={(e) => setFsMP(e.target.value)} />
              <HeroSelect
                value={fsType}
                onChange={setFsType}
                options={['ext4', 'xfs', 'btrfs', 'ntfs', 'exfat', 'vfat', 'nfs', 'cifs', 'swap', 'auto'].map((x) => ({ value: x, label: x }))}
              />
            </div>
            <Input className="mono h-8 w-full" placeholder="defaults,nofail" value={fsOpts} onChange={(e) => setFsOpts(e.target.value)} />
            <div className="grid grid-cols-2 gap-2">
              <Input className="mono h-8 w-full" placeholder="dump (0)" value={fsDump} onChange={(e) => setFsDump(e.target.value)} />
              <Input className="mono h-8 w-full" placeholder="pass (2)" value={fsPass} onChange={(e) => setFsPass(e.target.value)} />
            </div>
            <Button
              size="sm"
              variant="primary"
              fullWidth
              isDisabled={!fsDevice.trim() || !fsMP.trim()}
              onPress={async () => {
                await api('/api/v1/disks/fstab', {
                  method: 'POST',
                  body: JSON.stringify({
                    device: fsDevice.trim(),
                    mountpoint: fsMP.trim(),
                    fstype: fsType,
                    options: fsOpts.trim() || 'defaults,nofail',
                    dump: fsDump.trim() || '0',
                    pass: fsPass.trim() || '2',
                  }),
                })
                toast(t('fstab 条目已保存', 'fstab entry saved'))
                setFstabModal(false)
                load()
              }}
            >
              {t('保存挂载条目', 'Save Entry')}
            </Button>
          </div>
        </Modal>
      )}

      {fsDelLine && (
        <Modal title={t('移除 fstab 条目', 'Delete fstab Entry')} onClose={() => setFsDelLine(null)} widthClass="max-w-sm">
          <div className="space-y-3">
            <p className="text-[12px] text-[var(--text-muted)]">
              {t('确认从 fstab 删除第 {n} 行（{mp}）？', 'Delete line {n} ({mp}) from fstab?', {
                n: fsDelLine.line_no,
                mp: fsDelLine.mountpoint,
              })}
            </p>
            <div className="flex justify-end gap-2">
              <Button size="sm" variant="outline" onPress={() => setFsDelLine(null)}>
                {t('取消')}
              </Button>
              <Button
                size="sm"
                variant="danger"
                onPress={async () => {
                  await api(`/api/v1/disks/fstab/${fsDelLine.line_no}`, { method: 'DELETE', confirm: true })
                  toast(t('fstab 条目已删除', 'fstab entry deleted'))
                  setFsDelLine(null)
                  load()
                }}
              >
                {t('确认删除')}
              </Button>
            </div>
          </div>
        </Modal>
      )}

      {fsMountConfirm && (
        <Modal title={t('执行 mount -a', 'Run mount -a')} onClose={() => setFsMountConfirm(false)} widthClass="max-w-sm">
          <div className="space-y-3">
            <p className="text-[12px] text-[var(--text-muted)]">
              {t('确认执行 mount -a 挂载所有 fstab 中尚未挂载的条目？建议先执行校验语法。', 'Run mount -a to mount all unmounted fstab entries?')}
            </p>
            <div className="flex justify-end gap-2">
              <Button size="sm" variant="outline" onPress={() => setFsMountConfirm(false)}>
                {t('取消')}
              </Button>
              <Button
                size="sm"
                variant="primary"
                onPress={async () => {
                  const res = await api<{ output: string }>('/api/v1/disks/fstab/mount-all', { method: 'POST', confirm: true })
                  toast(res.output || 'mount -a OK')
                  setFsMountConfirm(false)
                  load()
                }}
              >
                {t('确认执行')}
              </Button>
            </div>
          </div>
        </Modal>
      )}

      {confirmDialog}
    </PageShell>
  )
}
