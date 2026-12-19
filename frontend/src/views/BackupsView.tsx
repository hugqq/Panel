import { useEffect, useState } from 'react'
import { Button, Input, Label, TextArea } from '@heroui/react'
import { Archive } from 'lucide-react'
import { api, fmtBytes, fmtTime, getCached } from '../lib/api'
import { useI18n } from '../lib/i18n'
import { useHashTab } from '../lib/nav'
import {
  ConfirmDialog,
  HeroCheckbox,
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

interface BackupRec {
  id: string
  category: string
  source_id: string
  source_name: string
  storage_id: string
  object_path: string
  size_bytes: number
  status: string
  created_at: number
}

interface StorageTarget {
  id: string
  name: string
  type: string
  is_default: boolean
  status: string
}

interface SnapshotRec {
  id: string
  target_path: string
  content: string
  created_by: string
  created_at: number
}

export function BackupsView({ toast, role = 'admin' }: { toast: (m: string, err?: boolean) => void; role?: 'admin' | 'viewer' }) {
  const { t } = useI18n()
  const { confirm, confirmDialog } = useConfirmDialog()
  const isViewer = role === 'viewer'
  const [tab, setTab] = useHashTab<'backups' | 'storages' | 'snapshots' | 'migration'>('backups', [
    'backups',
    'storages',
    'snapshots',
    'migration',
  ])

  const [backups, setBackups] = useState<BackupRec[]>(() => getCached<BackupRec[]>('/api/v1/backups') || [])
  const [storages, setStorages] = useState<StorageTarget[]>(() => getCached<StorageTarget[]>('/api/v1/storages') || [])
  const [snapshots, setSnapshots] = useState<SnapshotRec[]>([])
  const [dbServers, setDbServers] = useState<{ id: string; name: string; engine: string }[]>([])
  const [websites, setWebsites] = useState<{ id: string; name: string }[]>([])
  const [loaded, setLoaded] = useState(false)
  const [catFilter, setCatFilter] = useState('all')

  const [createModal, setCreateModal] = useState(false)
  const [bakCat, setBakCat] = useState<'panel' | 'database' | 'website' | 'directory'>('panel')
  const [bakServerId, setBakServerId] = useState('')
  const [bakSiteId, setBakSiteId] = useState('')
  const [bakPath, setBakPath] = useState('/opt/panel/data')
  const [bakStorageId, setBakStorageId] = useState('__default__')
  const [bakEncrypt, setBakEncrypt] = useState(false)

  const [restoreTarget, setRestoreTarget] = useState<BackupRec | null>(null)
  const [delBackup, setDelBackup] = useState<BackupRec | null>(null)
  const [delStorage, setDelStorage] = useState<StorageTarget | null>(null)

  const [storageModal, setStorageModal] = useState(false)
  const [editStorageId, setEditStorageId] = useState('')
  const [stName, setStName] = useState('Cloudflare R2')
  const [stType, setStType] = useState<'local' | 's3' | 'sftp' | 'webdav'>('s3')
  const [stDefault, setStDefault] = useState(true)
  const [stCfg, setStCfg] = useState('{\n  "endpoint": "https://xxx.r2.cloudflarestorage.com",\n  "bucket": "panel-backups",\n  "access_key": "",\n  "secret_key": ""\n}')

  const [previewSnap, setPreviewSnap] = useState<SnapshotRec | null>(null)
  const [migFile, setMigFile] = useState<File | null>(null)
  const [migExportPass, setMigExportPass] = useState('')
  const [migImportPass, setMigImportPass] = useState('')
  const [migAllowLegacy, setMigAllowLegacy] = useState(false)

  const load = async () => {
    try {
      const [bList, sList, snList, dbs, ws] = await Promise.all([
        api<BackupRec[]>('/api/v1/backups'),
        api<StorageTarget[]>('/api/v1/storages', { silentError: true }).catch(() => []),
        api<SnapshotRec[]>('/api/v1/snapshots/all', { silentError: true }).catch(() => []),
        api<{ id: string; name: string; engine: string }[]>('/api/v1/databases/servers', { silentError: true }).catch(() => []),
        api<{ items?: { id: string; name: string }[] }>('/api/v1/websites', { silentError: true }).catch(() => ({ items: [] })),
      ])
      setBackups(bList || [])
      setStorages(sList || [])
      setSnapshots(snList || [])
      setDbServers(dbs || [])
      setWebsites(ws?.items || [])
      if (dbs && dbs.length > 0 && !bakServerId) setBakServerId(dbs[0].id)
      if (ws?.items && ws.items.length > 0 && !bakSiteId) setBakSiteId(ws.items[0].id)
      setLoaded(true)
    } catch {
      setLoaded(true)
    }
  }

  useEffect(() => {
    if (isViewer && (tab === 'storages' || tab === 'snapshots' || tab === 'migration')) {
      setTab('backups')
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [isViewer, tab])

  useEffect(() => {
    load()
    const onDone = () => load()
    window.addEventListener('panel:task-finished', onDone)
    window.addEventListener('panel:node-changed', onDone)
    return () => {
      window.removeEventListener('panel:task-finished', onDone)
      window.removeEventListener('panel:node-changed', onDone)
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [])

  const filteredBackups = backups.filter((b) => catFilter === 'all' || b.category === catFilter)

  return (
    <PageShell>
      <PageToolbar>
        <HeroTabs
          value={tab}
          onChange={(k) => setTab(k as typeof tab)}
          items={[
            { key: 'backups', label: t('备份快照与恢复', 'Backups & Restore') },
            ...(isViewer
              ? []
              : [
                  { key: 'storages', label: t('异地存储源', 'Storage Targets') },
                  { key: 'snapshots', label: t('配置历史快照', 'Config Snapshots') },
                  { key: 'migration', label: t('整机加密迁移', 'Full Migration') },
                ]),
          ]}
        />
        <div className="flex flex-wrap items-center gap-2">
          {tab === 'backups' && (
            <HeroSelect
              size="sm"
              className="w-36"
              ariaLabel={t('备份类别', 'Filter category')}
              value={catFilter}
              onChange={setCatFilter}
              options={[
                { value: 'all', label: t('全部类型', 'All Categories') },
                { value: 'panel', label: 'panel' },
                { value: 'postgresql', label: 'postgresql' },
                { value: 'mysql', label: 'mysql' },
                { value: 'mariadb', label: 'mariadb' },
                { value: 'redis', label: 'redis' },
                { value: 'website', label: 'website' },
                { value: 'directory', label: 'directory' },
              ]}
            />
          )}
          {!isViewer && tab === 'backups' && (
            <Button size="sm" variant="primary" onPress={() => setCreateModal(true)}>
              {t('+ 立即创建备份', '+ Create Backup')}
            </Button>
          )}
          {!isViewer && tab === 'storages' && (
            <Button
              size="sm"
              variant="primary"
              onPress={() => {
                setEditStorageId('')
                setStName('Cloudflare R2')
                setStType('s3')
                setStDefault(true)
                setStCfg('{\n  "endpoint": "https://xxx.r2.cloudflarestorage.com",\n  "bucket": "panel-backups",\n  "access_key": "",\n  "secret_key": ""\n}')
                setStorageModal(true)
              }}
            >
              {t('+ 新增存储源', '+ Add Storage')}
            </Button>
          )}
        </div>
      </PageToolbar>

      {tab === 'backups' && (!loaded ? <LoadingCard rows={5} /> : (
        <ViewportCard>
          <div className="table-wrap">
            <table className="panel-table">
              <thead>
                <tr>
                  <th>{t('类别', 'Category')}</th>
                  <th>{t('来源对象', 'Source')}</th>
                  <th>{t('存储路径', 'Target Path')}</th>
                  <th>{t('体积', 'Size')}</th>
                  <th>{t('状态')}</th>
                  <th>{t('时间', 'Time')}</th>
                  <th className="text-right">{t('操作')}</th>
                </tr>
              </thead>
              <tbody>
                {filteredBackups.length === 0 && (
                  <tr>
                    <td colSpan={7} className="text-center text-[var(--text-subtle)] py-12">
                      {t('暂无备份记录', 'No backup records')}
                    </td>
                  </tr>
                )}
                {filteredBackups.map((b) => (
                  <tr key={b.id}>
                    <td className="mono">{b.category}</td>
                    <td className="mono font-medium">{b.source_name}</td>
                    <td className="mono text-[var(--text-muted)] max-w-[260px] truncate" title={b.object_path}>{b.object_path}</td>
                    <td className="mono">{fmtBytes(b.size_bytes)}</td>
                    <td className="mono">
                      <StatusDot ok={b.status === 'success'} /> {b.status}
                    </td>
                    <td className="mono text-[var(--text-muted)]">{fmtTime(b.created_at)}</td>
                    <td className="text-right whitespace-nowrap">
                      {!isViewer && (
                        <div className="inline-flex gap-1.5">
                          <Button size="sm" variant="outline" onPress={() => setRestoreTarget(b)}>
                            {t('恢复', 'Restore')}
                          </Button>
                          <Button size="sm" variant="outline" onPress={() => window.open(`/api/v1/backups/${encodeURIComponent(b.id)}/download`, '_blank', 'noopener,noreferrer')}>
                            {t('下载')}
                          </Button>
                          <Button size="sm" variant="outline" onPress={() => setDelBackup(b)}>
                            {t('删除')}
                          </Button>
                        </div>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </ViewportCard>
      ))}

      {tab === 'storages' && !isViewer && (
        <ViewportCard>
          <div className="table-wrap">
            <table className="panel-table">
              <thead>
                <tr>
                  <th>{t('名称')}</th>
                  <th>{t('类型')}</th>
                  <th>{t('默认源', 'Default')}</th>
                  <th>{t('状态')}</th>
                  <th className="text-right">{t('操作')}</th>
                </tr>
              </thead>
              <tbody>
                {storages.map((st) => (
                  <tr key={st.id}>
                    <td className="font-medium">{st.name}</td>
                    <td className="mono uppercase">{st.type}</td>
                    <td className="mono">{st.is_default ? t('是', 'Yes') : t('否', 'No')}</td>
                    <td className="mono">
                      <StatusDot ok={st.status === 'ok'} warn={st.status === 'error'} /> {st.status}
                    </td>
                    <td className="text-right whitespace-nowrap">
                      <div className="inline-flex gap-1.5">
                        <Button
                          size="sm"
                          variant="outline"
                          onPress={async () => {
                            await api(`/api/v1/storages/${st.id}/test`, { method: 'POST' })
                            toast(t('{name} 写入与清理连通性测试通过', '{name} connectivity test passed', { name: st.name }))
                            load()
                          }}
                        >
                          {t('测试连通', 'Test')}
                        </Button>
                        {st.id !== 'st_local' && (
                          <>
                            <Button
                              size="sm"
                              variant="outline"
                              onPress={() => {
                                setEditStorageId(st.id)
                                setStName(st.name)
                                setStType((st.type as typeof stType) || 's3')
                                setStDefault(Boolean(st.is_default))
                                setStCfg('')
                                setStorageModal(true)
                              }}
                            >
                              {t('编辑', 'Edit')}
                            </Button>
                            <Button
                              size="sm"
                              variant="outline"
                              onPress={() => setDelStorage(st)}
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
      )}

      {tab === 'snapshots' && !isViewer && (
        <ViewportCard>
          <div className="table-wrap">
            <table className="panel-table">
              <thead>
                <tr>
                  <th>{t('配置文件路径', 'Target Path')}</th>
                  <th>{t('操作人', 'Actor')}</th>
                  <th>{t('时间', 'Time')}</th>
                  <th className="text-right">{t('操作')}</th>
                </tr>
              </thead>
              <tbody>
                {snapshots.length === 0 && (
                  <tr>
                    <td colSpan={4} className="text-center text-[var(--text-subtle)] py-12">
                      {t('暂无配置快照（修改站点配置、文件或 hosts 时自动留存最近 5 版）', 'No config snapshots yet')}
                    </td>
                  </tr>
                )}
                {snapshots.map((sp) => (
                  <tr key={sp.id}>
                    <td className="mono font-medium">{sp.target_path}</td>
                    <td className="mono text-[var(--text-muted)]">{sp.created_by}</td>
                    <td className="mono text-[var(--text-muted)]">{fmtTime(sp.created_at)}</td>
                    <td className="text-right whitespace-nowrap">
                      <div className="inline-flex gap-1.5">
                        <Button size="sm" variant="outline" onPress={() => setPreviewSnap(sp)}>
                          {t('查看内容', 'Inspect')}
                        </Button>
                        <Button
                          size="sm"
                          variant="primary"
                          onPress={() => {
                            confirm({
                              title: t('回滚配置快照', 'Rollback Snapshot'),
                              message: t('确认将 {path} 回滚到此历史快照？', 'Rollback {path} to this snapshot?', { path: sp.target_path }),
                              danger: true,
                              onConfirm: async () => {
                                await api('/api/v1/snapshots/rollback', { method: 'POST', body: JSON.stringify({ id: sp.id }) })
                                toast(t('已回滚配置到该历史快照', 'Snapshot rolled back'))
                              },
                            })
                          }}
                        >
                          {t('回滚此版', 'Rollback')}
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

      {tab === 'migration' && !isViewer && (
        <ViewportCard
          bodyClassName="p-5 space-y-4"
          header={
            <span className="font-semibold text-[12px] flex items-center gap-2">
              <Archive className="w-4 h-4" />
              {t('整机加密迁移（SQLite + Vault + TLS 证书）', 'Full Panel Migration (SQLite + Vault + Certs)')}
            </span>
          }
        >
          <p className="text-[12px] text-[var(--text-muted)]">
            {t(
              '导出整机加密包（panel.db + master.key + certs），可在另一台主控节点原地导入恢复所有配置、站点、证书与节点拓扑。',
              'Export encrypted bundle (panel.db + master.key + certs) and restore seamlessly on a new master host.',
            )}
          </p>
          <div className="space-y-3 pt-1">
            <div className="flex flex-wrap items-center gap-2">
              <Input
                type="password"
                className="mono h-8 w-64"
                placeholder={t('导出加密口令（至少 8 位）', 'Export passphrase (min 8 chars)')}
                value={migExportPass}
                onChange={(e) => setMigExportPass(e.target.value)}
              />
              <Button
                size="sm"
                variant="primary"
                isDisabled={migExportPass.length < 8}
                onPress={async () => {
                  const res = await api<Response>('/api/v1/settings/migration/export', {
                    method: 'POST',
                    nodeId: 'local',
                    confirm: true,
                    raw: true,
                    body: JSON.stringify({ passphrase: migExportPass }),
                  })
                  const blob = await res.blob()
                  const url = URL.createObjectURL(blob)
                  const a = document.createElement('a')
                  a.href = url
                  a.download = 'panel-migration.pmig'
                  document.body.appendChild(a)
                  a.click()
                  document.body.removeChild(a)
                  URL.revokeObjectURL(url)
                  setMigExportPass('')
                }}
              >
                {t('导出加密迁移包 (.pmig)', 'Export Encrypted Bundle')}
              </Button>
            </div>
            <div className="flex flex-wrap items-center gap-2">
              <input
                type="file"
                accept=".pmig,.tar.gz,.tgz"
                aria-label={t('选择迁移包文件', 'Select migration bundle')}
                className="text-[11px] mono"
                onChange={(e) => {
                  setMigFile(e.target.files?.[0] || null)
                  setMigAllowLegacy(false)
                }}
              />
              <Input
                type="password"
                className="mono h-8 w-56"
                placeholder={t('导入解密口令', 'Import passphrase')}
                value={migImportPass}
                onChange={(e) => setMigImportPass(e.target.value)}
              />
              {migFile && !migFile.name.toLowerCase().endsWith('.pmig') && (
                <HeroCheckbox
                  checked={migAllowLegacy}
                  onChange={setMigAllowLegacy}
                  label={t('允许导入旧版未加密包', 'Allow legacy unencrypted bundle')}
                />
              )}
              <Button
                size="sm"
                variant="outline"
                isDisabled={!migFile || (migFile.name.toLowerCase().endsWith('.pmig') && !migImportPass)}
                onPress={() => {
                  if (!migFile) return
                  const isLegacy = !migFile.name.toLowerCase().endsWith('.pmig')
                  if (isLegacy && !migAllowLegacy && !migImportPass) {
                    toast(t('旧版未加密包需勾选允许 legacy 导入或填写解密口令', 'Legacy bundle requires opt-in or passphrase'), true)
                    return
                  }
                  confirm({
                    title: t('导入并恢复整机数据', 'Import & Restore Panel'),
                    message: t('此操作将自动备份当前数据库并替换 panel.db、master.key 与证书后重启面板。确认继续？', 'A pre-restore backup will be saved, then panel.db, master.key and certs will be replaced and the panel will restart. Continue?'),
                    danger: true,
                    onConfirm: async () => {
                      const fd = new FormData()
                      fd.append('bundle', migFile)
                      if (migImportPass) fd.append('passphrase', migImportPass)
                      if (migAllowLegacy) fd.append('allow_legacy', 'true')
                      await api('/api/v1/settings/migration/import', { method: 'POST', confirm: true, body: fd })
                      toast(t('迁移包已导入，面板正在重启...', 'Bundle imported, restarting...'))
                      setMigImportPass('')
                    },
                  })
                }}
              >
                {t('上传并恢复整机', 'Import & Restore')}
              </Button>
            </div>
          </div>
        </ViewportCard>
      )}

      {createModal && (
        <Modal title={t('立即创建备份', 'Create Backup')} onClose={() => setCreateModal(false)} widthClass="max-w-md">
          <div className="space-y-3">
            <div>
              <Label className="block text-[11px] text-[var(--text-muted)] mb-1">{t('备份对象类型', 'Target Type')}</Label>
              <HeroSelect
                value={bakCat}
                onChange={(v) => setBakCat(v as typeof bakCat)}
                options={[
                  { value: 'panel', label: t('面板核心数据 (panel.db + 证书)', 'Panel Core (panel.db + Certs)') },
                  { value: 'database', label: t('数据库实例 (PG/MySQL/Redis)', 'Database Server') },
                  { value: 'website', label: t('网站站点目录与配置', 'Website Files & Vhost') },
                  { value: 'directory', label: t('指定宿主机目录 / Docker 卷路径', 'Custom Directory / Volume') },
                ]}
              />
            </div>

            {bakCat === 'database' && (
              <div>
                <Label className="block text-[11px] text-[var(--text-muted)] mb-1">{t('选择数据库实例', 'Database Server')}</Label>
                <HeroSelect
                  value={bakServerId}
                  onChange={setBakServerId}
                  options={dbServers.map((d) => ({ value: d.id, label: `${d.name} (${d.engine})` }))}
                />
              </div>
            )}

            {bakCat === 'website' && (
              <div>
                <Label className="block text-[11px] text-[var(--text-muted)] mb-1">{t('选择网站', 'Website')}</Label>
                <HeroSelect
                  value={bakSiteId}
                  onChange={setBakSiteId}
                  options={websites.map((w) => ({ value: w.id, label: w.name }))}
                />
              </div>
            )}

            {bakCat === 'directory' && (
              <div>
                <Label className="block text-[11px] text-[var(--text-muted)] mb-1">{t('目录路径', 'Directory Path')}</Label>
                <Input className="mono w-full h-8" value={bakPath} onChange={(e) => setBakPath(e.target.value)} />
              </div>
            )}

            <div>
              <Label className="block text-[11px] text-[var(--text-muted)] mb-1">{t('目标存储源', 'Storage Target')}</Label>
              <HeroSelect
                value={bakStorageId}
                onChange={setBakStorageId}
                options={[
                  { value: '__default__', label: t('默认存储源', 'Default Storage') },
                  ...storages.map((s) => ({ value: s.id, label: `${s.name} (${s.type})` })),
                ]}
              />
            </div>

            <HeroCheckbox
              checked={bakEncrypt}
              onChange={setBakEncrypt}
              label={t('使用 AES-256-GCM 分块加密备份归档', 'Encrypt archive with chunked AES-256-GCM')}
            />

            <div className="flex justify-end gap-2 pt-2">
              <Button size="sm" variant="outline" onPress={() => setCreateModal(false)}>{t('取消')}</Button>
              <Button
                size="sm"
                variant="primary"
                onPress={async () => {
                  const payload: Record<string, unknown> = {
                    category: bakCat,
                    storage_id: bakStorageId === '__default__' ? '' : bakStorageId,
                    encrypt: bakEncrypt,
                  }
                  if (bakCat === 'database') {
                    const srv = dbServers.find((d) => d.id === bakServerId)
                    payload.category = srv?.engine || 'database'
                    payload.server_id = bakServerId
                    payload.source_name = srv?.name || 'database'
                  } else if (bakCat === 'website') {
                    const ws = websites.find((w) => w.id === bakSiteId)
                    payload.website_id = bakSiteId
                    payload.source_name = ws?.name || 'website'
                  } else if (bakCat === 'directory') {
                    payload.source_path = bakPath.trim()
                    payload.source_name = bakPath.trim().split('/').filter(Boolean).pop() || 'dir'
                  } else {
                    payload.source_name = 'panel.db'
                  }
                  await api('/api/v1/backups/run', { method: 'POST', body: JSON.stringify(payload) })
                  toast(t('已发起备份任务', 'Backup task started'))
                  setCreateModal(false)
                }}
              >
                {t('开始备份', 'Start Backup')}
              </Button>
            </div>
          </div>
        </Modal>
      )}

      {storageModal && (
        <Modal title={editStorageId ? t('编辑异地存储源', 'Edit Remote Storage Target') : t('新增异地存储源', 'Add Remote Storage Target')} onClose={() => setStorageModal(false)} widthClass="max-w-lg">
          <div className="space-y-3">
            <Input className="w-full h-8" value={stName} onChange={(e) => setStName(e.target.value)} />
            <HeroSelect
              value={stType}
              onChange={(v) => {
                const tp = v as typeof stType
                setStType(tp)
                if (tp === 's3') {
                  setStCfg('{\n  "endpoint": "https://xxx.r2.cloudflarestorage.com",\n  "bucket": "panel-backups",\n  "region": "auto",\n  "access_key": "",\n  "secret_key": ""\n}')
                } else if (tp === 'sftp') {
                  setStCfg('{\n  "host": "1.2.3.4",\n  "port": "22",\n  "username": "root",\n  "password": "",\n  "remote_dir": "/opt/backups"\n}')
                } else if (tp === 'webdav') {
                  setStCfg('{\n  "url": "https://dav.example.com/backups",\n  "username": "",\n  "password": ""\n}')
                } else {
                  setStCfg('{\n  "path": "/opt/panel/backups"\n}')
                }
              }}
              options={[
                { value: 's3', label: t('S3 兼容 (R2 / OSS / COS / MinIO)', 'S3 Compatible') },
                { value: 'sftp', label: 'SFTP (SSH)' },
                { value: 'webdav', label: 'WebDAV' },
                { value: 'local', label: t('本地路径', 'Local Path') },
              ]}
            />
            <TextArea
              aria-label="Storage Config"
              placeholder={editStorageId ? t('留空则保留原加密凭据，仅更新名称或默认状态', 'Leave empty to keep existing encrypted config') : undefined}
              className="mono w-full min-h-[140px] text-[12px]"
              value={stCfg}
              onChange={(e) => setStCfg(e.target.value)}
            />
            <HeroCheckbox checked={stDefault} onChange={setStDefault} label={t('设为默认存储源', 'Set as Default Storage')} />
            <Button
              size="sm"
              variant="primary"
              fullWidth
              onPress={async () => {
                await api('/api/v1/storages', {
                  method: 'POST',
                  body: JSON.stringify({ id: editStorageId || undefined, name: stName, type: stType, config: stCfg, is_default: stDefault }),
                })
                toast(t('存储源已加密保存', 'Storage target saved'))
                setEditStorageId('')
                setStorageModal(false)
                load()
              }}
            >
              {t('保存配置', 'Save Storage')}
            </Button>
          </div>
        </Modal>
      )}

      {previewSnap && (
        <Modal title={`${t('配置快照', 'Snapshot')} · ${previewSnap.target_path}`} onClose={() => setPreviewSnap(null)} widthClass="max-w-3xl">
          <pre className="term-log-box p-3 max-h-[60vh] overflow-auto text-[11px]">{previewSnap.content}</pre>
        </Modal>
      )}

      <ConfirmDialog
        open={!!restoreTarget}
        danger
        title={t('恢复备份快照', 'Restore Backup')}
        message={t('确认从「{name}」恢复数据？这将覆盖现有目标数据或库表。', 'Restore from "{name}"? Existing data may be overwritten.', {
          name: restoreTarget?.source_name || '',
        })}
        onCancel={() => setRestoreTarget(null)}
        onConfirm={async () => {
          if (!restoreTarget) return
          await api(`/api/v1/backups/${restoreTarget.id}/restore`, { method: 'POST', confirm: true })
          toast(t('已发起恢复任务', 'Restore started'))
          setRestoreTarget(null)
        }}
      />

      <ConfirmDialog
        open={!!delBackup}
        danger
        title={t('删除备份快照', 'Delete Backup')}
        message={t('确认删除备份「{name}」及远端存储文件？', 'Delete backup "{name}" and its remote object?', { name: delBackup?.source_name || '' })}
        onCancel={() => setDelBackup(null)}
        onConfirm={async () => {
          if (!delBackup) return
          await api(`/api/v1/backups/${delBackup.id}`, { method: 'DELETE', confirm: true })
          toast(t('已删除备份', 'Backup deleted'))
          setDelBackup(null)
          load()
        }}
      />

      <ConfirmDialog
        open={!!delStorage}
        danger
        title={t('删除存储源', 'Delete Storage Target')}
        message={t('确认删除异地存储源「{name}」？若有关联备份记录请先清理。', 'Delete storage target "{name}"?', {
          name: delStorage?.name || '',
        })}
        onCancel={() => setDelStorage(null)}
        onConfirm={async () => {
          if (!delStorage) return
          await api(`/api/v1/storages/${delStorage.id}`, { method: 'DELETE', confirm: true })
          toast(t('已删除存储源', 'Storage target deleted'))
          setDelStorage(null)
          load()
        }}
      />
      {confirmDialog}
    </PageShell>
  )
}
