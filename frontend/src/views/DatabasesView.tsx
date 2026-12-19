import { useEffect, useState } from 'react'
import { Button, Chip, Input, Label, TextArea } from '@heroui/react'
import { Database } from 'lucide-react'
import { api, copyText, fmtTime, getCached } from '../lib/api'
import { useI18n } from '../lib/i18n'
import { navigateTo, useHashTab } from '../lib/nav'
import {
  ConfirmDialog,
  EmptyBox,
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

const READ_ONLY_SQL_HEADS = new Set(['SELECT', 'SHOW', 'DESCRIBE', 'DESC', 'EXPLAIN', 'PRAGMA'])
const MUTATING_CTE_KEYWORDS = new Set([
  'INSERT',
  'UPDATE',
  'DELETE',
  'DROP',
  'ALTER',
  'CREATE',
  'TRUNCATE',
  'GRANT',
  'REVOKE',
  'COPY',
  'CALL',
  'DO',
  'REPLACE',
  'MERGE',
])

function stripSQLCommentsAndStrings(q: string): { clean: string; ok: boolean } {
  const out: string[] = []
  const n = q.length
  for (let i = 0; i < n; ) {
    const c = q[i]
    if (c === '-' && i + 1 < n && q[i + 1] === '-') {
      i += 2
      while (i < n && q[i] !== '\n') i++
      out.push(' ')
      continue
    }
    if (c === '#') {
      i++
      while (i < n && q[i] !== '\n') i++
      out.push(' ')
      continue
    }
    if (c === '/' && i + 1 < n && q[i + 1] === '*') {
      i += 2
      let closed = false
      while (i + 1 < n) {
        if (q[i] === '*' && q[i + 1] === '/') {
          i += 2
          closed = true
          break
        }
        i++
      }
      if (!closed) return { clean: '', ok: false }
      out.push(' ')
      continue
    }
    if (c === "'" || c === '"' || c === '`') {
      const quote = c
      i++
      let closed = false
      while (i < n) {
        if (q[i] === '\\' && i + 1 < n) {
          i += 2
          continue
        }
        if (q[i] === quote) {
          if (i + 1 < n && q[i + 1] === quote) {
            i += 2
            continue
          }
          i++
          closed = true
          break
        }
        i++
      }
      if (!closed) return { clean: '', ok: false }
      out.push(' ')
      continue
    }
    out.push(c)
    i++
  }
  return { clean: out.join('').trim(), ok: true }
}

function isReadOnlySQL(q: string): boolean {
  const { clean, ok } = stripSQLCommentsAndStrings(q)
  if (!ok) return false
  const trimmed = clean.replace(/;$/, '').trim()
  if (!trimmed) return true
  if (trimmed.includes(';')) return false
  const fields = trimmed.toUpperCase().split(/\s+/)
  if (fields.length === 0) return true
  if (READ_ONLY_SQL_HEADS.has(fields[0])) return true
  if (fields[0] === 'WITH') {
    for (let i = 1; i < fields.length; i++) {
      const tok = fields[i].replace(/^[(),]+|[(),]+$/g, '')
      if (MUTATING_CTE_KEYWORDS.has(tok)) return false
    }
    return true
  }
  return false
}

interface DBServer {
  id: string
  name: string
  engine: string
  deploy_mode: string
  host: string
  port: number
  admin_user: string
  image?: string
  service_name?: string
  status: string
}

interface HostDBEnv {
  os_id: string
  os_name: string
  version_id: string
  codename: string
  family: string
  pkg_manager: string
  has_systemd: boolean
  has_docker: boolean
  native_ready: boolean
  reason?: string
}

function nativeVersionsFor(engine: string): string[] {
  switch (engine) {
    case 'postgresql':
      return ['17', '16', '15']
    case 'mysql':
      return ['8.4', '8.0']
    case 'mariadb':
      return ['11.4', '10.11']
    case 'redis':
      return ['latest']
    default:
      return []
  }
}

export function DatabasesView({ toast, role = 'admin' }: { toast: (m: string, err?: boolean) => void; role?: 'admin' | 'viewer' }) {
  const isViewer = role === 'viewer'
  const { t } = useI18n()
  const { confirm, confirmDialog } = useConfirmDialog()
  const cachedServers = getCached<DBServer[]>('/api/v1/databases/servers')

  const [tab, setTab] = useHashTab<'postgresql' | 'mysql' | 'mariadb' | 'redis' | 'sqlite'>('postgresql', [
    'postgresql',
    'mysql',
    'mariadb',
    'redis',
    'sqlite',
  ])
  const [loaded, setLoaded] = useState(() => Boolean(cachedServers))
  const [servers, setServers] = useState<DBServer[]>(() => cachedServers || [])

  const [installModal, setInstallModal] = useState(false)
  const [externalMode, setExternalMode] = useState(false)
  const [deployMode, setDeployMode] = useState<'container' | 'native'>('container')
  const [hostEnv, setHostEnv] = useState<HostDBEnv | null>(null)
  const [dbVersions, setDbVersions] = useState<string[]>([])
  const [dbVersion, setDbVersion] = useState('')
  const [bindAddr, setBindAddr] = useState('127.0.0.1')
  const [extHost, setExtHost] = useState('10.66.0.2')
  const [extPort, setExtPort] = useState(5432)
  const [extUser, setExtUser] = useState('postgres')
  const [extPass, setExtPass] = useState('')
  const [dbPurgeData, setDbPurgeData] = useState(false)
  const [dbSubmitting, setDbSubmitting] = useState(false)

  useEffect(() => {
    setDbPurgeData(false)
  }, [installModal, deployMode, externalMode])
  const [dropDbTarget, setDropDbTarget] = useState<{ serverId: string; dbName: string } | null>(null)
  const [delServer, setDelServer] = useState<DBServer | null>(null)

  const [manageServer, setManageServer] = useState<DBServer | null>(null)
  const [dbList, setDbList] = useState<{ id: string; db_name: string; username: string; charset: string; created_at: number }[]>([])
  const [newDbName, setNewDbName] = useState('')
  const [newDbUser, setNewDbUser] = useState('')
  const [newDbPass, setNewDbPass] = useState('')
  const [revealedDbPw, setRevealedDbPw] = useState<Record<string, string>>({})
  const [redisData, setRedisData] = useState<{ dbsize: string; keys: string[]; memory: string } | null>(null)
  const [redisPattern, setRedisPattern] = useState('*')

  // SQL Console modal (PG / MySQL / MariaDB)
  const [sqlServer, setSqlServer] = useState<DBServer | null>(null)
  const [sqlDBName, setSqlDBName] = useState('')
  const [sqlInput, setSqlInput] = useState('SELECT 1;')
  const [sqlOutput, setSqlOutput] = useState('')
  const [sqlDuration, setSqlDuration] = useState<number | null>(null)
  const [sqlRunning, setSqlRunning] = useState(false)

  // Instance GUI Config modal
  interface DBConfigModel {
    remote_access: boolean
    bind_addr: string
    new_password?: string
    custom_conf: string
    max_connections: number
    shared_buffers: string
    work_mem: string
    effective_cache_size: string
    max_worker_processes: number
    max_parallel_workers: number
    max_parallel_workers_per_gather: number
    log_min_duration_statement_ms: number
    thread_cache_size: number
    thread_handling: string
    thread_pool_size: number
    innodb_buffer_pool_size: string
    innodb_io_threads: number
    max_allowed_packet: string
    slow_query_log: boolean
    long_query_time: number
    wait_timeout: number
    character_set: string
    maxmemory: string
    maxmemory_policy: string
    io_threads: number
    io_threads_do_reads: boolean
    appendonly: boolean
    appendfsync: string
    save_rdb: boolean
    timeout: number
    databases: number
  }
  const [cfgServer, setCfgServer] = useState<DBServer | null>(null)
  const [cfgTab, setCfgTab] = useState<'visual' | 'preview' | 'custom'>('visual')
  const [cfgData, setCfgData] = useState<DBConfigModel | null>(null)
  const [cfgPath, setCfgPath] = useState('')
  const [cfgRendered, setCfgRendered] = useState('')
  const [cfgHasPass, setCfgHasPass] = useState(false)
  const [cfgExtHost, setCfgExtHost] = useState('')
  const [cfgExtPort, setCfgExtPort] = useState('3306')
  const [cfgExtUser, setCfgExtUser] = useState('')
  const [cfgAutoFW, setCfgAutoFW] = useState(false)
  const [cfgSaving, setCfgSaving] = useState(false)

  const openConfigModal = async (s: DBServer) => {
    const res = await api<{
      server: DBServer
      config: DBConfigModel
      config_path: string
      rendered_conf: string
      has_password: boolean
    }>(`/api/v1/databases/servers/${s.id}/config`)
    setCfgServer(res.server)
    setCfgData({ ...res.config, new_password: '' })
    setCfgPath(res.config_path || '')
    setCfgRendered(res.rendered_conf || '')
    setCfgHasPass(res.has_password)
    setCfgExtHost(res.server.host)
    setCfgExtPort(String(res.server.port))
    setCfgExtUser(res.server.admin_user)
    setCfgAutoFW(false)
    setCfgTab('visual')
  }

  // SQLite Explorer state
  const [sqlitePath, setSqlitePath] = useState('/opt/panel/data/panel.db')
  const [sqliteTables, setSqliteTables] = useState<string[]>([])
  const [sqliteSelTable, setSqliteSelTable] = useState('')
  const [sqliteCols, setSqliteCols] = useState<string[]>([])
  const [sqliteRows, setSqliteRows] = useState<Record<string, unknown>[]>([])
  const [sqliteTotal, setSqliteTotal] = useState(0)
  const [sqliteQuery, setSqliteQuery] = useState('SELECT name, type FROM sqlite_master ORDER BY name;')
  const [sqliteReadOnly, setSqliteReadOnly] = useState(true)
  const [sqliteQueryRes, setSqliteQueryRes] = useState<{
    columns?: string[]
    rows?: Record<string, unknown>[]
    rows_affected?: number
    duration_ms?: number
  } | null>(null)

  const inspectSQLite = async (tableOverride?: string) => {
    const qs = new URLSearchParams({ path: sqlitePath.trim(), limit: '50' })
    const tbl = tableOverride ?? sqliteSelTable
    if (tbl) qs.set('table', tbl)
    const res = await api<{
      path: string
      tables: string[]
      table?: string
      total?: number
      columns: string[]
      rows: Record<string, unknown>[]
    }>(`/api/v1/databases/sqlite/inspect?${qs.toString()}`)
    setSqliteTables(res.tables || [])
    setSqliteSelTable(res.table || res.tables?.[0] || '')
    setSqliteCols(res.columns || [])
    setSqliteRows(res.rows || [])
    setSqliteTotal(res.total || 0)
  }

  const loadHostEnv = async () => {
    try {
      const env = await api<HostDBEnv>('/api/v1/databases/env', { silentError: true })
      setHostEnv(env)
    } catch {
      // ignore env probe errors
    }
  }

  const openLocalInstall = () => {
    setExternalMode(false)
    setDeployMode('container')
    setExtPort(defaultPort)
    setExtUser(defaultAdminUser)
    setExtPass('')
    setInstallModal(true)
    loadHostEnv()
  }

  const load = async () => {
    try {
      const sList = await api<DBServer[]>('/api/v1/databases/servers')
      setServers(sList || [])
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
      setHostEnv(null)
      load()
    }
    window.addEventListener('panel:task-finished', onTaskDone)
    window.addEventListener('panel:node-changed', onNode)
    return () => {
      window.removeEventListener('panel:task-finished', onTaskDone)
      window.removeEventListener('panel:node-changed', onNode)
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [])

  useEffect(() => {
    if (isViewer && tab === 'sqlite') {
      setTab('postgresql')
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [isViewer, tab])

  useEffect(() => {
    if (tab !== 'postgresql' && tab !== 'mysql' && tab !== 'mariadb' && tab !== 'redis') return
    api<{ versions: string[] }>(`/api/v1/catalog/versions?target=${tab}`, { silentError: true })
      .then((res) => {
        const list =
          res.versions && res.versions.length > 0
            ? res.versions
            : tab === 'mariadb'
              ? ['11.4', '10.11']
              : tab === 'mysql'
                ? ['8.4', '8.0']
                : tab === 'redis'
                  ? ['7.4', '7', '7.4-alpine', '7-alpine']
                  : ['17', '16', '15', '17-alpine', '16-alpine']
        setDbVersions(list)
      })
      .catch(() => {})
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [tab])

  const activeVersions = deployMode === 'native' ? nativeVersionsFor(tab) : dbVersions

  useEffect(() => {
    if (activeVersions.length > 0 && !activeVersions.includes(dbVersion)) {
      setDbVersion(activeVersions[0])
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [deployMode, tab, dbVersions])

  const versionOptions = activeVersions.map((v, idx) => {
    if (deployMode === 'native') {
      if (tab === 'redis' && v === 'latest') {
        return { value: v, label: t('latest (官方源最新稳定版)', 'latest (Official Repo Latest)') }
      }
      return { value: v, label: idx === 0 ? `${v} (${t('官方源，推荐', 'Official Repo, Recommended')})` : v }
    }
    if (tab === 'postgresql' || tab === 'redis') {
      if (v.includes('alpine')) {
        return { value: v, label: `${v} (${t('Alpine 轻量', 'Alpine')})` }
      }
      return {
        value: v,
        label: idx === 0 ? `${v} (${t('Debian 官方，推荐', 'Debian Official, Recommended')})` : `${v} (${t('Debian 官方', 'Debian Official')})`,
      }
    }
    return { value: v, label: idx === 0 ? `${v} (${t('官方，推荐', 'Official, Recommended')})` : v }
  })

  const engineServers = servers.filter((s) => s.engine === tab)
  const defaultPort = tab === 'mysql' || tab === 'mariadb' ? 3306 : tab === 'redis' ? 6379 : 5432
  const defaultAdminUser = tab === 'mysql' || tab === 'mariadb' ? 'root' : tab === 'redis' ? '' : 'postgres'
  const isEngineTab = tab === 'postgresql' || tab === 'mysql' || tab === 'mariadb' || tab === 'redis'

  return (
    <PageShell>
      <PageToolbar>
        <HeroTabs
          value={tab}
          onChange={(k) => setTab(k as typeof tab)}
          items={[
            { key: 'postgresql', label: 'PostgreSQL' },
            { key: 'mysql', label: 'MySQL' },
            { key: 'mariadb', label: 'MariaDB' },
            { key: 'redis', label: 'Redis' },
            ...(isViewer ? [] : [{ key: 'sqlite', label: 'SQLite' }]),
          ]}
        />

        <div className="flex flex-wrap items-center gap-2">
          <Button size="sm" variant="outline" onPress={() => navigateTo('backups', 'backups')}>
            {t('备份与恢复 →', 'Backups & Restore →')}
          </Button>
          {!isViewer && isEngineTab && (
            <>
              <Button
                size="sm"
                variant="outline"
                onPress={() => {
                  setExternalMode(true)
                  setExtPort(defaultPort)
                  setExtUser(defaultAdminUser)
                  setExtPass('')
                  setInstallModal(true)
                }}
              >
                {t('纳管外部 / wg0 实例', 'Connect External / wg0')}
              </Button>
              <Button size="sm" variant="primary" onPress={openLocalInstall}>
                {t('+ 安装本机实例', '+ Install Local')}
              </Button>
            </>
          )}
        </div>
      </PageToolbar>

      {isEngineTab && (
        <>
          {!loaded ? (
            <LoadingCard rows={5} />
          ) : engineServers.length === 0 ? (
            <EmptyBox
              icon={<Database className="w-5 h-5" />}
              title={t('{eng} 尚未安装或纳管', '{eng} Not Installed or Connected', { eng: tab.toUpperCase() })}
              description={t(
                '默认不预装数据库，按需安装本机实例或直接纳管 WireGuard (10.66.0.x) 内网实例。',
                'Databases are optional. Install a local instance or connect an external / WireGuard (10.66.0.x) instance.',
              )}
              action={
                !isViewer ? (
                  <Button variant="primary" onPress={openLocalInstall}>
                    {t('+ 安装本机 {eng}', '+ Install {eng}', { eng: tab.toUpperCase() })}
                  </Button>
                ) : undefined
              }
            />
          ) : (
            <ViewportCard>
              <div className="table-wrap">
                <table className="panel-table">
                  <thead>
                    <tr>
                      <th>{t('实例名称', 'Instance')}</th>
                      <th>{t('部署方式', 'Mode')}</th>
                      <th>{t('连接地址', 'Endpoint')}</th>
                      <th>{t('管理账号', 'Admin User')}</th>
                      <th>{t('状态')}</th>
                      <th className="text-right">{t('操作')}</th>
                    </tr>
                  </thead>
                  <tbody>
                    {engineServers.map((s) => (
                      <tr key={s.id}>
                        <td className="mono font-medium">{s.name}</td>
                        <td>
                          <div className="flex flex-col gap-0.5">
                            <Chip size="sm" variant="soft" className="w-fit text-[10px]">
                              {s.deploy_mode === 'native'
                                ? t('原生 systemd', 'Native systemd')
                                : s.deploy_mode === 'external'
                                  ? t('外部纳管', 'External')
                                  : t('容器', 'Container')}
                            </Chip>
                            {(s.service_name || s.image) && (
                              <span className="mono text-[10px] text-[var(--text-subtle)]">{s.service_name || s.image}</span>
                            )}
                          </div>
                        </td>
                        <td className="mono">
                          {s.host}:{s.port}
                        </td>
                        <td className="mono">{s.admin_user || '-'}</td>
                        <td className="mono">
                          <StatusDot ok={s.status === 'running' || s.status === 'ok' || s.status === 'online'} /> {s.status}
                        </td>
                        <td className="text-right whitespace-nowrap">
                          <div className="inline-flex items-center gap-1">
                            {!isViewer && (
                              <Button
                                size="sm"
                                variant="outline"
                                onPress={async () => {
                                  const res = await api<{ password: string }>(`/api/v1/databases/servers/${s.id}/password`)
                                  const ok = await copyText(res.password)
                                  toast(
                                    ok
                                      ? t('已复制 {name} 管理员密码', 'Copied password for {name}', { name: s.name })
                                      : `${t('密码', 'Password')}: ${res.password}`,
                                  )
                                }}
                              >
                                {t('复制密码', 'Copy Password')}
                              </Button>
                            )}
                            <Button
                              size="sm"
                              variant="outline"
                              onPress={async () => {
                                setManageServer(s)
                                if (s.engine === 'redis') {
                                  const r = await api<{ dbsize: string; keys: string[]; memory: string }>(`/api/v1/databases/servers/${s.id}/redis`)
                                  setRedisData(r)
                                } else {
                                  const d = await api<{ id: string; db_name: string; username: string; charset: string; created_at: number }[]>(
                                    `/api/v1/databases/servers/${s.id}/dbs`,
                                  )
                                  setDbList(d || [])
                                }
                              }}
                            >
                              {s.engine === 'redis' ? 'Keys' : t('库与用户', 'DBs & Users')}
                            </Button>
                            {!isViewer && (
                              <Button size="sm" variant="outline" onPress={() => openConfigModal(s)}>
                                {t('配置', 'Config')}
                              </Button>
                            )}
                            {!isViewer && s.engine !== 'redis' && (
                              <Button
                                size="sm"
                                variant="outline"
                                onPress={() => {
                                  setSqlServer(s)
                                  setSqlDBName('')
                                  setSqlInput(s.engine === 'postgresql' ? 'SELECT version();' : 'SELECT VERSION();')
                                  setSqlOutput('')
                                  setSqlDuration(null)
                                }}
                              >
                                {t('SQL 控制台', 'SQL Console')}
                              </Button>
                            )}
                            {!isViewer && (
                              <>
                                <Button
                                  size="sm"
                                  variant="outline"
                                  onPress={async () => {
                                    await api('/api/v1/backups/run', {
                                      method: 'POST',
                                      body: JSON.stringify({
                                        category: s.engine || 'database',
                                        server_id: s.id,
                                        source_name: s.name,
                                        storage_id: '',
                                      }),
                                    })
                                    toast(t('已发起 {name} 备份任务', 'Backup started for {name}', { name: s.name }))
                                  }}
                                >
                                  {t('立即备份', 'Backup Now')}
                                </Button>
                                <Button size="sm" variant="outline" onPress={() => setDelServer(s)}>
                                  {t('移除')}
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
        </>
      )}

      {tab === 'sqlite' && !isViewer && (
        <div className="flex-1 min-h-0 flex flex-col gap-3">
          <div className="shrink-0 flex flex-wrap items-center gap-2">
            <Input
              className="mono h-8 flex-1 min-w-[240px]"
              placeholder="/opt/panel/data/panel.db"
              value={sqlitePath}
              onChange={(e) => setSqlitePath(e.target.value)}
              onKeyDown={(e) => e.key === 'Enter' && inspectSQLite('')}
            />
            <Button size="sm" variant="primary" onPress={() => inspectSQLite('')}>
              {t('打开数据库', 'Open SQLite')}
            </Button>
          </div>

          <div className="flex-1 min-h-0 grid grid-cols-1 lg:grid-cols-4 gap-3">
            <ViewportCard
              className="min-h-[200px] lg:min-h-0"
              bodyClassName="p-2.5 space-y-1 overflow-y-auto"
              header={<span className="font-semibold text-[12px]">{t('数据表', 'Tables')} ({sqliteTables.length})</span>}
            >
              {sqliteTables.length === 0 && (
                <div className="text-center text-[var(--text-subtle)] py-10 text-[11px] mono">
                  {t('输入 .db 路径后点击「打开数据库」', 'Open a .db file to inspect tables')}
                </div>
              )}
              {sqliteTables.map((tb) => (
                <button
                  key={tb}
                  type="button"
                  onClick={() => inspectSQLite(tb)}
                  className={`w-full text-left px-2.5 py-1.5 rounded-lg text-[12px] mono cursor-pointer ${
                    sqliteSelTable === tb
                      ? 'bg-[var(--accent-bg)] text-[var(--accent-fg)]'
                      : 'hover:bg-[var(--surface-hover)] text-[var(--text-muted)]'
                  }`}
                >
                  {tb}
                </button>
              ))}
            </ViewportCard>

            <div className="lg:col-span-3 flex flex-col gap-3 min-h-0">
              <ViewportCard
                className="min-h-[220px] flex-1"
                header={
                  <span className="font-semibold text-[12px] mono">
                    {sqliteSelTable ? `${sqliteSelTable} (${sqliteTotal} rows)` : t('表数据预览', 'Table Preview')}
                  </span>
                }
              >
                <div className="table-wrap">
                  <table className="panel-table">
                    <thead>
                      <tr>
                        {(sqliteQueryRes?.columns || sqliteCols).map((col) => (
                          <th key={col} className="mono">{col}</th>
                        ))}
                      </tr>
                    </thead>
                    <tbody>
                      {(sqliteQueryRes?.rows || sqliteRows).map((row, idx) => (
                        <tr key={idx}>
                          {(sqliteQueryRes?.columns || sqliteCols).map((col) => (
                            <td key={col} className="mono text-[11px] max-w-xs truncate">
                              {row[col] === null || row[col] === undefined ? 'NULL' : String(row[col])}
                            </td>
                          ))}
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </ViewportCard>

              <ViewportCard
                className="shrink-0"
                bodyClassName="p-3 space-y-2"
                header={
                  <div className="flex flex-wrap items-center justify-between gap-2 w-full">
                    <span className="font-semibold text-[12px]">{t('SQL 查询控制台', 'SQLite Query')}</span>
                    <div className="flex items-center gap-3">
                      <HeroSwitch checked={sqliteReadOnly} onChange={setSqliteReadOnly} label={t('只读模式', 'Read-Only')} />
                      <Button
                        size="sm"
                        variant="primary"
                        onPress={async () => {
                          const res = await api<NonNullable<typeof sqliteQueryRes>>('/api/v1/databases/sqlite/query', {
                            method: 'POST',
                            confirm: !sqliteReadOnly,
                            body: JSON.stringify({
                              path: sqlitePath.trim(),
                              query: sqliteQuery,
                              read_only: sqliteReadOnly,
                            }),
                          })
                          setSqliteQueryRes(res)
                          if (res.rows_affected !== undefined) {
                            toast(t('执行成功，影响 {n} 行 ({ms}ms)', 'Executed, {n} rows affected ({ms}ms)', {
                              n: res.rows_affected,
                              ms: res.duration_ms || 0,
                            }))
                          } else {
                            toast(t('查询完成 ({n} 行, {ms}ms)', 'Returned {n} rows ({ms}ms)', {
                              n: res.rows?.length || 0,
                              ms: res.duration_ms || 0,
                            }))
                          }
                        }}
                      >
                        {t('执行 SQL', 'Run SQL')}
                      </Button>
                    </div>
                  </div>
                }
              >
                <TextArea
                  spellCheck={false}
                  className="mono w-full min-h-[84px] text-[12px]"
                  value={sqliteQuery}
                  onChange={(e) => setSqliteQuery(e.target.value)}
                />
              </ViewportCard>
            </div>
          </div>
        </div>
      )}

      {sqlServer && (
        <Modal title={`SQL Console · ${sqlServer.name} (${sqlServer.engine})`} onClose={() => setSqlServer(null)} widthClass="max-w-2xl">
          <div className="space-y-3">
            <div className="flex flex-wrap items-center gap-2">
              <Input
                className="mono h-8 flex-1"
                placeholder={t('目标库名 (可选)', 'Database name (optional)')}
                value={sqlDBName}
                onChange={(e) => setSqlDBName(e.target.value)}
              />
              <Button
                size="sm"
                variant="primary"
                isDisabled={sqlRunning || !sqlInput.trim()}
                onPress={async () => {
                  const isReadOnly = isReadOnlySQL(sqlInput)
                  setSqlRunning(true)
                  try {
                    const res = await api<{ output: string; duration_ms: number; error?: string }>(
                      `/api/v1/databases/servers/${sqlServer.id}/query`,
                      {
                        method: 'POST',
                        confirm: !isReadOnly,
                        body: JSON.stringify({ database: sqlDBName.trim(), query: sqlInput }),
                      },
                    )
                    setSqlOutput((res.output || '') + (res.error ? `\n[error] ${res.error}` : ''))
                    setSqlDuration(res.duration_ms)
                  } finally {
                    setSqlRunning(false)
                  }
                }}
              >
                {sqlRunning ? t('执行中...', 'Running...') : t('执行 SQL', 'Run SQL')}
              </Button>
            </div>
            <TextArea
              spellCheck={false}
              className="mono w-full min-h-[120px] text-[12px]"
              value={sqlInput}
              onChange={(e) => setSqlInput(e.target.value)}
            />
            {sqlDuration !== null && (
              <div className="mono text-[11px] text-[var(--text-subtle)]">{t('耗时', 'Duration')}: {sqlDuration}ms</div>
            )}
            <pre className="term-log-box p-3 max-h-64 overflow-auto text-[11px] whitespace-pre-wrap">
              {sqlOutput || t('(执行结果将显示在此处)', '(SQL output appears here)')}
            </pre>
          </div>
        </Modal>
      )}

      {installModal && (
        <Modal
          title={
            externalMode
              ? t('纳管外部 {eng} 实例', 'Connect External {eng}', { eng: tab.toUpperCase() })
              : t('安装本机 {eng}', 'Install Local {eng}', { eng: tab.toUpperCase() })
          }
          onClose={() => setInstallModal(false)}
          widthClass="max-w-lg"
        >
          <div className="space-y-3">
            {!externalMode ? (
              <>
                <div>
                  <Label className="block text-[11px] text-[var(--text-muted)] mb-1.5">{t('部署方式', 'Deployment Mode')}</Label>
                  <div className="grid grid-cols-1 sm:grid-cols-2 gap-2">
                    <button
                      type="button"
                      onClick={() => {
                        setDeployMode('container')
                        setExtUser(defaultAdminUser)
                      }}
                      className={`text-left p-2.5 rounded-lg border cursor-pointer transition-colors ${
                        deployMode === 'container'
                          ? 'border-[var(--accent-fg)] bg-[var(--accent-bg)]'
                          : 'border-[var(--border)] hover:bg-[var(--surface-hover)]'
                      }`}
                    >
                      <div className="flex items-center justify-between gap-1.5">
                        <span className="text-[12px] font-semibold">{t('容器部署', 'Container')}</span>
                        <Chip size="sm" variant="soft" color="success" className="text-[10px]">
                          {t('推荐', 'Recommended')}
                        </Chip>
                      </div>
                      <div className="text-[10px] text-[var(--text-muted)] mt-1">
                        {t('Docker Debian 官方镜像，支持多版本并存', 'Docker official Debian images, multi-version')}
                      </div>
                    </button>
                    <button
                      type="button"
                      onClick={() => {
                        setDeployMode('native')
                        setExtUser(defaultAdminUser)
                      }}
                      className={`text-left p-2.5 rounded-lg border cursor-pointer transition-colors ${
                        deployMode === 'native'
                          ? 'border-[var(--accent-fg)] bg-[var(--accent-bg)]'
                          : 'border-[var(--border)] hover:bg-[var(--surface-hover)]'
                      }`}
                    >
                      <div className="flex items-center justify-between gap-1.5">
                        <span className="text-[12px] font-semibold">{t('宿主机原生', 'Host Native')}</span>
                        <Chip size="sm" variant="soft" className="text-[10px] mono">
                          systemd
                        </Chip>
                      </div>
                      <div className="text-[10px] text-[var(--text-muted)] mt-1">
                        {t('官方源 + systemd 直装，免 Docker', 'Official APT/YUM repo + systemd, no Docker')}
                      </div>
                    </button>
                  </div>
                </div>

                {deployMode === 'container' && (
                  <div className="panel-surface p-2 text-[11px] text-[var(--text-muted)] flex flex-wrap items-center justify-between gap-2">
                    <span>
                      {t('默认采用官方 Debian 镜像（支持数据卷持久化；亦可选 Alpine 轻量标签）。', 'Uses official Debian image by default with persistent named volume.')}
                    </span>
                    {hostEnv && !hostEnv.has_docker && (
                      <Chip size="sm" variant="soft" color="warning" className="text-[10px]">
                        {t('当前未检测到 Docker，请先安装 Docker 或改用宿主机原生', 'Docker not detected')}
                      </Chip>
                    )}
                  </div>
                )}

                {deployMode === 'native' && (
                  <div className="panel-surface p-2.5 text-[11px] space-y-1">
                    {hostEnv?.native_ready ? (
                      <>
                        <div className="flex flex-wrap items-center justify-between gap-2">
                          <span className="text-[var(--text)] font-medium">
                            {hostEnv.os_name || hostEnv.os_id} · <span className="mono">{hostEnv.pkg_manager} + systemd</span>
                          </span>
                          <Chip size="sm" variant="soft" color="success" className="text-[10px]">
                            {t('环境就绪', 'Ready')}
                          </Chip>
                        </div>
                        <div className="text-[10px] text-[var(--text-subtle)]">
                          {t(
                            '将写入上游官方源（PGDG / MariaDB / MySQL / Redis）并托管 systemd 服务；同引擎宿主机仅支持单原生实例。',
                            'Installs from official upstream repo and manages systemd unit (single native instance per engine).',
                          )}
                        </div>
                      </>
                    ) : (
                      <Chip size="sm" variant="soft" color="danger" className="text-[10px]">
                        {hostEnv?.reason || t('正在检测宿主机环境...', 'Detecting host environment...')}
                      </Chip>
                    )}
                  </div>
                )}

                <div>
                  <Label className="block text-[11px] text-[var(--text-muted)] mb-1">
                    {deployMode === 'native' ? t('版本 (官方源)', 'Version (Official Repo)') : t('镜像版本', 'Image Version')}
                  </Label>
                  <HeroSelect value={dbVersion} onChange={setDbVersion} options={versionOptions} />
                </div>
                <div>
                  <Label className="block text-[11px] text-[var(--text-muted)] mb-1">{t('监听地址 (推荐仅 127.0.0.1 或 wg0 内网)', 'Bind Address (127.0.0.1 or wg0 recommended)')}</Label>
                  <HeroSelect
                    value={bindAddr}
                    onChange={setBindAddr}
                    options={[
                      { value: '127.0.0.1', label: t('127.0.0.1 (仅本机)', '127.0.0.1 (Local only)') },
                      { value: '10.66.0.1', label: t('10.66.0.1 (WireGuard 内网)', '10.66.0.1 (WireGuard Mesh)') },
                      { value: '0.0.0.0', label: t('0.0.0.0 (公网暴露)', '0.0.0.0 (Public)') },
                    ]}
                  />
                </div>
              </>
            ) : (
              <div>
                <Label className="block text-[11px] text-[var(--text-muted)] mb-1">{t('主机 / 内网 IP', 'Host / Private IP')}</Label>
                <Input className="mono h-8 w-full" value={extHost} onChange={(e) => setExtHost(e.target.value)} />
              </div>
            )}
            <div className={`grid ${tab === 'redis' && !externalMode ? 'grid-cols-1' : 'grid-cols-1 sm:grid-cols-2'} gap-2`}>
              <div>
                <Label className="block text-[11px] text-[var(--text-muted)] mb-1">{t('端口', 'Port')}</Label>
                <Input type="number" className="mono h-8 w-full" value={String(extPort)} onChange={(e) => setExtPort(Number(e.target.value))} />
              </div>
              {!(tab === 'redis' && !externalMode) && (
                <div>
                  <Label className="block text-[11px] text-[var(--text-muted)] mb-1">{t('管理员用户', 'Admin Username')}</Label>
                  <Input
                    className="mono h-8 w-full"
                    disabled={!externalMode && deployMode === 'native'}
                    value={extUser}
                    onChange={(e) => setExtUser(e.target.value)}
                  />
                </div>
              )}
            </div>
            <div>
              <Label className="block text-[11px] text-[var(--text-muted)] mb-1">{t('密码', 'Password')}</Label>
              <Input type="password" className="mono h-8 w-full" value={extPass} onChange={(e) => setExtPass(e.target.value)} placeholder={t('留空自动生成强密码', 'Leave empty to auto-generate')} />
            </div>
            {!externalMode && deployMode === 'container' && (
              <div className="p-2.5 rounded-xl bg-amber-500/10 border border-amber-500/30 space-y-1 text-[11px]">
                <HeroCheckbox
                  checked={dbPurgeData}
                  onChange={setDbPurgeData}
                  label={t('部署前清空同端口旧容器数据卷 ({vol})', 'Purge existing container volume ({vol}) before deploy', {
                    vol: `panel-${tab}-${extPort}-data`,
                  })}
                />
                <div className="text-amber-700 dark:text-amber-400 pl-6 leading-relaxed">
                  {t(
                    '如曾安装同端口数据库导致密码或版本不兼容，勾选此项可彻底清空旧数据。',
                    'Enable this to wipe stale data if a previous instance on the same port causes password or version errors.',
                  )}
                </div>
              </div>
            )}
            <div className="flex justify-end gap-2 pt-2">
              <Button size="sm" variant="outline" onPress={() => setInstallModal(false)}>
                {t('取消')}
              </Button>
              <Button
                size="sm"
                variant={!externalMode && deployMode === 'container' && dbPurgeData ? 'danger' : 'primary'}
                isDisabled={dbSubmitting || (!externalMode && deployMode === 'native' && !hostEnv?.native_ready)}
                onPress={async () => {
                  const shouldPurge = !externalMode && deployMode === 'container' && dbPurgeData
                  const doInstall = async () => {
                    setDbSubmitting(true)
                    try {
                      await api('/api/v1/databases/engine/install', {
                        method: 'POST',
                        confirm: shouldPurge,
                        body: JSON.stringify({
                          engine: tab,
                          version: dbVersion || activeVersions[0] || '',
                          deploy_mode: externalMode ? 'external' : deployMode,
                          bind_addr: bindAddr,
                          external: externalMode,
                          host: externalMode ? extHost : bindAddr,
                          port: extPort,
                          admin_user: extUser,
                          password: extPass,
                          purge_data: shouldPurge,
                        }),
                      })
                      toast(
                        externalMode
                          ? t('外部数据库实例已登记', 'External instance registered')
                          : t('已提交安装 {eng} {ver} 任务', 'Install task started for {eng} {ver}', { eng: tab, ver: dbVersion || activeVersions[0] || '' }),
                      )
                      setInstallModal(false)
                      setDbPurgeData(false)
                      load()
                    } finally {
                      setDbSubmitting(false)
                    }
                  }
                  if (shouldPurge) {
                    const volName = `panel-${tab}-${extPort}-data`
                    confirm({
                      title: t('确认清空数据库数据卷并重装', 'Purge Volume & Reinstall DB'),
                      message: t(
                        '将在部署前永久删除数据卷 {vol} 及其中的所有数据库文件（不可恢复）。',
                        'This will permanently remove volume {vol} and all database files inside it.',
                        { vol: volName },
                      ),
                      danger: true,
                      confirmText: t('确认清空并安装', 'Purge & Install'),
                      onConfirm: doInstall,
                    })
                    return
                  }
                  await doInstall()
                }}
              >
                {dbSubmitting
                  ? t('提交中...', 'Submitting...')
                  : !externalMode && deployMode === 'container' && dbPurgeData
                    ? t('清空数据并安装', 'Purge & Install')
                    : t('确认')}
              </Button>
            </div>
          </div>
        </Modal>
      )}

      {manageServer && (
        <Modal
          title={`${manageServer.engine === 'redis' ? t('Redis Key 查看器', 'Redis Keys') : t('数据库与用户管理', 'Databases & Users')} · ${manageServer.name}`}
          onClose={() => {
            setManageServer(null)
            setRevealedDbPw({})
          }}
          widthClass="max-w-3xl"
        >
          {manageServer.engine === 'redis' ? (
            <div className="space-y-3">
              <div className="flex items-center justify-between mono text-[12px] panel-surface p-2.5">
                <span>DBSIZE: {redisData?.dbsize || '-'}</span>
                <span>Memory: {redisData?.memory || '-'}</span>
              </div>
              <div className="flex gap-2">
                <Input className="mono h-8 flex-1" value={redisPattern} onChange={(e) => setRedisPattern(e.target.value)} placeholder="SCAN pattern (*)" />
                <Button
                  size="sm"
                  variant="primary"
                  onPress={async () => {
                    const r = await api<{ dbsize: string; keys: string[]; memory: string }>(
                      `/api/v1/databases/servers/${manageServer.id}/redis?pattern=${encodeURIComponent(redisPattern)}`,
                    )
                    setRedisData(r)
                  }}
                >
                  {t('扫描 Keys', 'Scan Keys')}
                </Button>
              </div>
              <div className="max-h-60 overflow-y-auto panel-surface p-2.5 mono text-[11px] space-y-1">
                {(!redisData?.keys || redisData.keys.length === 0) && <div className="text-[var(--text-subtle)]">(empty)</div>}
                {(redisData?.keys || []).map((k, idx) => (
                  <div key={idx} className="border-b border-[var(--border)] py-0.5 last:border-none">
                    {k}
                  </div>
                ))}
              </div>
            </div>
          ) : (
            <div className="space-y-3">
              {!isViewer && (
                <div className="grid grid-cols-1 sm:grid-cols-4 gap-2">
                  <Input className="mono h-8" placeholder={t('库名 db_name', 'DB Name')} value={newDbName} onChange={(e) => setNewDbName(e.target.value)} />
                  <Input className="mono h-8" placeholder={t('用户名 (可选)', 'User (optional)')} value={newDbUser} onChange={(e) => setNewDbUser(e.target.value)} />
                  <Input className="mono h-8" placeholder={t('密码 (留空生成)', 'Password (auto)')} value={newDbPass} onChange={(e) => setNewDbPass(e.target.value)} />
                  <Button
                    size="sm"
                    variant="primary"
                    onPress={async () => {
                      const usedAuto = !newDbPass
                      const created = await api<{ id: string; db_name: string; password?: string }>(
                        `/api/v1/databases/servers/${manageServer.id}/dbs`,
                        {
                          method: 'POST',
                          body: JSON.stringify({ db_name: newDbName.trim(), username: newDbUser.trim(), password: newDbPass }),
                        },
                      )
                      if (created?.password) {
                        setRevealedDbPw((prev) => ({ ...prev, [created.db_name]: created.password! }))
                      }
                      toast(
                        usedAuto && created?.password
                          ? t('已创建数据库 {name}，已显示自动生成的密码', 'Created {name}, auto-generated password shown', { name: created.db_name || newDbName })
                          : t('已创建数据库 {name}', 'Created database {name}', { name: created?.db_name || newDbName }),
                      )
                      setNewDbName('')
                      setNewDbUser('')
                      setNewDbPass('')
                      const d = await api<{ id: string; db_name: string; username: string; charset: string; created_at: number }[]>(
                        `/api/v1/databases/servers/${manageServer.id}/dbs`,
                      )
                      setDbList(d || [])
                    }}
                  >
                    {t('新建库', 'Create DB')}
                  </Button>
                </div>
              )}
              <div className="table-wrap">
                <table className="panel-table">
                  <thead>
                    <tr>
                      <th>{t('库名', 'DB Name')}</th>
                      <th>{t('所属用户', 'Owner')}</th>
                      {!isViewer && <th>{t('密码', 'Password')}</th>}
                      <th>{t('字符集', 'Charset')}</th>
                      <th>{t('创建时间')}</th>
                      <th className="text-right">{t('操作')}</th>
                    </tr>
                  </thead>
                  <tbody>
                    {dbList.length === 0 && (
                      <tr>
                        <td colSpan={isViewer ? 5 : 6} className="text-center text-[var(--text-subtle)] py-4">
                          {t('暂无业务库记录', 'No databases yet')}
                        </td>
                      </tr>
                    )}
                    {dbList.map((d) => {
                      const shownPw = revealedDbPw[d.db_name]
                      return (
                        <tr key={d.id}>
                          <td className="mono font-medium">{d.db_name}</td>
                          <td className="mono">{d.username}</td>
                          {!isViewer && (
                            <td className="mono text-[11px] whitespace-nowrap">
                              <code className="select-all">{shownPw ?? '••••••••'}</code>
                            </td>
                          )}
                          <td className="mono">{d.charset}</td>
                          <td className="mono text-[var(--text-muted)] whitespace-nowrap">{fmtTime(d.created_at)}</td>
                          <td className="text-right whitespace-nowrap">
                            {!isViewer && (
                              <div className="inline-flex items-center gap-1.5">
                                <Button
                                  size="sm"
                                  variant="outline"
                                  onPress={async () => {
                                    if (!manageServer) return
                                    if (shownPw !== undefined) {
                                      setRevealedDbPw((prev) => {
                                        const next = { ...prev }
                                        delete next[d.db_name]
                                        return next
                                      })
                                      return
                                    }
                                    const res = await api<{ password: string }>(
                                      `/api/v1/databases/servers/${manageServer.id}/dbs/${encodeURIComponent(d.db_name)}/password`,
                                    )
                                    setRevealedDbPw((prev) => ({ ...prev, [d.db_name]: res.password }))
                                  }}
                                >
                                  {shownPw !== undefined ? t('隐藏', 'Hide') : t('查看', 'Show')}
                                </Button>
                                <Button
                                  size="sm"
                                  variant="outline"
                                  onPress={async () => {
                                    if (!manageServer) return
                                    let pw = shownPw
                                    if (!pw) {
                                      const res = await api<{ password: string }>(
                                        `/api/v1/databases/servers/${manageServer.id}/dbs/${encodeURIComponent(d.db_name)}/password`,
                                      )
                                      pw = res.password
                                    }
                                    const ok = await copyText(pw)
                                    if (ok) {
                                      toast(t('已复制密码', 'Password copied'))
                                    } else {
                                      setRevealedDbPw((prev) => ({ ...prev, [d.db_name]: pw! }))
                                      toast(t('已显示密码，请手动复制', 'Password revealed, please copy manually'))
                                    }
                                  }}
                                >
                                  {t('复制密码', 'Copy')}
                                </Button>
                                <Button
                                  size="sm"
                                  variant="outline"
                                  onPress={() => {
                                    if (!manageServer) return
                                    setDropDbTarget({ serverId: manageServer.id, dbName: d.db_name })
                                  }}
                                >
                                  {t('删除库', 'Drop')}
                                </Button>
                              </div>
                            )}
                          </td>
                        </tr>
                      )
                    })}
                  </tbody>
                </table>
              </div>
            </div>
          )}
        </Modal>
      )}

      {cfgServer && cfgData && (
        <Modal
          title={`${t('数据库实例配置', 'Instance Config')} · ${cfgServer.name} (${cfgServer.engine.toUpperCase()})`}
          onClose={() => !cfgSaving && setCfgServer(null)}
          widthClass="max-w-2xl"
        >
          <div className="space-y-3">
            {cfgServer.deploy_mode === 'external' ? (
              <div className="space-y-3">
                <div className="panel-surface p-2.5 text-[11px] text-[var(--text-muted)]">
                  {t('外部纳管实例仅更新面板保存的连接地址、端口与管理凭据，不会重启远端服务。', 'External instances only update saved connection details.')}
                </div>
                <div className="grid grid-cols-1 sm:grid-cols-2 gap-2.5">
                  <div>
                    <Label className="block text-[11px] text-[var(--text-muted)] mb-1">{t('主机 / IP', 'Host')}</Label>
                    <Input className="mono h-8 w-full" value={cfgExtHost} onChange={(e) => setCfgExtHost(e.target.value)} />
                  </div>
                  <div>
                    <Label className="block text-[11px] text-[var(--text-muted)] mb-1">{t('端口', 'Port')}</Label>
                    <Input type="number" className="mono h-8 w-full" value={cfgExtPort} onChange={(e) => setCfgExtPort(e.target.value)} />
                  </div>
                  <div>
                    <Label className="block text-[11px] text-[var(--text-muted)] mb-1">{t('管理账号', 'Admin User')}</Label>
                    <Input className="mono h-8 w-full" value={cfgExtUser} onChange={(e) => setCfgExtUser(e.target.value)} />
                  </div>
                  <div>
                    <Label className="block text-[11px] text-[var(--text-muted)] mb-1">{t('新密码 (留空不修改)', 'New Password (optional)')}</Label>
                    <Input
                      type="password"
                      className="mono h-8 w-full"
                      value={cfgData.new_password || ''}
                      onChange={(e) => setCfgData({ ...cfgData, new_password: e.target.value })}
                    />
                  </div>
                </div>
              </div>
            ) : (
              <>
                <HeroTabs
                  variant="secondary"
                  value={cfgTab}
                  onChange={(k) => setCfgTab(k as typeof cfgTab)}
                  items={[
                    { key: 'visual', label: t('可视化配置', 'Visual Config') },
                    { key: 'preview', label: t('配置文件预览', 'Config Preview') },
                    { key: 'custom', label: t('高级自定义', 'Custom Directives') },
                  ]}
                />

                {cfgTab === 'visual' && (
                  <div className="space-y-3">
                    <div className="panel-surface p-3 space-y-2.5">
                      <div className="grid grid-cols-1 sm:grid-cols-2 gap-2.5">
                        <div>
                          <Label className="block text-[11px] text-[var(--text-muted)] mb-1">{t('监听 / 远程访问', 'Listen & Remote Access')}</Label>
                          <HeroSelect
                            size="sm"
                            value={cfgData.bind_addr}
                            onChange={(v) => setCfgData({ ...cfgData, bind_addr: v, remote_access: v !== '127.0.0.1' })}
                            options={[
                              { value: '127.0.0.1', label: t('127.0.0.1 (仅本机)', '127.0.0.1 (Local only)') },
                              { value: '10.66.0.1', label: t('10.66.0.1 (WireGuard 内网)', '10.66.0.1 (WireGuard)') },
                              { value: '0.0.0.0', label: t('0.0.0.0 (开启远程访问)', '0.0.0.0 (Remote Access)') },
                            ]}
                          />
                        </div>
                        <div>
                          <Label className="block text-[11px] text-[var(--text-muted)] mb-1">
                            {t('修改管理员密码', 'New Password')} ·{' '}
                            <span className="mono">{cfgHasPass ? t('已设置密码', 'Password set') : t('未设置密码', 'No password')}</span>
                          </Label>
                          <Input
                            type="password"
                            className="mono h-8 w-full"
                            placeholder={t('留空保持原密码不变', 'Leave empty to keep current')}
                            value={cfgData.new_password || ''}
                            onChange={(e) => setCfgData({ ...cfgData, new_password: e.target.value })}
                          />
                        </div>
                      </div>
                      {cfgData.bind_addr === '0.0.0.0' && (
                        <div className="flex flex-wrap items-center justify-between gap-2 pt-1">
                          <HeroCheckbox
                            checked={cfgAutoFW}
                            onChange={setCfgAutoFW}
                            label={t(`同步在防火墙放行 TCP :${cfgServer.port}`, `Allow TCP :${cfgServer.port} in firewall`)}
                          />
                          {cfgServer.engine === 'redis' && !cfgHasPass && !(cfgData.new_password || '').trim() && (
                            <Chip size="sm" variant="soft" color="danger" className="mono text-[10px]">
                              {t('Redis 暴露公网前必须设置密码', 'Redis requires a password for 0.0.0.0')}
                            </Chip>
                          )}
                        </div>
                      )}
                    </div>

                    {cfgServer.engine === 'postgresql' && (
                      <div className="grid grid-cols-2 sm:grid-cols-3 gap-2.5">
                        <div>
                          <Label className="block text-[10px] text-[var(--text-muted)] mb-1">max_connections</Label>
                          <Input type="number" className="mono h-8 w-full" value={String(cfgData.max_connections)} onChange={(e) => setCfgData({ ...cfgData, max_connections: Number(e.target.value) || 100 })} />
                        </div>
                        <div>
                          <Label className="block text-[10px] text-[var(--text-muted)] mb-1">shared_buffers</Label>
                          <Input className="mono h-8 w-full" value={cfgData.shared_buffers} onChange={(e) => setCfgData({ ...cfgData, shared_buffers: e.target.value })} />
                        </div>
                        <div>
                          <Label className="block text-[10px] text-[var(--text-muted)] mb-1">work_mem</Label>
                          <Input className="mono h-8 w-full" value={cfgData.work_mem} onChange={(e) => setCfgData({ ...cfgData, work_mem: e.target.value })} />
                        </div>
                        <div>
                          <Label className="block text-[10px] text-[var(--text-muted)] mb-1">effective_cache_size</Label>
                          <Input className="mono h-8 w-full" value={cfgData.effective_cache_size} onChange={(e) => setCfgData({ ...cfgData, effective_cache_size: e.target.value })} />
                        </div>
                        <div>
                          <Label className="block text-[10px] text-[var(--text-muted)] mb-1">max_worker_processes</Label>
                          <Input type="number" className="mono h-8 w-full" value={String(cfgData.max_worker_processes)} onChange={(e) => setCfgData({ ...cfgData, max_worker_processes: Number(e.target.value) || 8 })} />
                        </div>
                        <div>
                          <Label className="block text-[10px] text-[var(--text-muted)] mb-1">max_parallel_workers</Label>
                          <Input type="number" className="mono h-8 w-full" value={String(cfgData.max_parallel_workers)} onChange={(e) => setCfgData({ ...cfgData, max_parallel_workers: Number(e.target.value) || 4 })} />
                        </div>
                        <div>
                          <Label className="block text-[10px] text-[var(--text-muted)] mb-1">parallel_per_gather</Label>
                          <Input type="number" className="mono h-8 w-full" value={String(cfgData.max_parallel_workers_per_gather)} onChange={(e) => setCfgData({ ...cfgData, max_parallel_workers_per_gather: Number(e.target.value) || 2 })} />
                        </div>
                        <div>
                          <Label className="block text-[10px] text-[var(--text-muted)] mb-1">log_min_duration (ms)</Label>
                          <Input type="number" className="mono h-8 w-full" value={String(cfgData.log_min_duration_statement_ms)} onChange={(e) => setCfgData({ ...cfgData, log_min_duration_statement_ms: Number(e.target.value) })} />
                        </div>
                      </div>
                    )}

                    {(cfgServer.engine === 'mysql' || cfgServer.engine === 'mariadb') && (
                      <div className="space-y-2.5">
                        <div className="grid grid-cols-2 sm:grid-cols-3 gap-2.5">
                          <div>
                            <Label className="block text-[10px] text-[var(--text-muted)] mb-1">max_connections</Label>
                            <Input type="number" className="mono h-8 w-full" value={String(cfgData.max_connections)} onChange={(e) => setCfgData({ ...cfgData, max_connections: Number(e.target.value) || 200 })} />
                          </div>
                          <div>
                            <Label className="block text-[10px] text-[var(--text-muted)] mb-1">{t('线程缓存 (thread_cache_size)', 'thread_cache_size')}</Label>
                            <Input type="number" className="mono h-8 w-full" value={String(cfgData.thread_cache_size)} onChange={(e) => setCfgData({ ...cfgData, thread_cache_size: Number(e.target.value) || 0 })} />
                          </div>
                          <div>
                            <Label className="block text-[10px] text-[var(--text-muted)] mb-1">innodb_buffer_pool_size</Label>
                            <Input className="mono h-8 w-full" value={cfgData.innodb_buffer_pool_size} onChange={(e) => setCfgData({ ...cfgData, innodb_buffer_pool_size: e.target.value })} />
                          </div>
                          <div>
                            <Label className="block text-[10px] text-[var(--text-muted)] mb-1">{t('InnoDB IO 线程数', 'innodb_io_threads')}</Label>
                            <Input type="number" className="mono h-8 w-full" value={String(cfgData.innodb_io_threads)} onChange={(e) => setCfgData({ ...cfgData, innodb_io_threads: Number(e.target.value) || 4 })} />
                          </div>
                          <div>
                            <Label className="block text-[10px] text-[var(--text-muted)] mb-1">max_allowed_packet</Label>
                            <Input className="mono h-8 w-full" value={cfgData.max_allowed_packet} onChange={(e) => setCfgData({ ...cfgData, max_allowed_packet: e.target.value })} />
                          </div>
                          <div>
                            <Label className="block text-[10px] text-[var(--text-muted)] mb-1">character_set</Label>
                            <HeroSelect
                              size="sm"
                              value={cfgData.character_set}
                              onChange={(v) => setCfgData({ ...cfgData, character_set: v })}
                              options={['utf8mb4', 'utf8mb3', 'latin1'].map((c) => ({ value: c, label: c }))}
                            />
                          </div>
                          <div>
                            <Label className="block text-[10px] text-[var(--text-muted)] mb-1">wait_timeout (s)</Label>
                            <Input type="number" className="mono h-8 w-full" value={String(cfgData.wait_timeout)} onChange={(e) => setCfgData({ ...cfgData, wait_timeout: Number(e.target.value) || 28800 })} />
                          </div>
                          <div>
                            <Label className="block text-[10px] text-[var(--text-muted)] mb-1">long_query_time (s)</Label>
                            <Input type="number" className="mono h-8 w-full" value={String(cfgData.long_query_time)} onChange={(e) => setCfgData({ ...cfgData, long_query_time: Number(e.target.value) || 2 })} />
                          </div>
                          <div className="flex items-end pb-1">
                            <HeroCheckbox checked={cfgData.slow_query_log} onChange={(c) => setCfgData({ ...cfgData, slow_query_log: c })} label={t('慢查询日志', 'Slow Query Log')} />
                          </div>
                        </div>

                        {cfgServer.engine === 'mariadb' ? (
                          <div className="grid grid-cols-1 sm:grid-cols-2 gap-2.5 panel-surface p-2.5">
                            <div>
                              <Label className="block text-[10px] text-[var(--text-muted)] mb-1">{t('线程池模式 (thread_handling)', 'thread_handling')}</Label>
                              <HeroSelect
                                size="sm"
                                value={cfgData.thread_handling}
                                onChange={(v) => setCfgData({ ...cfgData, thread_handling: v })}
                                options={[
                                  { value: 'one-thread-per-connection', label: 'one-thread-per-connection' },
                                  { value: 'pool-of-threads', label: t('pool-of-threads (启用线程池)', 'pool-of-threads (Thread Pool)') },
                                ]}
                              />
                            </div>
                            <div>
                              <Label className="block text-[10px] text-[var(--text-muted)] mb-1">{t('线程池大小 (thread_pool_size, 0=自动)', 'thread_pool_size (0=auto)')}</Label>
                              <Input type="number" className="mono h-8 w-full" value={String(cfgData.thread_pool_size)} onChange={(e) => setCfgData({ ...cfgData, thread_pool_size: Number(e.target.value) || 0 })} />
                            </div>
                          </div>
                        ) : (
                          <div className="text-[11px] text-[var(--text-subtle)]">
                            {t('MySQL 社区版使用 thread_cache_size 缓存连接线程；如需原生 pool-of-threads 线程池请使用 MariaDB。', 'MySQL uses thread_cache_size; use MariaDB for native pool-of-threads.')}
                          </div>
                        )}
                      </div>
                    )}

                    {cfgServer.engine === 'redis' && (
                      <div className="space-y-2.5">
                        <div className="grid grid-cols-2 sm:grid-cols-3 gap-2.5">
                          <div>
                            <Label className="block text-[10px] text-[var(--text-muted)] mb-1">{t('IO 线程数 (io-threads, 1-16)', 'io-threads (1-16)')}</Label>
                            <Input type="number" min={1} max={16} className="mono h-8 w-full" value={String(cfgData.io_threads)} onChange={(e) => setCfgData({ ...cfgData, io_threads: Number(e.target.value) || 1 })} />
                          </div>
                          <div>
                            <Label className="block text-[10px] text-[var(--text-muted)] mb-1">{t('最大连接 (maxclients)', 'maxclients')}</Label>
                            <Input type="number" className="mono h-8 w-full" value={String(cfgData.max_connections)} onChange={(e) => setCfgData({ ...cfgData, max_connections: Number(e.target.value) || 10000 })} />
                          </div>
                          <div>
                            <Label className="block text-[10px] text-[var(--text-muted)] mb-1">{t('最大内存 (0=不限, e.g. 512mb)', 'maxmemory')}</Label>
                            <Input className="mono h-8 w-full" value={cfgData.maxmemory} onChange={(e) => setCfgData({ ...cfgData, maxmemory: e.target.value })} />
                          </div>
                          <div>
                            <Label className="block text-[10px] text-[var(--text-muted)] mb-1">maxmemory-policy</Label>
                            <HeroSelect
                              size="sm"
                              value={cfgData.maxmemory_policy}
                              onChange={(v) => setCfgData({ ...cfgData, maxmemory_policy: v })}
                              options={['noeviction', 'allkeys-lru', 'volatile-lru', 'allkeys-lfu', 'volatile-lfu', 'allkeys-random', 'volatile-ttl'].map((p) => ({ value: p, label: p }))}
                            />
                          </div>
                          <div>
                            <Label className="block text-[10px] text-[var(--text-muted)] mb-1">appendfsync</Label>
                            <HeroSelect
                              size="sm"
                              value={cfgData.appendfsync}
                              onChange={(v) => setCfgData({ ...cfgData, appendfsync: v })}
                              options={['everysec', 'always', 'no'].map((p) => ({ value: p, label: p }))}
                            />
                          </div>
                          <div>
                            <Label className="block text-[10px] text-[var(--text-muted)] mb-1">databases / timeout(s)</Label>
                            <div className="flex gap-1.5">
                              <Input type="number" className="mono h-8 w-full" value={String(cfgData.databases)} onChange={(e) => setCfgData({ ...cfgData, databases: Number(e.target.value) || 16 })} />
                              <Input type="number" className="mono h-8 w-full" value={String(cfgData.timeout)} onChange={(e) => setCfgData({ ...cfgData, timeout: Number(e.target.value) || 0 })} />
                            </div>
                          </div>
                        </div>
                        <div className="flex flex-wrap gap-4 pt-1">
                          <HeroCheckbox checked={cfgData.io_threads_do_reads} onChange={(c) => setCfgData({ ...cfgData, io_threads_do_reads: c })} label="io-threads-do-reads" />
                          <HeroCheckbox checked={cfgData.appendonly} onChange={(c) => setCfgData({ ...cfgData, appendonly: c })} label="AOF (appendonly)" />
                          <HeroCheckbox checked={cfgData.save_rdb} onChange={(c) => setCfgData({ ...cfgData, save_rdb: c })} label={t('RDB 快照持久化', 'RDB Snapshots')} />
                        </div>
                      </div>
                    )}
                  </div>
                )}

                {cfgTab === 'preview' && (
                  <div className="space-y-2">
                    <div className="mono text-[11px] text-[var(--text-muted)]">{cfgPath}</div>
                    <pre className="term-log-box p-3 max-h-72 overflow-auto text-[11px] whitespace-pre-wrap">
                      {cfgRendered || t('(保存配置后自动生成完整配置文件)', '(Save to generate config preview)')}
                    </pre>
                  </div>
                )}

                {cfgTab === 'custom' && (
                  <div className="space-y-2">
                    <div className="text-[11px] text-[var(--text-muted)]">
                      {cfgServer.engine === 'postgresql'
                        ? cfgServer.deploy_mode === 'native'
                          ? t('每行填写一条 key = value 参数，将直接写入 99-panel.conf。', 'Enter one key = value directive per line for 99-panel.conf.')
                          : t('每行填写一条 key = value 参数，将作为 -c 参数传入容器。', 'Enter one key = value directive per line.')
                        : t('附加配置行将直接追加到配置文件末尾。', 'Additional directives appended to the generated config.')}
                    </div>
                    <TextArea
                      spellCheck={false}
                      className="mono w-full min-h-[180px] text-[12px]"
                      value={cfgData.custom_conf}
                      onChange={(e) => setCfgData({ ...cfgData, custom_conf: e.target.value })}
                    />
                  </div>
                )}
              </>
            )}

            <div className="flex items-center justify-between gap-2 pt-2 border-t border-[var(--border)]">
              <span className="text-[11px] text-[var(--text-subtle)]">
                {cfgServer.deploy_mode === 'container'
                  ? t('应用配置将重建容器并保留数据卷。', 'Applying config recreates the container while preserving data volumes.')
                  : cfgServer.deploy_mode === 'native'
                    ? t('应用配置将写入宿主机配置文件并重启 systemd 服务（失败自动回滚）。', 'Writes host config and restarts systemd service (auto-rollback on error).')
                    : ''}
              </span>
              <div className="flex gap-2">
                <Button size="sm" variant="outline" isDisabled={cfgSaving} onPress={() => setCfgServer(null)}>
                  {t('取消')}
                </Button>
                <Button
                  size="sm"
                  variant="primary"
                  isDisabled={cfgSaving}
                  onPress={async () => {
                    setCfgSaving(true)
                    try {
                      const res = await api<{
                        server: DBServer
                        config: DBConfigModel
                        config_path: string
                        rendered_conf: string
                        has_password: boolean
                        message?: string
                      }>(`/api/v1/databases/servers/${cfgServer.id}/config`, {
                        method: 'PUT',
                        confirm: true,
                        body: JSON.stringify({
                          config: cfgData,
                          host: cfgExtHost,
                          port: Number(cfgExtPort) || cfgServer.port,
                          admin_user: cfgExtUser,
                          auto_firewall: cfgAutoFW,
                        }),
                      })
                      setCfgServer(res.server)
                      setCfgData({ ...res.config, new_password: '' })
                      setCfgPath(res.config_path || '')
                      setCfgRendered(res.rendered_conf || '')
                      setCfgHasPass(res.has_password)
                      toast(res.message || t('数据库实例配置已保存并应用', 'Database configuration applied'))
                      load()
                    } finally {
                      setCfgSaving(false)
                    }
                  }}
                >
                  {cfgSaving ? t('应用中...', 'Applying...') : t('保存并应用', 'Save & Apply')}
                </Button>
              </div>
            </div>
          </div>
        </Modal>
      )}

      <ConfirmDialog
        open={!!delServer}
        danger
        title={t('移除数据库实例', 'Remove Database Instance')}
        message={
          delServer?.deploy_mode === 'native'
            ? t(
                '将停止并禁用 "{name}" 的 systemd 服务并清理面板托管配置，宿主机数据目录与系统软件包将保留，确认继续？',
                'Stop and disable systemd service for "{name}" and remove Panel config? Data directory and OS packages are preserved.',
                { name: delServer?.name || '' },
              )
            : delServer?.deploy_mode === 'container'
              ? t(
                  '将停止并移除容器 "{name}"，命名数据卷仍会保留以防数据丢失，确认继续？',
                  'Stop and remove container "{name}"? Named data volume is preserved.',
                  { name: delServer?.name || '' },
                )
              : t('确认移除外部实例 "{name}" 纳管记录？', 'Remove external database entry "{name}"?', { name: delServer?.name || '' })
        }
        onCancel={() => setDelServer(null)}
        onConfirm={async () => {
          if (!delServer) return
          await api(`/api/v1/databases/servers/${delServer.id}`, { method: 'DELETE', confirm: true })
          toast(t('已移除'))
          setDelServer(null)
          load()
        }}
      />

      <ConfirmDialog
        open={!!dropDbTarget}
        danger
        title={t('删除业务数据库', 'Drop Database')}
        message={t('确认永久删除数据库「{name}」？此操作不可恢复。', 'Permanently drop database "{name}"? This cannot be undone.', {
          name: dropDbTarget?.dbName || '',
        })}
        onCancel={() => setDropDbTarget(null)}
        onConfirm={async () => {
          if (!dropDbTarget) return
          await api(`/api/v1/databases/servers/${dropDbTarget.serverId}/dbs/${encodeURIComponent(dropDbTarget.dbName)}`, {
            method: 'DELETE',
            confirm: true,
          })
          toast(t('已删除数据库 {name}', 'Dropped database {name}', { name: dropDbTarget.dbName }))
          const sid = dropDbTarget.serverId
          setDropDbTarget(null)
          const updated = await api<{ id: string; db_name: string; username: string; charset: string; created_at: number }[]>(
            `/api/v1/databases/servers/${sid}/dbs`,
          )
          setDbList(updated || [])
        }}
      />
      {confirmDialog}
    </PageShell>
  )
}
