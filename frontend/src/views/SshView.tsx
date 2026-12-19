import { useEffect, useRef, useState } from 'react'
import { Button, Chip, Input, Label, TextArea } from '@heroui/react'
import { api, copyText, fmtTime, getCached } from '../lib/api'
import { useI18n } from '../lib/i18n'
import { navigateTo, useHashTab } from '../lib/nav'
import { XTermPanel } from '../components/XTermPanel'
import {
  ConfirmDialog,
  HeroSelect,
  HeroTabs,
  Modal,
  PageShell,
  PageToolbar,
  StatusDot,
  ViewportCard,
  useConfirmDialog,
} from '../components/UiPrimitives'

interface SSHKeyItem {
  id: string
  name: string
  algorithm: string
  public_key: string
  fingerprint: string
}

interface SSHHostItem {
  id: string
  name: string
  host: string
  port: number
  username: string
  auth_type: 'password' | 'key' | 'both'
  ssh_key_id: string
  has_password: boolean
}

interface SSHDConfig {
  port: number
  permit_root: string
  auth_mode: 'both' | 'password_only' | 'key_only'
  password_auth: boolean
  pubkey_auth: boolean
  pubkey_ready: boolean
}

interface KnownHostItem {
  host_port: string
  key_type: string
  fingerprint: string
  first_seen_at: number
  last_seen_at: number
}

export function SshView({
  toast,
  skin,
  onAskAI,
}: {
  toast: (m: string, err?: boolean) => void
  skin: 'white' | 'black'
  onAskAI: (prompt: string) => void
}) {
  const { lang, t } = useI18n()
  const { confirm, confirmDialog } = useConfirmDialog()
  const [tab, setTab] = useHashTab<'term' | 'snippets' | 'keys' | 'known' | 'sshd'>('term', [
    'term',
    'snippets',
    'keys',
    'known',
    'sshd',
  ])
  const [keys, setKeys] = useState<SSHKeyItem[]>(() => getCached<SSHKeyItem[]>('/api/v1/ssh/keys') || [])
  const [hosts, setHosts] = useState<SSHHostItem[]>(() => getCached<SSHHostItem[]>('/api/v1/ssh/hosts') || [])
  const [knownHosts, setKnownHosts] = useState<KnownHostItem[]>([])
  const [sshGuard, setSshGuard] = useState<{ config: { enabled: boolean; max_fails: number }; bans: unknown[] } | null>(null)
  const [knownQ, setKnownQ] = useState('')
  const [delKnownHost, setDelKnownHost] = useState<KnownHostItem | null>(null)
  const [sshd, setSshd] = useState<SSHDConfig>(
    () =>
      getCached<SSHDConfig>('/api/v1/ssh/sshd-config') || {
        port: 22,
        permit_root: 'yes',
        auth_mode: 'both',
        password_auth: true,
        pubkey_auth: true,
        pubkey_ready: true,
      },
  )

  const [hostModal, setHostModal] = useState(false)
  const [editHostId, setEditHostId] = useState<string | null>(null)
  const [hName, setHName] = useState('')
  const [hIP, setHIP] = useState('')
  const [hPort, setHPort] = useState(22)
  const [hUser, setHUser] = useState('root')
  const [hAuthType, setHAuthType] = useState<'both' | 'password' | 'key'>('both')
  const [hKeyId, setHKeyId] = useState('')
  const [hPass, setHPass] = useState('')

  const [keyModal, setKeyModal] = useState(false)
  const [kName, setKName] = useState('')
  const [kAlgo, setKAlgo] = useState('ed25519')
  const [importModal, setImportModal] = useState(false)
  const [impName, setImpName] = useState('')
  const [impPrivKey, setImpPrivKey] = useState('')
  const [impPassphrase, setImpPassphrase] = useState('')

  interface SnippetItem {
    id: string
    name: string
    category: string
    description: string
    content: string
    tags: string[]
    updated_at: number
  }
  const [snippets, setSnippets] = useState<SnippetItem[]>([])
  const [snipQ, setSnipQ] = useState('')
  const [snipModal, setSnipModal] = useState(false)
  const [snipEditId, setSnipEditId] = useState('')
  const [snipName, setSnipName] = useState('')
  const [snipCat, setSnipCat] = useState('general')
  const [snipDesc, setSnipDesc] = useState('')
  const [snipContent, setSnipContent] = useState('')

  const [pendingTermInput, setPendingTermInput] = useState('')
  const [reconnectTick, setReconnectTick] = useState(0)
  const [activeHost, setActiveHost] = useState<{ id: string; label: string } | null>(null)

  const load = async () => {
    try {
      const [kList, hList, cfg, khList, sgRes, snList] = await Promise.all([
        api<SSHKeyItem[]>('/api/v1/ssh/keys'),
        api<SSHHostItem[]>('/api/v1/ssh/hosts'),
        api<SSHDConfig>('/api/v1/ssh/sshd-config'),
        api<KnownHostItem[]>('/api/v1/ssh/known-hosts', { nodeId: 'local' }).catch(() => []),
        api<{ config: { enabled: boolean; max_fails: number }; bans: unknown[] }>('/api/v1/security/ssh-guard', { silentError: true }).catch(() => null),
        api<SnippetItem[]>('/api/v1/snippets', { nodeId: 'local', silentError: true }).catch(() => []),
      ])
      setKeys(kList || [])
      setHosts(hList || [])
      setKnownHosts(khList || [])
      setSnippets(snList || [])
      if (cfg) {
        const mode: SSHDConfig['auth_mode'] =
          cfg.auth_mode || (cfg.password_auth ? (cfg.pubkey_auth === false ? 'password_only' : 'both') : 'key_only')
        setSshd({ ...cfg, auth_mode: mode, pubkey_auth: cfg.pubkey_auth ?? mode !== 'password_only' })
      }
      if (kList && kList.length > 0 && !hKeyId) setHKeyId(kList[0].id)
      if (sgRes) setSshGuard(sgRes)
    } catch (e) {
      toast(e instanceof Error ? e.message : String(e), true)
    }
  }

  const activeHostRef = useRef(activeHost)
  activeHostRef.current = activeHost

  useEffect(() => {
    load()
    const onNode = () => {
      load()
      if (!activeHostRef.current) {
        setReconnectTick((n) => n + 1)
      }
    }
    window.addEventListener('panel:node-changed', onNode)
    return () => window.removeEventListener('panel:node-changed', onNode)
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [])

  return (
    <PageShell>
      <PageToolbar>
        <HeroTabs
          value={tab}
          onChange={(k) => setTab(k as typeof tab)}
          items={[
            { key: 'term', label: t('WebSSH 终端', 'WebSSH Terminal') },
            { key: 'snippets', label: t('脚本库', 'Snippets') },
            { key: 'keys', label: t('公私钥库', 'SSH Keys') },
            { key: 'known', label: t('已信任主机', 'Known Hosts') },
            { key: 'sshd', label: t('sshd 安全防锁死', 'sshd Lockout Guard') },
          ]}
        />

        <div className="flex flex-wrap items-center gap-2">
          {tab === 'snippets' && (
            <>
              <Input
                className="mono h-8 w-44"
                placeholder={t('搜索脚本...', 'Search snippets...')}
                value={snipQ}
                onChange={(e) => setSnipQ(e.target.value)}
              />
              <Button
                size="sm"
                variant="primary"
                onPress={() => {
                  setSnipEditId('')
                  setSnipName('')
                  setSnipCat('general')
                  setSnipDesc('')
                  setSnipContent('')
                  setSnipModal(true)
                }}
              >
                {t('+ 新建脚本', '+ New Snippet')}
              </Button>
            </>
          )}
          {tab === 'known' && (
            <>
              <Input
                className="mono h-8 w-44"
                placeholder={t('过滤主机/指纹...', 'Filter host...')}
                value={knownQ}
                onChange={(e) => setKnownQ(e.target.value)}
              />
              <Button size="sm" variant="outline" onPress={load}>
                {t('刷新', 'Refresh')}
              </Button>
            </>
          )}
          {tab === 'term' && (
            <>
              <Button
                size="sm"
                variant="outline"
                onPress={() =>
                  onAskAI(
                    lang === 'en'
                      ? 'List practical Linux SSH commands for load troubleshooting, disk inspection, and systemd log diagnostics.'
                      : '请列出常见 Linux 系统排障、磁盘占用检查和 systemd 查错的 SSH 命令',
                  )
                }
              >
                {t('✦ AI 终端助手', '✦ AI CLI Helper')}
              </Button>
              <Button size="sm" variant="outline" onPress={() => setReconnectTick((x) => x + 1)}>
                {t('重连终端', 'Reconnect')}
              </Button>
            </>
          )}
          {tab === 'keys' && (
            <div className="flex flex-wrap gap-2">
              <Button size="sm" variant="outline" onPress={() => setImportModal(true)}>
                {t('+ 导入已有私钥', '+ Import Private Key')}
              </Button>
              <Button size="sm" variant="primary" onPress={() => setKeyModal(true)}>
                {t('+ 生成密钥对', '+ Generate Keypair')}
              </Button>
            </div>
          )}
        </div>
      </PageToolbar>

      {tab === 'term' && (
        <div className="flex-1 min-h-0 grid grid-cols-1 lg:grid-cols-4 gap-3">
          <ViewportCard
            className="min-h-[220px] lg:min-h-0"
            bodyClassName="p-3 space-y-1.5"
            header={
              <>
                <span className="font-semibold text-[12px]">{t('主机簿', 'Saved Hosts')}</span>
                <Button
                  size="sm"
                  variant="outline"
                  onPress={() => {
                    setEditHostId(null)
                    setHName('')
                    setHIP('')
                    setHPort(22)
                    setHUser('root')
                    setHAuthType(keys.length > 0 ? 'both' : 'password')
                    setHKeyId(keys[0]?.id || '')
                    setHPass('')
                    setHostModal(true)
                  }}
                >
                  {t('+ 添加', '+ Add')}
                </Button>
              </>
            }
          >
            <div className={`panel-surface p-2 mono text-[11px] flex items-center justify-between ${!activeHost ? 'border-[var(--text)]' : ''}`}>
              <span>
                <StatusDot ok={!activeHost} /> {t('本机 PTY Shell', 'Local PTY Shell')}
              </span>
              <Button
                size="sm"
                variant="outline"
                onPress={() => {
                  setActiveHost(null)
                  setReconnectTick((x) => x + 1)
                }}
              >
                {t('连接', 'Connect')}
              </Button>
            </div>
            {hosts.map((h) => (
              <div
                key={h.id}
                className={`panel-surface p-2 mono text-[11px] flex items-center justify-between gap-1 ${activeHost?.id === h.id ? 'border-[var(--text)]' : ''}`}
              >
                <button
                  className="truncate text-left cursor-pointer hover:underline flex-1 min-w-0"
                  onClick={() => {
                    setActiveHost({ id: h.id, label: `${h.username}@${h.host}:${h.port}` })
                    setReconnectTick((x) => x + 1)
                  }}
                >
                  <div className="flex items-center gap-1.5 min-w-0">
                    <span className="font-medium truncate">{h.name}</span>
                    <Chip size="sm" variant="soft" className="mono text-[9px] px-1.5 h-4 shrink-0">
                      {h.auth_type === 'both'
                        ? t('密+钥', 'Both')
                        : h.auth_type === 'key'
                          ? t('密钥', 'Key')
                          : t('密码', 'Pass')}
                    </Chip>
                  </div>
                  <div className="text-[10px] text-[var(--text-muted)]">
                    {h.username}@{h.host}:{h.port}
                  </div>
                </button>
                <Button
                  size="sm"
                  variant="outline"
                  onPress={() => {
                    setEditHostId(h.id)
                    setHName(h.name)
                    setHIP(h.host)
                    setHPort(h.port)
                    setHUser(h.username)
                    setHAuthType((h.auth_type as 'both' | 'password' | 'key') || 'password')
                    setHKeyId(h.ssh_key_id || keys[0]?.id || '')
                    setHPass('')
                    setHostModal(true)
                  }}
                >
                  {t('改', 'Edit')}
                </Button>
                <Button
                  size="sm"
                  variant="outline"
                  onPress={() => {
                    confirm({
                      title: t('删除 SSH 主机', 'Delete SSH Host'),
                      message: t('确认删除已保存主机「{name}」？', 'Delete saved SSH host "{name}"?', { name: h.name }),
                      danger: true,
                      onConfirm: async () => {
                        await api(`/api/v1/ssh/hosts/${h.id}`, { method: 'DELETE' })
                        if (activeHost?.id === h.id) setActiveHost(null)
                        load()
                      },
                    })
                  }}
                >
                  {t('删', 'Del')}
                </Button>
              </div>
            ))}
          </ViewportCard>

          <ViewportCard
            className="lg:col-span-3 min-h-[380px] lg:min-h-0"
            bodyClassName="flex flex-col overflow-hidden p-2"
            header={
              <span className="mono text-[11px] font-medium">
                {activeHost ? `REMOTE SSH · ${activeHost.label}` : t('PTY · bash / shell (本机)', 'PTY · bash / shell (Local)')}
              </span>
            }
          >
            <XTermPanel
              wsPath={activeHost ? `/ws/v1/ssh/terminal?host_id=${encodeURIComponent(activeHost.id)}` : '/ws/v1/ssh/terminal'}
              skin={skin}
              reconnectKey={`${reconnectTick}-${activeHost?.id || 'local'}`}
              initialInput={pendingTermInput}
              onInitialSent={() => setPendingTermInput('')}
              className="flex-1 min-h-0"
            />
          </ViewportCard>
        </div>
      )}

      {tab === 'keys' && (
        <ViewportCard>
          <div className="table-wrap">
            <table className="panel-table">
              <thead>
                <tr>
                  <th>{t('名称')}</th>
                  <th>{t('算法', 'Algorithm')}</th>
                  <th>{t('指纹', 'Fingerprint')}</th>
                  <th className="text-right">{t('操作')}</th>
                </tr>
              </thead>
              <tbody>
                {keys.length === 0 && (
                  <tr>
                    <td colSpan={4} className="text-center text-[var(--text-subtle)] py-12">
                      {t('暂无密钥，点击右上角生成 Ed25519 / RSA 密钥对', 'No keys yet. Generate an Ed25519 / RSA keypair.')}
                    </td>
                  </tr>
                )}
                {keys.map((k) => (
                  <tr key={k.id}>
                    <td className="font-medium">{k.name}</td>
                    <td className="mono uppercase">{k.algorithm}</td>
                    <td className="mono text-[11px] text-[var(--text-muted)]">{k.fingerprint}</td>
                    <td className="text-right whitespace-nowrap">
                      <div className="inline-flex items-center gap-1">
                        <Button
                          size="sm"
                          variant="primary"
                          onPress={async () => {
                            await api(`/api/v1/ssh/keys/${k.id}/authorize`, { method: 'POST' })
                            toast(t('已写入本机 ~/.ssh/authorized_keys', 'Added to ~/.ssh/authorized_keys'))
                          }}
                        >
                          {t('写入本机授权公钥', 'Authorize Key')}
                        </Button>
                        <Button
                          size="sm"
                          variant="outline"
                          onPress={async () => {
                            await copyText(k.public_key)
                            toast(t('已复制公钥', 'Public key copied'))
                          }}
                        >
                          {t('复制公钥', 'Copy Pubkey')}
                        </Button>
                        <Button
                          size="sm"
                          variant="outline"
                          onPress={() => {
                            confirm({
                              title: t('删除 SSH 密钥', 'Delete SSH Key'),
                              message: t('确认删除密钥「{name}」？', 'Delete SSH key "{name}"?', { name: k.name }),
                              danger: true,
                              onConfirm: async () => {
                                await api(`/api/v1/ssh/keys/${k.id}`, { method: 'DELETE', confirm: true })
                                toast(t('已删除密钥', 'Key deleted'))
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

      {tab === 'known' && (
        <ViewportCard>
          <div className="table-wrap">
            <table className="panel-table">
              <thead>
                <tr>
                  <th>{t('主机:端口', 'Host:Port')}</th>
                  <th>{t('密钥类型', 'Key Type')}</th>
                  <th>{t('SHA-256 指纹', 'SHA-256 Fingerprint')}</th>
                  <th>{t('首次信任', 'First Seen')}</th>
                  <th>{t('最近连接', 'Last Seen')}</th>
                  <th className="text-right">{t('操作')}</th>
                </tr>
              </thead>
              <tbody>
                {knownHosts
                  .filter((kh) => {
                    const f = knownQ.trim().toLowerCase()
                    if (!f) return true
                    return kh.host_port.toLowerCase().includes(f) || kh.fingerprint.toLowerCase().includes(f)
                  })
                  .map((kh) => (
                    <tr key={kh.host_port}>
                      <td className="mono font-medium">{kh.host_port}</td>
                      <td className="mono text-[11px]">{kh.key_type}</td>
                      <td className="mono text-[11px] text-[var(--text-muted)]">
                        <div className="flex items-center gap-1.5">
                          <span className="truncate max-w-xs">{kh.fingerprint}</span>
                          <Button
                            size="sm"
                            variant="outline"
                            onPress={async () => {
                              await copyText(kh.fingerprint)
                              toast(t('已复制指纹', 'Fingerprint copied'))
                            }}
                          >
                            {t('复制', 'Copy')}
                          </Button>
                        </div>
                      </td>
                      <td className="mono text-[11px] text-[var(--text-muted)]">{fmtTime(kh.first_seen_at)}</td>
                      <td className="mono text-[11px] text-[var(--text-muted)]">{fmtTime(kh.last_seen_at)}</td>
                      <td className="text-right whitespace-nowrap">
                        <Button size="sm" variant="outline" onPress={() => setDelKnownHost(kh)}>
                          {t('移除信任', 'Remove')}
                        </Button>
                      </td>
                    </tr>
                  ))}
                {knownHosts.length === 0 && (
                  <tr>
                    <td colSpan={6} className="text-center text-[var(--text-subtle)] py-12 mono text-[12px]">
                      {t('暂无 TOFU 已信任主机记录', 'No TOFU known hosts recorded yet')}
                    </td>
                  </tr>
                )}
              </tbody>
            </table>
          </div>
        </ViewportCard>
      )}

      {tab === 'sshd' && (
        <ViewportCard
          header={<span className="text-[12px] font-semibold">{t('本机 sshd_config 防锁死配置', 'sshd_config Lockout Protection')}</span>}
          bodyClassName="p-4 sm:p-5"
        >
          <div className="max-w-xl space-y-4">
            <div className="panel-surface p-3 flex flex-wrap items-center justify-between gap-2 text-[12px]">
              <div className="flex items-center gap-2">
                <StatusDot ok={!!sshGuard?.config?.enabled} />
                <span>
                  {t('宿主机 SSH 防爆破联动', 'Host SSH Brute-Force Guard')}:{' '}
                  <strong>
                    {sshGuard?.config?.enabled
                      ? t('已开启 (当前封禁 {n} IP)', 'Enabled ({n} banned)', { n: sshGuard.bans?.length || 0 })
                      : t('未开启', 'Disabled')}
                  </strong>
                </span>
              </div>
              <Button size="sm" variant="outline" onPress={() => navigateTo('audits', 'sshguard')}>
                {t('前往配置 / 查看封禁 →', 'Configure / View Bans →')}
              </Button>
            </div>
            <div>
              <Label className="block text-[11px] text-[var(--text-muted)] mb-1">{t('SSH 监听端口', 'SSH Listen Port')}</Label>
              <Input type="number" className="mono h-8 w-full" value={String(sshd.port)} onChange={(e) => setSshd({ ...sshd, port: Number(e.target.value) })} />
            </div>
            <div>
              <Label className="block text-[11px] text-[var(--text-muted)] mb-1">{t('SSH 登录认证方式', 'SSH Authentication Mode')}</Label>
              <HeroTabs
                value={sshd.auth_mode}
                onChange={(k) => {
                  const mode = k as SSHDConfig['auth_mode']
                  const nextRoot =
                    mode === 'password_only' && (sshd.permit_root === 'prohibit-password' || sshd.permit_root === 'without-password')
                      ? 'yes'
                      : sshd.permit_root
                  setSshd({
                    ...sshd,
                    auth_mode: mode,
                    password_auth: mode !== 'key_only',
                    pubkey_auth: mode !== 'password_only',
                    permit_root: nextRoot,
                  })
                }}
                items={[
                  { key: 'both', label: t('密码 + 密钥登录', 'Password + Key') },
                  { key: 'password_only', label: t('仅密码登录', 'Password Only') },
                  { key: 'key_only', label: t('仅密钥登录', 'Key Only') },
                ]}
              />
              <div className="text-[11px] text-[var(--text-muted)] mt-1.5">
                {sshd.auth_mode === 'both' && t('同时允许密码与公钥认证（兼顾便利与密钥免密）。', 'Allows both password and public key authentication.')}
                {sshd.auth_mode === 'password_only' && t('开启密码认证并关闭公钥认证（禁止 root 设为 prohibit-password）。', 'Enables password auth and disables public key auth.')}
                {sshd.auth_mode === 'key_only' && t('关闭密码认证，仅允许公钥登录（保存前强校验 authorized_keys 非空防锁死）。', 'Disables password auth; only authorized public keys permitted.')}
              </div>
            </div>
            <div>
              <Label className="block text-[11px] text-[var(--text-muted)] mb-1">PermitRootLogin</Label>
              <HeroSelect
                value={sshd.permit_root}
                onChange={(v) => setSshd({ ...sshd, permit_root: v })}
                options={[
                  { value: 'yes', label: t('yes (允许 root 登录)', 'yes (Allow root)') },
                  ...(sshd.auth_mode !== 'password_only'
                    ? [{ value: 'prohibit-password', label: t('prohibit-password (root 仅允许公钥)', 'prohibit-password (Key only)') }]
                    : []),
                  { value: 'no', label: t('no (禁用 root)', 'no (Disable root)') },
                ]}
              />
            </div>
            <div className="mono text-[11px] text-[var(--text-muted)]">
              {t('当前 authorized_keys 就绪状态:', 'authorized_keys readiness:')}{' '}
              {sshd.pubkey_ready ? t('已存在公钥 ✓', 'Pubkey ready ✓') : t('未检测到公钥 [!] (切换仅密钥前请先在「公私钥库」授权公钥)', 'No pubkey detected [!]')}
            </div>
            <pre className="term-log-box p-2.5 text-[11px] leading-relaxed">{`# /etc/ssh/sshd_config.d/00-panel.conf
Port ${sshd.port}
PermitRootLogin ${sshd.permit_root}
PasswordAuthentication ${sshd.password_auth ? 'yes' : 'no'}
PubkeyAuthentication ${sshd.pubkey_auth ? 'yes' : 'no'}`}</pre>
            <Button
              size="sm"
              variant="primary"
              onPress={async () => {
                await api('/api/v1/ssh/sshd-config', { method: 'PUT', body: JSON.stringify(sshd) })
                toast(t('sshd 配置已保存并测试重载', 'sshd config saved and reloaded'))
                load()
              }}
            >
              {t('保存并应用 sshd 配置', 'Save & Apply sshd Config')}
            </Button>
          </div>
        </ViewportCard>
      )}

      {keyModal && (
        <Modal title={t('生成 SSH 密钥对', 'Generate SSH Keypair')} onClose={() => setKeyModal(false)} widthClass="max-w-sm">
          <div className="space-y-3">
            <Input className="h-8 w-full" placeholder={t('名称 e.g. prod-ed25519', 'Name e.g. prod-ed25519')} value={kName} onChange={(e) => setKName(e.target.value)} />
            <HeroSelect
              value={kAlgo}
              onChange={setKAlgo}
              options={[
                { value: 'ed25519', label: t('Ed25519 (推荐)', 'Ed25519 (Recommended)') },
                { value: 'rsa', label: 'RSA 4096' },
              ]}
            />
            <div className="flex justify-end gap-2">
              <Button size="sm" variant="outline" onPress={() => setKeyModal(false)}>
                {t('取消')}
              </Button>
              <Button
                size="sm"
                variant="primary"
                onPress={async () => {
                  await api('/api/v1/ssh/keys', { method: 'POST', body: JSON.stringify({ name: kName.trim(), algorithm: kAlgo }) })
                  toast(t('密钥对已生成', 'Keypair generated'))
                  setKeyModal(false)
                  load()
                }}
              >
                {t('生成', 'Generate')}
              </Button>
            </div>
          </div>
        </Modal>
      )}

      {importModal && (
        <Modal title={t('导入已有 SSH 私钥', 'Import SSH Private Key')} onClose={() => setImportModal(false)} widthClass="max-w-lg">
          <div className="space-y-3">
            <Input className="h-8 w-full" placeholder={t('密钥名称 e.g. my-vps-key', 'Key Name')} value={impName} onChange={(e) => setImpName(e.target.value)} />
            <div>
              <Label className="block text-[11px] text-[var(--text-muted)] mb-1">{t('私钥内容 (OpenSSH / PEM，加密存于 Vault)', 'Private Key (OpenSSH / PEM, encrypted in Vault)')}</Label>
              <TextArea
                aria-label="Private Key"
                spellCheck={false}
                className="mono w-full min-h-[160px] text-[11px]"
                placeholder="-----BEGIN OPENSSH PRIVATE KEY-----"
                value={impPrivKey}
                onChange={(e) => setImpPrivKey(e.target.value)}
              />
            </div>
            <Input
              type="password"
              className="mono h-8 w-full"
              placeholder={t('私钥口令 Passphrase (无则留空)', 'Passphrase (optional)')}
              value={impPassphrase}
              onChange={(e) => setImpPassphrase(e.target.value)}
            />
            <div className="flex justify-end gap-2">
              <Button size="sm" variant="outline" onPress={() => setImportModal(false)}>{t('取消')}</Button>
              <Button
                size="sm"
                variant="primary"
                onPress={async () => {
                  await api('/api/v1/ssh/keys', {
                    method: 'POST',
                    body: JSON.stringify({ name: impName.trim(), private_key: impPrivKey, passphrase: impPassphrase }),
                  })
                  toast(t('私钥已加密导入密钥库', 'Private key imported to Vault'))
                  setImportModal(false)
                  setImpName('')
                  setImpPrivKey('')
                  setImpPassphrase('')
                  load()
                }}
              >
                {t('导入保存', 'Import')}
              </Button>
            </div>
          </div>
        </Modal>
      )}

      {hostModal && (
        <Modal
          title={editHostId ? t('编辑 SSH 主机', 'Edit SSH Host') : t('添加 SSH 主机', 'Add SSH Host')}
          onClose={() => setHostModal(false)}
          widthClass="max-w-md"
        >
          <div className="space-y-3">
            <Input className="h-8 w-full" placeholder={t('备注名', 'Label')} value={hName} onChange={(e) => setHName(e.target.value)} />
            <Input className="mono h-8 w-full" placeholder={t('IP / 域名', 'IP / Hostname')} value={hIP} onChange={(e) => setHIP(e.target.value)} />
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-2">
              <Input type="number" className="mono h-8 w-full" value={String(hPort)} onChange={(e) => setHPort(Number(e.target.value))} />
              <Input className="mono h-8 w-full" value={hUser} onChange={(e) => setHUser(e.target.value)} />
            </div>
            <div>
              <Label className="block text-[11px] text-[var(--text-muted)] mb-1">{t('连接认证方式', 'Authentication Method')}</Label>
              <HeroTabs
                variant="secondary"
                value={hAuthType}
                onChange={(k) => setHAuthType(k as 'both' | 'password' | 'key')}
                items={[
                  { key: 'both', label: t('密码 + 密钥', 'Password + Key') },
                  { key: 'password', label: t('仅密码', 'Password Only') },
                  { key: 'key', label: t('仅密钥', 'Key Only') },
                ]}
              />
            </div>
            {(hAuthType === 'key' || hAuthType === 'both') && (
              <div>
                <Label className="block text-[11px] text-[var(--text-muted)] mb-1">{t('选择私钥 (来自公私钥库)', 'Select Private Key')}</Label>
                {keys.length > 0 ? (
                  <HeroSelect
                    value={hKeyId}
                    onChange={setHKeyId}
                    options={keys.map((k) => ({ value: k.id, label: `${k.name} (${k.algorithm})` }))}
                  />
                ) : (
                  <div className="panel-surface p-2 text-[11px] text-[var(--text-muted)] flex items-center justify-between">
                    <span>{t('密钥库为空，请先生成或导入私钥', 'No SSH keys yet')}</span>
                    <Button size="sm" variant="outline" onPress={() => { setHostModal(false); setTab('keys') }}>
                      {t('去配置密钥 →', 'SSH Keys →')}
                    </Button>
                  </div>
                )}
              </div>
            )}
            {(hAuthType === 'password' || hAuthType === 'both') && (
              <Input
                type="password"
                className="mono h-8 w-full"
                placeholder={editHostId ? t('密码 (留空则保留原加密密码)', 'Password (blank keeps existing)') : t('密码 (加密保存)', 'Password (encrypted)')}
                value={hPass}
                onChange={(e) => setHPass(e.target.value)}
              />
            )}
            <div className="flex justify-end gap-2">
              <Button size="sm" variant="outline" onPress={() => setHostModal(false)}>
                {t('取消')}
              </Button>
              <Button
                size="sm"
                variant="primary"
                onPress={async () => {
                  const body = JSON.stringify({
                    name: hName.trim() || hIP.trim(),
                    host: hIP.trim(),
                    port: hPort,
                    username: hUser,
                    auth_type: hAuthType,
                    ssh_key_id: hAuthType === 'password' ? '' : hKeyId,
                    password: hAuthType === 'key' ? '' : hPass,
                  })
                  if (editHostId) {
                    await api(`/api/v1/ssh/hosts/${editHostId}`, { method: 'PUT', body })
                    toast(t('主机配置已更新', 'Host updated'))
                  } else {
                    await api('/api/v1/ssh/hosts', { method: 'POST', body })
                    toast(t('主机已保存到 Vault', 'Host saved to Vault'))
                  }
                  setHostModal(false)
                  load()
                }}
              >
                {t('保存')}
              </Button>
            </div>
          </div>
        </Modal>
      )}

      {tab === 'snippets' && (
        <ViewportCard>
          <div className="table-wrap">
            <table className="panel-table">
              <thead>
                <tr>
                  <th>{t('名称')}</th>
                  <th>{t('分类', 'Category')}</th>
                  <th>{t('命令 / 脚本内容', 'Command / Script')}</th>
                  <th className="text-right">{t('操作')}</th>
                </tr>
              </thead>
              <tbody>
                {snippets.filter((sn) => {
                  const qq = snipQ.trim().toLowerCase()
                  return (
                    !qq ||
                    sn.name.toLowerCase().includes(qq) ||
                    sn.category.toLowerCase().includes(qq) ||
                    sn.content.toLowerCase().includes(qq)
                  )
                }).length === 0 && (
                  <tr>
                    <td colSpan={4} className="text-center text-[var(--text-subtle)] py-12">
                      {t('暂无脚本片段，点击右上角「+ 新建脚本」保存常用命令', 'No script snippets yet')}
                    </td>
                  </tr>
                )}
                {snippets
                  .filter((sn) => {
                    const qq = snipQ.trim().toLowerCase()
                    return (
                      !qq ||
                      sn.name.toLowerCase().includes(qq) ||
                      sn.category.toLowerCase().includes(qq) ||
                      sn.content.toLowerCase().includes(qq)
                    )
                  })
                  .map((sn) => (
                    <tr key={sn.id}>
                      <td>
                        <div className="font-medium">{sn.name}</div>
                        {sn.description && <div className="text-[11px] text-[var(--text-subtle)]">{sn.description}</div>}
                      </td>
                      <td className="mono">{sn.category}</td>
                      <td className="mono text-[11px] text-[var(--text-muted)] max-w-md truncate" title={sn.content}>
                        {sn.content}
                      </td>
                      <td className="text-right whitespace-nowrap">
                        <div className="inline-flex items-center gap-1">
                          <Button
                            size="sm"
                            variant="primary"
                            onPress={() => {
                              setPendingTermInput(sn.content)
                              setTab('term')
                            }}
                          >
                            {t('发往终端', 'Send to Term')}
                          </Button>
                          <Button
                            size="sm"
                            variant="outline"
                            onPress={() => {
                              sessionStorage.setItem('panel:batch-cmd-draft', sn.content)
                              window.dispatchEvent(new CustomEvent('panel:batch-cmd-draft'))
                              navigateTo('nodes', 'batch')
                            }}
                          >
                            {t('批量执行', 'Batch Exec')}
                          </Button>
                          <Button
                            size="sm"
                            variant="outline"
                            onPress={async () => {
                              await copyText(sn.content)
                              toast(t('已复制脚本内容', 'Snippet copied'))
                            }}
                          >
                            {t('复制')}
                          </Button>
                          <Button
                            size="sm"
                            variant="outline"
                            onPress={() => {
                              setSnipEditId(sn.id)
                              setSnipName(sn.name)
                              setSnipCat(sn.category || 'general')
                              setSnipDesc(sn.description || '')
                              setSnipContent(sn.content)
                              setSnipModal(true)
                            }}
                          >
                            {t('编辑', 'Edit')}
                          </Button>
                          <Button
                            size="sm"
                            variant="outline"
                            onPress={() => {
                              confirm({
                                title: t('删除命令片段', 'Delete Snippet'),
                                message: t('确认删除脚本片段「{name}」？', 'Delete command snippet "{name}"?', { name: sn.name }),
                                danger: true,
                                onConfirm: async () => {
                                  await api(`/api/v1/snippets/${sn.id}`, { method: 'DELETE', nodeId: 'local' })
                                  toast(t('已删除脚本', 'Snippet deleted'))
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

      {snipModal && (
        <Modal title={snipEditId ? t('编辑脚本片段', 'Edit Snippet') : t('新建脚本片段', 'New Snippet')} onClose={() => setSnipModal(false)} widthClass="max-w-lg">
          <div className="space-y-3">
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-2">
              <Input className="h-8 w-full" placeholder={t('脚本名称 e.g. 查看端口占用', 'Snippet name')} value={snipName} onChange={(e) => setSnipName(e.target.value)} />
              <Input className="mono h-8 w-full" placeholder={t('分类 (general / network / docker)', 'Category')} value={snipCat} onChange={(e) => setSnipCat(e.target.value)} />
            </div>
            <Input className="h-8 w-full" placeholder={t('说明 (可选)', 'Description (optional)')} value={snipDesc} onChange={(e) => setSnipDesc(e.target.value)} />
            <TextArea
              spellCheck={false}
              className="mono w-full min-h-[160px] text-[12px]"
              placeholder="ss -tulpn | head -n 30"
              value={snipContent}
              onChange={(e) => setSnipContent(e.target.value)}
            />
            <div className="flex justify-end gap-2">
              <Button size="sm" variant="outline" onPress={() => setSnipModal(false)}>
                {t('取消')}
              </Button>
              <Button
                size="sm"
                variant="primary"
                isDisabled={!snipName.trim() || !snipContent.trim()}
                onPress={async () => {
                  await api('/api/v1/snippets', {
                    method: 'POST',
                    nodeId: 'local',
                    body: JSON.stringify({
                      id: snipEditId,
                      name: snipName.trim(),
                      category: snipCat.trim() || 'general',
                      description: snipDesc.trim(),
                      content: snipContent,
                      tags: [],
                    }),
                  })
                  toast(t('脚本已保存', 'Snippet saved'))
                  setSnipModal(false)
                  load()
                }}
              >
                {t('保存')}
              </Button>
            </div>
          </div>
        </Modal>
      )}

      <ConfirmDialog
        open={!!delKnownHost}
        danger
        title={t('移除 SSH 信任指纹', 'Remove Trusted Host Key')}
        message={t(
          '移除后，下次连接 {host} 将重新记录首次见到的主机密钥指纹（适用于重装系统后指纹变更）。',
          'Removing {host} will re-trust its host key on next connection (useful after OS reinstall).',
          { host: delKnownHost?.host_port || '' },
        )}
        onCancel={() => setDelKnownHost(null)}
        onConfirm={async () => {
          if (!delKnownHost) return
          await api(`/api/v1/ssh/known-hosts/${encodeURIComponent(delKnownHost.host_port)}`, {
            method: 'DELETE',
            nodeId: 'local',
          })
          toast(t('已移除主机指纹: {host}', 'Removed {host}', { host: delKnownHost.host_port }))
          setDelKnownHost(null)
          load()
        }}
      />
      {confirmDialog}
    </PageShell>
  )
}
