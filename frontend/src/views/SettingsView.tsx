import { useEffect, useRef, useState } from 'react'
import { Button, Card, Chip, Input, Label, TextArea } from '@heroui/react'
import { api, copyText, fmtBytes, fmtTime, getCached } from '../lib/api'
import { useI18n } from '../lib/i18n'
import { navigateTo, useHashTab } from '../lib/nav'
import { QrCodeSvg } from '../components/QrCodeSvg'
import {
  AutoScrollPre,
  ConfirmDialog,
  HeroCheckbox,
  HeroProgress,
  HeroSelect,
  HeroTabs,
  Modal,
  PageShell,
  PageToolbar,
  StatusDot,
  ViewportCard,
  useConfirmDialog,
} from '../components/UiPrimitives'

interface SessionItem {
  id: string
  ip: string
  user_agent: string
  last_seen_at: number
  current: boolean
}

interface APIKeyItem {
  id: string
  name: string
  token_prefix: string
  created_at: number
}

interface AIProviderItem {
  id: string
  name: string
  base_url: string
  api_key: string
  model: string
  is_default: boolean
}

interface UserAccount {
  id: string
  username: string
  role: 'admin' | 'viewer'
  totp_enabled: boolean
  last_login_at: number
  last_login_ip: string
  created_at: number
}

interface PanelTLSStatus {
  tls_enabled: boolean
  source: string
  self_signed: boolean
  fingerprint: string
  subject: string
  issuer: string
  dns_names: string[]
  ip_addresses: string[]
  not_before: number
  not_after: number
  days_left: number
  has_acme_file: boolean
  acme_renew_timer_active: boolean
  auto_renew_enabled?: boolean
  panel_https_cert_id: string
}

interface SystemUpdateStatus {
  id: string
  mode: string
  status: 'idle' | 'uploading' | 'running' | 'restarting' | 'done' | 'failed'
  target: string
  progress: number
  stage: string
  log: string
  version?: string
  build_time?: string
  started_at?: number
  finished_at?: number
}

const ACTIVE_UPDATE_STORAGE_KEY = 'panel:active-update-id'

export function SettingsView({
  toast,
  totpEnabled,
  role = 'admin',
  onReloadMe,
}: {
  toast: (m: string, err?: boolean) => void
  totpEnabled: boolean
  role?: 'admin' | 'viewer'
  onReloadMe: () => void
}) {
  const isViewer = role === 'viewer'
  const { lang, setLang, t } = useI18n()
  const { confirm, confirmDialog } = useConfirmDialog()
  const [tab, setTab] = useHashTab<'region' | 'sec' | 'mfa' | 'users' | 'ai' | 'about'>('region', [
    'region',
    'sec',
    'mfa',
    'users',
    'ai',
    'about',
  ])
  const [settings, setSettings] = useState<Record<string, string>>(() => getCached<Record<string, string>>('/api/v1/settings') || {})

  const [currentPass, setCurrentPass] = useState('')
  const [newPass, setNewPass] = useState('')
  const [totpSetup, setTotpSetup] = useState<{ secret: string; uri: string; qr_matrix?: boolean[][] } | null>(null)
  const [totpCode, setTotpCode] = useState('')
  const [recoveryCodes, setRecoveryCodes] = useState<string[]>([])
  const [disable2faModal, setDisable2faModal] = useState(false)
  const [disable2faPass, setDisable2faPass] = useState('')
  const [disable2faCode, setDisable2faCode] = useState('')
  const [syncDockerMirrors, setSyncDockerMirrors] = useState(false)
  const [sessions, setSessions] = useState<SessionItem[]>(() => getCached<SessionItem[]>('/api/v1/auth/sessions') || [])
  const [apiKeys, setApiKeys] = useState<APIKeyItem[]>(() => getCached<APIKeyItem[]>('/api/v1/auth/api-keys') || [])
  const [newApiToken, setNewApiToken] = useState('')
  const [keyName, setKeyName] = useState('github-actions')
  const [keyScope, setKeyScope] = useState('["*"]')
  const [keyAllowedIPs, setKeyAllowedIPs] = useState('[]')

  const [aiProviders, setAiProviders] = useState<AIProviderItem[]>(() => getCached<AIProviderItem[]>('/api/v1/ai/providers') || [])
  const [aiName, setAiName] = useState('OpenAI Compatible')
  const [aiBaseURL, setAiBaseURL] = useState('https://api.openai.com/v1')
  const [aiKey, setAiKey] = useState('')
  const [aiModel, setAiModel] = useState('gpt-4o-mini')
  const [aiModelsList, setAiModelsList] = useState<string[]>([])

  const [certs, setCerts] = useState<{ id: string; primary_domain: string }[]>([])
  const updateUploadRef = useRef<HTMLInputElement>(null)
  const [sysVer, setSysVer] = useState<{
    version: string
    build_time: string
    os: string
    arch: string
    update_repo: string
    update_url: string
    latest_version?: string
    release_url?: string
    has_update?: boolean
    tls_enabled?: boolean
    tls_self_signed?: boolean
    tls_fingerprint?: string
  } | null>(null)
  const [updRepo, setUpdRepo] = useState('hugqq/Panel')
  const [updURL, setUpdURL] = useState('')
  const [updStatus, setUpdStatus] = useState<SystemUpdateStatus>({
    id: '',
    mode: '',
    status: 'idle',
    target: '',
    progress: 0,
    stage: '',
    log: '',
  })
  const [updLogOpen, setUpdLogOpen] = useState(false)
  const updPollRef = useRef<number | null>(null)
  const updRetryRef = useRef(0)
  const updRestartLoggedRef = useRef(false)
  const [uninstallModal, setUninstallModal] = useState(false)
  const [keepData, setKeepData] = useState(false)
  const [uninstallText, setUninstallText] = useState('')

  const [tlsStatus, setTlsStatus] = useState<PanelTLSStatus | null>(null)
  const [tlsIssueModal, setTlsIssueModal] = useState(false)
  const [tlsTarget, setTlsTarget] = useState('')
  const [tlsMode, setTlsMode] = useState<'webroot' | 'standalone'>('webroot')
  const [tlsWebroot, setTlsWebroot] = useState('/usr/share/nginx/html')
  const [tlsEmail, setTlsEmail] = useState('')
  const [tlsUploadModal, setTlsUploadModal] = useState(false)
  const [tlsCertPEM, setTlsCertPEM] = useState('')
  const [tlsKeyPEM, setTlsKeyPEM] = useState('')
  const [tlsResetConfirm, setTlsResetConfirm] = useState(false)

  const [users, setUsers] = useState<UserAccount[]>([])
  const [userModal, setUserModal] = useState(false)
  const [uName, setUName] = useState('')
  const [uPass, setUPass] = useState('')
  const [uRole, setURole] = useState<'viewer' | 'admin'>('viewer')
  const [editPassUser, setEditPassUser] = useState<UserAccount | null>(null)
  const [editPassVal, setEditPassVal] = useState('')
  const [delUser, setDelUser] = useState<UserAccount | null>(null)

  const load = async () => {
    if (isViewer) {
      const sList = await api<SessionItem[]>('/api/v1/auth/sessions').catch(() => [])
      setSessions(sList || [])
      return
    }
    try {
      const [sMap, sList, kList, aiList, certList, sv, tlsRes, uList] = await Promise.all([
        api<Record<string, string>>('/api/v1/settings'),
        api<SessionItem[]>('/api/v1/auth/sessions'),
        api<APIKeyItem[]>('/api/v1/auth/api-keys'),
        api<AIProviderItem[]>('/api/v1/ai/providers'),
        api<{ id: string; primary_domain: string }[]>('/api/v1/certs').catch(() => []),
        api<{
          version: string
          build_time: string
          os: string
          arch: string
          update_repo: string
          update_url: string
          latest_version?: string
          release_url?: string
          has_update?: boolean
          tls_enabled?: boolean
          tls_self_signed?: boolean
          tls_fingerprint?: string
        }>('/api/v1/system/version').catch(() => null),
        api<PanelTLSStatus>('/api/v1/settings/tls', { nodeId: 'local' }).catch(() => null),
        api<UserAccount[]>('/api/v1/auth/users', { nodeId: 'local' }).catch(() => []),
      ])
      setSettings(sMap || {})
      setSessions(sList || [])
      setApiKeys(kList || [])
      setAiProviders(aiList || [])
      setCerts(certList || [])
      setTlsStatus(tlsRes)
      setUsers(uList || [])
      if (sv) {
        setSysVer(sv)
        setUpdRepo(sv.update_repo || 'hugqq/Panel')
        setUpdURL(sv.update_url || '')
      }
    } catch (e) {
      toast(e instanceof Error ? e.message : String(e), true)
    }
  }

  useEffect(() => {
    load()
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [])

  const stopUpdatePolling = () => {
    if (updPollRef.current !== null) {
      window.clearInterval(updPollRef.current)
      updPollRef.current = null
    }
  }

  useEffect(() => {
    return () => {
      stopUpdatePolling()
    }
  }, [])

  const pollUpdateOnce = async () => {
    try {
      const res = await api<SystemUpdateStatus>('/api/v1/system/update/status', {
        nodeId: 'local',
        silentError: true,
      })
      updRetryRef.current = 0
      updRestartLoggedRef.current = false
      setUpdStatus(res)
      if (res.status === 'done') {
        stopUpdatePolling()
        try {
          sessionStorage.removeItem(ACTIVE_UPDATE_STORAGE_KEY)
        } catch {
          // ignore storage errors
        }
        setSysVer((prev) => {
          const next = prev
            ? {
                ...prev,
                version: res.version || prev.version,
                build_time: res.build_time || prev.build_time,
              }
            : prev
          if (next) {
            window.dispatchEvent(new CustomEvent('panel:version-updated', { detail: next }))
          }
          return next
        })
        toast(t('面板更新完成', 'Panel update completed'))
      } else if (res.status === 'failed') {
        stopUpdatePolling()
        try {
          sessionStorage.removeItem(ACTIVE_UPDATE_STORAGE_KEY)
        } catch {
          // ignore storage errors
        }
        toast(res.stage || t('面板更新失败', 'Panel update failed'), true)
      } else if (res.status === 'idle') {
        stopUpdatePolling()
        try {
          sessionStorage.removeItem(ACTIVE_UPDATE_STORAGE_KEY)
        } catch {
          // ignore storage errors
        }
      }
    } catch {
      updRetryRef.current += 1
      if (updRetryRef.current > 60) {
        stopUpdatePolling()
        try {
          sessionStorage.removeItem(ACTIVE_UPDATE_STORAGE_KEY)
        } catch {
          // ignore storage errors
        }
        setUpdStatus((prev) => ({
          ...prev,
          status: 'failed',
          progress: 100,
          stage: t('等待服务重启超时，请检查 SSH 或服务日志', 'Timed out waiting for server restart'),
          log: `${prev.log}${prev.log.endsWith('\n') || !prev.log ? '' : '\n'}[Panel] timed out waiting for server to come back online.\n`,
        }))
        toast(t('等待服务重启超时', 'Timed out waiting for server restart'), true)
        return
      }
      const needRestartLine = !updRestartLoggedRef.current
      updRestartLoggedRef.current = true
      setUpdStatus((prev) => ({
        ...prev,
        status: 'restarting',
        progress: Math.max(prev.progress, 78),
        stage: t('正在等待 panel-server 重启恢复...', 'Waiting for panel-server to restart...'),
        log: needRestartLine
          ? `${prev.log}${prev.log.endsWith('\n') || !prev.log ? '' : '\n'}[Panel] waiting for server to come back online...\n`
          : prev.log,
      }))
    }
  }

  const startUpdatePolling = () => {
    stopUpdatePolling()
    updRetryRef.current = 0
    updRestartLoggedRef.current = false
    setUpdLogOpen(true)
    void pollUpdateOnce()
    updPollRef.current = window.setInterval(() => {
      void pollUpdateOnce()
    }, 1500)
  }

  useEffect(() => {
    if (tab !== 'about' || isViewer) return
    let activeId = ''
    try {
      activeId = sessionStorage.getItem(ACTIVE_UPDATE_STORAGE_KEY) || ''
    } catch {
      activeId = ''
    }
    void api<SystemUpdateStatus>('/api/v1/system/update/status', {
      nodeId: 'local',
      silentError: true,
    })
      .then((res) => {
        if (!res) return
        setUpdStatus(res)
        if (res.status === 'running') {
          startUpdatePolling()
        } else if (activeId && res.id === activeId && (res.status === 'done' || res.status === 'failed')) {
          setUpdLogOpen(true)
          try {
            sessionStorage.removeItem(ACTIVE_UPDATE_STORAGE_KEY)
          } catch {
            // ignore storage errors
          }
        }
      })
      .catch(() => {
        if (activeId) {
          startUpdatePolling()
        }
      })
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [tab, isViewer])

  const isUpdating = updStatus.status === 'uploading' || updStatus.status === 'running' || updStatus.status === 'restarting'

  const uploadOfflineBinary = (file: File) => {
    const fd = new FormData()
    fd.append('binary', file)
    setUpdLogOpen(true)
    setUpdStatus({
      id: '',
      mode: 'offline',
      status: 'uploading',
      target: file.name,
      progress: 0,
      stage: t('正在上传离线安装包 ({size})...', 'Uploading offline package ({size})...', { size: fmtBytes(file.size) }),
      log: `[Panel] Uploading ${file.name} (${fmtBytes(file.size)})...\n`,
    })
    const xhr = new XMLHttpRequest()
    xhr.open('POST', '/api/v1/system/update/upload', true)
    xhr.withCredentials = true
    xhr.setRequestHeader('X-Confirm-Action', 'true')
    xhr.setRequestHeader('X-Node-ID', 'local')
    xhr.setRequestHeader('X-Requested-With', 'Panel')
    xhr.upload.onprogress = (ev) => {
      if (!ev.lengthComputable || ev.total <= 0) return
      const pct = Math.min(100, Math.round((ev.loaded / ev.total) * 100))
      const mapped = Math.min(60, Math.round(pct * 0.6))
      setUpdStatus((prev) => ({
        ...prev,
        status: 'uploading',
        progress: mapped,
        stage: t('正在上传离线安装包 ({pct}%) · {loaded}/{total}', 'Uploading ({pct}%) · {loaded}/{total}', {
          pct,
          loaded: fmtBytes(ev.loaded),
          total: fmtBytes(ev.total),
        }),
      }))
    }
    xhr.onload = () => {
      let body: { code?: number; message?: string; data?: { id?: string; message?: string } } | null = null
      try {
        body = JSON.parse(xhr.responseText || '{}')
      } catch {
        body = null
      }
      if (xhr.status >= 200 && xhr.status < 300 && (!body || body.code === 0 || body.code === undefined)) {
        const updId = body?.data?.id || ''
        if (updId) {
          try {
            sessionStorage.setItem(ACTIVE_UPDATE_STORAGE_KEY, updId)
          } catch {
            // ignore storage errors
          }
        }
        setUpdStatus((prev) => ({
          ...prev,
          id: updId,
          status: 'running',
          progress: 65,
          stage: t('上传完成，正在校验并重启服务...', 'Uploaded; verifying and restarting...'),
          log: `${prev.log}[Panel] Upload complete. Verifying binary & restarting panel-server...\n`,
        }))
        toast(body?.data?.message || t('离线更新已写入并重启', 'Offline binary uploaded; restarting'))
        startUpdatePolling()
      } else {
        const errMsg = body?.message || xhr.statusText || t('离线更新上传失败', 'Offline upload failed')
        setUpdStatus((prev) => ({
          ...prev,
          status: 'failed',
          progress: 100,
          stage: errMsg,
          log: `${prev.log}[Panel] Upload failed: ${errMsg}\n`,
        }))
        toast(errMsg, true)
      }
    }
    xhr.onerror = () => {
      const errMsg = t('上传过程中网络中断', 'Network error during upload')
      setUpdStatus((prev) => ({
        ...prev,
        status: 'failed',
        progress: 100,
        stage: errMsg,
        log: `${prev.log}[Panel] ${errMsg}\n`,
      }))
      toast(errMsg, true)
    }
    xhr.send(fd)
  }

  const saveSettings = async (patch: Record<string, string>) => {
    await api('/api/v1/settings', { method: 'PUT', body: JSON.stringify(patch) })
    setSettings((prev) => ({ ...prev, ...patch }))
    toast(t('配置已保存', 'Settings saved'))
  }

  const isCN = settings.network_region === 'cn'

  if (isViewer) {
    return (
      <PageShell>
        <div className="grid grid-cols-1 lg:grid-cols-2 gap-3">
          <ViewportCard
            header={<span className="font-semibold text-[12px]">{t('只读账户安全设置', 'Viewer Account Security')}</span>}
            bodyClassName="p-4 sm:p-5 space-y-4"
          >
            <div className="panel-surface p-3 text-[12px] text-[var(--text-muted)]">
              {t('当前账号为只读权限（viewer）：可浏览主机监控与状态，不可修改系统设置或访问敏感凭据。', 'Signed in as read-only viewer: system settings and sensitive credentials are restricted.')}
            </div>
            <div className="space-y-2">
              <Label className="block text-[11px] text-[var(--text-muted)]">{t('修改当前账号密码', 'Change Password')}</Label>
              <div className="flex flex-col gap-2">
                <Input type="password" className="mono h-8 w-full" placeholder={t('当前密码', 'Current Password')} value={currentPass} onChange={(e) => setCurrentPass(e.target.value)} />
                <div className="flex gap-2">
                  <Input type="password" className="mono h-8 flex-1" placeholder={t('新密码 (>= 8位)', 'New password (>= 8 chars)')} value={newPass} onChange={(e) => setNewPass(e.target.value)} />
                  <Button
                    size="sm"
                    variant="primary"
                    onPress={async () => {
                      await api('/api/v1/settings/password', {
                        method: 'PUT',
                        body: JSON.stringify({ current_password: currentPass, new_password: newPass }),
                      })
                      toast(t('密码已更新', 'Password updated'))
                      setCurrentPass('')
                      setNewPass('')
                    }}
                  >
                    {t('更新密码', 'Update')}
                  </Button>
                </div>
              </div>
            </div>
            <div className="border-t border-[var(--border)] pt-3 space-y-2">
              <div className="flex items-center justify-between">
                <span className="font-semibold text-[12px]">{t('双因素认证 (TOTP 2FA)', 'Two-Factor Auth (TOTP 2FA)')}</span>
                <Chip size="sm" variant="soft" className="mono gap-1.5">
                  <StatusDot ok={totpEnabled} />
                  <span>{totpEnabled ? t('已启用') : t('未开启', 'Disabled')}</span>
                </Chip>
              </div>
              {!totpEnabled ? (
                !totpSetup ? (
                  <Button
                    size="sm"
                    variant="outline"
                    onPress={async () => {
                      const res = await api<{ secret: string; uri: string; qr_matrix?: boolean[][] }>('/api/v1/auth/2fa/setup', { method: 'POST' })
                      setTotpSetup(res)
                    }}
                  >
                    {t('生成 TOTP 密钥', 'Setup TOTP')}
                  </Button>
                ) : (
                  <div className="space-y-2">
                    {totpSetup.qr_matrix && (
                      <div className="flex justify-center p-2 panel-surface rounded-xl">
                        <QrCodeSvg matrix={totpSetup.qr_matrix} size={150} alt="TOTP QR" />
                      </div>
                    )}
                    <div className="panel-surface p-2 mono text-[11px] break-all">Secret: {totpSetup.secret}</div>
                    <div className="flex gap-2">
                      <Input className="mono h-8 flex-1" placeholder={t('6 位动态码', '6-digit code')} value={totpCode} onChange={(e) => setTotpCode(e.target.value)} />
                      <Button
                        size="sm"
                        variant="primary"
                        onPress={async () => {
                          const res = await api<{ recovery_codes?: string[] }>('/api/v1/auth/2fa/enable', {
                            method: 'POST',
                            body: JSON.stringify({ code: totpCode }),
                          })
                          toast(t('2FA 已启用', '2FA enabled'))
                          setTotpSetup(null)
                          setTotpCode('')
                          if (res?.recovery_codes && res.recovery_codes.length > 0) {
                            setRecoveryCodes(res.recovery_codes)
                          }
                          onReloadMe()
                        }}
                      >
                        {t('激活', 'Enable')}
                      </Button>
                    </div>
                  </div>
                )
              ) : (
                <Button
                  size="sm"
                  variant="outline"
                  onPress={() => {
                    setDisable2faPass('')
                    setDisable2faCode('')
                    setDisable2faModal(true)
                  }}
                >
                  {t('停用 2FA', 'Disable 2FA')}
                </Button>
              )}
            </div>
          </ViewportCard>
          <ViewportCard header={<span className="font-semibold text-[12px]">{t('活跃登录会话', 'Active Sessions')}</span>}>
            <div className="table-wrap">
              <table className="panel-table">
                <thead>
                  <tr>
                    <th>IP</th>
                    <th>{t('最近活动', 'Last Active')}</th>
                    <th className="text-right">{t('操作')}</th>
                  </tr>
                </thead>
                <tbody>
                  {sessions.map((s) => (
                    <tr key={s.id}>
                      <td className="mono">{s.ip} {s.current && <Chip size="sm" variant="soft">{t('当前', 'Current')}</Chip>}</td>
                      <td className="mono text-[var(--text-muted)]">{fmtTime(s.last_seen_at)}</td>
                      <td className="text-right">
                        {!s.current && (
                          <Button
                            size="sm"
                            variant="outline"
                            onPress={() => {
                              confirm({
                                title: t('强制下线会话', 'Revoke Session'),
                                message: t('确认强制下线来自 {ip} 的登录会话？', 'Revoke active session from {ip}?', { ip: s.ip }),
                                danger: true,
                                onConfirm: async () => {
                                  await api(`/api/v1/auth/sessions/${s.id}`, { method: 'DELETE' })
                                  load()
                                },
                              })
                            }}
                          >
                            {t('下线', 'Revoke')}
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
        {confirmDialog}
      </PageShell>
    )
  }

  return (
    <PageShell>
      <PageToolbar>
        <HeroTabs
          value={tab}
          onChange={(k) => setTab(k as typeof tab)}
          items={[
            { key: 'region', label: t('区域节点与出站代理', 'Language, Region & Proxy') },
            { key: 'sec', label: t('安全入口与面板 HTTPS', 'Security & Panel HTTPS') },
            { key: 'mfa', label: t('2FA / 会话 / API Key', '2FA / Sessions / API Keys') },
            { key: 'users', label: t('用户与角色', 'Users & Roles') },
            { key: 'ai', label: t('AI 接口 (OpenAI 兼容)', 'AI Providers (OpenAI)') },
            { key: 'about', label: t('更新与关于', 'Updates & About') },
          ]}
        />
      </PageToolbar>

      {/* Network Region, Language & Proxy — Full-Width Full-Viewport Split */}
      {tab === 'region' && (
        <div className="flex-1 min-h-0 grid grid-cols-1 lg:grid-cols-2 gap-3">
          <ViewportCard
            className="min-h-[300px] lg:min-h-0"
            bodyClassName="p-4 sm:p-5 space-y-5"
            header={<span className="font-semibold text-[12px]">{t('界面语言与上游网络区域', 'Language & Network Mirror Region')}</span>}
          >
            <div>
              <div className="font-semibold text-[13px] mb-1">{t('界面语言 (默认简体中文)', 'Interface Language (Default: Chinese)')}</div>
              <div className="text-[12px] text-[var(--text-muted)] mb-2.5">
                {t('随时在简体中文与英文界面之间即时切换，自动保存至本地浏览器。', 'Switch instantaneously between Simplified Chinese and English.')}
              </div>
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                <Card
                  onClick={() => setLang('zh')}
                  className={`p-3.5 text-left cursor-pointer border rounded-xl shadow-none transition-colors ${
                    lang === 'zh' ? 'border-[var(--text)] bg-[var(--surface-2)]' : 'border-[var(--border)] bg-[var(--bg-elevated)]'
                  }`}
                >
                  <div className="font-semibold text-[13px] flex items-center justify-between">
                    <span>简体中文 [默认]</span>
                    <StatusDot ok={lang === 'zh'} />
                  </div>
                </Card>
                <Card
                  onClick={() => setLang('en')}
                  className={`p-3.5 text-left cursor-pointer border rounded-xl shadow-none transition-colors ${
                    lang === 'en' ? 'border-[var(--text)] bg-[var(--surface-2)]' : 'border-[var(--border)] bg-[var(--bg-elevated)]'
                  }`}
                >
                  <div className="font-semibold text-[13px] flex items-center justify-between">
                    <span>English</span>
                    <StatusDot ok={lang === 'en'} />
                  </div>
                </Card>
              </div>
            </div>

            <div className="border-t border-[var(--border)] pt-4">
              <div className="font-semibold text-[13px] mb-1">{t('全局网络镜像区域 (默认为国外直连)', 'Global Network Mirror Region (Default: Global)')}</div>
              <div className="text-[12px] text-[var(--text-muted)] mb-3">
                {t(
                  '切换「国内 CN」或「国外 Global」后，Docker Hub 镜像、Node.js、Python uv、Go GOPROXY 及软件安装器会自动联动切换上游加速节点。',
                  'Automatically configures Docker Hub, Node.js, Python uv, Go GOPROXY, and installers for Global direct or China accelerated mirrors.',
                )}
              </div>
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                <Card
                  onClick={() => saveSettings({ network_region: 'global', sync_docker_mirrors: syncDockerMirrors ? 'true' : 'false' })}
                  className={`p-3.5 text-left cursor-pointer border rounded-xl shadow-none transition-colors ${
                    !isCN ? 'border-[var(--text)] bg-[var(--surface-2)]' : 'border-[var(--border)] bg-[var(--bg-elevated)]'
                  }`}
                >
                  <div className="font-semibold text-[13px] flex items-center justify-between">
                    <span>{t('国外直连 Global [默认]', 'Global Direct [Default]')}</span>
                    <StatusDot ok={!isCN} />
                  </div>
                  <div className="mono text-[11px] text-[var(--text-muted)] mt-1">
                    Docker Official · npmjs · PyPI · proxy.golang.org
                  </div>
                </Card>

                <Card
                  onClick={() => saveSettings({ network_region: 'cn', sync_docker_mirrors: syncDockerMirrors ? 'true' : 'false' })}
                  className={`p-3.5 text-left cursor-pointer border rounded-xl shadow-none transition-colors ${
                    isCN ? 'border-[var(--text)] bg-[var(--surface-2)]' : 'border-[var(--border)] bg-[var(--bg-elevated)]'
                  }`}
                >
                  <div className="font-semibold text-[13px] flex items-center justify-between">
                    <span>{t('国内加速 CN', 'China Accelerated (CN)')}</span>
                    <StatusDot ok={isCN} />
                  </div>
                  <div className="mono text-[11px] text-[var(--text-muted)] mt-1">
                    npmmirror · Tsinghua PyPI · goproxy.cn · docker.1ms.run
                  </div>
                </Card>
              </div>
              <div className="mt-2.5">
                <HeroCheckbox
                  checked={syncDockerMirrors}
                  onChange={setSyncDockerMirrors}
                  label={t('切换区域时同步写入 Docker daemon 镜像加速配置 (会覆盖自定义 registry-mirrors)', 'Sync Docker daemon mirrors on region switch')}
                />
              </div>
            </div>
          </ViewportCard>

          <ViewportCard
            className="min-h-[300px] lg:min-h-0"
            bodyClassName="p-4 sm:p-5 space-y-5"
            header={<span className="font-semibold text-[12px]">{t('出站代理与生效源矩阵', 'Outbound Proxy & Active Mirror Matrix')}</span>}
          >
            <div className="space-y-2">
              <Label className="block font-semibold text-[12px]">{t('出站 HTTP / SOCKS5 代理 (用于 Telegram / OpenAI / OSV 请求)', 'Outbound HTTP / SOCKS5 Proxy (Telegram / OpenAI / OSV)')}</Label>
              <div className="flex flex-col sm:flex-row gap-2">
                <Input
                  className="mono h-8 flex-1"
                  placeholder={t('socks5://10.66.0.1:1080 或 http://127.0.0.1:7890 (留空直连)', 'socks5://10.66.0.1:1080 or http://127.0.0.1:7890 (empty = direct)')}
                  value={settings.outbound_proxy || ''}
                  onChange={(e) => setSettings({ ...settings, outbound_proxy: e.target.value })}
                />
                <Button size="sm" variant="primary" onPress={() => saveSettings({ outbound_proxy: settings.outbound_proxy || '' })}>
                  {t('保存代理', 'Save Proxy')}
                </Button>
              </div>
            </div>

            <div className="border-t border-[var(--border)] pt-4 space-y-2.5">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="font-semibold text-[12px]">{t('当前区域自动绑定的上游源', 'Active Upstream Endpoints for Current Region')}</div>
                <Button size="sm" variant="outline" onPress={() => navigateTo('containers', undefined, { openDockerRegistries: true })}>
                  {t('Docker 仓库与镜像加速 →', 'Registries & Mirrors →')}
                </Button>
              </div>
              <div className="table-wrap border border-[var(--border)] rounded-xl overflow-hidden">
                <table className="panel-table">
                  <thead>
                    <tr>
                      <th>{t('组件', 'Component')}</th>
                      <th>{t('当前生效上游', 'Active Upstream')}</th>
                    </tr>
                  </thead>
                  <tbody>
                    <tr>
                      <td className="mono font-medium">Docker Registry</td>
                      <td className="mono text-[var(--text-muted)]">{isCN ? 'https://docker.1ms.run' : 'https://registry-1.docker.io'}</td>
                    </tr>
                    <tr>
                      <td className="mono font-medium">Node.js / npm</td>
                      <td className="mono text-[var(--text-muted)]">{isCN ? 'https://registry.npmmirror.com' : 'https://registry.npmjs.org'}</td>
                    </tr>
                    <tr>
                      <td className="mono font-medium">Python / uv PyPI</td>
                      <td className="mono text-[var(--text-muted)]">{isCN ? 'https://pypi.tuna.tsinghua.edu.cn/simple' : 'https://pypi.org/simple'}</td>
                    </tr>
                    <tr>
                      <td className="mono font-medium">Go GOPROXY</td>
                      <td className="mono text-[var(--text-muted)]">{isCN ? 'https://goproxy.cn,direct' : 'https://proxy.golang.org,direct'}</td>
                    </tr>
                  </tbody>
                </table>
              </div>
            </div>
          </ViewportCard>
        </div>
      )}

      {/* Security Entrance & Migration — Full-Height 2-Column Split */}
      {tab === 'sec' && (
        <div className="flex-1 min-h-0 grid grid-cols-1 lg:grid-cols-2 gap-3">
          <ViewportCard
            className="min-h-[340px] lg:min-h-0"
            bodyClassName="p-4 sm:p-5 space-y-4"
            header={<span className="font-semibold text-[12px]">{t('隐藏入口、IP 白名单与改密', 'Secret Entrance, IP Whitelist & Password')}</span>}
          >
            <div>
              <Label className="block text-[11px] text-[var(--text-muted)] mb-1">
                {t('安全入口后缀 (默认 panel，访问 /panel 或 /entrance/panel；留空关闭入口拦截)', 'Secret Entrance Slug (default: panel -> /panel or /entrance/panel; blank disables)')}
              </Label>
              <Input
                className="mono h-8 w-full"
                placeholder="panel"
                value={settings.entrance_code || ''}
                onChange={(e) => setSettings({ ...settings, entrance_code: e.target.value })}
              />
              {settings.entrance_code?.trim() && (
                <div className="mono text-[10px] text-[var(--text-subtle)] mt-1 break-all">
                  {t('当前入口预览:', 'Preview:')} /{settings.entrance_code.trim().replace(/^\/+|\/+$/g, '')} {t('或', 'or')} /entrance/{settings.entrance_code.trim().replace(/^\/+|\/+$/g, '')}
                </div>
              )}
            </div>
            <div>
              <Label className="block text-[11px] text-[var(--text-muted)] mb-1">
                {t('IP 白名单 JSON (如 ["1.2.3.4","10.66.0.0/24"]，空数组 [] 不限制)', 'IP Whitelist JSON (e.g. ["1.2.3.4","10.66.0.0/24"]; [] = allow all)')}
              </Label>
              <Input
                className="mono h-8 w-full"
                value={settings.ip_whitelist || '[]'}
                onChange={(e) => setSettings({ ...settings, ip_whitelist: e.target.value })}
              />
            </div>
            <div>
              <Label className="block text-[11px] text-[var(--text-muted)] mb-1">
                {t('可信反代 IP JSON (如 ["127.0.0.1"]，仅当面板套了 Nginx/Caddy 时填写)', 'Trusted Proxies JSON (e.g. ["127.0.0.1"]; only set behind Nginx/Caddy)')}
              </Label>
              <Input
                className="mono h-8 w-full"
                value={settings.trusted_proxies || '[]'}
                onChange={(e) => setSettings({ ...settings, trusted_proxies: e.target.value })}
              />
            </div>
            <Button
              size="sm"
              variant="primary"
              onPress={() =>
                saveSettings({
                  entrance_code: settings.entrance_code || '',
                  ip_whitelist: settings.ip_whitelist || '[]',
                  trusted_proxies: settings.trusted_proxies || '[]',
                })
              }
            >
              {t('保存安全策略', 'Save Security Policy')}
            </Button>

            <div className="border-t border-[var(--border)] pt-3 space-y-2">
              <Label className="block text-[11px] text-[var(--text-muted)]">{t('修改当前管理员密码', 'Change Admin Password')}</Label>
              <div className="flex flex-col gap-2">
                <Input type="password" className="mono h-8 w-full" placeholder={t('当前密码', 'Current Password')} value={currentPass} onChange={(e) => setCurrentPass(e.target.value)} />
                <div className="flex flex-col sm:flex-row gap-2">
                  <Input type="password" className="mono h-8 flex-1" placeholder={t('新密码 (>= 8位)', 'New password (>= 8 chars)')} value={newPass} onChange={(e) => setNewPass(e.target.value)} />
                  <Button
                    size="sm"
                    variant="outline"
                    onPress={async () => {
                      await api('/api/v1/settings/password', {
                        method: 'PUT',
                        body: JSON.stringify({ current_password: currentPass, new_password: newPass }),
                      })
                      toast(t('管理员密码已更新', 'Admin password updated'))
                      setCurrentPass('')
                      setNewPass('')
                    }}
                  >
                    {t('更新密码', 'Update Password')}
                  </Button>
                </div>
              </div>
            </div>

            <div className="border-t border-[var(--border)] pt-3 flex flex-wrap items-center justify-between gap-2 text-[11px] text-[var(--text-muted)]">
              <span>{t('IP 黑名单与 SSH 防爆破已收拢至「安全」；推送通道与告警规则已迁至「监控」。', 'IP Blacklist & SSH Guard moved to Security; Notifications moved to Monitors.')}</span>
              <div className="flex gap-2">
                <Button size="sm" variant="outline" onPress={() => navigateTo('audits', 'blacklist')}>
                  {t('黑名单 →', 'Blacklist →')}
                </Button>
                <Button size="sm" variant="outline" onPress={() => navigateTo('monitors', 'channels')}>
                  {t('告警推送 →', 'Monitors →')}
                </Button>
              </div>
            </div>
          </ViewportCard>

          <ViewportCard
            className="min-h-[340px] lg:min-h-0"
            bodyClassName="p-4 sm:p-5 space-y-4"
            header={<span className="font-semibold text-[12px]">{t('面板 HTTPS 与整机迁移入口', 'Panel HTTPS & Migration Shortcut')}</span>}
          >
            <div className="panel-surface p-3 flex flex-wrap items-center justify-between gap-2 text-[12px]">
              <span className="text-[var(--text-muted)]">
                {t('整机迁移、备份与历史配置快照已统一收拢至「备份」中心。', 'Full panel migration and snapshots are unified in Backups.')}
              </span>
              <Button size="sm" variant="outline" onPress={() => navigateTo('backups', 'migration')}>
                {t('整机迁移 →', 'Migration →')}
              </Button>
            </div>

            <div className="border-t border-[var(--border)] pt-3 space-y-2.5">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="font-semibold text-[12px]">
                  {t('面板自身 HTTPS 配置 (:18888 / :19999 TLS)', 'Panel HTTPS (:18888 / :19999 TLS)')}
                </div>
                {tlsStatus && (
                  <Chip size="sm" variant="soft" color={tlsStatus.self_signed ? 'default' : 'success'} className="mono text-[10px]">
                    {tlsStatus.source === 'acme'
                      ? "Let's Encrypt / ACME"
                      : tlsStatus.source === 'custom_db'
                        ? t('数据库证书', 'DB Cert')
                        : tlsStatus.tls_enabled
                          ? t('自签名证书', 'Self-signed')
                          : t('HTTP (dev)', 'HTTP (dev)')}
                  </Chip>
                )}
              </div>
              <div className="text-[11px] text-[var(--text-muted)] leading-relaxed">
                {t(
                  'Linux 生产环境默认强制启用 HTTPS（支持 ACME 热重载 panel-acme.crt/.key 与一键签发 Let\'s Encrypt 域名/IP 证书；本地开发可用 PANEL_ALLOW_HTTP=1）。',
                  'Production Linux enforces HTTPS (supports hot-reload panel-acme.crt/.key and one-click Let\'s Encrypt domain/IP certs; PANEL_ALLOW_HTTP=1 for dev).',
                )}
              </div>
              {tlsStatus && tlsStatus.tls_enabled && (
                <div className="panel-surface p-2.5 mono text-[11px] space-y-1">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <span className="truncate">
                      {t('签发者:', 'Issuer:')} {tlsStatus.issuer || '-'}
                      {tlsStatus.not_after > 0 && ` · ${t('到期', 'Expires')} ${fmtTime(tlsStatus.not_after)} (${tlsStatus.days_left}d)`}
                    </span>
                    {(tlsStatus.auto_renew_enabled || tlsStatus.acme_renew_timer_active) && (
                      <Chip size="sm" variant="soft" color="success" className="mono text-[10px]">
                        {t('自动续期替换: 已启用', 'Auto-Renew & Replace: ON')}
                      </Chip>
                    )}
                  </div>
                  {(tlsStatus.auto_renew_enabled || tlsStatus.acme_renew_timer_active) && (
                    <div className="text-[10px] text-[var(--text-subtle)]">
                      {t('到期前自动续期并热替换生效，无需重启面板。', 'Automatically renews before expiry and hot-swaps live without restart.')}
                    </div>
                  )}
                  {(tlsStatus.ip_addresses?.length > 0 || tlsStatus.dns_names?.length > 0) && (
                    <div className="text-[var(--text-muted)] truncate">
                      SAN: {[...(tlsStatus.ip_addresses || []), ...(tlsStatus.dns_names || [])].join(', ')}
                    </div>
                  )}
                  {tlsStatus.fingerprint && (
                    <div className="flex items-center justify-between gap-2 text-[var(--text-subtle)]">
                      <span className="truncate">SHA-256: {tlsStatus.fingerprint}</span>
                      <Button
                        size="sm"
                        variant="outline"
                        onPress={async () => {
                          await copyText(tlsStatus.fingerprint)
                          toast(t('已复制指纹', 'Fingerprint copied'))
                        }}
                      >
                        {t('复制', 'Copy')}
                      </Button>
                    </div>
                  )}
                </div>
              )}
              <div className="flex flex-wrap gap-2">
                <Button
                  size="sm"
                  variant="primary"
                  onPress={() => {
                    setTlsTarget((tlsStatus?.ip_addresses?.find((ip) => ip !== '127.0.0.1' && ip !== '::1') || ''))
                    setTlsIssueModal(true)
                  }}
                >
                  {t('一键签发 Let\'s Encrypt 证书', 'Issue Let\'s Encrypt Cert')}
                </Button>
                <Button size="sm" variant="outline" onPress={() => setTlsUploadModal(true)}>
                  {t('上传 PEM 证书', 'Upload PEM')}
                </Button>
                {tlsStatus?.has_acme_file && (
                  <>
                    <Button
                      size="sm"
                      variant="outline"
                      onPress={async () => {
                        await api('/api/v1/settings/tls/issue', { method: 'POST', nodeId: 'local', body: JSON.stringify({ mode: 'renew' }) })
                        toast(t('已发起后台续期任务，可在右上角任务流查看', 'Renewal task started'))
                      }}
                    >
                      {t('立即续期', 'Renew Now')}
                    </Button>
                    <Button size="sm" variant="outline" onPress={() => setTlsResetConfirm(true)}>
                      {t('恢复自签', 'Reset Self-Signed')}
                    </Button>
                  </>
                )}
              </div>
              <HeroCheckbox
                checked={settings.panel_https === 'true'}
                onChange={(checked) => setSettings({ ...settings, panel_https: checked ? 'true' : 'false' })}
                label={t('本地开发也强制启用 HTTPS（紧急重置：panel reset-https）', 'Also enforce HTTPS in dev (rescue: panel reset-https)')}
              />
              <div className="flex flex-col sm:flex-row gap-2">
                <div className="flex-1 min-w-0">
                  <HeroSelect
                    value={settings.panel_https_cert_id || '__none__'}
                    onChange={(v) => setSettings({ ...settings, panel_https_cert_id: v === '__none__' ? '' : v })}
                    options={[
                      { value: '__none__', label: t('-- 使用自动 / ACME 热重载证书 --', '-- Use Auto / ACME Hot-Reload --') },
                      ...certs.map((c) => ({ value: c.id, label: `${c.primary_domain} (${c.id})` })),
                    ]}
                  />
                </div>
                <Button
                  size="sm"
                  variant="outline"
                  onPress={async () => {
                    await saveSettings({
                      panel_https: settings.panel_https || 'false',
                      panel_https_cert_id: settings.panel_https_cert_id || '',
                    })
                    const fresh = await api<PanelTLSStatus>('/api/v1/settings/tls', { nodeId: 'local' }).catch(() => null)
                    if (fresh) setTlsStatus(fresh)
                  }}
                >
                  {t('保存 HTTPS 配置', 'Save HTTPS')}
                </Button>
              </div>
            </div>
          </ViewportCard>
        </div>
      )}

      {/* 2FA, Sessions, API Keys — Full-Height Workspace */}
      {tab === 'mfa' && (
        <div className="flex-1 min-h-0 flex flex-col gap-3">
          <div className="shrink-0 grid grid-cols-1 lg:grid-cols-2 gap-3">
            <Card className="bg-[var(--bg-elevated)] border border-[var(--border)] rounded-2xl p-4 space-y-3 shadow-xs">
              <div className="flex items-center justify-between">
                <span className="font-semibold text-[13px]">{t('双因素认证 (TOTP 2FA)', 'Two-Factor Auth (TOTP 2FA)')}</span>
                <Chip size="sm" variant="soft" className="mono gap-1.5">
                  <StatusDot ok={totpEnabled} />
                  <span>{totpEnabled ? t('已启用') : t('未开启', 'Disabled')}</span>
                </Chip>
              </div>
              {!totpEnabled ? (
                <>
                  {!totpSetup ? (
                    <Button
                      size="sm"
                      variant="primary"
                      onPress={async () => {
                        const res = await api<{ secret: string; uri: string; qr_matrix?: boolean[][] }>('/api/v1/auth/2fa/setup', { method: 'POST' })
                        setTotpSetup(res)
                      }}
                    >
                      {t('生成 TOTP 密钥绑定', 'Setup TOTP Secret')}
                    </Button>
                  ) : (
                    <div className="space-y-2.5">
                      {totpSetup.qr_matrix && (
                        <div className="flex justify-center p-2.5 panel-surface rounded-xl">
                          <QrCodeSvg matrix={totpSetup.qr_matrix} size={160} alt="TOTP QR" />
                        </div>
                      )}
                      <div className="panel-surface p-2.5 mono text-[11px] break-all">
                        <div>Secret: <strong>{totpSetup.secret}</strong></div>
                        <div className="text-[var(--text-muted)] mt-1">URI: {totpSetup.uri}</div>
                      </div>
                      <div className="flex gap-2">
                        <Input className="mono h-8 flex-1" placeholder={t('输入 6 位动态码验证', 'Enter 6-digit code')} value={totpCode} onChange={(e) => setTotpCode(e.target.value)} />
                        <Button
                          size="sm"
                          variant="primary"
                          onPress={async () => {
                            const res = await api<{ recovery_codes?: string[] }>('/api/v1/auth/2fa/enable', {
                              method: 'POST',
                              body: JSON.stringify({ code: totpCode }),
                            })
                            toast(t('TOTP 2FA 已启用', 'TOTP 2FA enabled'))
                            setTotpSetup(null)
                            setTotpCode('')
                            if (res?.recovery_codes && res.recovery_codes.length > 0) {
                              setRecoveryCodes(res.recovery_codes)
                            }
                            onReloadMe()
                          }}
                        >
                          {t('激活', 'Activate')}
                        </Button>
                      </div>
                    </div>
                  )}
                </>
              ) : (
                <Button
                  size="sm"
                  variant="outline"
                  onPress={() => {
                    setDisable2faPass('')
                    setDisable2faCode('')
                    setDisable2faModal(true)
                  }}
                >
                  {t('停用 2FA', 'Disable 2FA')}
                </Button>
              )}
            </Card>

            <Card className="bg-[var(--bg-elevated)] border border-[var(--border)] rounded-2xl p-4 space-y-3 shadow-xs">
              <div className="font-semibold text-[13px]">{t('个人 API Key / CI/CD Token', 'Personal API Key / CI/CD Token')}</div>
              <div className="grid grid-cols-1 sm:grid-cols-3 gap-2">
                <Input className="mono h-8" placeholder={t('Token 备注名 e.g. github-actions', 'Token name e.g. github-actions')} value={keyName} onChange={(e) => setKeyName(e.target.value)} />
                <HeroSelect
                  size="sm"
                  value={keyScope}
                  onChange={setKeyScope}
                  options={[
                    { value: '["*"]', label: t('全部权限 (*)', 'Full Access (*)') },
                    { value: '["read"]', label: t('只读 (read)', 'Read-only (read)') },
                    { value: '["docker"]', label: t('仅容器 (docker)', 'Docker Only (docker)') },
                    { value: '["tools"]', label: t('仅工具 (tools)', 'Tools Only (tools)') },
                  ]}
                />
                <Input className="mono h-8" placeholder={t('允许 IP JSON []', 'Allowed IPs JSON []')} value={keyAllowedIPs} onChange={(e) => setKeyAllowedIPs(e.target.value)} />
              </div>
              <div className="flex justify-end">
                <Button
                  size="sm"
                  variant="primary"
                  onPress={async () => {
                    const res = await api<{ token: string }>('/api/v1/auth/api-keys', {
                      method: 'POST',
                      body: JSON.stringify({ name: keyName, scopes: keyScope, allowed_ips: keyAllowedIPs }),
                    })
                    setNewApiToken(res.token)
                    toast(t('API Key 已签发 (仅展示一次)', 'API Key issued (shown once)'))
                    load()
                  }}
                >
                  {t('签发 Token', 'Issue Token')}
                </Button>
              </div>
              {newApiToken && (
                <div className="panel-surface p-2 mono text-[11px] break-all">
                  {t('新 Token (请立即复制):', 'New Token (copy now):')} <strong>{newApiToken}</strong>
                </div>
              )}
              <div className="space-y-1">
                {apiKeys.map((k) => (
                  <div key={k.id} className="flex items-center justify-between mono text-[11px] border-b border-[var(--border)] py-1">
                    <span>
                      {k.name} ({k.token_prefix})
                    </span>
                    <Button
                      size="sm"
                      variant="outline"
                      onPress={() => {
                        confirm({
                          title: t('吊销 API Key', 'Revoke API Key'),
                          message: t('确认吊销 API Key「{name}」？使用该密钥的外部调用将立即失效。', 'Revoke API Key "{name}"?', { name: k.name }),
                          danger: true,
                          onConfirm: async () => {
                            await api(`/api/v1/auth/api-keys/${k.id}`, { method: 'DELETE' })
                            load()
                          },
                        })
                      }}
                    >
                      {t('吊销', 'Revoke')}
                    </Button>
                  </div>
                ))}
              </div>
            </Card>
          </div>

          <ViewportCard
            className="min-h-[200px]"
            header={<span className="font-semibold text-[12px]">{t('活跃登录会话', 'Active Sessions')}</span>}
          >
            <div className="table-wrap">
              <table className="panel-table">
                <thead>
                  <tr>
                    <th>IP</th>
                    <th>User-Agent</th>
                    <th>{t('最近活动', 'Last Active')}</th>
                    <th className="text-right">{t('操作')}</th>
                  </tr>
                </thead>
                <tbody>
                  {sessions.map((s) => (
                    <tr key={s.id}>
                      <td className="mono">
                        {s.ip} {s.current && <Chip size="sm" variant="soft">{t('当前', 'Current')}</Chip>}
                      </td>
                      <td className="mono text-[11px] text-[var(--text-muted)] max-w-md truncate">{s.user_agent}</td>
                      <td className="mono text-[var(--text-muted)]">{fmtTime(s.last_seen_at)}</td>
                      <td className="text-right">
                        {!s.current && (
                          <Button
                            size="sm"
                            variant="outline"
                            onPress={() => {
                              confirm({
                                title: t('强制下线会话', 'Revoke Session'),
                                message: t('确认强制下线来自 {ip} 的登录会话？', 'Revoke active session from {ip}?', { ip: s.ip }),
                                danger: true,
                                onConfirm: async () => {
                                  await api(`/api/v1/auth/sessions/${s.id}`, { method: 'DELETE' })
                                  load()
                                },
                              })
                            }}
                          >
                            {t('下线', 'Revoke')}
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

      {/* Users & Roles (RBAC) */}
      {tab === 'users' && (
        <div className="flex-1 min-h-0 flex flex-col gap-3">
          <div className="flex items-center justify-between gap-2">
            <div className="text-[12px] text-[var(--text-muted)]">
              {t('多用户与只读 RBAC：viewer 仅允许查看监控/列表及修改本人密码与 2FA，禁止改动配置、执行终端或读取密钥。', 'Multi-user RBAC: viewer role allows read-only monitoring and own password/2FA only.')}
            </div>
            <Button size="sm" variant="primary" onPress={() => setUserModal(true)}>
              {t('+ 新增用户', '+ Add User')}
            </Button>
          </div>
          <ViewportCard className="min-h-[260px]">
            <div className="table-wrap">
              <table className="panel-table">
                <thead>
                  <tr>
                    <th>{t('用户名', 'Username')}</th>
                    <th>{t('角色', 'Role')}</th>
                    <th>2FA</th>
                    <th>{t('最近登录', 'Last Login')}</th>
                    <th className="text-right">{t('操作')}</th>
                  </tr>
                </thead>
                <tbody>
                  {users.map((u) => (
                    <tr key={u.id}>
                      <td className="mono font-medium">{u.username}</td>
                      <td>
                        <Chip size="sm" variant="soft" color={u.role === 'admin' ? 'success' : 'default'} className="mono text-[10px]">
                          {u.role === 'admin' ? t('管理员 (admin)', 'admin') : t('只读 (viewer)', 'viewer')}
                        </Chip>
                      </td>
                      <td className="mono text-[11px]">{u.totp_enabled ? 'ON' : 'OFF'}</td>
                      <td className="mono text-[11px] text-[var(--text-muted)]">
                        {u.last_login_at ? `${fmtTime(u.last_login_at)} (${u.last_login_ip || '-'})` : '-'}
                      </td>
                      <td className="text-right whitespace-nowrap">
                        <div className="inline-flex items-center gap-1">
                          <Button
                            size="sm"
                            variant="outline"
                            onPress={async () => {
                              const nextRole = u.role === 'admin' ? 'viewer' : 'admin'
                              await api(`/api/v1/auth/users/${u.id}`, {
                                method: 'PUT',
                                nodeId: 'local',
                                confirm: true,
                                body: JSON.stringify({ role: nextRole }),
                              })
                              toast(t('角色已更新为 {role}', 'Role updated to {role}', { role: nextRole }))
                              load()
                            }}
                          >
                            {u.role === 'admin' ? t('设为只读', 'Set Viewer') : t('设为管理员', 'Set Admin')}
                          </Button>
                          <Button
                            size="sm"
                            variant="outline"
                            onPress={() => {
                              setEditPassUser(u)
                              setEditPassVal('')
                            }}
                          >
                            {t('改密', 'Password')}
                          </Button>
                          <Button size="sm" variant="outline" onPress={() => setDelUser(u)}>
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
        </div>
      )}

      {/* AI Providers — Full-Height 2-Column Split */}
      {tab === 'ai' && (
        <div className="flex-1 min-h-0 grid grid-cols-1 lg:grid-cols-2 gap-3">
          <ViewportCard
            className="min-h-[280px] lg:min-h-0"
            bodyClassName="p-4 sm:p-5 space-y-3"
            header={<span className="font-semibold text-[12px]">{t('添加 / 更新 OpenAI API 兼容接口', 'Add / Update OpenAI-Compatible Provider')}</span>}
          >
            <Input className="h-8 w-full" placeholder={t('名称 e.g. DeepSeek / OpenRouter', 'Name e.g. DeepSeek / OpenRouter')} value={aiName} onChange={(e) => setAiName(e.target.value)} />
            <Input className="mono h-8 w-full" placeholder="Base URL e.g. https://api.openai.com/v1" value={aiBaseURL} onChange={(e) => setAiBaseURL(e.target.value)} />
            <Input type="password" className="mono h-8 w-full" placeholder="API Key" value={aiKey} onChange={(e) => setAiKey(e.target.value)} />
            <div className="flex gap-2">
              <Input className="mono h-8 flex-1" placeholder={t('默认模型 e.g. gpt-4o-mini / deepseek-chat', 'Default model e.g. gpt-4o-mini')} value={aiModel} onChange={(e) => setAiModel(e.target.value)} />
              <Button
                size="sm"
                variant="outline"
                onPress={async () => {
                  const res = await api<string[]>('/api/v1/ai/providers/models', { method: 'POST' })
                  setAiModelsList(res || [])
                  toast(t('成功拉取 {n} 个模型', 'Fetched {n} models', { n: (res || []).length }))
                }}
              >
                {t('拉取 /models', 'Fetch /models')}
              </Button>
            </div>
            {aiModelsList.length > 0 && (
              <div className="flex flex-wrap gap-1.5 max-h-28 overflow-y-auto">
                {aiModelsList.slice(0, 24).map((m) => (
                  <button key={m} className="cursor-pointer" onClick={() => setAiModel(m)}>
                    <Chip size="sm" variant="soft" className="mono">
                      {m}
                    </Chip>
                  </button>
                ))}
              </div>
            )}
            <Button
              size="sm"
              variant="primary"
              onPress={async () => {
                await api('/api/v1/ai/providers', {
                  method: 'POST',
                  body: JSON.stringify({ name: aiName, base_url: aiBaseURL.trim(), api_key: aiKey.trim(), model: aiModel.trim(), is_default: true, enabled: true }),
                })
                toast(t('AI 服务商已加密保存并设为默认', 'AI provider saved as default'))
                setAiKey('')
                load()
              }}
            >
              {t('保存并设为默认 AI', 'Save Default Provider')}
            </Button>
          </ViewportCard>

          <ViewportCard
            className="min-h-[240px] lg:min-h-0"
            bodyClassName="p-4 sm:p-5 space-y-2.5"
            header={<span className="font-semibold text-[12px]">{t('已配置 AI 接入源', 'Configured AI Providers')}</span>}
          >
            {aiProviders.length === 0 && <div className="text-[12px] text-[var(--text-subtle)]">{t('尚未配置 AI 服务商', 'No AI providers configured')}</div>}
            {aiProviders.map((p) => (
              <div key={p.id} className="panel-surface p-3 flex items-center justify-between gap-2 text-[12px]">
                <div className="min-w-0">
                  <div className="font-semibold flex items-center gap-1.5">
                    <StatusDot ok={p.is_default} /> {p.name} <span className="mono text-[11px] text-[var(--text-muted)]">{p.model}</span>
                  </div>
                  <div className="mono text-[11px] text-[var(--text-subtle)] truncate">
                    {p.base_url} · {p.api_key}
                  </div>
                </div>
                <Button
                  size="sm"
                  variant="outline"
                  onPress={() => {
                    confirm({
                      title: t('删除 AI Provider', 'Delete AI Provider'),
                      message: t('确认删除模型配置「{name}」？', 'Delete AI provider "{name}"?', { name: p.name }),
                      danger: true,
                      onConfirm: async () => {
                        await api(`/api/v1/ai/providers/${p.id}`, { method: 'DELETE' })
                        load()
                      },
                    })
                  }}
                >
                  {t('删除')}
                </Button>
              </div>
            ))}
          </ViewportCard>
        </div>
      )}

      {/* Updates, Version & CLI Rescue — Full-Height 2-Column Split */}
      {tab === 'about' && (
        <div className="flex-1 min-h-0 grid grid-cols-1 lg:grid-cols-2 gap-3">
          <ViewportCard
            className="min-h-[300px] lg:min-h-0"
            bodyClassName="p-4 sm:p-5 space-y-4"
            header={<span className="font-semibold text-[12px]">{t('系统版本与更新', 'Version & Updates')}</span>}
          >
            <div className="flex items-start justify-between gap-2">
              <div className="space-y-1">
                <div className="font-semibold text-[13px]">{t('Panel 运行版本与在线升级', 'Panel Version & Upgrade')}</div>
                <div className="mono text-[11px] text-[var(--text-muted)]">
                  {t('当前:', 'Current:')} {sysVer?.version || 'v1.0.0'} ({sysVer?.os || 'linux'}/{sysVer?.arch || 'amd64'})
                  {sysVer?.build_time && ` · ${sysVer.build_time}`}
                </div>
                {sysVer?.latest_version && (
                  <div className="mono text-[11px] text-[var(--text-muted)] flex items-center gap-1.5">
                    <span>Latest: {sysVer.latest_version}</span>
                    {sysVer.release_url && (
                      <a
                        href={sysVer.release_url}
                        target="_blank"
                        rel="noopener noreferrer"
                        className="underline hover:text-[var(--text)]"
                      >
                        Release →
                      </a>
                    )}
                  </div>
                )}
              </div>
              <Button
                size="sm"
                variant="outline"
                onPress={async () => {
                  const res = await api<typeof sysVer>('/api/v1/system/version?check=1')
                  if (res) {
                    setSysVer(res)
                    window.dispatchEvent(new CustomEvent('panel:version-updated', { detail: res }))
                    toast(
                      res.latest_version
                        ? res.has_update
                          ? t('发现新版本 {v}', 'Update available: {v}', { v: res.latest_version })
                          : t('已是最新版本 ({v})', 'Up to date ({v})', { v: res.latest_version })
                        : t('未检测到新 Release', 'No new release detected'),
                    )
                  }
                }}
              >
                {t('检查更新', 'Check Update')}
              </Button>
            </div>

            <div className="grid grid-cols-1 sm:grid-cols-2 gap-2">
              <Input className="mono h-8 w-full" placeholder={t('GitHub 仓库 (hugqq/Panel)', 'GitHub Repo (hugqq/Panel)')} value={updRepo} onChange={(e) => setUpdRepo(e.target.value)} />
              <Input className="mono h-8 w-full" placeholder={t('或自定义二进制 / .gz 直链 URL (可选)', 'Custom binary / .gz URL (optional)')} value={updURL} onChange={(e) => setUpdURL(e.target.value)} />
            </div>

            <div className="flex flex-wrap items-center gap-2">
              <Button
                size="sm"
                variant="primary"
                isDisabled={isUpdating}
                onPress={async () => {
                  try {
                    const res = await api<{ id?: string; message: string }>('/api/v1/system/update', {
                      method: 'POST',
                      confirm: true,
                      nodeId: 'local',
                      body: JSON.stringify({ repo: updRepo.trim(), url: updURL.trim() }),
                    })
                    if (res.id) {
                      try {
                        sessionStorage.setItem(ACTIVE_UPDATE_STORAGE_KEY, res.id)
                      } catch {
                        // ignore storage errors
                      }
                    }
                    setUpdStatus({
                      id: res.id || '',
                      mode: 'online',
                      status: 'running',
                      target: updURL.trim() || updRepo.trim(),
                      progress: 12,
                      stage: t('正在初始化更新任务...', 'Initializing update...'),
                      log: `[Panel] Online update requested (${updURL.trim() || updRepo.trim()})...\n`,
                    })
                    toast(res.message || t('已触发后台一键更新', 'Online update triggered'))
                    startUpdatePolling()
                  } catch {
                    // api() already shows error toast
                  }
                }}
              >
                {t('一键在线更新', 'Online Update')}
              </Button>
              <Button
                size="sm"
                variant="outline"
                isDisabled={isUpdating}
                onPress={() => updateUploadRef.current?.click()}
              >
                {t('上传二进制离线更新', 'Upload Offline Binary')}
              </Button>
              {!updLogOpen && !isUpdating && (updStatus.status === 'done' || updStatus.status === 'failed') && (
                <Button size="sm" variant="ghost" onPress={() => setUpdLogOpen(true)}>
                  {t('查看上次更新日志', 'View Last Update Log')}
                </Button>
              )}
              <input
                ref={updateUploadRef}
                type="file"
                className="hidden"
                onChange={(e) => {
                  const f = e.target.files?.[0]
                  if (!f) return
                  uploadOfflineBinary(f)
                  e.target.value = ''
                }}
              />
            </div>

            {(updLogOpen || isUpdating) && (
              <div className="panel-surface rounded-xl p-3 space-y-2.5">
                <div className="flex items-center justify-between gap-2">
                  <div className="flex items-center gap-2 min-w-0">
                    <StatusDot
                      ok={updStatus.status === 'done'}
                      warn={updStatus.status === 'failed' || updStatus.status === 'restarting'}
                    />
                    <span className="text-[12px] font-medium truncate">
                      {updStatus.stage ||
                        (isUpdating
                          ? t('正在执行更新...', 'Updating...')
                          : updStatus.status === 'done'
                            ? t('更新完成', 'Update completed')
                            : t('更新失败', 'Update failed'))}
                    </span>
                  </div>
                  <div className="flex items-center gap-2 shrink-0">
                    <span className="mono text-[11px] text-[var(--text-muted)]">{Math.round(updStatus.progress)}%</span>
                    {updStatus.status === 'done' && (
                      <Button size="sm" variant="outline" onPress={() => window.location.reload()}>
                        {t('刷新页面', 'Reload')}
                      </Button>
                    )}
                    {!isUpdating && (
                      <Button size="sm" variant="ghost" onPress={() => setUpdLogOpen(false)}>
                        {t('收起', 'Hide')}
                      </Button>
                    )}
                  </div>
                </div>
                <HeroProgress value={updStatus.progress} ariaLabel={t('系统更新进度', 'System update progress')} />
                <AutoScrollPre text={updStatus.log || t('等待日志输出...', 'Waiting for log output...')} className="h-48" />
              </div>
            )}

            <div className="border-t border-[var(--border)] pt-4 flex items-center justify-between gap-2">
              <div className="text-[11px] text-[var(--text-muted)]">
                {t('卸载将清理 Panel 服务与托管规则，保留业务容器、网站与数据目录（可选）。', 'Uninstall removes Panel service and managed rules while preserving apps and sites.')}
              </div>
              <Button
                size="sm"
                variant="danger"
                className="shrink-0"
                onPress={() => {
                  setUninstallText('')
                  setKeepData(false)
                  setUninstallModal(true)
                }}
              >
                {t('一键卸载面板', 'Uninstall Panel')}
              </Button>
            </div>
          </ViewportCard>

          <ViewportCard
            className="min-h-[240px] lg:min-h-0"
            bodyClassName="p-4 sm:p-5 space-y-3"
            header={<span className="font-semibold text-[12px]">{t('命令行救援与生命周期', 'CLI Rescue & Lifecycle')}</span>}
          >
            <div className="panel-surface p-3.5 mono text-[11px] space-y-1.5">
              <div className="font-semibold">{t('命令行救援与生命周期 (/usr/local/bin/panel):', 'CLI Rescue & Lifecycle (/usr/local/bin/panel):')}</div>
              <div>panel info | version · {t('查看版本、端口与入口', 'inspect version, ports & entrance')}</div>
              <div>panel update [--url ...] · {t('一键升级（失败自动回滚）', 'upgrade with auto-rollback')}</div>
              <div>panel uninstall [--keep-data] · {t('清理卸载（保留业务容器/站点）', 'uninstall cleanly (keeps apps/sites)')}</div>
              <div>panel reset-password / reset-2fa / reset-blacklist [ip] / reset-entrance [code]</div>
              <div>panel reset-whitelist / reset-https · {t('紧急重置白名单与自签证书', 'reset whitelist and HTTPS cert')}</div>
            </div>
          </ViewportCard>
        </div>
      )}
      {uninstallModal && (
        <Modal title={t('高危操作 · 一键卸载 Panel', 'Danger · Uninstall Panel')} onClose={() => setUninstallModal(false)} widthClass="max-w-md">
          <div className="space-y-3">
            <div className="text-[12px] text-[var(--text-muted)] space-y-1">
              <div>
                •{' '}
                {t(
                  '将停止并删除 panel-server / panel-agent systemd 服务、二进制文件及面板托管的 nftables 规则。',
                  'Stops and removes panel-server / panel-agent systemd services, binaries, and panel nftables rules.',
                )}
              </div>
              <div>
                •{' '}
                {t(
                  '不会删除您的 Docker 容器、Nginx/OpenResty 站点配置及服务器业务文件。',
                  'Will NOT remove your Docker containers, Nginx/OpenResty configs, or application data.',
                )}
              </div>
            </div>
            <HeroCheckbox
              checked={keepData}
              onChange={setKeepData}
              label={
                <span>
                  {t('保留数据目录', 'Keep data directory')} (<span className="mono">/opt/panel/data</span>)
                </span>
              }
            />
            <div>
              <Label className="block text-[11px] text-[var(--text-muted)] mb-1">
                {t('请输入', 'Type')} <span className="mono font-semibold">UNINSTALL</span> {t('以确认执行', 'to confirm')}
              </Label>
              <Input
                className="mono h-8 w-full"
                placeholder="UNINSTALL"
                value={uninstallText}
                onChange={(e) => setUninstallText(e.target.value)}
              />
            </div>
            <div className="flex justify-end gap-2 pt-2">
              <Button size="sm" variant="outline" onPress={() => setUninstallModal(false)}>
                {t('取消')}
              </Button>
              <Button
                size="sm"
                variant="danger"
                isDisabled={uninstallText !== 'UNINSTALL'}
                onPress={async () => {
                  const res = await api<{ message: string }>('/api/v1/system/uninstall', {
                    method: 'POST',
                    confirm: true,
                    body: JSON.stringify({ confirm_text: uninstallText, keep_data: keepData }),
                  })
                  toast(res.message || t('面板正在卸载', 'Uninstalling panel...'))
                  setUninstallModal(false)
                }}
              >
                {t('确认一键卸载', 'Confirm Uninstall')}
              </Button>
            </div>
          </div>
        </Modal>
      )}

      {tlsIssueModal && (
        <Modal title={t('一键签发面板 Let\'s Encrypt 证书', 'Issue Panel Let\'s Encrypt Cert')} onClose={() => setTlsIssueModal(false)} widthClass="max-w-md">
          <div className="space-y-3">
            <div>
              <Label className="block text-[11px] text-[var(--text-muted)] mb-1">{t('域名或公网 IP（IP 自动签发短期证书）', 'Domain or Public IP')}</Label>
              <Input className="mono h-8 w-full" placeholder="e.g. panel.example.com or 203.0.113.10" value={tlsTarget} onChange={(e) => setTlsTarget(e.target.value)} />
            </div>
            <div>
              <Label className="block text-[11px] text-[var(--text-muted)] mb-1">{t('HTTP-01 验证模式', 'HTTP-01 Mode')}</Label>
              <HeroSelect
                value={tlsMode}
                onChange={(v) => setTlsMode(v as typeof tlsMode)}
                options={[
                  { value: 'webroot', label: t('Webroot (80端口已有 Nginx/网站服务)', 'Webroot (existing Nginx on :80)') },
                  { value: 'standalone', label: t('Standalone (临时占用本机 80 端口)', 'Standalone (uses port 80)') },
                ]}
              />
            </div>
            {tlsMode === 'webroot' && (
              <div>
                <Label className="block text-[11px] text-[var(--text-muted)] mb-1">Webroot 路径</Label>
                <Input className="mono h-8 w-full" value={tlsWebroot} onChange={(e) => setTlsWebroot(e.target.value)} />
              </div>
            )}
            <div>
              <Label className="block text-[11px] text-[var(--text-muted)] mb-1">{t('通知邮箱 (可选)', 'Email (optional)')}</Label>
              <Input className="mono h-8 w-full" placeholder="admin@example.com" value={tlsEmail} onChange={(e) => setTlsEmail(e.target.value)} />
            </div>
            <div className="flex justify-end gap-2 pt-1">
              <Button size="sm" variant="outline" onPress={() => setTlsIssueModal(false)}>
                {t('取消')}
              </Button>
              <Button
                size="sm"
                variant="primary"
                onPress={async () => {
                  await api('/api/v1/settings/tls/issue', {
                    method: 'POST',
                    nodeId: 'local',
                    body: JSON.stringify({ target: tlsTarget.trim(), mode: tlsMode, webroot: tlsWebroot.trim(), email: tlsEmail.trim() }),
                  })
                  toast(t('已发起证书签发任务，请在右上角任务流查看进度', 'Certificate issuance task started'))
                  setTlsIssueModal(false)
                }}
              >
                {t('开始签发', 'Issue')}
              </Button>
            </div>
          </div>
        </Modal>
      )}

      {tlsUploadModal && (
        <Modal title={t('上传面板自定义 PEM 证书', 'Upload Custom Panel PEM Cert')} onClose={() => setTlsUploadModal(false)} widthClass="max-w-lg">
          <div className="space-y-3">
            <div>
              <Label className="block text-[11px] text-[var(--text-muted)] mb-1">Certificate / Fullchain PEM</Label>
              <TextArea className="mono w-full min-h-[120px] text-[11px]" placeholder="-----BEGIN CERTIFICATE-----" value={tlsCertPEM} onChange={(e) => setTlsCertPEM(e.target.value)} />
            </div>
            <div>
              <Label className="block text-[11px] text-[var(--text-muted)] mb-1">Private Key PEM</Label>
              <TextArea className="mono w-full min-h-[120px] text-[11px]" placeholder="-----BEGIN PRIVATE KEY-----" value={tlsKeyPEM} onChange={(e) => setTlsKeyPEM(e.target.value)} />
            </div>
            <div className="flex justify-end gap-2 pt-1">
              <Button size="sm" variant="outline" onPress={() => setTlsUploadModal(false)}>
                {t('取消')}
              </Button>
              <Button
                size="sm"
                variant="primary"
                onPress={async () => {
                  const res = await api<PanelTLSStatus>('/api/v1/settings/tls/upload', {
                    method: 'POST',
                    nodeId: 'local',
                    body: JSON.stringify({ cert_pem: tlsCertPEM, key_pem: tlsKeyPEM }),
                  })
                  setTlsStatus(res)
                  toast(t('PEM 证书已热加载生效', 'PEM certificate uploaded and active'))
                  setTlsUploadModal(false)
                  setTlsCertPEM('')
                  setTlsKeyPEM('')
                }}
              >
                {t('校验并热加载', 'Validate & Activate')}
              </Button>
            </div>
          </div>
        </Modal>
      )}

      <ConfirmDialog
        open={tlsResetConfirm}
        danger
        title={t('恢复面板自签名证书', 'Reset to Self-Signed TLS')}
        message={t('确认删除 panel-acme.crt/.key 并回退到自动生成的自签名 HTTPS 证书？', 'Remove panel-acme.crt/.key and fall back to self-signed TLS?')}
        onCancel={() => setTlsResetConfirm(false)}
        onConfirm={async () => {
          const res = await api<PanelTLSStatus>('/api/v1/settings/tls/custom', { method: 'DELETE', nodeId: 'local', confirm: true })
          setTlsStatus(res)
          toast(t('已恢复为自签名 HTTPS 证书', 'Reverted to self-signed TLS'))
          setTlsResetConfirm(false)
        }}
      />

      {userModal && (
        <Modal title={t('新增面板用户', 'Create Panel User')} onClose={() => setUserModal(false)} widthClass="max-w-sm">
          <div className="space-y-3">
            <Input className="mono h-8 w-full" placeholder={t('用户名 (2-32位字母数字._-)', 'Username')} value={uName} onChange={(e) => setUName(e.target.value)} />
            <Input type="password" className="mono h-8 w-full" placeholder={t('初始密码 (>= 6位)', 'Password (>= 6 chars)')} value={uPass} onChange={(e) => setUPass(e.target.value)} />
            <HeroSelect
              value={uRole}
              onChange={(v) => setURole(v as typeof uRole)}
              options={[
                { value: 'viewer', label: t('只读角色 (viewer)', 'Read-Only (viewer)') },
                { value: 'admin', label: t('管理员 (admin)', 'Admin (admin)') },
              ]}
            />
            <div className="flex justify-end gap-2">
              <Button size="sm" variant="outline" onPress={() => setUserModal(false)}>{t('取消')}</Button>
              <Button
                size="sm"
                variant="primary"
                onPress={async () => {
                  await api('/api/v1/auth/users', {
                    method: 'POST',
                    nodeId: 'local',
                    body: JSON.stringify({ username: uName.trim(), password: uPass, role: uRole }),
                  })
                  toast(t('用户已创建', 'User created'))
                  setUserModal(false)
                  setUName('')
                  setUPass('')
                  load()
                }}
              >
                {t('创建', 'Create')}
              </Button>
            </div>
          </div>
        </Modal>
      )}

      {editPassUser && (
        <Modal title={t('重置用户密码 · {name}', 'Reset Password · {name}', { name: editPassUser.username })} onClose={() => setEditPassUser(null)} widthClass="max-w-sm">
          <div className="space-y-3">
            <Input type="password" className="mono h-8 w-full" placeholder={t('新密码 (>= 6位)', 'New password (>= 6 chars)')} value={editPassVal} onChange={(e) => setEditPassVal(e.target.value)} />
            <div className="flex justify-end gap-2">
              <Button size="sm" variant="outline" onPress={() => setEditPassUser(null)}>{t('取消')}</Button>
              <Button
                size="sm"
                variant="primary"
                onPress={async () => {
                  await api(`/api/v1/auth/users/${editPassUser.id}`, {
                    method: 'PUT',
                    nodeId: 'local',
                    confirm: true,
                    body: JSON.stringify({ password: editPassVal }),
                  })
                  toast(t('用户密码已重置', 'User password updated'))
                  setEditPassUser(null)
                  setEditPassVal('')
                }}
              >
                {t('更新密码', 'Update')}
              </Button>
            </div>
          </div>
        </Modal>
      )}

      <ConfirmDialog
        open={!!delUser}
        danger
        title={t('删除面板用户', 'Delete Panel User')}
        message={t('确认删除用户 {name}？该用户的登录会话将同时失效。', 'Delete user {name}?', { name: delUser?.username || '' })}
        onCancel={() => setDelUser(null)}
        onConfirm={async () => {
          if (!delUser) return
          await api(`/api/v1/auth/users/${delUser.id}`, { method: 'DELETE', nodeId: 'local', confirm: true })
          toast(t('已删除用户 {name}', 'Deleted {name}', { name: delUser.username }))
          setDelUser(null)
          load()
        }}
      />

      {recoveryCodes.length > 0 && (
        <Modal title={t('2FA 备用恢复码', '2FA Recovery Codes')} onClose={() => setRecoveryCodes([])} widthClass="max-w-md">
          <div className="space-y-3">
            <p className="text-[12px] text-[var(--text-muted)]">
              {t('请妥善保存以下一次性恢复码，当丢失验证器设备时可用于应急登录：', 'Save these one-time recovery codes safely in case you lose your authenticator device:')}
            </p>
            <div className="grid grid-cols-2 gap-2 p-3 panel-surface rounded-xl mono text-[12px]">
              {recoveryCodes.map((c) => (
                <div key={c} className="font-semibold text-center">{c}</div>
              ))}
            </div>
            <div className="flex justify-end gap-2">
              <Button
                size="sm"
                variant="outline"
                onPress={async () => {
                  await copyText(recoveryCodes.join('\n'))
                  toast(t('已复制恢复码', 'Recovery codes copied'))
                }}
              >
                {t('复制全部', 'Copy All')}
              </Button>
              <Button size="sm" variant="primary" onPress={() => setRecoveryCodes([])}>
                {t('已保存', 'Saved')}
              </Button>
            </div>
          </div>
        </Modal>
      )}

      {disable2faModal && (
        <Modal title={t('停用 2FA 验证', 'Disable 2FA Verification')} onClose={() => setDisable2faModal(false)} widthClass="max-w-sm">
          <div className="space-y-3">
            <Input
              type="password"
              className="mono h-8 w-full"
              placeholder={t('当前密码', 'Current Password')}
              value={disable2faPass}
              onChange={(e) => setDisable2faPass(e.target.value)}
            />
            <Input
              className="mono h-8 w-full"
              placeholder={t('6 位动态码或备用恢复码', '6-digit TOTP or recovery code')}
              value={disable2faCode}
              onChange={(e) => setDisable2faCode(e.target.value)}
            />
            <div className="flex justify-end gap-2">
              <Button size="sm" variant="outline" onPress={() => setDisable2faModal(false)}>{t('取消')}</Button>
              <Button
                size="sm"
                variant="danger"
                onPress={async () => {
                  await api('/api/v1/auth/2fa/disable', {
                    method: 'POST',
                    body: JSON.stringify({ current_password: disable2faPass, code: disable2faCode }),
                  })
                  toast(t('2FA 已关闭', '2FA disabled'))
                  setDisable2faModal(false)
                  onReloadMe()
                }}
              >
                {t('确认停用', 'Confirm Disable')}
              </Button>
            </div>
          </div>
        </Modal>
      )}
      {confirmDialog}
    </PageShell>
  )
}
