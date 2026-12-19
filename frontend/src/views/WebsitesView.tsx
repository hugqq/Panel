import { useEffect, useState } from 'react'
import { Button, Chip, Input, Label, Spinner, TextArea } from '@heroui/react'
import { Globe } from 'lucide-react'
import { api, fmtTime, getCached } from '../lib/api'
import { useI18n } from '../lib/i18n'
import { useHashTab } from '../lib/nav'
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

interface Site {
  id: string
  name: string
  domains: string[]
  engine: string
  site_type: string
  root_dir: string
  proxy_target: string
  websocket_enabled: boolean
  https_enabled: boolean
  force_https: boolean
  enabled: boolean
  status: string
  vhost_path?: string
  extra_conf?: string
  extra_conf_path?: string
}

interface CertItem {
  id: string
  primary_domain: string
  source: string
  challenge_type: string
  issuer: string
  not_after: number
  renew_status: string
}

interface DNSAcc {
  id: string
  name: string
  provider: string
  created_at: number
}

interface CatalogVer {
  version: string
  tag: string
  lts?: boolean
}

export function WebsitesView({
  toast,
  role = 'admin',
  onAskAI,
}: {
  toast: (m: string, err?: boolean) => void
  role?: 'admin' | 'viewer'
  onAskAI?: (prompt: string) => void
}) {
  const isViewer = role === 'viewer'
  const { lang, t } = useI18n()
  const { confirm, confirmDialog } = useConfirmDialog()
  type WebsitesResp = {
    engine_installed: boolean
    engine: string
    version: string
    block_unmatched_domains: boolean
    items: Site[]
  }
  const cachedWS = getCached<WebsitesResp>('/api/v1/websites')
  const cachedCerts = isViewer ? undefined : getCached<CertItem[]>('/api/v1/certs')
  const cachedDNS = isViewer ? undefined : getCached<DNSAcc[]>('/api/v1/dns/accounts')
  const cachedCat = getCached<{ versions: (string | CatalogVer)[] }>('/api/v1/catalog/versions?target=openresty')
  const initVers: CatalogVer[] = (cachedCat?.versions || []).map((v) =>
    typeof v === 'string' ? { version: v, tag: '' } : v,
  )

  const [tab, setTab] = useHashTab<'sites' | 'logs' | 'certs' | 'dns' | 'ddns'>('sites', [
    'sites',
    'logs',
    'certs',
    'dns',
    'ddns',
  ])
  const [loaded, setLoaded] = useState(() => Boolean(cachedWS))
  const [engineInstalled, setEngineInstalled] = useState(() => cachedWS?.engine_installed ?? false)
  const [engine, setEngine] = useState(() => cachedWS?.engine ?? '')
  const [engineVer, setEngineVer] = useState(() => cachedWS?.version ?? '')
  const [blockUnmatched, setBlockUnmatched] = useState(() => cachedWS?.block_unmatched_domains ?? true)
  const [sites, setSites] = useState<Site[]>(() => cachedWS?.items || [])
  const [certs, setCerts] = useState<CertItem[]>(() => cachedCerts || [])
  const [dnsAccounts, setDnsAccounts] = useState<DNSAcc[]>(() => cachedDNS || [])

  // Site security modal
  const [secSite, setSecSite] = useState<Site | null>(null)
  const [secCfg, setSecCfg] = useState<{
    basic_auth_enabled: boolean
    basic_auth_user: string
    basic_auth_pass: string
    basic_auth_has_pass?: boolean
    ip_mode: 'off' | 'allow' | 'deny'
    ip_list: string[]
    redirect_enabled: boolean
    redirect_target: string
    redirect_code: number
    redirect_keep_uri: boolean
    hotlink_enabled: boolean
    hotlink_domains: string[]
    cache_enabled: boolean
  }>({
    basic_auth_enabled: false,
    basic_auth_user: 'admin',
    basic_auth_pass: '',
    ip_mode: 'off',
    ip_list: [],
    redirect_enabled: false,
    redirect_target: '',
    redirect_code: 301,
    redirect_keep_uri: true,
    hotlink_enabled: false,
    hotlink_domains: [],
    cache_enabled: false,
  })
  const [secIPsText, setSecIPsText] = useState('')
  const [secHotText, setSecHotText] = useState('')

  // Site logs state
  const [logSiteId, setLogSiteId] = useState('')
  const [logKind, setLogKind] = useState<'access' | 'error'>('access')
  const [logGrep, setLogGrep] = useState('')
  const [logText, setLogText] = useState('')
  const [logPath, setLogPath] = useState('')

  // DNS records management state
  const [selDnsId, setSelDnsId] = useState('')
  const [dnsZones, setDnsZones] = useState<{ id: string; name: string; status: string }[]>([])
  const [selDomain, setSelDomain] = useState('')
  const [dnsRecords, setDnsRecords] = useState<{ id: string; type: string; name: string; value: string; ttl: number; proxied: boolean }[]>([])
  const [recModal, setRecModal] = useState(false)
  const [recType, setRecType] = useState('A')
  const [recName, setRecName] = useState('@')
  const [recVal, setRecVal] = useState('')
  const [recTTL, setRecTTL] = useState('600')
  const [recProxied, setRecProxied] = useState(false)

  // DDNS tasks state
  interface DDNSTask {
    id: string
    name: string
    dns_account_id: string
    domain: string
    record_name: string
    record_type: 'A' | 'AAAA'
    ip_source: string
    interval_sec: number
    ttl: number
    proxied: boolean
    enabled: boolean
    last_ip: string
    last_status: string
    last_error: string
    last_run_at: number
  }
  const [ddnsList, setDdnsList] = useState<DDNSTask[]>([])
  const [ddnsModal, setDdnsModal] = useState(false)
  const [ddnsEditId, setDdnsEditId] = useState('')
  const [ddnsName, setDdnsName] = useState('')
  const [ddnsAccId, setDdnsAccId] = useState('')
  const [ddnsDomain, setDdnsDomain] = useState('')
  const [ddnsRecName, setDdnsRecName] = useState('@')
  const [ddnsRecType, setDdnsRecType] = useState<'A' | 'AAAA'>('A')
  const [ddnsIPSource, setDdnsIPSource] = useState('public_v4')
  const [ddnsInterval, setDdnsInterval] = useState('300')
  const [ddnsTTL, setDdnsTTL] = useState('600')
  const [ddnsProxied, setDdnsProxied] = useState(false)

  // Installer
  const [installEngineChoice, setInstallEngineChoice] = useState<'openresty' | 'nginx'>('openresty')
  const [versions, setVersions] = useState<CatalogVer[]>(() => initVers)
  const [installVer, setInstallVer] = useState(() => initVers[0]?.version || '')
  const [installing, setInstalling] = useState(false)

  // Create site modal
  const [siteModal, setSiteModal] = useState(false)
  const [sName, setSName] = useState('')
  const [sDomains, setSDomains] = useState('')
  const [sType, setSType] = useState<'reverse_proxy' | 'static'>('reverse_proxy')
  const [sTarget, setSTarget] = useState('http://127.0.0.1:3000')
  const [sRoot, setSRoot] = useState('')
  const [sWS, setSWS] = useState(true)
  const [sPort, setSPort] = useState('80')
  const [sBodySize, setSBodySize] = useState('50m')
  const [sTimeout, setSTimeout] = useState('60')
  const [sIPv6, setSIPv6] = useState(true)
  const [sGzip, setSGzip] = useState(true)
  const [sSecHeaders, setSSecHeaders] = useState(true)
  const [sAutoCert, setSAutoCert] = useState(true)
  const [sForceHTTPS, setSForceHTTPS] = useState(false)
  const [sExtraConf, setSExtraConf] = useState('')
  const [sCustomConf, setSCustomConf] = useState('')
  const [sPreview, setSPreview] = useState<{
    vhost_path: string
    main_conf_path: string
    main_conf_has_include: boolean
    include_directive: string
    extra_conf_path: string
    matched_cert_domain?: string
  } | null>(null)
  const [sPreviewLoading, setSPreviewLoading] = useState(false)
  const [delSite, setDelSite] = useState<Site | null>(null)
  const [uninstallEngineConfirm, setUninstallEngineConfirm] = useState(false)

  // Site Conf Editor & SSL Binding modals
  const [confSite, setConfSite] = useState<Site | null>(null)
  const [confTab, setConfTab] = useState<'main' | 'extra'>('main')
  const [confPath, setConfPath] = useState('')
  const [confText, setConfText] = useState('')
  const [confExtraPath, setConfExtraPath] = useState('')
  const [confExtraText, setConfExtraText] = useState('')
  const [confIncludeDir, setConfIncludeDir] = useState('')
  const [snapsList, setSnapsList] = useState<{ id: string; content: string; created_at: number; created_by: string }[] | null>(null)

  const resetSiteDraft = () => {
    setSName('')
    setSDomains('')
    setSType('reverse_proxy')
    setSTarget('http://127.0.0.1:3000')
    setSRoot('')
    setSWS(true)
    setSPort('80')
    setSBodySize('50m')
    setSTimeout('60')
    setSIPv6(true)
    setSGzip(true)
    setSSecHeaders(true)
    setSAutoCert(true)
    setSForceHTTPS(false)
    setSExtraConf('')
    setSCustomConf('')
    setSPreview(null)
  }

  const buildSiteDraftPayload = () => ({
    name: sName.trim() || sDomains.split(',')[0]?.trim() || '',
    domains: sDomains.split(',').map((x) => x.trim()).filter(Boolean),
    engine: engine || 'openresty',
    site_type: sType,
    proxy_target: sTarget,
    root_dir: sRoot,
    websocket_enabled: sWS,
    force_https: sForceHTTPS,
    extra_conf: sExtraConf,
    conf: sCustomConf,
    options: {
      listen_port: Number(sPort) || 80,
      enable_ipv6: sIPv6,
      client_max_body_size: sBodySize.trim() || '50m',
      enable_gzip: sGzip,
      security_headers: sSecHeaders,
      proxy_timeout_sec: Number(sTimeout) || 60,
      auto_match_cert: sAutoCert,
    },
    enabled: true,
  })

  const [sslSite, setSslSite] = useState<Site | null>(null)
  const [sslCertId, setSslCertId] = useState('')
  const [sslHTTPS, setSslHTTPS] = useState(true)
  const [sslForce, setSslForce] = useState(true)

  // Cert modal (upload + ACME issue)
  const [certModal, setCertModal] = useState(false)
  const [cDomain, setCDomain] = useState('')
  const [cCertPEM, setCCertPEM] = useState('')
  const [cKeyPEM, setCKeyPEM] = useState('')

  const [acmeModal, setAcmeModal] = useState(false)
  const [aDomains, setADomains] = useState('')
  const [aChalType, setAChalType] = useState<'http-01' | 'dns-01'>('http-01')
  const [aDnsId, setADnsId] = useState('')
  const [aEmail, setAEmail] = useState('')
  const [aAutoRenew, setAAutoRenew] = useState(true)

  // DNS modal
  const [dnsModal, setDnsModal] = useState(false)
  const [dName, setDName] = useState('')
  const [dProvider, setDProvider] = useState('cloudflare')
  const [dCreds, setDCreds] = useState('{"api_token":""}')

  const load = async () => {
    try {
      const ws = await api<WebsitesResp>('/api/v1/websites')
      setEngineInstalled(ws.engine_installed)
      setEngine(ws.engine)
      setEngineVer(ws.version)
      setBlockUnmatched(ws.block_unmatched_domains)
      setSites(ws.items || [])
      if (ws.items && ws.items.length > 0 && !logSiteId) {
        setLogSiteId(ws.items[0].id)
      }
      setLoaded(true)

      if (!isViewer) {
        api<CertItem[]>('/api/v1/certs', { silentError: true }).then((d) => setCerts(d || [])).catch(() => {})
        api<DNSAcc[]>('/api/v1/dns/accounts', { silentError: true }).then((d) => {
          setDnsAccounts(d || [])
          if (d && d.length > 0 && !selDnsId) setSelDnsId(d[0].id)
          if (d && d.length > 0 && !ddnsAccId) setDdnsAccId(d[0].id)
        }).catch(() => {})
        api<DDNSTask[]>('/api/v1/ddns', { nodeId: 'local', silentError: true }).then((d) => setDdnsList(d || [])).catch(() => {})
      }
    } catch (e) {
      setLoaded(true)
      toast(e instanceof Error ? e.message : String(e), true)
    }
  }

  const fetchVersions = async (eng: string, refresh = false) => {
    const res = await api<{ versions: (string | CatalogVer)[] }>(`/api/v1/catalog/versions?target=${eng}${refresh ? '&refresh=1' : ''}`)
    const list: CatalogVer[] = (res.versions || []).map((v) =>
      typeof v === 'string' ? { version: v, tag: '' } : v,
    )
    setVersions(list)
    if (list[0]) setInstallVer(list[0].version)
  }

  useEffect(() => {
    if (isViewer && (tab === 'certs' || tab === 'dns' || tab === 'ddns')) {
      setTab('sites')
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [isViewer, tab])

  useEffect(() => {
    load()
    fetchVersions('openresty')
    const onNode = () => load()
    const onTaskDone = () => {
      setInstalling(false)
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
            { key: 'sites', label: t('站点', 'Sites') },
            { key: 'logs', label: t('站点日志', 'Site Logs') },
            ...(isViewer
              ? []
              : [
                  { key: 'certs', label: t('证书 (ACME / PEM)', 'Certificates (ACME / PEM)') },
                  { key: 'dns', label: t('DNS 解析与接口', 'DNS Records & API') },
                  { key: 'ddns', label: 'DDNS' },
                ]),
          ]}
        />

        <div className="flex flex-wrap items-center gap-2">
          {engineInstalled && (
            <>
              <Chip size="sm" variant="soft" className="mono gap-1.5 px-2.5">
                <StatusDot ok />
                <span>{engine} {engineVer}</span>
              </Chip>
              {!isViewer && (
                <>
                  <div className="h-8 px-2.5 rounded-lg border border-[var(--border)] bg-[var(--bg-elevated)] flex items-center">
                    <HeroSwitch
                      checked={blockUnmatched}
                      onChange={async (checked) => {
                        await api('/api/v1/websites/default-block', {
                          method: 'POST',
                          body: JSON.stringify({ enabled: checked }),
                        })
                        setBlockUnmatched(checked)
                        toast(
                          checked
                            ? t('已开启 IP/未绑定域名 444 + ssl_reject_handshake 阻断', 'Enabled 444 & ssl_reject_handshake block for unmatched hosts/IPs')
                            : t('已关闭默认阻断', 'Default unmatched host blocking disabled'),
                        )
                      }}
                      label={t('阻断 IP 直访与未绑定域名', 'Block Direct IP & Unbound Hosts')}
                    />
                  </div>
                  <Button
                    size="sm"
                    variant="outline"
                    onPress={async () => {
                      try {
                        const res = await api<{ output: string }>('/api/v1/websites/nginx/test', { method: 'POST' })
                        toast(res.output || t('nginx -t 语法检查通过', 'nginx -t syntax OK'))
                      } catch (e) {
                        if (onAskAI) {
                          onAskAI(
                            lang === 'en'
                              ? `nginx -t check failed. Diagnose and fix:\n${e instanceof Error ? e.message : String(e)}`
                              : `nginx -t 检查报错，请给出定位和修复方法：\n${e instanceof Error ? e.message : String(e)}`,
                          )
                        }
                      }
                    }}
                  >
                    {t('检测配置', 'Test Config')}
                  </Button>
                  <Button
                    size="sm"
                    variant="outline"
                    onPress={async () => {
                      try {
                        await api('/api/v1/websites/nginx/reload', { method: 'POST' })
                        toast(t('已平滑重载 Web 引擎', 'Web engine reloaded'))
                      } catch {
                        // toast handled globally
                      }
                    }}
                  >
                    {t('重载', 'Reload')}
                  </Button>
                  <Button
                    size="sm"
                    variant="outline"
                    isDisabled={installing}
                    onPress={() => setUninstallEngineConfirm(true)}
                  >
                    {t('切换 / 卸载引擎', 'Switch / Uninstall')}
                  </Button>
                </>
              )}
            </>
          )}

          {tab === 'sites' && loaded && engineInstalled && !isViewer && (
            <Button
              size="sm"
              variant="primary"
              onPress={() => {
                resetSiteDraft()
                setSiteModal(true)
              }}
            >
              {t('+ 新建站点', '+ Add Site')}
            </Button>
          )}
          {tab === 'certs' && !isViewer && (
            <div className="flex flex-wrap items-center gap-2">
              <Button size="sm" variant="outline" onPress={() => setCertModal(true)}>
                {t('+ 上传证书 (PEM)', '+ Upload Cert (PEM)')}
              </Button>
              <Button size="sm" variant="primary" onPress={() => setAcmeModal(true)}>
                {t('+ ACME 自动申请证书', '+ Issue ACME Cert')}
              </Button>
            </div>
          )}
          {tab === 'dns' && !isViewer && (
            <Button size="sm" variant="primary" onPress={() => setDnsModal(true)}>
              {t('+ 添加 DNS 凭据', '+ Add DNS Credential')}
            </Button>
          )}
          {tab === 'ddns' && !isViewer && (
            <div className="flex flex-wrap items-center gap-2">
              <Button
                size="sm"
                variant="outline"
                onPress={async () => {
                  const res = await api<{ ipv4: string; ipv6: string }>('/api/v1/ddns/detect-ip', { nodeId: 'local' })
                  toast(`IPv4: ${res.ipv4 || '-'} · IPv6: ${res.ipv6 || '-'}`)
                }}
              >
                {t('探测公网 IP', 'Detect Public IP')}
              </Button>
              <Button
                size="sm"
                variant="primary"
                onPress={() => {
                  setDdnsEditId('')
                  setDdnsName('')
                  setDdnsAccId(dnsAccounts[0]?.id || '')
                  setDdnsDomain('')
                  setDdnsRecName('@')
                  setDdnsRecType('A')
                  setDdnsIPSource('public_v4')
                  setDdnsInterval('300')
                  setDdnsTTL('600')
                  setDdnsProxied(false)
                  setDdnsModal(true)
                }}
              >
                {t('+ 新建 DDNS', '+ New DDNS')}
              </Button>
            </div>
          )}
        </div>
      </PageToolbar>

      {tab === 'sites' && !loaded && <LoadingCard rows={6} />}

      {tab === 'sites' && loaded && !engineInstalled && (
        <EmptyBox
          icon={<Globe className="w-5 h-5" />}
          title={t('Web 运行引擎尚未安装', 'Web Engine Not Installed')}
          description={t(
            '默认保持系统纯净，按需选择 OpenResty 或 Nginx，并从官网动态获取最新发行版本安装。',
            'Choose OpenResty or Nginx to fetch and install the latest upstream release.',
          )}
          action={
            !isViewer ? (
              <div className="flex flex-wrap items-center justify-center gap-2">
                <HeroSelect
                  className="w-full sm:w-40"
                  value={installEngineChoice}
                  onChange={(v) => {
                    const eng = v as 'openresty' | 'nginx'
                    setInstallEngineChoice(eng)
                    fetchVersions(eng)
                  }}
                  options={[
                    { value: 'openresty', label: 'OpenResty' },
                    { value: 'nginx', label: 'Nginx' },
                  ]}
                />
                <HeroSelect
                  className="w-full sm:w-44"
                  value={installVer}
                  onChange={setInstallVer}
                  options={versions.map((v) => ({
                    value: v.version,
                    label: `${v.version}${v.tag ? ` (${v.tag})` : ''}`,
                  }))}
                />
                <Button size="sm" variant="outline" onPress={() => fetchVersions(installEngineChoice, true)}>
                  {t('刷新版本', 'Refresh Versions')}
                </Button>
                <Button
                  size="sm"
                  variant="primary"
                  isDisabled={installing}
                  onPress={async () => {
                    setInstalling(true)
                    try {
                      await api('/api/v1/websites/engine/install', {
                        method: 'POST',
                        body: JSON.stringify({ engine: installEngineChoice, version: installVer }),
                      })
                      toast(t('已发起 {eng} {ver} 安装任务', 'Install started for {eng} {ver}', { eng: installEngineChoice, ver: installVer }))
                    } catch {
                      setInstalling(false)
                    }
                  }}
                >
                  {installing && <Spinner size="sm" color="current" />}
                  <span>{installing ? t('正在安装中...', 'Installing...') : t('安装所选引擎', 'Install Engine')}</span>
                </Button>
              </div>
            ) : undefined
          }
        />
      )}

      {tab === 'sites' && loaded && engineInstalled && (
        <ViewportCard>
          <div className="table-wrap">
            <table className="panel-table">
              <thead>
                <tr>
                  <th>{t('名称')}</th>
                  <th>{t('域名', 'Domains')}</th>
                  <th>{t('类型')}</th>
                  <th>{t('源站 / 根目录', 'Upstream / Root')}</th>
                  <th>{t('状态')}</th>
                  <th className="text-right">{t('操作')}</th>
                </tr>
              </thead>
              <tbody>
                {sites.length === 0 && (
                  <tr>
                    <td colSpan={6} className="text-center text-[var(--text-subtle)] py-12">
                      {t('暂无站点，点击右上角「+ 新建站点」创建反向代理或静态站', 'No sites yet. Click "+ Add Site" to create a proxy or static site.')}
                    </td>
                  </tr>
                )}
                {sites.map((s) => (
                  <tr key={s.id}>
                    <td className="mono font-medium">
                      <div>{s.name}</div>
                      {s.vhost_path && (
                        <div className="text-[10px] text-[var(--text-subtle)]">{s.vhost_path.split(/[/\\]/).pop()}</div>
                      )}
                    </td>
                    <td className="mono">{(s.domains || []).join(', ')}</td>
                    <td className="mono">{s.site_type === 'static' ? t('静态站点', 'Static') : t('反向代理', 'Reverse Proxy')}</td>
                    <td className="mono text-[var(--text-muted)]">{s.site_type === 'static' ? s.root_dir : s.proxy_target}</td>
                    <td className="mono">
                      <StatusDot ok={s.enabled} /> {s.enabled ? t('已启用', 'Enabled') : t('已停用', 'Disabled')}
                    </td>
                    <td className="text-right whitespace-nowrap">
                      <div className="inline-flex items-center gap-1">
                        {!isViewer && (
                          <Button
                            size="sm"
                            variant="outline"
                            onPress={async () => {
                              const cfg = await api<typeof secCfg>(`/api/v1/websites/${s.id}/security`)
                              setSecCfg(cfg)
                              setSecIPsText((cfg.ip_list || []).join('\n'))
                              setSecHotText((cfg.hotlink_domains || []).join(', '))
                              setSecSite(s)
                            }}
                          >
                            {t('防护', 'Guard')}
                          </Button>
                        )}
                        <Button
                          size="sm"
                          variant="outline"
                          onPress={async () => {
                            setLogSiteId(s.id)
                            setTab('logs')
                            const res = await api<{ path: string; logs: string }>(`/api/v1/websites/${s.id}/logs?kind=access&lines=200`)
                            setLogPath(res.path)
                            setLogText(res.logs)
                          }}
                        >
                          {t('日志', 'Logs')}
                        </Button>
                        {!isViewer && (
                          <>
                            <Button
                              size="sm"
                              variant="outline"
                              onPress={async () => {
                                const res = await api<{
                                  path: string
                                  content: string
                                  extra_path?: string
                                  extra_content?: string
                                  include_directive?: string
                                }>(`/api/v1/websites/${s.id}/conf`)
                                setConfTab('main')
                                setConfPath(res.path)
                                setConfText(res.content)
                                setConfExtraPath(res.extra_path || '')
                                setConfExtraText(res.extra_content || '')
                                setConfIncludeDir(res.include_directive || '')
                                setSnapsList(null)
                                setConfSite(s)
                              }}
                            >
                              {t('配置')}
                            </Button>
                            <Button
                              size="sm"
                              variant="outline"
                              onPress={() => {
                                setSslSite(s)
                                setSslCertId(certs[0]?.id || '')
                                setSslHTTPS(true)
                                setSslForce(true)
                              }}
                            >
                              {s.https_enabled ? 'HTTPS ✓' : 'SSL'}
                            </Button>
                            <Button
                              size="sm"
                              variant="outline"
                              onPress={async () => {
                                await api(`/api/v1/websites/${s.id}/toggle`, { method: 'POST' })
                                toast(t('已切换站点状态', 'Site status toggled'))
                                load()
                              }}
                            >
                              {s.enabled ? t('停用') : t('启用')}
                            </Button>
                            <Button size="sm" variant="outline" onPress={() => setDelSite(s)}>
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

      {tab === 'logs' && (
        <ViewportCard
          bodyClassName="p-3 flex flex-col gap-2"
          header={
            <div className="flex flex-wrap items-center gap-2 w-full">
              <HeroSelect
                size="sm"
                className="w-44"
                value={logSiteId}
                onChange={setLogSiteId}
                options={sites.map((s) => ({ value: s.id, label: s.name }))}
              />
              <HeroTabs
                variant="secondary"
                value={logKind}
                onChange={(k) => setLogKind(k as 'access' | 'error')}
                items={[
                  { key: 'access', label: 'access.log' },
                  { key: 'error', label: 'error.log' },
                ]}
              />
              <Input
                className="mono h-7 w-44"
                placeholder={t('关键词过滤...', 'Grep...')}
                value={logGrep}
                onChange={(e) => setLogGrep(e.target.value)}
              />
              <Button
                size="sm"
                variant="primary"
                isDisabled={!logSiteId}
                onPress={async () => {
                  const res = await api<{ path: string; logs: string }>(
                    `/api/v1/websites/${logSiteId}/logs?kind=${logKind}&lines=300&grep=${encodeURIComponent(logGrep)}`,
                  )
                  setLogPath(res.path)
                  setLogText(res.logs)
                }}
              >
                {t('查询日志', 'Load Logs')}
              </Button>
              {!isViewer && (
                <Button
                  size="sm"
                  variant="outline"
                  isDisabled={!logSiteId}
                  onPress={() => {
                    confirm({
                      title: t('清空站点日志', 'Clear Website Logs'),
                      message: t('确认清空当前所选站点的 {kind} 日志文件？', 'Truncate {kind} log file for selected website?', { kind: logKind }),
                      danger: true,
                      onConfirm: async () => {
                        await api(`/api/v1/websites/${logSiteId}/logs?kind=${logKind}`, { method: 'DELETE' })
                        setLogText('')
                        toast(t('日志已清空', 'Logs cleared'))
                      },
                    })
                  }}
                >
                  {t('清空', 'Clear')}
                </Button>
              )}
            </div>
          }
        >
          {logPath && <div className="mono text-[11px] text-[var(--text-subtle)]">{logPath}</div>}
          <pre className="term-log-box flex-1 min-h-[280px] p-3 overflow-auto text-[11px] whitespace-pre-wrap">
            {logText || t('点击「查询日志」拉取当前站点运行日志', 'Click Load Logs to fetch site logs')}
          </pre>
        </ViewportCard>
      )}

      {tab === 'certs' && !isViewer && (!loaded ? <LoadingCard rows={5} /> : (
        <ViewportCard>
          <div className="table-wrap">
            <table className="panel-table">
              <thead>
                <tr>
                  <th>{t('主域名', 'Primary Domain')}</th>
                  <th>{t('来源', 'Source')}</th>
                  <th>{t('颁发机构', 'Issuer')}</th>
                  <th>{t('验证方式', 'Challenge')}</th>
                  <th>{t('状态')}</th>
                  <th className="text-right">{t('操作')}</th>
                </tr>
              </thead>
              <tbody>
                {certs.length === 0 && (
                  <tr>
                    <td colSpan={6} className="text-center text-[var(--text-subtle)] py-12">
                      {t('暂无证书', 'No certificates')}
                    </td>
                  </tr>
                )}
                {certs.map((c) => (
                  <tr key={c.id}>
                    <td className="mono font-medium">{c.primary_domain}</td>
                    <td className="mono">{c.source}</td>
                    <td className="mono text-[var(--text-muted)]">{c.issuer}</td>
                    <td className="mono">{c.challenge_type}</td>
                    <td className="mono">{c.renew_status || 'active'}</td>
                    <td className="text-right whitespace-nowrap">
                      <div className="inline-flex items-center gap-1">
                        {c.source === 'acme' && (
                          <Button
                            size="sm"
                            variant="outline"
                            onPress={async () => {
                              await api(`/api/v1/certs/${c.id}/renew`, { method: 'POST' })
                              toast(t('已提交 {dom} 续签任务', 'Renewal submitted for {dom}', { dom: c.primary_domain }))
                            }}
                          >
                            {t('续签', 'Renew')}
                          </Button>
                        )}
                        <Button
                          size="sm"
                          variant="outline"
                          onPress={() => {
                            confirm({
                              title: t('删除 SSL 证书', 'Delete SSL Certificate'),
                              message: t('确认删除证书 ({domains})？已绑定站点可能需要重新配置证书。', 'Delete certificate ({domains})?', { domains: c.primary_domain }),
                              danger: true,
                              onConfirm: async () => {
                                await api(`/api/v1/certs/${c.id}`, { method: 'DELETE', confirm: true })
                                toast(t('已删除证书', 'Certificate deleted'))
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
      ))}

      {tab === 'dns' && !isViewer && (!loaded ? <LoadingCard rows={5} /> : (
        <div className="flex-1 min-h-0 grid grid-cols-1 lg:grid-cols-3 gap-3">
          <ViewportCard className="min-h-[240px] lg:min-h-0" header={<span className="font-semibold text-[12px]">{t('已配置 DNS 接口账号', 'DNS Provider Accounts')}</span>}>
            <div className="table-wrap">
              <table className="panel-table">
                <thead>
                  <tr>
                    <th>{t('名称')}</th>
                    <th>{t('服务商', 'Provider')}</th>
                    <th className="text-right">{t('操作')}</th>
                  </tr>
                </thead>
                <tbody>
                  {dnsAccounts.length === 0 && (
                    <tr>
                      <td colSpan={3} className="text-center text-[var(--text-subtle)] py-10">
                        {t('暂无 DNS 凭据 (Cloudflare / DNSPod / 阿里云)', 'No DNS accounts')}
                      </td>
                    </tr>
                  )}
                  {dnsAccounts.map((d) => (
                    <tr key={d.id} className={selDnsId === d.id ? 'bg-[var(--surface-2)]' : ''}>
                      <td className="font-medium">
                        <button
                          className="hover:underline cursor-pointer"
                          onClick={async () => {
                            setSelDnsId(d.id)
                            const zs = await api<{ id: string; name: string; status: string }[]>(`/api/v1/dns/accounts/${d.id}/zones`)
                            setDnsZones(zs || [])
                            if (zs && zs.length > 0) {
                              setSelDomain(zs[0].name)
                              const recs = await api<typeof dnsRecords>(`/api/v1/dns/accounts/${d.id}/records?domain=${encodeURIComponent(zs[0].name)}`)
                              setDnsRecords(recs || [])
                            }
                          }}
                        >
                          {d.name}
                        </button>
                      </td>
                      <td className="mono">{d.provider}</td>
                      <td className="text-right whitespace-nowrap">
                        <div className="inline-flex gap-1">
                          <Button
                            size="sm"
                            variant="outline"
                            onPress={async () => {
                              setSelDnsId(d.id)
                              const zs = await api<{ id: string; name: string; status: string }[]>(`/api/v1/dns/accounts/${d.id}/zones`)
                              setDnsZones(zs || [])
                              if (zs && zs.length > 0) {
                                setSelDomain(zs[0].name)
                                const recs = await api<typeof dnsRecords>(`/api/v1/dns/accounts/${d.id}/records?domain=${encodeURIComponent(zs[0].name)}`)
                                setDnsRecords(recs || [])
                              }
                            }}
                          >
                            {t('管理解析', 'Zones')}
                          </Button>
                          <Button
                            size="sm"
                            variant="outline"
                            onPress={() => {
                              confirm({
                                title: t('删除 DNS 服务商凭据', 'Delete DNS Account'),
                                message: t('确认删除 DNS 接口账号「{name}」？关联的 DDNS 或自动签发将无法使用。', 'Delete DNS account "{name}"?', { name: d.name }),
                                danger: true,
                                onConfirm: async () => {
                                  await api(`/api/v1/dns/accounts/${d.id}`, { method: 'DELETE' })
                                  toast(t('已删除 DNS 凭据', 'DNS credential deleted'))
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

          <ViewportCard
            className="lg:col-span-2 min-h-[280px] lg:min-h-0"
            header={
              <div className="flex flex-wrap items-center justify-between gap-2 w-full">
                <div className="flex items-center gap-2">
                  <span className="font-semibold text-[12px]">{t('域名 DNS 解析记录', 'DNS Records')}</span>
                  {dnsZones.length > 0 && (
                    <HeroSelect
                      size="sm"
                      className="w-44"
                      value={selDomain}
                      onChange={async (dom) => {
                        setSelDomain(dom)
                        if (selDnsId && dom) {
                          const recs = await api<typeof dnsRecords>(`/api/v1/dns/accounts/${selDnsId}/records?domain=${encodeURIComponent(dom)}`)
                          setDnsRecords(recs || [])
                        }
                      }}
                      options={dnsZones.map((z) => ({ value: z.name, label: z.name }))}
                    />
                  )}
                </div>
                {selDnsId && selDomain && (
                  <Button size="sm" variant="primary" onPress={() => setRecModal(true)}>
                    {t('+ 新增解析记录', '+ Add Record')}
                  </Button>
                )}
              </div>
            }
          >
            <div className="table-wrap">
              <table className="panel-table">
                <thead>
                  <tr>
                    <th>{t('类型')}</th>
                    <th>{t('主机记录', 'Name')}</th>
                    <th>{t('记录值', 'Value')}</th>
                    <th>TTL</th>
                    <th className="text-right">{t('操作')}</th>
                  </tr>
                </thead>
                <tbody>
                  {dnsRecords.length === 0 && (
                    <tr>
                      <td colSpan={5} className="text-center text-[var(--text-subtle)] py-12">
                        {t('在左侧点击「管理解析」拉取托管域名与 DNS 记录', 'Click Zones on an account to manage DNS records')}
                      </td>
                    </tr>
                  )}
                  {dnsRecords.map((r) => (
                    <tr key={r.id}>
                      <td className="mono font-semibold">{r.type}</td>
                      <td className="mono">{r.name}</td>
                      <td className="mono text-[var(--text-muted)] max-w-xs truncate" title={r.value}>{r.value}</td>
                      <td className="mono">{r.ttl}</td>
                      <td className="text-right">
                        <Button
                          size="sm"
                          variant="outline"
                          onPress={() => {
                            confirm({
                              title: t('删除 DNS 解析记录', 'Delete DNS Record'),
                              message: t('确认删除解析记录 {type} {name} → {val}？', 'Delete DNS record {type} {name} -> {val}?', {
                                type: r.type,
                                name: r.name,
                                val: r.value,
                              }),
                              danger: true,
                              onConfirm: async () => {
                                await api(`/api/v1/dns/accounts/${selDnsId}/records/${encodeURIComponent(r.id)}?domain=${encodeURIComponent(selDomain)}`, {
                                  method: 'DELETE',
                                })
                                toast(t('解析记录已删除', 'DNS record deleted'))
                                const recs = await api<typeof dnsRecords>(`/api/v1/dns/accounts/${selDnsId}/records?domain=${encodeURIComponent(selDomain)}`)
                                setDnsRecords(recs || [])
                              },
                            })
                          }}
                        >
                          {t('删除')}
                        </Button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </ViewportCard>
        </div>
      ))}

      {siteModal && (
        <Modal title={t('新建站点（自动补全 Nginx 子配置）', 'Add Site (Auto Nginx Sub-Config)')} onClose={() => setSiteModal(false)} widthClass="max-w-2xl">
          <div className="space-y-3">
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-2.5">
              <div>
                <Label className="block text-[11px] text-[var(--text-muted)] mb-1">{t('站点标识', 'Site Name')}</Label>
                <Input
                  className="mono h-8 w-full"
                  value={sName}
                  onChange={(e) => setSName(e.target.value)}
                  placeholder={sDomains.split(',')[0]?.trim() || 'api-gateway'}
                />
              </div>
              <div>
                <Label className="block text-[11px] text-[var(--text-muted)] mb-1">{t('绑定域名 (逗号分隔)', 'Domains (comma-separated)')}</Label>
                <Input className="mono h-8 w-full" value={sDomains} onChange={(e) => setSDomains(e.target.value)} placeholder="api.example.com" />
              </div>
            </div>
            <HeroTabs
              value={sType}
              onChange={(k) => setSType(k as typeof sType)}
              items={[
                { key: 'reverse_proxy', label: t('反向代理', 'Reverse Proxy') },
                { key: 'static', label: t('静态目录', 'Static Directory') },
              ]}
            />
            {sType === 'reverse_proxy' ? (
              <div className="space-y-2">
                <Input
                  className="mono h-8 w-full"
                  value={sTarget}
                  onChange={(e) => setSTarget(e.target.value)}
                  placeholder={t('http://127.0.0.1:3000 或 127.0.0.1:3000 或 :3000', 'http://127.0.0.1:3000 or :3000')}
                />
              </div>
            ) : (
              <Input
                className="mono h-8 w-full"
                value={sRoot}
                onChange={(e) => setSRoot(e.target.value)}
                placeholder={t('留空自动补全为 /var/www/<站点>', 'Leave blank for /var/www/<site>')}
              />
            )}

            <div className="panel-surface p-3 space-y-2.5">
              <div className="text-[11px] font-semibold">{t('自动补全选项', 'Auto-Completion Options')}</div>
              <div className="grid grid-cols-2 sm:grid-cols-3 gap-2">
                <div>
                  <Label className="block text-[10px] text-[var(--text-muted)] mb-1">{t('监听端口', 'Listen Port')}</Label>
                  <Input type="number" className="mono h-7 w-full" value={sPort} onChange={(e) => setSPort(e.target.value)} />
                </div>
                <div>
                  <Label className="block text-[10px] text-[var(--text-muted)] mb-1">{t('最大请求体', 'Max Body Size')}</Label>
                  <Input className="mono h-7 w-full" value={sBodySize} onChange={(e) => setSBodySize(e.target.value)} />
                </div>
                {sType === 'reverse_proxy' && (
                  <div>
                    <Label className="block text-[10px] text-[var(--text-muted)] mb-1">{t('代理超时 (秒)', 'Proxy Timeout (s)')}</Label>
                    <Input type="number" className="mono h-7 w-full" value={sTimeout} onChange={(e) => setSTimeout(e.target.value)} />
                  </div>
                )}
              </div>
              <div className="flex flex-wrap gap-x-4 gap-y-1.5 pt-0.5">
                <HeroCheckbox checked={sIPv6} onChange={setSIPv6} label="IPv6 ([::])" />
                {sType === 'reverse_proxy' && <HeroCheckbox checked={sWS} onChange={setSWS} label="WebSocket" />}
                <HeroCheckbox checked={sGzip} onChange={setSGzip} label={t('Gzip 压缩', 'Gzip')} />
                <HeroCheckbox checked={sSecHeaders} onChange={setSSecHeaders} label={t('安全响应头', 'Security Headers')} />
                <HeroCheckbox checked={sAutoCert} onChange={setSAutoCert} label={t('自动匹配已有 SSL 证书', 'Auto-match SSL Cert')} />
                <HeroCheckbox checked={sForceHTTPS} onChange={setSForceHTTPS} label={t('强制 HTTPS', 'Force HTTPS')} />
              </div>
            </div>

            <div>
              <Label className="block text-[11px] text-[var(--text-muted)] mb-1">
                {t('附加子配置片段 (可选，将写入独立 .extra.conf 并在 server 内 include)', 'Extra Sub-Config Snippet (optional, included via .extra.conf)')}
              </Label>
              <TextArea
                spellCheck={false}
                className="mono w-full min-h-[68px] text-[11px]"
                value={sExtraConf}
                onChange={(e) => setSExtraConf(e.target.value)}
                placeholder={'location /api/ {\n    proxy_pass http://127.0.0.1:4000;\n}'}
              />
            </div>

            <div className="space-y-2 border-t border-[var(--border)] pt-2.5">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <span className="text-[11px] font-semibold">{t('子配置预览 (conf.d/*.conf)', 'Sub-Config Preview (conf.d/*.conf)')}</span>
                <div className="flex items-center gap-1.5">
                  {sCustomConf && (
                    <Button
                      size="sm"
                      variant="outline"
                      onPress={() => {
                        setSCustomConf('')
                        setSPreview(null)
                      }}
                    >
                      {t('恢复自动生成', 'Reset Auto')}
                    </Button>
                  )}
                  <Button
                    size="sm"
                    variant="outline"
                    isDisabled={sPreviewLoading || !sDomains.trim()}
                    onPress={async () => {
                      setSPreviewLoading(true)
                      try {
                        const res = await api<
                          NonNullable<typeof sPreview> & { conf: string; extra_conf?: string }
                        >('/api/v1/websites/preview-conf', {
                          method: 'POST',
                          body: JSON.stringify({ ...buildSiteDraftPayload(), conf: '' }),
                        })
                        setSPreview(res)
                        setSCustomConf(res.conf)
                      } finally {
                        setSPreviewLoading(false)
                      }
                    }}
                  >
                    {sPreviewLoading ? t('生成中...', 'Generating...') : t('生成 / 刷新预览', 'Preview Sub-Config')}
                  </Button>
                </div>
              </div>

              {sPreview && (
                <div className="flex flex-wrap items-center gap-1.5 text-[10px] mono">
                  <Chip size="sm" variant="soft" className="mono">{sPreview.vhost_path}</Chip>
                  <Chip size="sm" variant="soft" color={sPreview.main_conf_has_include ? 'success' : 'warning'} className="mono">
                    {sPreview.main_conf_has_include
                      ? t('nginx.conf 已包含 include', 'nginx.conf has include')
                      : t('创建时自动写入 nginx.conf include', 'Will auto-inject include')}
                  </Chip>
                  {sPreview.matched_cert_domain && (
                    <Chip size="sm" variant="soft" color="success" className="mono">
                      {t('已匹配证书', 'Matched Cert')}: {sPreview.matched_cert_domain}
                    </Chip>
                  )}
                </div>
              )}

              {(sPreview || sCustomConf) && (
                <TextArea
                  spellCheck={false}
                  className="mono w-full min-h-[150px] text-[11px] leading-relaxed"
                  value={sCustomConf}
                  onChange={(e) => setSCustomConf(e.target.value)}
                />
              )}
            </div>

            <div className="flex justify-end gap-2 pt-2">
              <Button size="sm" variant="outline" onPress={() => setSiteModal(false)}>
                {t('取消')}
              </Button>
              <Button
                size="sm"
                variant="primary"
                isDisabled={!sDomains.trim()}
                onPress={async () => {
                  const created = await api<Site>('/api/v1/websites', {
                    method: 'POST',
                    body: JSON.stringify(buildSiteDraftPayload()),
                  })
                  const fname = created.vhost_path ? created.vhost_path.split(/[/\\]/).pop() : ''
                  toast(fname ? t('已生成子配置 {file}', 'Created sub-config {file}', { file: fname }) : t('站点配置已生成', 'Site created'))
                  setSiteModal(false)
                  resetSiteDraft()
                  load()
                }}
              >
                {t('保存并生效', 'Create & Apply')}
              </Button>
            </div>
          </div>
        </Modal>
      )}

      {confSite && (
        <Modal title={`${t('站点配置', 'Site Config')} · ${confSite.name} (${confPath})`} onClose={() => setConfSite(null)} widthClass="max-w-4xl">
          <div className="space-y-3">
            <div className="flex flex-wrap justify-between items-center gap-2">
              <div className="flex flex-wrap items-center gap-2">
                <HeroTabs
                  variant="secondary"
                  value={confTab}
                  onChange={(k) => setConfTab(k as typeof confTab)}
                  items={[
                    { key: 'main', label: t('主子配置 (.conf)', 'Main Sub-Config (.conf)') },
                    { key: 'extra', label: t('附加子配置 (.extra.conf)', 'Extra Sub-Config (.extra.conf)') },
                  ]}
                />
                <Button
                  size="sm"
                  variant="outline"
                  onPress={async () => {
                    const targetP = confTab === 'extra' ? confExtraPath : confPath
                    const snaps = await api<{ id: string; content: string; created_at: number; created_by: string }[]>(
                      `/api/v1/snapshots?path=${encodeURIComponent(targetP)}`,
                    )
                    setSnapsList(snaps || [])
                  }}
                >
                  {t('历史快照 (5)', 'Snapshots (5)')}
                </Button>
              </div>
              <span className="text-[11px] text-[var(--text-muted)]">
                {confTab === 'extra'
                  ? t('通过 include 引入，重签证书或改防护不会覆盖此子配置', 'Included inside server {}; preserved across SSL/security updates')
                  : t('保存前自动校验 nginx -t，报错自动回滚', 'Auto runs nginx -t before saving; rolls back on error')}
              </span>
            </div>
            {confIncludeDir && (
              <div className="mono text-[10px] text-[var(--text-subtle)]">
                {confTab === 'extra' ? `${confExtraPath} ← include` : `${confPath} ← ${confIncludeDir}`}
              </div>
            )}
            {confTab === 'main' ? (
              <TextArea spellCheck={false} className="mono w-full h-[54vh] min-h-[360px] text-[12px] leading-relaxed resize-y" value={confText} onChange={(e) => setConfText(e.target.value)} />
            ) : (
              <TextArea
                spellCheck={false}
                className="mono w-full h-[54vh] min-h-[360px] text-[12px] leading-relaxed resize-y"
                value={confExtraText}
                onChange={(e) => setConfExtraText(e.target.value)}
                placeholder={'# 写入 location / custom 指令，并在主子配置中通过 include 引入'}
              />
            )}
            {snapsList && (
              <div className="panel-surface p-2.5 space-y-1.5 max-h-40 overflow-y-auto">
                {snapsList.length === 0 && <div className="text-[11px] text-[var(--text-subtle)]">{t('暂无历史快照', 'No snapshots')}</div>}
                {snapsList.map((sp) => (
                  <div key={sp.id} className="flex items-center justify-between mono text-[11px]">
                    <span>
                      {fmtTime(sp.created_at)} · {sp.created_by}
                    </span>
                    <Button
                      size="sm"
                      variant="outline"
                      onPress={() => {
                        if (confTab === 'extra') setConfExtraText(sp.content)
                        else setConfText(sp.content)
                        setSnapsList(null)
                        toast(t('已载入快照内容，点击保存应用', 'Snapshot loaded; click Save to apply'))
                      }}
                    >
                      {t('载入', 'Load')}
                    </Button>
                  </div>
                ))}
              </div>
            )}
            <div className="flex justify-end gap-2">
              <Button size="sm" variant="outline" onPress={() => setConfSite(null)}>
                {t('取消')}
              </Button>
              <Button
                size="sm"
                variant="primary"
                onPress={async () => {
                  await api(`/api/v1/websites/${confSite.id}/conf`, {
                    method: 'PUT',
                    body: JSON.stringify({ content: confText, extra_content: confExtraText }),
                  })
                  toast(t('站点配置已通过校验并重载', 'Config validated and reloaded'))
                  setConfSite(null)
                  load()
                }}
              >
                {t('校验并保存重载', 'Validate & Reload')}
              </Button>
            </div>
          </div>
        </Modal>
      )}

      {sslSite && (
        <Modal title={`${t('SSL 证书绑定', 'Bind SSL Cert')} · ${sslSite.name}`} onClose={() => setSslSite(null)} widthClass="max-w-md">
          <div className="space-y-3">
            <div>
              <Label className="block text-[11px] text-[var(--text-muted)] mb-1">{t('选择已申请/上传的证书', 'Select Certificate')}</Label>
              <HeroSelect
                value={sslCertId || '__none__'}
                onChange={(v) => setSslCertId(v === '__none__' ? '' : v)}
                options={[
                  { value: '__none__', label: t('-- 停用 HTTPS --', '-- Disable HTTPS --') },
                  ...certs.map((c) => ({ value: c.id, label: `${c.primary_domain} (${c.source})` })),
                ]}
              />
            </div>
            <HeroCheckbox checked={sslHTTPS} onChange={setSslHTTPS} label={t('启用 HTTPS 监听 (443 SSL + HTTP/2)', 'Enable HTTPS (443 SSL + HTTP/2)')} />
            <HeroCheckbox checked={sslForce} onChange={setSslForce} label={t('强制 HTTPS (HTTP 301 重定向)', 'Force HTTPS (HTTP 301 redirect)')} />
            <div className="flex justify-end gap-2">
              <Button size="sm" variant="outline" onPress={() => setSslSite(null)}>
                {t('取消')}
              </Button>
              <Button
                size="sm"
                variant="primary"
                onPress={async () => {
                  await api(`/api/v1/websites/${sslSite.id}/ssl`, {
                    method: 'POST',
                    body: JSON.stringify({ cert_id: sslCertId, https_enabled: sslHTTPS, force_https: sslForce }),
                  })
                  toast(t('站点 HTTPS 证书配置已应用', 'SSL configuration applied'))
                  setSslSite(null)
                  load()
                }}
              >
                {t('应用配置', 'Apply')}
              </Button>
            </div>
          </div>
        </Modal>
      )}

      {acmeModal && (
        <Modal title={t("ACME 自动申请 Let's Encrypt 证书", "Issue Let's Encrypt Certificate (ACME)")} onClose={() => setAcmeModal(false)} widthClass="max-w-md">
          <div className="space-y-3">
            <div>
              <Label className="block text-[11px] text-[var(--text-muted)] mb-1">{t('域名列表 (逗号分隔，支持泛域名需选 DNS-01)', 'Domains (comma-separated; DNS-01 required for wildcards)')}</Label>
              <Input className="mono h-8 w-full" placeholder="example.com, *.example.com" value={aDomains} onChange={(e) => setADomains(e.target.value)} />
            </div>
            <HeroTabs
              value={aChalType}
              onChange={(k) => setAChalType(k as typeof aChalType)}
              items={[
                { key: 'http-01', label: t('HTTP-01 (Web 根目录)', 'HTTP-01 (Webroot)') },
                { key: 'dns-01', label: t('DNS-01 (API 验证)', 'DNS-01 (DNS API)') },
              ]}
            />
            {aChalType === 'dns-01' && (
              <div>
                <Label className="block text-[11px] text-[var(--text-muted)] mb-1">{t('选择 DNS API 凭据', 'Select DNS Credential')}</Label>
                <HeroSelect
                  value={aDnsId || '__none__'}
                  onChange={(v) => setADnsId(v === '__none__' ? '' : v)}
                  options={[
                    { value: '__none__', label: t('请选择...', 'Select...') },
                    ...dnsAccounts.map((d) => ({ value: d.id, label: `${d.name} (${d.provider})` })),
                  ]}
                />
              </div>
            )}
            <Input className="mono h-8 w-full" placeholder={t('联系邮箱 (可选)', 'Contact email (optional)')} value={aEmail} onChange={(e) => setAEmail(e.target.value)} />
            <HeroCheckbox checked={aAutoRenew} onChange={setAAutoRenew} label={t('到期前 30 天自动续签并重载 Nginx/OpenResty', 'Auto-renew 30 days before expiry & reload')} />
            <div className="flex justify-end gap-2">
              <Button size="sm" variant="outline" onPress={() => setAcmeModal(false)}>
                {t('取消')}
              </Button>
              <Button
                size="sm"
                variant="primary"
                onPress={async () => {
                  const domains = aDomains.split(',').map((s) => s.trim()).filter(Boolean)
                  await api('/api/v1/certs/issue', {
                    method: 'POST',
                    body: JSON.stringify({
                      domains,
                      challenge_type: aChalType,
                      dns_account_id: aDnsId,
                      email: aEmail.trim(),
                      auto_renew: aAutoRenew,
                    }),
                  })
                  toast(t('已发起 ACME 签发任务，请查看右侧任务抽屉实时进度', 'ACME issuance started; check Tasks drawer'))
                  setAcmeModal(false)
                }}
              >
                {t('立即签发证书', 'Issue Now')}
              </Button>
            </div>
          </div>
        </Modal>
      )}

      {certModal && (
        <Modal title={t('上传手动证书 (PEM)', 'Upload Manual Certificate (PEM)')} onClose={() => setCertModal(false)} widthClass="max-w-2xl">
          <div className="space-y-3">
            <Input className="mono h-8 w-full" placeholder={t('主域名 e.g. *.example.com', 'Primary domain e.g. *.example.com')} value={cDomain} onChange={(e) => setCDomain(e.target.value)} />
            <TextArea spellCheck={false} className="mono w-full min-h-[170px] text-[12px] leading-relaxed resize-y" placeholder="-----BEGIN CERTIFICATE-----" value={cCertPEM} onChange={(e) => setCCertPEM(e.target.value)} />
            <TextArea spellCheck={false} className="mono w-full min-h-[170px] text-[12px] leading-relaxed resize-y" placeholder="-----BEGIN PRIVATE KEY-----" value={cKeyPEM} onChange={(e) => setCKeyPEM(e.target.value)} />
            <div className="flex justify-end gap-2">
              <Button size="sm" variant="outline" onPress={() => setCertModal(false)}>
                {t('取消')}
              </Button>
              <Button
                size="sm"
                variant="primary"
                onPress={async () => {
                  await api('/api/v1/certs/upload', {
                    method: 'POST',
                    body: JSON.stringify({ primary_domain: cDomain.trim(), cert_pem: cCertPEM, key_pem: cKeyPEM }),
                  })
                  toast(t('证书已加密存入 Vault', 'Certificate encrypted & stored in Vault'))
                  setCertModal(false)
                  load()
                }}
              >
                {t('保存证书', 'Save Cert')}
              </Button>
            </div>
          </div>
        </Modal>
      )}

      {dnsModal && (
        <Modal title={t('添加 DNS API 凭据', 'Add DNS API Credential')} onClose={() => setDnsModal(false)} widthClass="max-w-lg">
          <div className="space-y-3">
            <Input className="h-8 w-full" placeholder={t('名称 e.g. 主域名 CF', 'Label e.g. Main CF')} value={dName} onChange={(e) => setDName(e.target.value)} />
            <HeroSelect
              value={dProvider}
              onChange={setDProvider}
              options={[
                { value: 'cloudflare', label: 'Cloudflare' },
                { value: 'dnspod', label: 'DNSPod' },
                { value: 'alidns', label: 'AliDNS' },
              ]}
            />
            <TextArea spellCheck={false} className="mono w-full min-h-[170px] text-[12px] leading-relaxed resize-y" value={dCreds} onChange={(e) => setDCreds(e.target.value)} />
            <div className="flex justify-end gap-2">
              <Button size="sm" variant="outline" onPress={() => setDnsModal(false)}>
                {t('取消')}
              </Button>
              <Button
                size="sm"
                variant="primary"
                onPress={async () => {
                  await api('/api/v1/dns/accounts', {
                    method: 'POST',
                    body: JSON.stringify({ name: dName.trim(), provider: dProvider, credentials: dCreds }),
                  })
                  toast(t('DNS 凭据已加密保存', 'DNS credential saved'))
                  setDnsModal(false)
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
        open={!!delSite}
        danger
        title={t('删除站点', 'Delete Site')}
        message={t('确认删除站点 "{name}" 及其 Nginx 配置文件？', 'Delete site "{name}" and its config file?', { name: delSite?.name || '' })}
        onCancel={() => setDelSite(null)}
        onConfirm={async () => {
          if (!delSite) return
          await api(`/api/v1/websites/${delSite.id}`, { method: 'DELETE', confirm: true })
          toast(t('已删除站点', 'Site deleted'))
          setDelSite(null)
          load()
        }}
      />

      <ConfirmDialog
        open={uninstallEngineConfirm}
        danger
        title={t('卸载 Web 引擎', 'Uninstall Web Engine')}
        message={t('确认卸载当前 Nginx / OpenResty Web 引擎？现有网站配置文件与目录将保留。', 'Uninstall current Web engine? Existing site configs and directories remain intact.')}
        onCancel={() => setUninstallEngineConfirm(false)}
        onConfirm={async () => {
          setUninstallEngineConfirm(false)
          setInstalling(true)
          try {
            await api('/api/v1/websites/engine/uninstall', { method: 'POST', confirm: true })
            toast(t('已提交卸载 Web 引擎任务，请等待右侧任务完成', 'Engine uninstall task submitted'))
          } catch {
            setInstalling(false)
          }
        }}
      />

      {secSite && (
        <Modal title={`${t('站点防护与常用规则', 'Site Guard & Rules')} · ${secSite.name}`} onClose={() => setSecSite(null)} widthClass="max-w-xl">
          <div className="space-y-4">
            <div className="panel-surface p-3 space-y-2.5">
              <div className="flex items-center justify-between">
                <span className="text-[12px] font-semibold">{t('Basic Auth 访问密码保护', 'Basic Auth Protection')}</span>
                <HeroSwitch
                  checked={secCfg.basic_auth_enabled}
                  onChange={(c) => setSecCfg({ ...secCfg, basic_auth_enabled: c })}
                />
              </div>
              {secCfg.basic_auth_enabled && (
                <div className="grid grid-cols-2 gap-2">
                  <Input className="mono h-8" placeholder="Username" value={secCfg.basic_auth_user} onChange={(e) => setSecCfg({ ...secCfg, basic_auth_user: e.target.value })} />
                  <Input
                    type="password"
                    className="mono h-8"
                    placeholder={secCfg.basic_auth_has_pass ? t('留空保持原密码', 'Keep existing password') : t('访问密码', 'Password')}
                    value={secCfg.basic_auth_pass}
                    onChange={(e) => setSecCfg({ ...secCfg, basic_auth_pass: e.target.value })}
                  />
                </div>
              )}
            </div>

            <div className="panel-surface p-3 space-y-2">
              <div className="flex items-center justify-between gap-2">
                <span className="text-[12px] font-semibold">{t('IP 访问控制', 'IP Access Control')}</span>
                <HeroSelect
                  size="sm"
                  className="w-40"
                  value={secCfg.ip_mode}
                  onChange={(v) => setSecCfg({ ...secCfg, ip_mode: v as 'off' | 'allow' | 'deny' })}
                  options={[
                    { value: 'off', label: t('关闭', 'Off') },
                    { value: 'allow', label: t('仅允许白名单', 'Allowlist Only') },
                    { value: 'deny', label: t('拦截黑名单', 'Denylist') },
                  ]}
                />
              </div>
              {secCfg.ip_mode !== 'off' && (
                <TextArea
                  aria-label="IP List"
                  className="mono w-full min-h-[70px] text-[12px]"
                  placeholder="1.2.3.4&#10;10.66.0.0/24"
                  value={secIPsText}
                  onChange={(e) => setSecIPsText(e.target.value)}
                />
              )}
            </div>

            <div className="panel-surface p-3 space-y-2">
              <div className="flex items-center justify-between">
                <span className="text-[12px] font-semibold">{t('301 / 302 域名重定向', '301 / 302 Redirect')}</span>
                <HeroSwitch checked={secCfg.redirect_enabled} onChange={(c) => setSecCfg({ ...secCfg, redirect_enabled: c })} />
              </div>
              {secCfg.redirect_enabled && (
                <div className="grid grid-cols-3 gap-2">
                  <HeroSelect
                    size="sm"
                    value={String(secCfg.redirect_code || 301)}
                    onChange={(v) => setSecCfg({ ...secCfg, redirect_code: Number(v) })}
                    options={[
                      { value: '301', label: '301 永久' },
                      { value: '302', label: '302 临时' },
                    ]}
                  />
                  <Input
                    className="mono h-8 col-span-2"
                    placeholder="https://target.example.com"
                    value={secCfg.redirect_target}
                    onChange={(e) => setSecCfg({ ...secCfg, redirect_target: e.target.value })}
                  />
                </div>
              )}
            </div>

            <div className="panel-surface p-3 space-y-2">
              <div className="flex items-center justify-between">
                <span className="text-[12px] font-semibold">{t('静态资源防盗链 (valid_referers)', 'Hotlink Protection')}</span>
                <HeroSwitch checked={secCfg.hotlink_enabled} onChange={(c) => setSecCfg({ ...secCfg, hotlink_enabled: c })} />
              </div>
              {secCfg.hotlink_enabled && (
                <Input
                  className="mono h-8 w-full"
                  placeholder={t('额外放行域名 (逗号分隔)', 'Extra allowed referers')}
                  value={secHotText}
                  onChange={(e) => setSecHotText(e.target.value)}
                />
              )}
              <div className="flex items-center justify-between pt-1 border-t border-[var(--border)]">
                <span className="text-[12px] font-medium">{t('静态文件浏览器缓存 (7d)', 'Static Asset Cache (7d)')}</span>
                <HeroSwitch checked={secCfg.cache_enabled} onChange={(c) => setSecCfg({ ...secCfg, cache_enabled: c })} />
              </div>
            </div>

            <div className="flex justify-end gap-2">
              <Button size="sm" variant="outline" onPress={() => setSecSite(null)}>{t('取消')}</Button>
              <Button
                size="sm"
                variant="primary"
                onPress={async () => {
                  const payload = {
                    ...secCfg,
                    ip_list: secIPsText.split(/[\n,]+/).map((s) => s.trim()).filter(Boolean),
                    hotlink_domains: secHotText.split(/[\n,]+/).map((s) => s.trim()).filter(Boolean),
                  }
                  await api(`/api/v1/websites/${secSite.id}/security`, {
                    method: 'PUT',
                    body: JSON.stringify(payload),
                  })
                  toast(t('站点防护规则已应用并重载', 'Site guard rules applied'))
                  setSecSite(null)
                  load()
                }}
              >
                {t('保存并生效', 'Save & Reload')}
              </Button>
            </div>
          </div>
        </Modal>
      )}

      {recModal && (
        <Modal title={`${t('新增 DNS 解析记录', 'Add DNS Record')} · ${selDomain}`} onClose={() => setRecModal(false)} widthClass="max-w-md">
          <div className="space-y-3">
            <HeroSelect
              value={recType}
              onChange={setRecType}
              options={[
                { value: 'A', label: 'A (IPv4)' },
                { value: 'AAAA', label: 'AAAA (IPv6)' },
                { value: 'CNAME', label: 'CNAME' },
                { value: 'TXT', label: 'TXT' },
                { value: 'MX', label: 'MX' },
              ]}
            />
            <Input className="mono h-8 w-full" placeholder={t('主机记录 e.g. @ 或 sub', 'Name (@ or subdomain)')} value={recName} onChange={(e) => setRecName(e.target.value)} />
            <Input className="mono h-8 w-full" placeholder={t('记录值 e.g. 203.0.113.10', 'Value')} value={recVal} onChange={(e) => setRecVal(e.target.value)} />
            <Input type="number" className="mono h-8 w-full" placeholder="TTL (600)" value={recTTL} onChange={(e) => setRecTTL(e.target.value)} />
            <HeroSwitch checked={recProxied} onChange={setRecProxied} label={t('Cloudflare CDN 代理 (小黄云)', 'Cloudflare Proxied')} />
              <Button
                size="sm"
                variant="primary"
                fullWidth
                onPress={async () => {
                  await api(`/api/v1/dns/accounts/${selDnsId}/records`, {
                    method: 'POST',
                    body: JSON.stringify({
                      domain: selDomain,
                      type: recType,
                      name: recName.trim(),
                      value: recVal.trim(),
                      ttl: Number(recTTL) || 600,
                      proxied: recProxied,
                    }),
                  })
                  toast(t('解析记录已添加', 'DNS record added'))
                  setRecModal(false)
                  setRecVal('')
                  const recs = await api<typeof dnsRecords>(`/api/v1/dns/accounts/${selDnsId}/records?domain=${encodeURIComponent(selDomain)}`)
                  setDnsRecords(recs || [])
                }}
              >
                {t('保存记录', 'Save Record')}
              </Button>
            </div>
          </Modal>
      )}

      {tab === 'ddns' && !isViewer && (
        <ViewportCard>
          <div className="table-wrap">
            <table className="panel-table">
              <thead>
                <tr>
                  <th>{t('名称')}</th>
                  <th>{t('域名记录', 'Record')}</th>
                  <th>{t('类型')}</th>
                  <th>{t('IP 来源', 'IP Source')}</th>
                  <th>{t('最近 IP', 'Last IP')}</th>
                  <th>{t('周期', 'Interval')}</th>
                  <th>{t('状态')}</th>
                  <th>{t('最近同步', 'Last Sync')}</th>
                  <th className="text-right">{t('操作')}</th>
                </tr>
              </thead>
              <tbody>
                {ddnsList.length === 0 && (
                  <tr>
                    <td colSpan={9} className="text-center text-[var(--text-subtle)] py-12">
                      {dnsAccounts.length === 0
                        ? t('请先在「DNS 解析与接口」添加 DNS API 凭据', 'Add a DNS provider account in DNS tab first')
                        : t('暂无 DDNS 动态域名任务', 'No DDNS tasks yet')}
                    </td>
                  </tr>
                )}
                {ddnsList.map((d) => (
                  <tr key={d.id}>
                    <td className="font-medium">{d.name}</td>
                    <td className="mono">{d.record_name === '@' ? d.domain : `${d.record_name}.${d.domain}`}</td>
                    <td className="mono">{d.record_type}</td>
                    <td className="mono text-[var(--text-muted)]">{d.ip_source}</td>
                    <td className="mono">{d.last_ip || '-'}</td>
                    <td className="mono">{d.interval_sec}s</td>
                    <td className="mono" title={d.last_error || ''}>
                      <StatusDot ok={d.enabled && d.last_status === 'ok'} warn={d.enabled && d.last_status === 'error'} />{' '}
                      {!d.enabled ? t('已暂停', 'Paused') : d.last_status}
                    </td>
                    <td className="mono text-[var(--text-muted)]">{fmtTime(d.last_run_at)}</td>
                    <td className="text-right whitespace-nowrap">
                      <div className="inline-flex items-center gap-1">
                        <Button
                          size="sm"
                          variant="primary"
                          onPress={async () => {
                            const updated = await api<DDNSTask>(`/api/v1/ddns/${d.id}/run`, { method: 'POST', nodeId: 'local' })
                            if (updated.last_status === 'error') {
                              toast(updated.last_error || t('DDNS 同步失败', 'DDNS sync failed'), true)
                            } else {
                              toast(t('DDNS 已同步: {ip}', 'DDNS synced: {ip}', { ip: updated.last_ip }))
                            }
                            load()
                          }}
                        >
                          {t('立即同步', 'Sync Now')}
                        </Button>
                        <Button
                          size="sm"
                          variant="outline"
                          onPress={() => {
                            setDdnsEditId(d.id)
                            setDdnsName(d.name)
                            setDdnsAccId(d.dns_account_id)
                            setDdnsDomain(d.domain)
                            setDdnsRecName(d.record_name)
                            setDdnsRecType(d.record_type)
                            setDdnsIPSource(d.ip_source)
                            setDdnsInterval(String(d.interval_sec))
                            setDdnsTTL(String(d.ttl))
                            setDdnsProxied(d.proxied)
                            setDdnsModal(true)
                          }}
                        >
                          {t('编辑', 'Edit')}
                        </Button>
                        <Button
                          size="sm"
                          variant="outline"
                          onPress={async () => {
                            await api(`/api/v1/ddns/${d.id}/toggle`, { method: 'POST', nodeId: 'local' })
                            load()
                          }}
                        >
                          {d.enabled ? t('暂停') : t('启用')}
                        </Button>
                        <Button
                          size="sm"
                          variant="outline"
                          onPress={() => {
                            confirm({
                              title: t('删除 DDNS 任务', 'Delete DDNS Task'),
                              message: t('确认删除 DDNS 动态域名任务 {rec}.{dom}？', 'Delete DDNS task {rec}.{dom}?', { rec: d.record_name, dom: d.domain }),
                              danger: true,
                              onConfirm: async () => {
                                await api(`/api/v1/ddns/${d.id}`, { method: 'DELETE', nodeId: 'local' })
                                toast(t('已删除 DDNS 任务', 'DDNS task deleted'))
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

      {ddnsModal && (
        <Modal title={ddnsEditId ? t('编辑 DDNS 任务', 'Edit DDNS Task') : t('新建 DDNS 动态域名任务', 'New DDNS Task')} onClose={() => setDdnsModal(false)} widthClass="max-w-md">
          <div className="space-y-3">
            <Input className="h-8 w-full" placeholder={t('任务名称 e.g. 家宽入口', 'Name e.g. Home Gateway')} value={ddnsName} onChange={(e) => setDdnsName(e.target.value)} />
            <HeroSelect
              value={ddnsAccId}
              onChange={setDdnsAccId}
              options={dnsAccounts.map((a) => ({ value: a.id, label: `${a.name} (${a.provider})` }))}
            />
            <div className="grid grid-cols-2 gap-2">
              <Input className="mono h-8 w-full" placeholder={t('主域名 example.com', 'Domain example.com')} value={ddnsDomain} onChange={(e) => setDdnsDomain(e.target.value)} />
              <Input className="mono h-8 w-full" placeholder={t('主机记录 @ / ddns', 'Subdomain @ / ddns')} value={ddnsRecName} onChange={(e) => setDdnsRecName(e.target.value)} />
            </div>
            <div className="grid grid-cols-2 gap-2">
              <HeroSelect
                value={ddnsRecType}
                onChange={(v) => {
                  const next = v as 'A' | 'AAAA'
                  setDdnsRecType(next)
                  setDdnsIPSource(next === 'AAAA' ? 'public_v6' : 'public_v4')
                }}
                options={[
                  { value: 'A', label: 'A (IPv4)' },
                  { value: 'AAAA', label: 'AAAA (IPv6)' },
                ]}
              />
              <HeroSelect
                value={ddnsIPSource}
                onChange={setDdnsIPSource}
                options={[
                  { value: 'public_v4', label: t('本机公网 IPv4', 'Public IPv4') },
                  { value: 'public_v6', label: t('本机公网 IPv6', 'Public IPv6') },
                ]}
              />
            </div>
            <div className="grid grid-cols-2 gap-2">
              <Input type="number" className="mono h-8 w-full" placeholder={t('间隔秒数 (300)', 'Interval sec (300)')} value={ddnsInterval} onChange={(e) => setDdnsInterval(e.target.value)} />
              <Input type="number" className="mono h-8 w-full" placeholder="TTL (600)" value={ddnsTTL} onChange={(e) => setDdnsTTL(e.target.value)} />
            </div>
            <HeroSwitch checked={ddnsProxied} onChange={setDdnsProxied} label={t('Cloudflare CDN 代理', 'Cloudflare Proxied')} />
            <Button
              size="sm"
              variant="primary"
              fullWidth
              isDisabled={!ddnsName.trim() || !ddnsAccId || !ddnsDomain.trim()}
              onPress={async () => {
                await api('/api/v1/ddns', {
                  method: 'POST',
                  nodeId: 'local',
                  body: JSON.stringify({
                    id: ddnsEditId,
                    name: ddnsName.trim(),
                    dns_account_id: ddnsAccId,
                    domain: ddnsDomain.trim(),
                    record_name: ddnsRecName.trim() || '@',
                    record_type: ddnsRecType,
                    ip_source: ddnsIPSource,
                    interval_sec: Number(ddnsInterval) || 300,
                    ttl: Number(ddnsTTL) || 600,
                    proxied: ddnsProxied,
                    enabled: true,
                  }),
                })
                toast(t('DDNS 任务已保存', 'DDNS task saved'))
                setDdnsModal(false)
                load()
              }}
            >
              {t('保存 DDNS 任务', 'Save DDNS Task')}
            </Button>
          </div>
        </Modal>
      )}
      {confirmDialog}
    </PageShell>
  )
}
