import { Suspense, lazy, useEffect, useRef, useState } from 'react'
import { Spinner } from '@heroui/react'
import { api, clearApiCache } from './lib/api'
import { translateDynamic, useI18n } from './lib/i18n'
import { AuthGate } from './components/AuthGate'
import { ErrorBoundary } from './components/ErrorBoundary'
import { NAV_ITEMS, NavKey, Shell } from './components/Shell'

const DashboardView = lazy(() => import('./views/DashboardView').then((m) => ({ default: m.DashboardView })))
const NodesView = lazy(() => import('./views/NodesView').then((m) => ({ default: m.NodesView })))
const ContainersView = lazy(() => import('./views/ContainersView').then((m) => ({ default: m.ContainersView })))
const WebsitesView = lazy(() => import('./views/WebsitesView').then((m) => ({ default: m.WebsitesView })))
const DatabasesView = lazy(() => import('./views/DatabasesView').then((m) => ({ default: m.DatabasesView })))
const RuntimesView = lazy(() => import('./views/RuntimesView').then((m) => ({ default: m.RuntimesView })))
const ToolsView = lazy(() => import('./views/ToolsView').then((m) => ({ default: m.ToolsView })))
const FilesView = lazy(() => import('./views/FilesView').then((m) => ({ default: m.FilesView })))
const NetworkView = lazy(() => import('./views/NetworkView').then((m) => ({ default: m.NetworkView })))
const ProcessesView = lazy(() => import('./views/ProcessesView').then((m) => ({ default: m.ProcessesView })))
const SshView = lazy(() => import('./views/SshView').then((m) => ({ default: m.SshView })))
const DisksView = lazy(() => import('./views/DisksView').then((m) => ({ default: m.DisksView })))
const HostSystemView = lazy(() => import('./views/HostSystemView').then((m) => ({ default: m.HostSystemView })))
const BackupsView = lazy(() => import('./views/BackupsView').then((m) => ({ default: m.BackupsView })))
const MonitorsView = lazy(() => import('./views/MonitorsView').then((m) => ({ default: m.MonitorsView })))
const CronsView = lazy(() => import('./views/CronsView').then((m) => ({ default: m.CronsView })))
const AuditsView = lazy(() => import('./views/AuditsView').then((m) => ({ default: m.AuditsView })))
const SettingsView = lazy(() => import('./views/SettingsView').then((m) => ({ default: m.SettingsView })))

interface MeData {
  user_id: string
  username: string
  role?: 'admin' | 'viewer'
  totp_enabled: boolean
  settings: Record<string, string>
}

const VALID_NAVS = new Set<string>(NAV_ITEMS.map((i) => i.key))

function parseNavFromHash(): NavKey {
  if (typeof window === 'undefined') return 'dashboard'
  const clean = window.location.hash.replace(/^#\/?/, '').split('?')[0].trim()
  if (VALID_NAVS.has(clean)) return clean as NavKey
  return 'dashboard'
}

export default function App() {
  const { lang, t } = useI18n()
  const langRef = useRef(lang)
  langRef.current = lang
  const [skin, setSkin] = useState<'white' | 'black'>(() => (localStorage.getItem('panel-skin') === 'black' ? 'black' : 'white'))
  const [authed, setAuthed] = useState<boolean | null>(null)
  const [me, setMe] = useState<MeData | null>(null)
  const [activeNav, setActiveNav] = useState<NavKey>(() => parseNavFromHash())
  const [toasts, setToasts] = useState<{ id: number; msg: string; isErr?: boolean }[]>([])
  const [aiPrompt, setAiPrompt] = useState<string>('')

  const navigate = (nav: NavKey) => {
    setActiveNav(nav)
    if (typeof window !== 'undefined') {
      const nextHash = `#/${nav}`
      if (window.location.hash !== nextHash) {
        window.history.pushState(null, '', nextHash)
      }
    }
  }

  useEffect(() => {
    const onHash = () => setActiveNav(parseNavFromHash())
    window.addEventListener('hashchange', onHash)
    window.addEventListener('popstate', onHash)
    return () => {
      window.removeEventListener('hashchange', onHash)
      window.removeEventListener('popstate', onHash)
    }
  }, [])

  useEffect(() => {
    if (me?.role === 'viewer' && (activeNav === 'ssh' || activeNav === 'files' || activeNav === 'hostsys')) {
      navigate('dashboard')
    }
  }, [me?.role, activeNav])

  useEffect(() => {
    const html = document.documentElement
    html.setAttribute('data-skin', skin)
    html.setAttribute('data-theme', skin === 'black' ? 'dark' : 'light')
    html.classList.toggle('dark', skin === 'black')
    localStorage.setItem('panel-skin', skin)
  }, [skin])

  const toast = (msg: string, isErr = false) => {
    const id = Date.now() + Math.random()
    const translated = translateDynamic(langRef.current, msg)
    setToasts((prev) => [...prev.slice(-3), { id, msg: translated, isErr }])
    setTimeout(() => {
      setToasts((prev) => prev.filter((t) => t.id !== id))
    }, 3400)
  }

  const checkSession = async () => {
    try {
      const d = await api<MeData>('/api/v1/auth/me', { nodeId: 'local', silentError: true })
      setMe(d)
      setAuthed(true)
    } catch {
      setAuthed(false)
    }
  }

  useEffect(() => {
    checkSession()
    const onUnauth = () => {
      clearApiCache()
      setAuthed(false)
    }
    let lastErr = ''
    let lastErrAt = 0
    const onApiErr = (ev: Event) => {
      const msg = (ev as CustomEvent<string>).detail || t('请求失败', 'Request failed')
      const now = Date.now()
      if (msg === lastErr && now - lastErrAt < 600) return
      lastErr = msg
      lastErrAt = now
      toast(msg, true)
    }
    window.addEventListener('panel:unauthorized', onUnauth)
    window.addEventListener('panel:api-error', onApiErr)
    return () => {
      window.removeEventListener('panel:unauthorized', onUnauth)
      window.removeEventListener('panel:api-error', onApiErr)
    }
  }, [])

  const handleLogout = async () => {
    try {
      await api('/api/v1/auth/logout', { method: 'POST' })
    } finally {
      clearApiCache()
      setAuthed(false)
      setMe(null)
    }
  }

  const userRole: 'admin' | 'viewer' = me?.role === 'admin' ? 'admin' : 'viewer'

  return (
    <>
      {authed === null ? (
        <div className="min-h-screen flex flex-col items-center justify-center gap-3 mono text-[12px] text-[var(--text-muted)]">
          <Spinner size="md" color="current" />
          <span>{t('加载中...', 'Loading...')}</span>
        </div>
      ) : !authed ? (
        <AuthGate onAuthenticated={checkSession} />
      ) : (
        <Shell
          activeNav={activeNav}
          onSelectNav={navigate}
          skin={skin}
          onToggleSkin={setSkin}
          username={me?.username || 'admin'}
          role={userRole}
          onLogout={handleLogout}
          notifyToast={toast}
          aiExternalPrompt={aiPrompt}
          onClearAiPrompt={() => setAiPrompt('')}
          onTriggerAI={setAiPrompt}
        >
          <ErrorBoundary key={activeNav}>
            <Suspense
              fallback={
                <div className="flex items-center gap-2 mono text-[12px] text-[var(--text-subtle)] p-6">
                  <Spinner size="sm" color="current" />
                  <span>{t('加载中...', 'Loading...')}</span>
                </div>
              }
            >
              {activeNav === 'dashboard' && <DashboardView skin={skin} onNavigate={navigate} />}
              {activeNav === 'nodes' && <NodesView toast={toast} role={userRole} onOpenTerminal={() => navigate('ssh')} />}
              {activeNav === 'containers' && (
                <ContainersView
                  toast={toast}
                  skin={skin}
                  role={userRole}
                  onAskAI={userRole === 'viewer' ? undefined : setAiPrompt}
                />
              )}
              {activeNav === 'websites' && (
                <WebsitesView
                  toast={toast}
                  role={userRole}
                  onAskAI={userRole === 'viewer' ? undefined : setAiPrompt}
                />
              )}
              {activeNav === 'databases' && <DatabasesView toast={toast} role={userRole} />}
              {activeNav === 'runtimes' && <RuntimesView toast={toast} role={userRole} />}
              {activeNav === 'tools' && <ToolsView toast={toast} role={userRole} />}
              {activeNav === 'files' && <FilesView toast={toast} skin={skin} />}
              {activeNav === 'network' && <NetworkView toast={toast} role={userRole} />}
              {activeNav === 'processes' && <ProcessesView toast={toast} role={userRole} />}
              {activeNav === 'ssh' && <SshView toast={toast} skin={skin} onAskAI={setAiPrompt} />}
              {activeNav === 'disks' && <DisksView toast={toast} role={userRole} />}
              {activeNav === 'hostsys' && <HostSystemView toast={toast} />}
              {activeNav === 'backups' && <BackupsView toast={toast} role={userRole} />}
              {activeNav === 'monitors' && <MonitorsView toast={toast} role={userRole} />}
              {activeNav === 'crons' && <CronsView toast={toast} role={userRole} />}
              {activeNav === 'audits' && (
                <AuditsView
                  toast={toast}
                  role={userRole}
                  onAskAI={userRole === 'viewer' ? undefined : setAiPrompt}
                />
              )}
              {activeNav === 'settings' && (
                <SettingsView toast={toast} totpEnabled={!!me?.totp_enabled} role={userRole} onReloadMe={checkSession} />
              )}
            </Suspense>
          </ErrorBoundary>
        </Shell>
      )}

      {/* HeroUI Monochrome Toast Stack */}
      <div className="fixed bottom-4 right-4 z-[80] flex flex-col gap-2 pointer-events-none">
        {toasts.map((t) => (
          <div
            key={t.id}
            className="pointer-events-auto px-3.5 py-2.5 rounded-xl border text-[12px] mono shadow-lg backdrop-blur-md"
            style={{
              background: t.isErr ? 'var(--danger-bg)' : 'var(--accent-bg)',
              color: t.isErr ? 'var(--danger-text)' : 'var(--accent-fg)',
              borderColor: t.isErr ? 'var(--danger-border)' : 'var(--border-strong)',
            }}
          >
            {t.msg}
          </div>
        ))}
      </div>
    </>
  )
}
