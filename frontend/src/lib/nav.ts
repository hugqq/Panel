import { useEffect, useState } from 'react'

export function parseTabFromHash<T extends string>(defaultTab: T, validTabs: readonly T[]): T {
  if (typeof window === 'undefined') return defaultTab
  const idx = window.location.hash.indexOf('?')
  if (idx < 0) return defaultTab
  const params = new URLSearchParams(window.location.hash.slice(idx + 1))
  const t = params.get('tab')
  if (t && (validTabs as readonly string[]).includes(t)) {
    return t as T
  }
  return defaultTab
}

export function useHashTab<T extends string>(defaultTab: T, validTabs: readonly T[]): [T, (next: T) => void] {
  const [tab, setTabState] = useState<T>(() => parseTabFromHash(defaultTab, validTabs))

  useEffect(() => {
    const sync = () => {
      const idx = window.location.hash.indexOf('?')
      if (idx >= 0) {
        const params = new URLSearchParams(window.location.hash.slice(idx + 1))
        const next = params.get('tab')
        if (next && (validTabs as readonly string[]).includes(next)) {
          setTabState(next as T)
        }
      }
    }
    const onCustom = (ev: Event) => {
      const next = (ev as CustomEvent<{ tab?: string }>).detail?.tab
      if (next && (validTabs as readonly string[]).includes(next)) {
        setTabState(next as T)
      }
    }
    window.addEventListener('hashchange', sync)
    window.addEventListener('popstate', sync)
    window.addEventListener('panel:switch-tab', onCustom)
    return () => {
      window.removeEventListener('hashchange', sync)
      window.removeEventListener('popstate', sync)
      window.removeEventListener('panel:switch-tab', onCustom)
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [])

  const setTab = (next: T) => {
    setTabState(next)
    if (typeof window !== 'undefined') {
      const base = window.location.hash.split('?')[0] || '#/'
      const nextHash = `${base}?tab=${encodeURIComponent(next)}`
      if (window.location.hash !== nextHash) {
        window.history.replaceState(null, '', nextHash)
      }
    }
  }

  return [tab, setTab]
}

export function navigateTo(
  navKey: string,
  tab?: string,
  extra?: { filesPath?: string; openDockerRegistries?: boolean },
) {
  if (extra?.filesPath) {
    sessionStorage.setItem('panel:files-jump-path', extra.filesPath)
  }
  if (extra?.openDockerRegistries) {
    sessionStorage.setItem('panel:open-docker-registries', '1')
    if (typeof window !== 'undefined') {
      window.dispatchEvent(new CustomEvent('panel:open-docker-registries'))
    }
  }
  const hash = tab ? `#/${navKey}?tab=${encodeURIComponent(tab)}` : `#/${navKey}`
  if (typeof window !== 'undefined') {
    window.history.pushState(null, '', hash)
    window.dispatchEvent(new HashChangeEvent('hashchange'))
    if (tab) {
      setTimeout(() => {
        window.dispatchEvent(new CustomEvent('panel:switch-tab', { detail: { navKey, tab } }))
      }, 20)
    }
  }
}
