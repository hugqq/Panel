import React, { createContext, useCallback, useContext, useEffect, useState } from 'react'
import { EN_DICT } from './locales/en'

export type Lang = 'zh' | 'en'

const LANG_KEY = 'panel-lang'

function interpolate(tpl: string, vars?: Record<string, string | number>): string {
  if (!vars) return tpl
  return tpl.replace(/\{(\w+)\}/g, (_, k) => (k in vars ? String(vars[k]) : `{${k}}`))
}

export function translateDynamic(lang: Lang, msg: string): string {
  if (lang === 'zh' || !msg) return msg
  if (EN_DICT[msg]) return EN_DICT[msg]
  if (msg.startsWith('任务完成: ')) return `Task completed: ${msg.slice('任务完成: '.length)}`
  if (msg.startsWith('任务失败: ')) return `Task failed: ${msg.slice('任务失败: '.length)}`
  if (msg.startsWith('已切换当前节点: ')) return `Switched active node: ${msg.slice('已切换当前节点: '.length)}`
  return msg
}

interface I18nCtx {
  lang: Lang
  setLang: (l: Lang) => void
  toggleLang: () => void
  t: (zh: string, enOrVars?: string | Record<string, string | number>, vars?: Record<string, string | number>) => string
}

const I18nContext = createContext<I18nCtx>({
  lang: 'zh',
  setLang: () => {},
  toggleLang: () => {},
  t: (zh, enOrVars, vars) => interpolate(zh, typeof enOrVars === 'string' ? vars : enOrVars),
})

export function I18nProvider({ children }: { children: React.ReactNode }) {
  const [lang, setLang] = useState<Lang>(() => {
    try {
      return localStorage.getItem(LANG_KEY) === 'en' ? 'en' : 'zh'
    } catch {
      return 'zh'
    }
  })

  useEffect(() => {
    document.documentElement.lang = lang === 'en' ? 'en' : 'zh-CN'
    try {
      localStorage.setItem(LANG_KEY, lang)
    } catch {
      // ignore storage errors
    }
  }, [lang])

  const toggleLang = useCallback(() => {
    setLang((prev) => (prev === 'zh' ? 'en' : 'zh'))
  }, [])

  const t = useCallback(
    (zh: string, enOrVars?: string | Record<string, string | number>, vars?: Record<string, string | number>) => {
      if (typeof enOrVars === 'string') {
        const base = lang === 'en' ? enOrVars : zh
        return interpolate(base, vars)
      }
      const base = lang === 'en' ? (EN_DICT[zh] ?? zh) : zh
      return interpolate(base, enOrVars)
    },
    [lang],
  )

  return <I18nContext.Provider value={{ lang, setLang, toggleLang, t }}>{children}</I18nContext.Provider>
}

export function useI18n() {
  return useContext(I18nContext)
}
