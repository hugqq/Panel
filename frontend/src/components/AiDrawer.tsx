import { useEffect, useRef, useState } from 'react'
import { Button, Card, Input } from '@heroui/react'
import { Send, Sparkles, Square, X } from 'lucide-react'
import { api, streamAIChat } from '../lib/api'
import { useI18n } from '../lib/i18n'
import { HeroSelect } from './UiPrimitives'

interface AiProviderOpt {
  id: string
  name: string
  model: string
  is_default: boolean
  enabled: boolean
}

export function AiDrawer({
  open,
  onClose,
  navKey,
  navLabel,
  isViewer,
  externalPrompt,
  onClearExternalPrompt,
}: {
  open: boolean
  onClose: () => void
  navKey: string
  navLabel: string
  isViewer: boolean
  externalPrompt?: string
  onClearExternalPrompt?: () => void
}) {
  const { lang, t } = useI18n()
  const [aiInput, setAiInput] = useState('')
  const [aiMsgs, setAiMsgs] = useState<{ role: 'user' | 'assistant'; content: string }[]>([])
  const [aiStreaming, setAiStreaming] = useState(false)
  const [providers, setProviders] = useState<AiProviderOpt[]>([])
  const [providerId, setProviderId] = useState('')
  const aiScrollRef = useRef<HTMLDivElement>(null)
  const abortRef = useRef<AbortController | null>(null)
  const lastMsgsRef = useRef(aiMsgs)
  lastMsgsRef.current = aiMsgs

  useEffect(() => {
    if (!open || isViewer) return
    api<AiProviderOpt[]>('/api/v1/ai/providers', { nodeId: 'local', silentError: true })
      .then((list) => {
        const enabled = (list || []).filter((p) => p.enabled)
        setProviders(enabled)
        setProviderId((prev) => {
          if (prev && enabled.some((p) => p.id === prev)) return prev
          const def = enabled.find((p) => p.is_default) || enabled[0]
          return def?.id || ''
        })
      })
      .catch(() => {})
  }, [open, isViewer])

  useEffect(() => {
    aiScrollRef.current?.scrollTo({ top: aiScrollRef.current.scrollHeight })
  }, [aiMsgs])

  useEffect(() => {
    return () => {
      abortRef.current?.abort()
    }
  }, [])

  const stopAI = () => {
    abortRef.current?.abort()
    abortRef.current = null
    setAiStreaming(false)
  }

  const sendAI = async (textOverride?: string) => {
    const prompt = (textOverride ?? aiInput).trim()
    if (!prompt || aiStreaming) return
    if (!textOverride) setAiInput('')
    const nextMsgs: { role: 'user' | 'assistant'; content: string }[] = [
      ...lastMsgsRef.current,
      { role: 'user', content: prompt },
    ]
    setAiMsgs(nextMsgs)
    setAiStreaming(true)
    setAiMsgs((prev) => [...prev, { role: 'assistant', content: '' }])

    const ctrl = new AbortController()
    abortRef.current = ctrl

    await streamAIChat(
      navKey,
      `当前导航页: ${navLabel} (${navKey})`,
      nextMsgs,
      (delta) => {
        setAiMsgs((prev) => {
          const copy = [...prev]
          const last = copy[copy.length - 1]
          if (last && last.role === 'assistant') {
            copy[copy.length - 1] = { ...last, content: last.content + delta }
          }
          return copy
        })
      },
      () => {
        abortRef.current = null
        setAiStreaming(false)
      },
      (err) => {
        setAiMsgs((prev) => {
          const copy = [...prev]
          copy[copy.length - 1] = {
            role: 'assistant',
            content: `[${t('错误', 'Error')}] ${err}`,
          }
          return copy
        })
        abortRef.current = null
        setAiStreaming(false)
      },
      { providerId: providerId || undefined, signal: ctrl.signal },
    )
  }

  useEffect(() => {
    if (externalPrompt) {
      sendAI(externalPrompt)
      onClearExternalPrompt?.()
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [externalPrompt])

  if (!open) return null

  const aiQuickChips =
    lang === 'en'
      ? [
          'Check 502 error causes and Nginx configuration issues',
          'Show Linux commands to inspect highest CPU/memory processes and disk IO',
          'Generate a daily automated PostgreSQL backup command',
        ]
      : [
          '排查 502 错误原因并给出 Nginx 配置检查',
          '列出占用 CPU 与内存最高进程及磁盘 IO 检查命令',
          '帮我生成一条每日自动备份 PostgreSQL 的脚本',
        ]

  return (
    <div
      className="fixed inset-0 z-40 flex justify-end bg-black/40 lg:static lg:inset-auto lg:z-auto lg:bg-transparent"
      onClick={(e) => {
        if (e.target === e.currentTarget) onClose()
      }}
    >
      <aside className="w-full sm:w-96 lg:w-96 h-full shrink-0 border-l border-[var(--border)] bg-[var(--bg-elevated)] flex flex-col shadow-2xl lg:shadow-none">
        <div className="h-11 px-3.5 border-b border-[var(--border)] flex items-center justify-between gap-2">
          <div className="flex items-center gap-2 font-semibold text-[12px] min-w-0">
            <Sparkles className="w-3.5 h-3.5 shrink-0" />
            <span className="truncate">{t('AI 运维助手', 'AI Ops Assistant')}</span>
          </div>
          <div className="flex items-center gap-1.5 shrink-0">
            {providers.length > 0 && (
              <HeroSelect
                size="sm"
                ariaLabel={t('AI 模型', 'AI Provider')}
                value={providerId}
                onChange={setProviderId}
                options={providers.map((p) => ({ value: p.id, label: `${p.name} · ${p.model}` }))}
                className="w-36"
              />
            )}
            <Button size="sm" variant="outline" isIconOnly onPress={onClose} aria-label={t('关闭 AI 抽屉', 'Close AI drawer')}>
              <X className="w-3.5 h-3.5" />
            </Button>
          </div>
        </div>
        <div className="px-3 py-2 border-b border-[var(--border)] flex flex-wrap gap-1.5 bg-[var(--surface-2)]">
          {aiQuickChips.map((chip) => (
            <button key={chip} className="panel-badge cursor-pointer hover:border-[var(--text)]" onClick={() => sendAI(chip)}>
              {chip.slice(0, lang === 'en' ? 24 : 14)}...
            </button>
          ))}
        </div>
        <div ref={aiScrollRef} className="flex-1 overflow-y-auto p-3 space-y-3">
          {aiMsgs.length === 0 && (
            <Card className="bg-[var(--surface-2)] border border-[var(--border)] rounded-xl p-3 text-[11px] text-[var(--text-muted)]">
              {t(
                '已关联当前页面上下文 ({nav})。请先在「设置 → AI 服务商」填入任意 OpenAI API 兼容接口与 Key。',
                'Context attached ({nav}). Configure any OpenAI-compatible API endpoint & key in Settings → AI Providers.',
                { nav: navLabel },
              )}
            </Card>
          )}
          {aiMsgs.map((m, idx) => (
            <div
              key={idx}
              className={`p-3 rounded-xl text-[12px] whitespace-pre-wrap break-words ${
                m.role === 'user'
                  ? 'bg-[var(--accent-bg)] text-[var(--accent-fg)] ml-6'
                  : 'panel-surface mr-2 mono text-[11px]'
              }`}
            >
              {m.content || (aiStreaming && idx === aiMsgs.length - 1 ? '...' : '')}
            </div>
          ))}
        </div>
        <form
          className="p-3 border-t border-[var(--border)] flex gap-2"
          onSubmit={(e) => {
            e.preventDefault()
            sendAI()
          }}
        >
          <Input
            className="flex-1 h-8 text-[12px]"
            placeholder={t('输入问题或诊断指令...', 'Ask a question or diagnostic command...')}
            value={aiInput}
            onChange={(e) => setAiInput(e.target.value)}
          />
          {aiStreaming ? (
            <Button
              type="button"
              size="sm"
              variant="danger"
              isIconOnly
              onPress={stopAI}
              aria-label={t('停止生成', 'Stop Generating')}
            >
              <Square className="w-3.5 h-3.5" />
            </Button>
          ) : (
            <Button type="submit" size="sm" variant="primary" isIconOnly>
              <Send className="w-3.5 h-3.5" />
            </Button>
          )}
        </form>
      </aside>
    </div>
  )
}
