import React, { useState } from 'react'
import { Button, Chip, Input, Label, Spinner } from '@heroui/react'
import { Copy, Play } from 'lucide-react'
import { api, copyText } from '../lib/api'
import { useI18n } from '../lib/i18n'
import { AutoScrollPre, HeroSelect, HeroTabs, Modal } from './UiPrimitives'

interface DiagResult {
  ok: boolean
  type: string
  target: string
  tool: string
  summary: string
  output: string
  duration_ms: number
}

const QUICK_TARGETS = ['1.1.1.1', '8.8.8.8', '223.5.5.5', '114.114.114.114', 'github.com']

export function NetDiagModal({
  open,
  onClose,
  toast,
}: {
  open: boolean
  onClose: () => void
  toast: (m: string, err?: boolean) => void
}) {
  const { t } = useI18n()
  const [diagType, setDiagType] = useState<'ping' | 'tcping' | 'dns' | 'mtr'>('ping')
  const [target, setTarget] = useState('1.1.1.1')
  const [port, setPort] = useState('443')
  const [recordType, setRecordType] = useState('A')
  const [count, setCount] = useState('4')
  const [running, setRunning] = useState(false)
  const [result, setResult] = useState<DiagResult | null>(null)

  if (!open) return null

  const runDiag = async (e?: React.FormEvent) => {
    if (e) e.preventDefault()
    const tgt = target.trim()
    if (!tgt) {
      toast(t('请输入目标 IP 或域名', 'Enter target host or IP'), true)
      return
    }
    setRunning(true)
    try {
      const res = await api<DiagResult>('/api/v1/tools/diag', {
        method: 'POST',
        body: JSON.stringify({
          type: diagType,
          target: tgt,
          port: diagType === 'tcping' ? Number(port || 443) : 0,
          record_type: diagType === 'dns' ? recordType : '',
          count: Number(count || 4),
          timeout_sec: 3,
        }),
      })
      setResult(res)
    } catch (err) {
      toast(err instanceof Error ? err.message : String(err), true)
    } finally {
      setRunning(false)
    }
  }

  return (
    <Modal title={t('网络诊断工具 (Ping / TCPing / DNS / MTR)', 'Network Diagnostics (Ping / TCPing / DNS / MTR)')} onClose={onClose} widthClass="max-w-3xl">
      <form className="space-y-4" onSubmit={runDiag}>
        <div className="flex flex-wrap items-center justify-between gap-2">
          <HeroTabs
            variant="secondary"
            value={diagType}
            onChange={(k) => setDiagType(k as typeof diagType)}
            items={[
              { key: 'ping', label: 'Ping (ICMP)' },
              { key: 'tcping', label: 'TCPing' },
              { key: 'dns', label: 'DNS 查询' },
              { key: 'mtr', label: 'MTR / 路由' },
            ]}
          />
          <div className="flex flex-wrap items-center gap-1">
            {QUICK_TARGETS.map((qt) => (
              <button
                key={qt}
                type="button"
                onClick={() => setTarget(qt)}
                className={`mono text-[10px] px-2 py-0.5 rounded-md border cursor-pointer transition-colors ${
                  target.trim() === qt
                    ? 'bg-[var(--accent-bg)] text-[var(--accent-fg)] border-[var(--accent-bg)]'
                    : 'bg-[var(--surface-2)] text-[var(--text-muted)] border-[var(--border)] hover:text-[var(--text)]'
                }`}
              >
                {qt}
              </button>
            ))}
          </div>
        </div>

        <div className="grid grid-cols-1 sm:grid-cols-12 gap-2.5 items-end">
          <div className={diagType === 'mtr' ? 'sm:col-span-7' : 'sm:col-span-6'}>
            <Label className="block text-[11px] text-[var(--text-muted)] mb-1">{t('目标地址 / 域名', 'Target Host / IP')}</Label>
            <Input
              className="mono h-8 w-full"
              placeholder="e.g. 1.1.1.1 or example.com"
              value={target}
              onChange={(e) => setTarget(e.target.value)}
            />
          </div>

          {diagType === 'tcping' && (
            <div className="sm:col-span-2">
              <Label className="block text-[11px] text-[var(--text-muted)] mb-1">{t('端口', 'Port')}</Label>
              <Input type="number" className="mono h-8 w-full" value={port} onChange={(e) => setPort(e.target.value)} />
            </div>
          )}

          {diagType === 'dns' && (
            <div className="sm:col-span-2">
              <Label className="block text-[11px] text-[var(--text-muted)] mb-1">{t('记录类型', 'Record')}</Label>
              <HeroSelect
                size="sm"
                value={recordType}
                onChange={setRecordType}
                options={['A', 'AAAA', 'CNAME', 'MX', 'TXT', 'NS', 'PTR'].map((r) => ({ value: r, label: r }))}
              />
            </div>
          )}

          {diagType !== 'dns' && (
            <div className="sm:col-span-2">
              <Label className="block text-[11px] text-[var(--text-muted)] mb-1">{t('次数', 'Count')}</Label>
              <Input type="number" min={1} max={10} className="mono h-8 w-full" value={count} onChange={(e) => setCount(e.target.value)} />
            </div>
          )}

          <div className={diagType === 'dns' ? 'sm:col-span-4 flex justify-end' : diagType === 'tcping' ? 'sm:col-span-2 flex justify-end' : 'sm:col-span-3 flex justify-end'}>
            <Button type="submit" size="sm" variant="primary" isDisabled={running} className="w-full sm:w-auto">
              {running ? <Spinner size="sm" color="current" /> : <Play className="w-3.5 h-3.5" />}
              <span>{running ? t('执行中...', 'Running...') : t('开始探测', 'Run')}</span>
            </Button>
          </div>
        </div>

        {result && (
          <div className="space-y-2 border-t border-[var(--border)] pt-3">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex items-center gap-2 min-w-0">
                <Chip size="sm" variant="soft" color={result.ok ? 'success' : 'danger'} className="mono">
                  {result.ok ? 'OK' : 'FAIL'}
                </Chip>
                <span className="mono text-[12px] font-medium truncate">{result.summary}</span>
              </div>
              <div className="flex items-center gap-2 shrink-0">
                <span className="mono text-[11px] text-[var(--text-subtle)]">
                  {result.tool} · {result.duration_ms}ms
                </span>
                <Button
                  size="sm"
                  variant="outline"
                  onPress={async () => {
                    await copyText(result.output)
                    toast(t('诊断输出已复制', 'Output copied'))
                  }}
                >
                  <Copy className="w-3 h-3" />
                  <span>{t('复制', 'Copy')}</span>
                </Button>
              </div>
            </div>
            <AutoScrollPre text={result.output || '(no output)'} className="max-h-72" />
          </div>
        )}
      </form>
    </Modal>
  )
}
