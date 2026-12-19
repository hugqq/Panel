import React, { useState } from 'react'
import { Button, Card, Input, Label, Spinner } from '@heroui/react'
import { Languages, Lock, ShieldCheck } from 'lucide-react'
import { api } from '../lib/api'
import { useI18n } from '../lib/i18n'
import { PanelLogo } from './PanelLogo'

export function AuthGate({
  onAuthenticated,
}: {
  onAuthenticated: () => void
}) {
  const { lang, toggleLang, t } = useI18n()
  const [username, setUsername] = useState('admin')
  const [password, setPassword] = useState('')
  const [mfaTicket, setMfaTicket] = useState('')
  const [totpCode, setTotpCode] = useState('')
  const [loading, setLoading] = useState(false)
  const [error, setError] = useState('')

  const handleLogin = async (e: React.FormEvent) => {
    e.preventDefault()
    setError('')
    setLoading(true)
    try {
      const res = await api<{ require_2fa: boolean; mfa_ticket?: string; token?: string }>('/api/v1/auth/login', {
        method: 'POST',
        body: JSON.stringify({ username, password }),
      })
      if (res.require_2fa && res.mfa_ticket) {
        setMfaTicket(res.mfa_ticket)
      } else {
        onAuthenticated()
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err))
    } finally {
      setLoading(false)
    }
  }

  const handleVerify2FA = async (e: React.FormEvent) => {
    e.preventDefault()
    setError('')
    setLoading(true)
    try {
      await api('/api/v1/auth/2fa/verify', {
        method: 'POST',
        body: JSON.stringify({ mfa_ticket: mfaTicket, code: totpCode }),
      })
      onAuthenticated()
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err))
    } finally {
      setLoading(false)
    }
  }

  return (
    <div className="min-h-dvh flex items-center justify-center bg-[var(--bg)] bg-dot-grid text-[var(--text)] p-4">
      <Card className="w-full max-w-[390px] bg-[var(--bg-elevated)] border border-[var(--border-strong)] rounded-2xl p-5 sm:p-6 shadow-xl gap-5">
        <Card.Header className="flex flex-row items-center justify-between gap-2 border-b border-[var(--border)] pb-4 px-0 pt-0">
          <div className="flex items-center gap-2.5 min-w-0">
            <PanelLogo size={36} />
            <div className="min-w-0">
              <div className="font-semibold tracking-wider text-[14px] leading-tight">PANEL</div>
              <div className="text-[11px] text-[var(--text-subtle)] truncate">{t('服务器运维控制台', 'Server Operations Console')}</div>
            </div>
          </div>
          <div className="flex items-center gap-1.5 shrink-0">
            <Button
              size="sm"
              variant="outline"
              onPress={toggleLang}
              className="mono h-7 px-2 text-[11px]"
              aria-label={t('切换语言', 'Switch language')}
            >
              <Languages className="w-3 h-3" />
              <span>{lang === 'zh' ? 'EN' : '中文'}</span>
            </Button>
          </div>
        </Card.Header>

        <Card.Content className="p-0">
          {!mfaTicket ? (
            <form onSubmit={handleLogin} className="space-y-4">
              <div className="space-y-1.5">
                <Label className="block text-[11px] font-medium text-[var(--text-muted)]">{t('用户名', 'Username')}</Label>
                <Input
                  className="mono h-9 w-full"
                  value={username}
                  onChange={(e) => setUsername(e.target.value)}
                  autoFocus
                  required
                />
              </div>
              <div className="space-y-1.5">
                <Label className="block text-[11px] font-medium text-[var(--text-muted)]">{t('密码', 'Password')}</Label>
                <Input
                  type="password"
                  className="mono h-9 w-full"
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  required
                />
              </div>
              {error && (
                <div className="p-2.5 rounded-lg border text-[11px] mono" style={{ background: 'var(--danger-bg)', borderColor: 'var(--danger-border)', color: 'var(--danger-text)' }}>
                  {error}
                </div>
              )}
              <Button type="submit" variant="primary" fullWidth isDisabled={loading} className="h-9 font-medium">
                {loading ? <Spinner size="sm" color="current" /> : <Lock className="w-3.5 h-3.5" />}
                <span>{loading ? t('正在验证...', 'Authenticating...') : t('登录面板', 'Sign In')}</span>
              </Button>
            </form>
          ) : (
            <form onSubmit={handleVerify2FA} className="space-y-4">
              <div className="flex items-center gap-2 text-[12px] text-[var(--text-muted)]">
                <ShieldCheck className="w-4 h-4 text-[var(--text)]" />
                <span>{t('输入 6 位动态验证码或备用恢复码', 'Enter 6-digit TOTP code or recovery code')}</span>
              </div>
              <Input
                className="mono h-10 w-full text-center text-[15px] tracking-[0.2em]"
                placeholder="000000 / XXXX-XXXX"
                maxLength={16}
                value={totpCode}
                onChange={(e) => setTotpCode(e.target.value)}
                autoFocus
                required
              />
              {error && (
                <div className="p-2.5 rounded-lg border text-[11px] mono" style={{ background: 'var(--danger-bg)', borderColor: 'var(--danger-border)', color: 'var(--danger-text)' }}>
                  {error}
                </div>
              )}
              <div className="flex gap-2">
                <Button
                  type="button"
                  variant="outline"
                  className="flex-1 h-9"
                  onPress={() => {
                    setMfaTicket('')
                    setTotpCode('')
                    setError('')
                  }}
                >
                  {t('返回', 'Back')}
                </Button>
                <Button type="submit" variant="primary" className="flex-1 h-9" isDisabled={loading}>
                  {loading ? t('验证中...', 'Verifying...') : t('验证 2FA', 'Verify 2FA')}
                </Button>
              </div>
            </form>
          )}
        </Card.Content>
      </Card>
    </div>
  )
}
