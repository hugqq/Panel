import React, { useCallback, useEffect, useRef, useState } from 'react'
import {
  Button,
  Card,
  Checkbox,
  Chip,
  Label,
  ListBox,
  Modal as HeroModal,
  ProgressBar,
  Select,
  Skeleton,
  Spinner,
  Switch,
  Tabs,
} from '@heroui/react'
import { X } from 'lucide-react'
import { useI18n } from '../lib/i18n'

export function StatusDot({ ok, warn }: { ok?: boolean; warn?: boolean }) {
  if (warn) {
    return <span className="mono text-[11px] font-semibold text-amber-600">[!]</span>
  }
  return (
    <span className={`inline-block w-1.5 h-1.5 rounded-full shrink-0 ${ok ? 'bg-emerald-500' : 'bg-[var(--text-subtle)]'}`} />
  )
}

export function StatusChip({ status }: { status: string }) {
  const s = status.toLowerCase()
  const isRunning = s === 'running'
  const isOk = s === 'done' || s === 'online' || s === 'active' || s === 'success' || s === 'ok'
  const isFail = s === 'failed' || s === 'offline' || s === 'error'
  const isWarn = s === 'cancelled' || s === 'partial' || s === 'degraded'
  const color = isFail ? 'danger' : isOk ? 'success' : isWarn ? 'warning' : 'default'
  return (
    <Chip size="sm" variant="soft" color={color} className="mono gap-1.5 px-2">
      {isRunning ? <Spinner size="sm" color="current" /> : <StatusDot ok={isOk} warn={isFail || isWarn} />}
      <span>{status}</span>
    </Chip>
  )
}

export function AutoScrollPre({
  text,
  className = 'max-h-44',
}: {
  text: string
  className?: string
}) {
  const ref = useRef<HTMLPreElement>(null)
  useEffect(() => {
    const el = ref.current
    if (el) {
      el.scrollTop = el.scrollHeight
    }
  }, [text])
  return (
    <pre
      ref={ref}
      className={`term-log-box p-2.5 overflow-auto whitespace-pre-wrap break-words ${className}`}
    >
      {text}
    </pre>
  )
}

export function PageShell({
  children,
  className = '',
}: {
  children: React.ReactNode
  className?: string
}) {
  return <div className={`md:h-full flex flex-col gap-3 min-h-0 ${className}`}>{children}</div>
}

export function PageToolbar({
  children,
  className = '',
}: {
  children: React.ReactNode
  className?: string
}) {
  return <div className={`shrink-0 flex flex-wrap items-center justify-between gap-2.5 ${className}`}>{children}</div>
}

export function HeroTabs({
  value,
  onChange,
  items,
  variant = 'primary',
  className = '',
}: {
  value: string
  onChange: (key: string) => void
  items: { key: string; label: React.ReactNode }[]
  variant?: 'primary' | 'secondary'
  className?: string
}) {
  const isSecondary = variant === 'secondary'
  return (
    <Tabs
      selectedKey={value}
      onSelectionChange={(k) => onChange(String(k))}
      variant="primary"
      className={`max-w-full ${className}`}
    >
      <Tabs.ListContainer className="max-w-full overflow-x-auto">
        <Tabs.List
          className={`w-fit flex-nowrap border border-[var(--border)] ${
            isSecondary ? 'bg-[var(--bg-elevated)] p-0.5 rounded-lg' : 'bg-[var(--surface-2)] p-1 rounded-xl'
          }`}
        >
          {items.map((it) => (
            <Tabs.Tab
              key={it.key}
              id={it.key}
              className={`${
                isSecondary ? 'h-6 px-2.5 text-[11px] rounded-md' : 'h-7 px-3 text-[12px] rounded-lg'
              } font-medium whitespace-nowrap cursor-pointer flex items-center gap-1.5 text-[var(--text-muted)] data-[selected=true]:text-[var(--accent-fg)] transition-colors`}
            >
              <Tabs.Indicator className={`${isSecondary ? 'rounded-md' : 'rounded-lg'} bg-[var(--accent-bg)] shadow-xs`} />
              <span className="relative z-10 flex items-center gap-1.5">{it.label}</span>
            </Tabs.Tab>
          ))}
        </Tabs.List>
      </Tabs.ListContainer>
    </Tabs>
  )
}

export function ViewportCard({
  header,
  footer,
  children,
  className = '',
  bodyClassName = '',
}: {
  header?: React.ReactNode
  footer?: React.ReactNode
  children: React.ReactNode
  className?: string
  bodyClassName?: string
}) {
  return (
    <Card
      className={`flex-1 min-h-0 flex flex-col bg-[var(--bg-elevated)] border border-[var(--border)] rounded-2xl overflow-hidden shadow-xs p-0 gap-0 ${className}`}
    >
      {header && (
        <div className="shrink-0 px-3.5 py-2.5 border-b border-[var(--border)] bg-[var(--surface-2)]/70 flex flex-wrap items-center justify-between gap-2">
          {header}
        </div>
      )}
      <div className={`flex-1 min-h-0 overflow-auto ${bodyClassName}`}>{children}</div>
      {footer && (
        <div className="shrink-0 px-3.5 py-2.5 border-t border-[var(--border)] bg-[var(--surface-2)]/50">
          {footer}
        </div>
      )}
    </Card>
  )
}

export function HeroSelect({
  value,
  onChange,
  options,
  placeholder,
  ariaLabel,
  className = '',
  size = 'md',
}: {
  value: string
  onChange: (val: string) => void
  options: { value: string; label: string }[]
  placeholder?: string
  ariaLabel?: string
  className?: string
  size?: 'sm' | 'md'
}) {
  const textCls = size === 'sm' ? 'text-[11px]' : 'text-[12px]'
  const triggerCls = size === 'sm' ? 'h-7 min-h-7 py-0 ps-2.5 pe-8' : 'h-8 min-h-8 py-0 ps-3 pe-8'
  const itemHeightCls = size === 'sm' ? 'min-h-7' : 'min-h-8'
  return (
    <Select
      aria-label={ariaLabel || placeholder || 'Select option'}
      placeholder={placeholder}
      selectedKey={value}
      onSelectionChange={(k) => {
        if (k != null) onChange(String(k))
      }}
      className={`min-w-0 ${className}`}
    >
      <Select.Trigger
        className={`w-full ${triggerCls} ${textCls} bg-[var(--field-background)] text-[var(--field-foreground)] border border-[var(--border)] rounded-lg flex items-center gap-2 cursor-pointer shadow-none`}
      >
        <Select.Value className={`mono ${textCls} truncate text-left flex-1 min-w-0`} />
        <Select.Indicator className="shrink-0 opacity-70" />
      </Select.Trigger>
      <Select.Popover
        placement="bottom start"
        offset={4}
        className="z-[90] min-w-[var(--trigger-width)] max-w-[calc(100vw-1rem)] bg-[var(--bg-elevated)] border border-[var(--border-strong)] rounded-lg shadow-xl p-0"
      >
        <ListBox className="max-h-64 overflow-y-auto outline-none p-1">
          {options.map((opt) => (
            <ListBox.Item
              key={opt.value}
              id={opt.value}
              textValue={opt.label}
              className={`mono text-[12px] ${itemHeightCls} ps-2.5 pe-8 py-1 rounded-md cursor-pointer flex items-center gap-2 hover:bg-[var(--surface-hover)] focus:bg-[var(--surface-hover)] data-[focused=true]:bg-[var(--surface-hover)] outline-none`}
            >
              <span className="truncate flex-1 min-w-0">{opt.label}</span>
              <ListBox.ItemIndicator />
            </ListBox.Item>
          ))}
        </ListBox>
      </Select.Popover>
    </Select>
  )
}

export function HeroSwitch({
  checked,
  onChange,
  label,
  isDisabled,
  className = '',
}: {
  checked: boolean
  onChange: (checked: boolean) => void
  label?: React.ReactNode
  isDisabled?: boolean
  className?: string
}) {
  return (
    <Switch isSelected={checked} onChange={onChange} isDisabled={isDisabled} size="sm" className={`cursor-pointer ${className}`}>
      <Switch.Content className="inline-flex flex-row items-center gap-2">
        <Switch.Control className="shrink-0">
          <Switch.Thumb />
        </Switch.Control>
        {label && <Label className="text-[12px] font-medium select-none cursor-pointer">{label}</Label>}
      </Switch.Content>
    </Switch>
  )
}

export function HeroCheckbox({
  checked,
  onChange,
  label,
  className = '',
}: {
  checked: boolean
  onChange: (checked: boolean) => void
  label?: React.ReactNode
  className?: string
}) {
  return (
    <Checkbox isSelected={checked} onChange={onChange} className={`cursor-pointer ${className}`}>
      <Checkbox.Content className="inline-flex flex-row items-center gap-2">
        <Checkbox.Control className="shrink-0">
          <Checkbox.Indicator />
        </Checkbox.Control>
        {label && <Label className="text-[12px] select-none cursor-pointer">{label}</Label>}
      </Checkbox.Content>
    </Checkbox>
  )
}

export function LoadingCard({
  rows = 6,
  className = '',
}: {
  rows?: number
  className?: string
}) {
  return (
    <ViewportCard
      className={className}
      bodyClassName="p-4 space-y-3"
      header={<Skeleton className="h-4 w-36 rounded-md" />}
    >
      {Array.from({ length: rows }).map((_, i) => (
        <Skeleton key={i} className="h-9 w-full rounded-lg" />
      ))}
    </ViewportCard>
  )
}

export function HeroProgress({
  value,
  ariaLabel,
  className = '',
}: {
  value: number
  ariaLabel: string
  className?: string
}) {
  const clamped = Math.max(0, Math.min(100, Number.isFinite(value) ? value : 0))
  return (
    <ProgressBar value={clamped} aria-label={ariaLabel} size="sm" className={className}>
      <ProgressBar.Track className="h-1.5 bg-[var(--surface-2)] rounded-full overflow-hidden">
        <ProgressBar.Fill className="h-full bg-[var(--text)] rounded-full transition-all duration-300" />
      </ProgressBar.Track>
    </ProgressBar>
  )
}

export function Modal({
  title,
  onClose,
  children,
  widthClass = 'max-w-2xl',
}: {
  title: string
  onClose: () => void
  children: React.ReactNode
  widthClass?: string
}) {
  const { t } = useI18n()
  return (
    <HeroModal>
      <HeroModal.Backdrop
        isOpen
        onOpenChange={(open) => {
          if (!open) onClose()
        }}
        variant="blur"
      >
        <HeroModal.Container placement="center" scroll="inside" className="w-full p-2 sm:p-4">
          <HeroModal.Dialog className={`w-full ${widthClass} p-0 gap-0 bg-[var(--bg-elevated)] text-[var(--text)] border border-[var(--border-strong)] rounded-xl sm:rounded-2xl shadow-2xl overflow-hidden flex flex-col max-h-[92dvh] sm:max-h-[88vh]`}>
            <HeroModal.Header className="flex flex-row items-center justify-between gap-3 shrink-0 w-full m-0 px-4 sm:px-5 py-3 border-b border-[var(--border)] bg-[var(--surface-2)] text-left">
              <HeroModal.Heading className="font-semibold text-[13px] leading-snug tracking-tight truncate flex-1 min-w-0 text-left">
                {title}
              </HeroModal.Heading>
              <Button
                size="sm"
                variant="ghost"
                isIconOnly
                onPress={onClose}
                aria-label={t('关闭', 'Close')}
                className="shrink-0 w-7 h-7 min-w-7 rounded-lg text-[var(--text-muted)] hover:text-[var(--text)]"
              >
                <X className="w-4 h-4" />
              </Button>
            </HeroModal.Header>
            <HeroModal.Body className="m-0 p-4 sm:p-5 overflow-y-auto flex-1 text-[var(--text)]">{children}</HeroModal.Body>
          </HeroModal.Dialog>
        </HeroModal.Container>
      </HeroModal.Backdrop>
    </HeroModal>
  )
}

export function ConfirmDialog({
  open,
  title,
  message,
  danger,
  confirmText,
  onConfirm,
  onCancel,
}: {
  open: boolean
  title: string
  message: string
  danger?: boolean
  confirmText?: string
  onConfirm: () => void
  onCancel: () => void
}) {
  const { t } = useI18n()
  if (!open) return null
  return (
    <Modal title={title} onClose={onCancel} widthClass="max-w-md">
      <p className="text-[12px] text-[var(--text-muted)] whitespace-pre-wrap mb-5 leading-relaxed">{message}</p>
      <div className="flex flex-wrap justify-end gap-2">
        <Button size="sm" variant="outline" onPress={onCancel}>
          {t('取消', 'Cancel')}
        </Button>
        <Button size="sm" variant={danger ? 'danger' : 'primary'} onPress={onConfirm}>
          {confirmText || t('确认执行', 'Confirm')}
        </Button>
      </div>
    </Modal>
  )
}

export interface ConfirmOptions {
  title: string
  message: string
  danger?: boolean
  confirmText?: string
  onConfirm: () => void | Promise<void>
}

export function useConfirmDialog() {
  const [pending, setPending] = useState<ConfirmOptions | null>(null)
  const confirm = useCallback((opts: ConfirmOptions) => {
    setPending(opts)
  }, [])
  const confirmDialog = (
    <ConfirmDialog
      open={!!pending}
      title={pending?.title || ''}
      message={pending?.message || ''}
      danger={pending?.danger}
      confirmText={pending?.confirmText}
      onCancel={() => setPending(null)}
      onConfirm={async () => {
        const fn = pending?.onConfirm
        setPending(null)
        if (fn) {
          await fn()
        }
      }}
    />
  )
  return { confirm, confirmDialog }
}

export function EmptyBox({
  title,
  description,
  action,
  icon,
  className = '',
}: {
  title: string
  description?: string
  action?: React.ReactNode
  icon?: React.ReactNode
  className?: string
}) {
  return (
    <Card
      className={`flex-1 min-h-[340px] bg-[var(--bg-elevated)] border border-[var(--border)] rounded-2xl p-6 sm:p-10 flex flex-col items-center justify-center text-center gap-3.5 shadow-xs ${className}`}
    >
      {icon && (
        <div className="w-12 h-12 rounded-2xl bg-[var(--surface-2)] border border-[var(--border)] flex items-center justify-center text-[var(--text)]">
          {icon}
        </div>
      )}
      <div className="text-[15px] font-semibold tracking-tight">{title}</div>
      {description && <div className="text-[12px] text-[var(--text-muted)] max-w-lg leading-relaxed">{description}</div>}
      {action && <div className="mt-2 w-full flex flex-wrap items-center justify-center gap-2">{action}</div>}
    </Card>
  )
}
