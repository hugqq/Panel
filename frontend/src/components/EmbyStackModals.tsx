import React, { useEffect, useState } from 'react'
import { Button, Card, Chip, Input, Label } from '@heroui/react'
import {
  Copy,
  ExternalLink,
  Play,
  Plus,
  RefreshCw,
  RotateCw,
  ScrollText,
  Square,
  Trash2,
  X,
} from 'lucide-react'
import { api, copyText, fmtBytes } from '../lib/api'
import { useI18n } from '../lib/i18n'
import { HeroCheckbox, HeroSwitch, Modal, StatusDot, useConfirmDialog } from './UiPrimitives'

export interface EmbyLocalMount {
  host_path: string
  container_path: string
  read_only?: boolean
}

export interface EmbyStatus {
  installed: boolean
  running: boolean
  container_state: string
  container_name: string
  image: string
  port: number
  https_port: number
  config_dir: string
  media_dir: string
  local_mounts?: EmbyLocalMount[]
  tz: string
  enable_hw_transcode: boolean
  network: string
  cpu_pct: number
  mem_bytes: number
  mem_usage_text: string
  started_at: string
  installed_at: number
  http_ok: boolean
  http_status: number
}

export interface QMediaSyncStatus {
  installed: boolean
  running: boolean
  container_state: string
  container_name: string
  image: string
  web_port: number
  proxy_port: number
  https_proxy_port: number
  config_dir: string
  media_dir: string
  tz: string
  network: string
  cpu_pct: number
  mem_bytes: number
  mem_usage_text: string
  started_at: string
  installed_at: number
  http_ok: boolean
  http_status: number
}

export interface EmbyDefaults {
  embyImage: string
  qmsImage: string
  driAvailable: boolean
}

function normalizeMountsForSubmit(mounts: EmbyLocalMount[]): EmbyLocalMount[] {
  return mounts
    .map((m) => ({
      host_path: m.host_path.trim(),
      container_path: m.container_path.trim(),
      read_only: Boolean(m.read_only),
    }))
    .filter((m) => m.host_path !== '' || m.container_path !== '')
}

function LocalMountsEditor({
  mounts,
  onChange,
}: {
  mounts: EmbyLocalMount[]
  onChange: (next: EmbyLocalMount[]) => void
}) {
  const { t } = useI18n()

  const addMount = () => {
    onChange([...mounts, { host_path: '', container_path: '', read_only: false }])
  }

  const updateRow = (idx: number, patch: Partial<EmbyLocalMount>) => {
    onChange(mounts.map((m, i) => (i === idx ? { ...m, ...patch } : m)))
  }

  const removeRow = (idx: number) => {
    onChange(mounts.filter((_, i) => i !== idx))
  }

  return (
    <div className="space-y-1.5">
      <div className="flex items-center justify-between gap-2">
        <Label className="text-[11px] text-[var(--text-muted)]">
          {t('本地文件夹映射 (可选)', 'Local Folder Mounts (optional)')}
        </Label>
        <Button size="sm" variant="outline" onPress={addMount}>
          <Plus className="w-3 h-3" />
          {t('添加映射', 'Add Mount')}
        </Button>
      </div>
      {mounts.length === 0 ? (
        <p className="text-[11px] text-[var(--text-subtle)]">
          {t(
            '例如 /data/movies → /local/movies（如 /opt/qbittorrent/downloads → /downloads）；卸载 Emby 不会删除本地目录。',
            'Example: /data/movies → /local/movies (e.g. /opt/qbittorrent/downloads → /downloads); uninstalling Emby never deletes local directories.',
          )}
        </p>
      ) : (
        <div className="space-y-2 max-h-40 overflow-y-auto pr-0.5">
          {mounts.map((m, idx) => (
            <div key={idx} className="grid grid-cols-[1fr_1fr_auto_auto] gap-1.5 items-center">
              <Input
                aria-label={t('宿主机目录', 'Host Path')}
                className="w-full mono text-[12px]"
                placeholder="/data/movies"
                value={m.host_path}
                onChange={(e) => updateRow(idx, { host_path: e.target.value })}
              />
              <Input
                aria-label={t('容器内目录', 'Container Path')}
                className="w-full mono text-[12px]"
                placeholder="/local/movies"
                value={m.container_path}
                onChange={(e) => updateRow(idx, { container_path: e.target.value })}
              />
              <HeroCheckbox
                checked={Boolean(m.read_only)}
                onChange={(checked) => updateRow(idx, { read_only: checked })}
                label={<span className="mono text-[11px]">{t('只读', 'RO')}</span>}
              />
              <Button
                size="sm"
                variant="outline"
                isIconOnly
                aria-label={t('删除映射', 'Remove Mount')}
                onPress={() => removeRow(idx)}
              >
                <X className="w-3.5 h-3.5" />
              </Button>
            </div>
          ))}
        </div>
      )}
    </div>
  )
}

export function EmbyDetailModal({
  open,
  emby,
  qms,
  webHost,
  isViewer,
  onClose,
  onAction,
  onReconfigure,
  onOpenLogs,
  onRequestUninstall,
  toast,
}: {
  open: boolean
  emby?: EmbyStatus
  qms?: QMediaSyncStatus
  webHost: string
  isViewer: boolean
  onClose: () => void
  onAction: (action: 'start' | 'stop' | 'restart') => void
  onReconfigure: () => void
  onOpenLogs: () => void
  onRequestUninstall: () => void
  toast: (m: string, err?: boolean) => void
}) {
  const { t } = useI18n()
  if (!open || !emby) return null

  const webUrl = `http://${webHost}:${emby.port || 8096}`

  return (
    <Modal title="Emby Server" onClose={onClose} widthClass="max-w-xl">
      <div className="space-y-3.5">
        <div className="flex flex-wrap items-center justify-between gap-2 p-2.5 rounded-xl bg-[var(--surface-2)] border border-[var(--border)]">
          <div className="flex flex-wrap items-center gap-2 min-w-0">
            <Chip
              size="sm"
              variant="soft"
              color={emby.container_state === 'restarting' ? 'warning' : emby.running ? 'success' : 'warning'}
              className="mono gap-1.5"
            >
              <StatusDot
                ok={emby.running && emby.container_state !== 'restarting'}
                warn={!emby.running || emby.container_state === 'restarting'}
              />
              <span>
                {emby.container_state === 'restarting'
                  ? t('重启中', 'Restarting')
                  : emby.running
                    ? t('运行中', 'Running')
                    : t('已停止', 'Stopped')}
              </span>
            </Chip>
            <a
              href={webUrl}
              target="_blank"
              rel="noopener noreferrer"
              className="mono text-[12px] font-medium inline-flex items-center gap-1 hover:underline truncate"
            >
              <span>{webUrl}</span>
              <ExternalLink className="w-3 h-3 shrink-0" />
            </a>
            <Chip size="sm" variant="soft" color={emby.http_ok ? 'success' : 'default'} className="mono">
              {emby.http_ok ? `HTTP ${emby.http_status}` : t('HTTP 未就绪', 'HTTP Unreachable')}
            </Chip>
          </div>
        </div>

        <div className="grid grid-cols-2 gap-2.5">
          <Card className="p-3 bg-[var(--surface-2)]/60 border border-[var(--border)] rounded-xl shadow-none gap-1">
            <div className="text-[11px] text-[var(--text-muted)]">{t('容器状态', 'Container State')}</div>
            <div className="mono text-[15px] font-semibold">{emby.container_state || '-'}</div>
            <div className="mono text-[11px] text-[var(--text-subtle)] truncate">{emby.container_name}</div>
          </Card>

          <Card className="p-3 bg-[var(--surface-2)]/60 border border-[var(--border)] rounded-xl shadow-none gap-1">
            <div className="text-[11px] text-[var(--text-muted)]">{t('HTTP 探活', 'HTTP Probe')}</div>
            <div className="mono text-[15px] font-semibold">
              {emby.http_ok ? `OK (${emby.http_status})` : t('未响应', 'No Response')}
            </div>
            <div className="mono text-[11px] text-[var(--text-subtle)]">127.0.0.1:{emby.port || 8096}</div>
          </Card>

          <Card className="p-3 bg-[var(--surface-2)]/60 border border-[var(--border)] rounded-xl shadow-none gap-1">
            <div className="text-[11px] text-[var(--text-muted)]">{t('CPU 占用', 'CPU Usage')}</div>
            <div className="mono text-[15px] font-semibold">{(emby.cpu_pct || 0).toFixed(2)}%</div>
          </Card>

          <Card className="p-3 bg-[var(--surface-2)]/60 border border-[var(--border)] rounded-xl shadow-none gap-1">
            <div className="text-[11px] text-[var(--text-muted)]">{t('内存占用', 'Memory Usage')}</div>
            <div className="mono text-[15px] font-semibold">{fmtBytes(emby.mem_bytes)}</div>
            <div className="mono text-[11px] text-[var(--text-subtle)] truncate">{emby.mem_usage_text || '-'}</div>
          </Card>
        </div>

        <div className="rounded-xl border border-[var(--border)] divide-y divide-[var(--border)] text-[12px]">
          <div className="px-3 py-2 flex items-center justify-between gap-2">
            <span className="text-[var(--text-muted)]">{t('Docker 镜像', 'Docker Image')}</span>
            <span className="mono truncate max-w-[65%]">{emby.image}</span>
          </div>
          <div className="px-3 py-2 flex items-center justify-between gap-2">
            <span className="text-[var(--text-muted)]">{t('端口映射 (HTTP / HTTPS)', 'Ports (HTTP / HTTPS)')}</span>
            <span className="mono">
              {emby.port || 8096} / {emby.https_port > 0 ? emby.https_port : t('未映射', 'Disabled')}
            </span>
          </div>
          <div className="px-3 py-2 flex items-center justify-between gap-2">
            <span className="text-[var(--text-muted)]">{t('配置持久化目录', 'Config Directory')}</span>
            <span className="mono truncate max-w-[65%]">{emby.config_dir}</span>
          </div>
          <div className="px-3 py-2 flex items-center justify-between gap-2">
            <span className="text-[var(--text-muted)]">{t('共享 STRM 媒体目录 (/media)', 'Shared Media Dir (/media)')}</span>
            <span className="mono truncate max-w-[65%]">{emby.media_dir}</span>
          </div>
          <div className="px-3 py-2 flex items-start justify-between gap-2">
            <span className="text-[var(--text-muted)] shrink-0">{t('本地文件夹映射', 'Local Folder Mounts')}</span>
            {emby.local_mounts && emby.local_mounts.length > 0 ? (
              <div className="flex flex-col items-end gap-0.5 min-w-0 max-w-[68%]">
                {emby.local_mounts.map((m, idx) => (
                  <span key={`${m.host_path}:${m.container_path}:${idx}`} className="mono text-[11px] truncate max-w-full">
                    {m.host_path} → {m.container_path} ({m.read_only ? 'RO' : 'RW'})
                  </span>
                ))}
              </div>
            ) : (
              <span className="mono text-[var(--text-subtle)]">{t('未配置', 'None')}</span>
            )}
          </div>
          <div className="px-3 py-2 flex items-center justify-between gap-2">
            <span className="text-[var(--text-muted)]">{t('硬件直通 / 时区 / 网络', 'HW / TZ / Network')}</span>
            <span className="mono truncate max-w-[65%]">
              {emby.enable_hw_transcode ? '/dev/dri' : t('关闭', 'Off')} · {emby.tz || 'Asia/Shanghai'} · {emby.network || 'panel-emby-115'}
            </span>
          </div>
          {qms?.installed && (
            <div className="px-3 py-2 flex items-center justify-between gap-2">
              <span className="text-[var(--text-muted)]">{t('302 直连播放入口', '302 Direct Playback URL')}</span>
              <button
                type="button"
                onClick={async () => {
                  const u = `http://${webHost}:${qms.proxy_port || 8095}`
                  await copyText(u)
                  toast(t('已复制 302 直连入口地址', 'Copied 302 direct playback URL'))
                }}
                className="mono text-[11px] inline-flex items-center gap-1 hover:underline cursor-pointer"
              >
                <span>http://{webHost}:{qms.proxy_port || 8095}</span>
                <Copy className="w-3 h-3" />
              </button>
            </div>
          )}
        </div>

        <div className="flex flex-wrap items-center justify-between gap-2 pt-1">
          <div className="flex flex-wrap items-center gap-1.5">
            {!isViewer && (
              <>
                {emby.running ? (
                  <Button size="sm" variant="outline" onPress={() => onAction('stop')}>
                    <Square className="w-3.5 h-3.5" />
                    {t('停止', 'Stop')}
                  </Button>
                ) : (
                  <Button size="sm" variant="primary" onPress={() => onAction('start')}>
                    <Play className="w-3.5 h-3.5" />
                    {t('启动', 'Start')}
                  </Button>
                )}
                <Button size="sm" variant="outline" onPress={() => onAction('restart')}>
                  <RotateCw className="w-3.5 h-3.5" />
                  {t('重启', 'Restart')}
                </Button>
                <Button size="sm" variant="outline" onPress={onReconfigure}>
                  <RefreshCw className="w-3.5 h-3.5" />
                  {t('重配 / 改标签', 'Reconfigure')}
                </Button>
              </>
            )}
            <Button size="sm" variant="outline" onPress={onOpenLogs}>
              <ScrollText className="w-3.5 h-3.5" />
              {t('日志', 'Logs')}
            </Button>
          </div>
          {!isViewer && (
            <Button size="sm" variant="danger" onPress={onRequestUninstall}>
              <Trash2 className="w-3.5 h-3.5" />
              {t('卸载', 'Uninstall')}
            </Button>
          )}
        </div>
      </div>
    </Modal>
  )
}

export function QMSDetailModal({
  open,
  qms,
  emby,
  webHost,
  isViewer,
  onClose,
  onAction,
  onReconfigure,
  onOpenLogs,
  onRequestUninstall,
  toast,
}: {
  open: boolean
  qms?: QMediaSyncStatus
  emby?: EmbyStatus
  webHost: string
  isViewer: boolean
  onClose: () => void
  onAction: (action: 'start' | 'stop' | 'restart') => void
  onReconfigure: () => void
  onOpenLogs: () => void
  onRequestUninstall: () => void
  toast: (m: string, err?: boolean) => void
}) {
  const { t } = useI18n()
  if (!open || !qms) return null

  const webUrl = `http://${webHost}:${qms.web_port || 12333}`
  const proxyUrl = `http://${webHost}:${qms.proxy_port || 8095}`
  const internalEmbyUrl = `http://${emby?.container_name || 'emby'}:8096`

  return (
    <Modal title="QMediaSync (115)" onClose={onClose} widthClass="max-w-xl">
      <div className="space-y-3.5">
        <div className="flex flex-wrap items-center justify-between gap-2 p-2.5 rounded-xl bg-[var(--surface-2)] border border-[var(--border)]">
          <div className="flex flex-wrap items-center gap-2 min-w-0">
            <Chip
              size="sm"
              variant="soft"
              color={qms.container_state === 'restarting' ? 'warning' : qms.running ? 'success' : 'warning'}
              className="mono gap-1.5"
            >
              <StatusDot
                ok={qms.running && qms.container_state !== 'restarting'}
                warn={!qms.running || qms.container_state === 'restarting'}
              />
              <span>
                {qms.container_state === 'restarting'
                  ? t('重启中', 'Restarting')
                  : qms.running
                    ? t('运行中', 'Running')
                    : t('已停止', 'Stopped')}
              </span>
            </Chip>
            <a
              href={webUrl}
              target="_blank"
              rel="noopener noreferrer"
              className="mono text-[12px] font-medium inline-flex items-center gap-1 hover:underline truncate"
            >
              <span>{webUrl}</span>
              <ExternalLink className="w-3 h-3 shrink-0" />
            </a>
            <Chip size="sm" variant="soft" color={qms.http_ok ? 'success' : 'default'} className="mono">
              {qms.http_ok ? `HTTP ${qms.http_status}` : t('HTTP 未就绪', 'HTTP Unreachable')}
            </Chip>
          </div>
          <a
            href={proxyUrl}
            target="_blank"
            rel="noopener noreferrer"
            className="mono text-[11px] text-[var(--text-muted)] inline-flex items-center gap-1 hover:underline shrink-0"
          >
            <span>302: :{qms.proxy_port || 8095}</span>
            <ExternalLink className="w-3 h-3" />
          </a>
        </div>

        <div className="grid grid-cols-2 gap-2.5">
          <Card className="p-3 bg-[var(--surface-2)]/60 border border-[var(--border)] rounded-xl shadow-none gap-1">
            <div className="text-[11px] text-[var(--text-muted)]">{t('容器状态', 'Container State')}</div>
            <div className="mono text-[15px] font-semibold">{qms.container_state || '-'}</div>
            <div className="mono text-[11px] text-[var(--text-subtle)] truncate">{qms.container_name}</div>
          </Card>

          <Card className="p-3 bg-[var(--surface-2)]/60 border border-[var(--border)] rounded-xl shadow-none gap-1">
            <div className="text-[11px] text-[var(--text-muted)]">{t('HTTP 探活', 'HTTP Probe')}</div>
            <div className="mono text-[15px] font-semibold">
              {qms.http_ok ? `OK (${qms.http_status})` : t('未响应', 'No Response')}
            </div>
            <div className="mono text-[11px] text-[var(--text-subtle)]">127.0.0.1:{qms.web_port || 12333}</div>
          </Card>

          <Card className="p-3 bg-[var(--surface-2)]/60 border border-[var(--border)] rounded-xl shadow-none gap-1">
            <div className="text-[11px] text-[var(--text-muted)]">{t('CPU 占用', 'CPU Usage')}</div>
            <div className="mono text-[15px] font-semibold">{(qms.cpu_pct || 0).toFixed(2)}%</div>
          </Card>

          <Card className="p-3 bg-[var(--surface-2)]/60 border border-[var(--border)] rounded-xl shadow-none gap-1">
            <div className="text-[11px] text-[var(--text-muted)]">{t('内存占用', 'Memory Usage')}</div>
            <div className="mono text-[15px] font-semibold">{fmtBytes(qms.mem_bytes)}</div>
            <div className="mono text-[11px] text-[var(--text-subtle)] truncate">{qms.mem_usage_text || '-'}</div>
          </Card>
        </div>

        <div className="rounded-xl border border-[var(--border)] divide-y divide-[var(--border)] text-[12px]">
          <div className="px-3 py-2 flex items-center justify-between gap-2">
            <span className="text-[var(--text-muted)]">{t('Docker 镜像', 'Docker Image')}</span>
            <span className="mono truncate max-w-[65%]">{qms.image}</span>
          </div>
          <div className="px-3 py-2 flex items-center justify-between gap-2">
            <span className="text-[var(--text-muted)]">{t('管理 / 302代理 / HTTPS代理', 'WebUI / 302 / HTTPS')}</span>
            <span className="mono">
              {qms.web_port || 12333} / {qms.proxy_port || 8095} / {qms.https_proxy_port > 0 ? qms.https_proxy_port : t('未映射', 'Off')}
            </span>
          </div>
          <div className="px-3 py-2 flex items-center justify-between gap-2">
            <span className="text-[var(--text-muted)]">{t('配置目录 (/app/config)', 'Config Dir (/app/config)')}</span>
            <span className="mono truncate max-w-[65%]">{qms.config_dir}</span>
          </div>
          <div className="px-3 py-2 flex items-center justify-between gap-2">
            <span className="text-[var(--text-muted)]">{t('共享 STRM 媒体目录 (/media)', 'Shared Media Dir (/media)')}</span>
            <span className="mono truncate max-w-[65%]">{qms.media_dir}</span>
          </div>
          <div className="px-3 py-2 flex items-center justify-between gap-2">
            <span className="text-[var(--text-muted)]">{t('默认初始登录 (首次后请修改)', 'Initial Login (Change after login)')}</span>
            <span className="mono">admin / admin123</span>
          </div>
          <div className="px-3 py-2 flex items-center justify-between gap-2">
            <span className="text-[var(--text-muted)]">{t('容器内连 Emby 地址', 'Internal Emby URL')}</span>
            <button
              type="button"
              onClick={async () => {
                await copyText(internalEmbyUrl)
                toast(t('已复制 Emby 容器内网地址', 'Copied internal Emby URL'))
              }}
              className="mono text-[11px] inline-flex items-center gap-1 hover:underline cursor-pointer"
            >
              <span>{internalEmbyUrl}</span>
              <Copy className="w-3 h-3" />
            </button>
          </div>
        </div>

        <div className="flex flex-wrap items-center justify-between gap-2 pt-1">
          <div className="flex flex-wrap items-center gap-1.5">
            {!isViewer && (
              <>
                {qms.running ? (
                  <Button size="sm" variant="outline" onPress={() => onAction('stop')}>
                    <Square className="w-3.5 h-3.5" />
                    {t('停止', 'Stop')}
                  </Button>
                ) : (
                  <Button size="sm" variant="primary" onPress={() => onAction('start')}>
                    <Play className="w-3.5 h-3.5" />
                    {t('启动', 'Start')}
                  </Button>
                )}
                <Button size="sm" variant="outline" onPress={() => onAction('restart')}>
                  <RotateCw className="w-3.5 h-3.5" />
                  {t('重启', 'Restart')}
                </Button>
                <Button size="sm" variant="outline" onPress={onReconfigure}>
                  <RefreshCw className="w-3.5 h-3.5" />
                  {t('重配 / 改标签', 'Reconfigure')}
                </Button>
              </>
            )}
            <Button size="sm" variant="outline" onPress={onOpenLogs}>
              <ScrollText className="w-3.5 h-3.5" />
              {t('日志', 'Logs')}
            </Button>
          </div>
          {!isViewer && (
            <Button size="sm" variant="danger" onPress={onRequestUninstall}>
              <Trash2 className="w-3.5 h-3.5" />
              {t('卸载', 'Uninstall')}
            </Button>
          )}
        </div>
      </div>
    </Modal>
  )
}

export function EmbyInstallModal({
  open,
  emby,
  defaults,
  onClose,
  onSubmitted,
  toast,
}: {
  open: boolean
  emby?: EmbyStatus
  defaults: EmbyDefaults
  onClose: () => void
  onSubmitted: () => void
  toast: (m: string, err?: boolean) => void
}) {
  const { t } = useI18n()
  const { confirm, confirmDialog } = useConfirmDialog()
  const [name, setName] = useState('emby')
  const [image, setImage] = useState(defaults.embyImage)
  const [port, setPort] = useState('8096')
  const [httpsPort, setHttpsPort] = useState('')
  const [configDir, setConfigDir] = useState('/opt/emby-115/emby/config')
  const [mediaDir, setMediaDir] = useState('/opt/emby-115/media')
  const [localMounts, setLocalMounts] = useState<EmbyLocalMount[]>([])
  const [tz, setTZ] = useState('Asia/Shanghai')
  const [hwTranscode, setHwTranscode] = useState(false)
  const [purgeData, setPurgeData] = useState(false)
  const [purgeMedia, setPurgeMedia] = useState(false)
  const [submitting, setSubmitting] = useState(false)

  useEffect(() => {
    if (!open) return
    setPurgeData(false)
    setPurgeMedia(false)
    if (emby?.installed) {
      setName(emby.container_name || 'emby')
      setImage(emby.image || defaults.embyImage)
      setPort(String(emby.port || 8096))
      setHttpsPort(emby.https_port > 0 ? String(emby.https_port) : '')
      setConfigDir(emby.config_dir || '/opt/emby-115/emby/config')
      setMediaDir(emby.media_dir || '/opt/emby-115/media')
      setLocalMounts((emby.local_mounts || []).map((m) => ({ ...m })))
      setTZ(emby.tz || 'Asia/Shanghai')
      setHwTranscode(Boolean(emby.enable_hw_transcode))
    } else {
      setName('emby')
      setImage(defaults.embyImage)
      setPort('8096')
      setHttpsPort('')
      setConfigDir('/opt/emby-115/emby/config')
      setMediaDir('/opt/emby-115/media')
      setLocalMounts([])
      setTZ('Asia/Shanghai')
      setHwTranscode(false)
    }
  }, [open, emby, defaults.embyImage])

  if (!open) return null

  const doSubmit = async () => {
    setSubmitting(true)
    try {
      await api('/api/v1/tools/emby/install', {
        method: 'POST',
        confirm: purgeData || purgeMedia,
        body: JSON.stringify({
          container_name: name.trim() || 'emby',
          image: image.trim() || defaults.embyImage,
          port: Number(port) || 8096,
          https_port: httpsPort.trim() ? Number(httpsPort) || 0 : 0,
          config_dir: configDir.trim() || '/opt/emby-115/emby/config',
          media_dir: mediaDir.trim() || '/opt/emby-115/media',
          local_mounts: normalizeMountsForSubmit(localMounts),
          tz: tz.trim() || 'Asia/Shanghai',
          enable_hw_transcode: hwTranscode,
          purge_data: purgeData,
          purge_media: purgeMedia,
        }),
      })
      onClose()
      toast(t('已开始部署 Emby Server 容器', 'Started deploying Emby Server container'))
      onSubmitted()
    } finally {
      setSubmitting(false)
    }
  }

  const submit = async (e: React.FormEvent) => {
    e.preventDefault()
    if (purgeData || purgeMedia) {
      const dirs: string[] = []
      if (purgeData) dirs.push(configDir.trim() || '/opt/emby-115/emby/config')
      if (purgeMedia) dirs.push(mediaDir.trim() || '/opt/emby-115/media')
      confirm({
        title: t('确认清空数据并重装 Emby', 'Purge Data & Reinstall Emby'),
        message: t(
          '将在部署前永久删除以下目录中的所有数据文件（含隐藏文件，不可恢复）：{dirs}',
          'This will permanently delete all files inside: {dirs}',
          { dirs: dirs.join('、') },
        ),
        danger: true,
        confirmText: t('确认清空并部署', 'Purge & Deploy'),
        onConfirm: doSubmit,
      })
      return
    }
    await doSubmit()
  }

  return (
    <>
    <Modal title={emby?.installed ? t('重配 Emby Server 容器', 'Reconfigure Emby Server') : t('部署 Emby Server', 'Deploy Emby Server')} onClose={onClose} widthClass="max-w-lg">
      <form onSubmit={submit} className="space-y-3">
        <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
          <div className="space-y-1">
            <Label className="text-[11px] text-[var(--text-muted)]">{t('容器名称', 'Container Name')}</Label>
            <Input className="w-full mono" value={name} onChange={(e) => setName(e.target.value)} />
          </div>
          <div className="space-y-1">
            <Label className="text-[11px] text-[var(--text-muted)]">{t('Docker 镜像', 'Docker Image')}</Label>
            <Input className="w-full mono" value={image} onChange={(e) => setImage(e.target.value)} />
          </div>
        </div>
        <p className="text-[11px] text-[var(--text-subtle)]">
          {t('默认使用 amilys/embyserver:latest；若 ARM64 设备拉取失败可改为 amilys/embyserver_arm64v8:latest。', 'Uses amilys/embyserver:latest by default; ARM64 hosts can switch to amilys/embyserver_arm64v8:latest if needed.')}
        </p>

        <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
          <div className="space-y-1">
            <Label className="text-[11px] text-[var(--text-muted)]">{t('HTTP 端口 (8096)', 'HTTP Port (8096)')}</Label>
            <Input className="w-full mono" type="number" min={1024} max={65535} value={port} onChange={(e) => setPort(e.target.value)} />
          </div>
          <div className="space-y-1">
            <Label className="text-[11px] text-[var(--text-muted)]">{t('可选 HTTPS 端口 (留空禁用)', 'Optional HTTPS Port (blank = off)')}</Label>
            <Input className="w-full mono" type="number" min={1024} max={65535} placeholder="8920" value={httpsPort} onChange={(e) => setHttpsPort(e.target.value)} />
          </div>
        </div>

        <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
          <div className="space-y-1">
            <Label className="text-[11px] text-[var(--text-muted)]">{t('配置持久化目录 (/config)', 'Config Directory (/config)')}</Label>
            <Input className="w-full mono" value={configDir} onChange={(e) => setConfigDir(e.target.value)} />
          </div>
          <div className="space-y-1">
            <Label className="text-[11px] text-[var(--text-muted)]">{t('共享媒体/STRM 目录 (/media)', 'Shared Media/STRM Dir (/media)')}</Label>
            <Input className="w-full mono" value={mediaDir} onChange={(e) => setMediaDir(e.target.value)} />
          </div>
        </div>

        <LocalMountsEditor mounts={localMounts} onChange={setLocalMounts} />

        <div className="grid grid-cols-1 sm:grid-cols-2 gap-3 items-end">
          <div className="space-y-1">
            <Label className="text-[11px] text-[var(--text-muted)]">{t('时区 (TZ)', 'Timezone (TZ)')}</Label>
            <Input className="w-full mono" value={tz} onChange={(e) => setTZ(e.target.value)} />
          </div>
          <div className="pb-1">
            <HeroSwitch
              checked={hwTranscode}
              onChange={setHwTranscode}
              label={t('直通 /dev/dri 核显硬解', 'Pass through /dev/dri HW transcode')}
            />
          </div>
        </div>
        {!defaults.driAvailable && (
          <p className="text-[11px] text-[var(--text-subtle)]">
            {t('当前宿主机未检测到 /dev/dri；如使用 115 302 直连播放，一般无需开启服务端转码。', '/dev/dri was not detected on this host; 115 302 direct playback typically does not require server transcoding.')}
          </p>
        )}

        <div className="p-2.5 rounded-xl bg-amber-500/10 border border-amber-500/30 space-y-2 text-[11px]">
          <p className="text-amber-700 dark:text-amber-400 leading-relaxed">
            {t(
              '如需全新重装，可勾选清空对应映射目录。自定义本地挂载目录不会被删除。',
              'Check below to wipe mapped directories before reinstalling. Custom local mount directories are never deleted.',
            )}
          </p>
          <HeroCheckbox
            checked={purgeData}
            onChange={setPurgeData}
            label={t('部署前清空配置目录 ({dir}) 下的所有数据文件', 'Purge all files in config dir ({dir})', {
              dir: configDir.trim() || '/opt/emby-115/emby/config',
            })}
          />
          <HeroCheckbox
            checked={purgeMedia}
            onChange={setPurgeMedia}
            label={t('同时清空共享媒体 / STRM 目录 ({dir})（与 QMediaSync 共用，请谨慎）', 'Also purge shared media dir ({dir}) (shared!)', {
              dir: mediaDir.trim() || '/opt/emby-115/media',
            })}
          />
        </div>

        <div className="flex justify-end gap-2 pt-2">
          <Button size="sm" variant="outline" onPress={onClose}>
            {t('取消', 'Cancel')}
          </Button>
          <Button size="sm" variant={purgeData || purgeMedia ? 'danger' : 'primary'} type="submit" isDisabled={submitting}>
            {purgeData || purgeMedia ? t('清空数据并重装', 'Purge & Reinstall') : t('确认部署', 'Deploy')}
          </Button>
        </div>
      </form>
    </Modal>
    {confirmDialog}
    </>
  )
}

export function QMSInstallModal({
  open,
  qms,
  defaults,
  onClose,
  onSubmitted,
  toast,
}: {
  open: boolean
  qms?: QMediaSyncStatus
  defaults: EmbyDefaults
  onClose: () => void
  onSubmitted: () => void
  toast: (m: string, err?: boolean) => void
}) {
  const { t } = useI18n()
  const { confirm, confirmDialog } = useConfirmDialog()
  const [name, setName] = useState('qmediasync')
  const [image, setImage] = useState(defaults.qmsImage)
  const [webPort, setWebPort] = useState('12333')
  const [proxyPort, setProxyPort] = useState('8095')
  const [httpsProxyPort, setHttpsProxyPort] = useState('')
  const [configDir, setConfigDir] = useState('/opt/emby-115/qmediasync/config')
  const [mediaDir, setMediaDir] = useState('/opt/emby-115/media')
  const [tz, setTZ] = useState('Asia/Shanghai')
  const [purgeData, setPurgeData] = useState(false)
  const [purgeMedia, setPurgeMedia] = useState(false)
  const [submitting, setSubmitting] = useState(false)

  useEffect(() => {
    if (!open) return
    setPurgeData(false)
    setPurgeMedia(false)
    if (qms?.installed) {
      setName(qms.container_name || 'qmediasync')
      setImage(qms.image || defaults.qmsImage)
      setWebPort(String(qms.web_port || 12333))
      setProxyPort(String(qms.proxy_port || 8095))
      setHttpsProxyPort(qms.https_proxy_port > 0 ? String(qms.https_proxy_port) : '')
      setConfigDir(qms.config_dir || '/opt/emby-115/qmediasync/config')
      setMediaDir(qms.media_dir || '/opt/emby-115/media')
      setTZ(qms.tz || 'Asia/Shanghai')
    } else {
      setName('qmediasync')
      setImage(defaults.qmsImage)
      setWebPort('12333')
      setProxyPort('8095')
      setHttpsProxyPort('')
      setConfigDir('/opt/emby-115/qmediasync/config')
      setMediaDir('/opt/emby-115/media')
      setTZ('Asia/Shanghai')
    }
  }, [open, qms, defaults.qmsImage])

  if (!open) return null

  const doSubmit = async () => {
    setSubmitting(true)
    try {
      await api('/api/v1/tools/qmediasync/install', {
        method: 'POST',
        confirm: purgeData || purgeMedia,
        body: JSON.stringify({
          container_name: name.trim() || 'qmediasync',
          image: image.trim() || defaults.qmsImage,
          web_port: Number(webPort) || 12333,
          proxy_port: Number(proxyPort) || 8095,
          https_proxy_port: httpsProxyPort.trim() ? Number(httpsProxyPort) || 0 : 0,
          config_dir: configDir.trim() || '/opt/emby-115/qmediasync/config',
          media_dir: mediaDir.trim() || '/opt/emby-115/media',
          tz: tz.trim() || 'Asia/Shanghai',
          purge_data: purgeData,
          purge_media: purgeMedia,
        }),
      })
      onClose()
      toast(t('已开始部署 QMediaSync 容器', 'Started deploying QMediaSync container'))
      onSubmitted()
    } finally {
      setSubmitting(false)
    }
  }

  const submit = async (e: React.FormEvent) => {
    e.preventDefault()
    if (purgeData || purgeMedia) {
      const dirs: string[] = []
      if (purgeData) dirs.push(configDir.trim() || '/opt/emby-115/qmediasync/config')
      if (purgeMedia) dirs.push(mediaDir.trim() || '/opt/emby-115/media')
      confirm({
        title: t('确认清空数据并重装 QMediaSync', 'Purge Data & Reinstall QMediaSync'),
        message: t(
          '将在部署前永久删除以下目录中的所有数据文件（含隐藏文件，不可恢复）：{dirs}',
          'This will permanently delete all files inside: {dirs}',
          { dirs: dirs.join('、') },
        ),
        danger: true,
        confirmText: t('确认清空并部署', 'Purge & Deploy'),
        onConfirm: doSubmit,
      })
      return
    }
    await doSubmit()
  }

  return (
    <>
    <Modal title={qms?.installed ? t('重配 QMediaSync 容器', 'Reconfigure QMediaSync') : t('部署 QMediaSync (115 直连)', 'Deploy QMediaSync (115 Direct)')} onClose={onClose} widthClass="max-w-lg">
      <form onSubmit={submit} className="space-y-3">
        <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
          <div className="space-y-1">
            <Label className="text-[11px] text-[var(--text-muted)]">{t('容器名称', 'Container Name')}</Label>
            <Input className="w-full mono" value={name} onChange={(e) => setName(e.target.value)} />
          </div>
          <div className="space-y-1">
            <Label className="text-[11px] text-[var(--text-muted)]">{t('Docker 镜像', 'Docker Image')}</Label>
            <Input className="w-full mono" value={image} onChange={(e) => setImage(e.target.value)} />
          </div>
        </div>

        <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
          <div className="space-y-1">
            <Label className="text-[11px] text-[var(--text-muted)]">{t('管理后台端口', 'WebUI Port')}</Label>
            <Input className="w-full mono" type="number" min={1024} max={65535} value={webPort} onChange={(e) => setWebPort(e.target.value)} />
          </div>
          <div className="space-y-1">
            <Label className="text-[11px] text-[var(--text-muted)]">{t('302 代理端口', '302 Proxy Port')}</Label>
            <Input className="w-full mono" type="number" min={1024} max={65535} value={proxyPort} onChange={(e) => setProxyPort(e.target.value)} />
          </div>
          <div className="space-y-1">
            <Label className="text-[11px] text-[var(--text-muted)]">{t('可选 HTTPS 代理', 'Optional HTTPS')}</Label>
            <Input className="w-full mono" type="number" min={1024} max={65535} placeholder="8094" value={httpsProxyPort} onChange={(e) => setHttpsProxyPort(e.target.value)} />
          </div>
        </div>

        <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
          <div className="space-y-1">
            <Label className="text-[11px] text-[var(--text-muted)]">{t('配置目录 (/app/config)', 'Config Dir (/app/config)')}</Label>
            <Input className="w-full mono" value={configDir} onChange={(e) => setConfigDir(e.target.value)} />
          </div>
          <div className="space-y-1">
            <Label className="text-[11px] text-[var(--text-muted)]">{t('共享媒体/STRM 目录 (/media)', 'Shared Media/STRM Dir (/media)')}</Label>
            <Input className="w-full mono" value={mediaDir} onChange={(e) => setMediaDir(e.target.value)} />
          </div>
        </div>

        <div className="space-y-1">
          <Label className="text-[11px] text-[var(--text-muted)]">{t('时区 (TZ)', 'Timezone (TZ)')}</Label>
          <Input className="w-full mono" value={tz} onChange={(e) => setTZ(e.target.value)} />
        </div>

        <p className="text-[11px] text-[var(--text-subtle)]">
          {t('默认初始账密为 admin / admin123，进入后台绑定 115 账号并设置 Emby 内网地址 http://emby:8096。', 'Default initial login is admin / admin123. Bind 115 in WebUI and point Emby internal URL to http://emby:8096.')}
        </p>

        <div className="p-2.5 rounded-xl bg-amber-500/10 border border-amber-500/30 space-y-2 text-[11px]">
          <p className="text-amber-700 dark:text-amber-400 leading-relaxed">
            {t(
              'QMediaSync 重装或切换镜像标签时，若保留旧配置或内置数据库文件可能导致容器报错重启；如遇到启动失败请勾选下方清空配置目录。',
              'Keeping stale config or embedded DB files when reinstalling QMediaSync may cause crash loops; check below to clear the config directory if startup fails.',
            )}
          </p>
          <HeroCheckbox
            checked={purgeData}
            onChange={setPurgeData}
            label={t('部署前清空配置目录 ({dir}) 下的所有数据文件', 'Purge all files in config dir ({dir})', {
              dir: configDir.trim() || '/opt/emby-115/qmediasync/config',
            })}
          />
          <HeroCheckbox
            checked={purgeMedia}
            onChange={setPurgeMedia}
            label={t('同时清空共享媒体 / STRM 目录 ({dir})（与 Emby 共用，请谨慎）', 'Also purge shared media dir ({dir}) (shared!)', {
              dir: mediaDir.trim() || '/opt/emby-115/media',
            })}
          />
        </div>

        <div className="flex justify-end gap-2 pt-2">
          <Button size="sm" variant="outline" onPress={onClose}>
            {t('取消', 'Cancel')}
          </Button>
          <Button size="sm" variant={purgeData || purgeMedia ? 'danger' : 'primary'} type="submit" isDisabled={submitting}>
            {purgeData || purgeMedia ? t('清空数据并重装', 'Purge & Reinstall') : t('确认部署', 'Deploy')}
          </Button>
        </div>
      </form>
    </Modal>
    {confirmDialog}
    </>
  )
}

export function EmbyStackModal({
  open,
  emby,
  qms,
  defaults,
  onClose,
  onSubmitted,
  toast,
}: {
  open: boolean
  emby?: EmbyStatus
  qms?: QMediaSyncStatus
  defaults: EmbyDefaults
  onClose: () => void
  onSubmitted: () => void
  toast: (m: string, err?: boolean) => void
}) {
  const { t } = useI18n()
  const { confirm, confirmDialog } = useConfirmDialog()
  const [installEmby, setInstallEmby] = useState(true)
  const [installQMS, setInstallQMS] = useState(true)
  const [embyImage, setEmbyImage] = useState(defaults.embyImage)
  const [qmsImage, setQmsImage] = useState(defaults.qmsImage)
  const [embyPort, setEmbyPort] = useState('8096')
  const [qmsWebPort, setQmsWebPort] = useState('12333')
  const [qmsProxyPort, setQmsProxyPort] = useState('8095')
  const [mediaDir, setMediaDir] = useState('/opt/emby-115/media')
  const [localMounts, setLocalMounts] = useState<EmbyLocalMount[]>([])
  const [tz, setTZ] = useState('Asia/Shanghai')
  const [hwTranscode, setHwTranscode] = useState(false)
  const [purgeEmbyData, setPurgeEmbyData] = useState(false)
  const [purgeQmsData, setPurgeQmsData] = useState(false)
  const [purgeMedia, setPurgeMedia] = useState(false)
  const [submitting, setSubmitting] = useState(false)

  useEffect(() => {
    if (!open) return
    setPurgeEmbyData(false)
    setPurgeQmsData(false)
    setPurgeMedia(false)
    const embyInst = Boolean(emby?.installed)
    const qmsInst = Boolean(qms?.installed)
    if (embyInst && !qmsInst) {
      setInstallEmby(false)
      setInstallQMS(true)
    } else if (!embyInst && qmsInst) {
      setInstallEmby(true)
      setInstallQMS(false)
    } else {
      setInstallEmby(true)
      setInstallQMS(true)
    }
    setEmbyImage(emby?.image || defaults.embyImage)
    setQmsImage(qms?.image || defaults.qmsImage)
    setEmbyPort(String(emby?.port || 8096))
    setQmsWebPort(String(qms?.web_port || 12333))
    setQmsProxyPort(String(qms?.proxy_port || 8095))
    setMediaDir(emby?.media_dir || qms?.media_dir || '/opt/emby-115/media')
    setLocalMounts((emby?.local_mounts || []).map((m) => ({ ...m })))
    setTZ(emby?.tz || qms?.tz || 'Asia/Shanghai')
    setHwTranscode(Boolean(emby?.enable_hw_transcode))
  }, [open, emby, qms, defaults.embyImage, defaults.qmsImage])

  if (!open) return null

  const anyPurge = (installEmby && purgeEmbyData) || (installQMS && purgeQmsData) || purgeMedia

  const doSubmit = async () => {
    setSubmitting(true)
    try {
      const sharedMedia = mediaDir.trim() || '/opt/emby-115/media'
      const sharedTZ = tz.trim() || 'Asia/Shanghai'
      await api('/api/v1/tools/emby-stack/install', {
        method: 'POST',
        confirm: anyPurge,
        body: JSON.stringify({
          install_emby: installEmby,
          install_qmediasync: installQMS,
          media_dir: sharedMedia,
          tz: sharedTZ,
          emby: {
            container_name: emby?.container_name || 'emby',
            image: embyImage.trim() || defaults.embyImage,
            port: Number(embyPort) || 8096,
            https_port: emby?.https_port || 0,
            config_dir: emby?.config_dir || '/opt/emby-115/emby/config',
            media_dir: sharedMedia,
            local_mounts: normalizeMountsForSubmit(localMounts),
            tz: sharedTZ,
            enable_hw_transcode: hwTranscode,
            purge_data: installEmby && purgeEmbyData,
            purge_media: installEmby && purgeMedia,
          },
          qmediasync: {
            container_name: qms?.container_name || 'qmediasync',
            image: qmsImage.trim() || defaults.qmsImage,
            web_port: Number(qmsWebPort) || 12333,
            proxy_port: Number(qmsProxyPort) || 8095,
            https_proxy_port: qms?.https_proxy_port || 0,
            config_dir: qms?.config_dir || '/opt/emby-115/qmediasync/config',
            media_dir: sharedMedia,
            tz: sharedTZ,
            purge_data: installQMS && purgeQmsData,
            purge_media: !installEmby && installQMS && purgeMedia,
          },
        }),
      })
      onClose()
      toast(t('已提交 Emby + 115 直连组合部署任务', 'Started Emby + 115 Direct deployment task'))
      onSubmitted()
    } finally {
      setSubmitting(false)
    }
  }

  const submit = async (e: React.FormEvent) => {
    e.preventDefault()
    if (!installEmby && !installQMS) {
      toast(t('请至少选择一项要部署的工具', 'Select at least one component to deploy'), true)
      return
    }
    if (anyPurge) {
      const dirs: string[] = []
      if (installEmby && purgeEmbyData) dirs.push(emby?.config_dir || '/opt/emby-115/emby/config')
      if (installQMS && purgeQmsData) dirs.push(qms?.config_dir || '/opt/emby-115/qmediasync/config')
      if (purgeMedia) dirs.push(mediaDir.trim() || '/opt/emby-115/media')
      confirm({
        title: t('确认清空数据并组合部署', 'Purge Data & Deploy Stack'),
        message: t(
          '将在部署前永久删除以下目录中的所有数据文件（含隐藏文件，不可恢复）：{dirs}',
          'This will permanently delete all files inside: {dirs}',
          { dirs: dirs.join('、') },
        ),
        danger: true,
        confirmText: t('确认清空并部署', 'Purge & Deploy'),
        onConfirm: doSubmit,
      })
      return
    }
    await doSubmit()
  }

  return (
    <>
    <Modal title={t('一键部署 · Emby + 115 直连', 'Deploy Emby + 115 Direct')} onClose={onClose} widthClass="max-w-lg">
      <form onSubmit={submit} className="space-y-3.5">
        <div className="space-y-2 p-3 rounded-xl bg-[var(--surface-2)] border border-[var(--border)]">
          <HeroCheckbox
            checked={installEmby}
            onChange={setInstallEmby}
            label={<span className="mono">Emby Server ({embyImage || defaults.embyImage})</span>}
          />
          <HeroCheckbox
            checked={installQMS}
            onChange={setInstallQMS}
            label={<span className="mono">QMediaSync 115 STRM + 302 ({qmsImage || defaults.qmsImage})</span>}
          />
        </div>

        {(installEmby || installQMS) && (
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
            {installEmby && (
              <div className="space-y-1">
                <Label className="text-[11px] text-[var(--text-muted)]">{t('Emby 镜像', 'Emby Image')}</Label>
                <Input className="w-full mono" value={embyImage} onChange={(e) => setEmbyImage(e.target.value)} />
              </div>
            )}
            {installQMS && (
              <div className="space-y-1">
                <Label className="text-[11px] text-[var(--text-muted)]">{t('QMediaSync 镜像', 'QMediaSync Image')}</Label>
                <Input className="w-full mono" value={qmsImage} onChange={(e) => setQmsImage(e.target.value)} />
              </div>
            )}
          </div>
        )}

        <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
          <div className="space-y-1">
            <Label className="text-[11px] text-[var(--text-muted)]">{t('Emby 端口', 'Emby Port')}</Label>
            <Input className="w-full mono" type="number" min={1024} max={65535} value={embyPort} onChange={(e) => setEmbyPort(e.target.value)} />
          </div>
          <div className="space-y-1">
            <Label className="text-[11px] text-[var(--text-muted)]">{t('115 管理端口', 'QMS WebUI')}</Label>
            <Input className="w-full mono" type="number" min={1024} max={65535} value={qmsWebPort} onChange={(e) => setQmsWebPort(e.target.value)} />
          </div>
          <div className="space-y-1">
            <Label className="text-[11px] text-[var(--text-muted)]">{t('302 直连端口', '302 Proxy')}</Label>
            <Input className="w-full mono" type="number" min={1024} max={65535} value={qmsProxyPort} onChange={(e) => setQmsProxyPort(e.target.value)} />
          </div>
        </div>

        <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
          <div className="space-y-1">
            <Label className="text-[11px] text-[var(--text-muted)]">{t('共享 STRM / 媒体目录 (映射 /media)', 'Shared Media Dir (/media)')}</Label>
            <Input className="w-full mono" value={mediaDir} onChange={(e) => setMediaDir(e.target.value)} />
          </div>
          <div className="space-y-1">
            <Label className="text-[11px] text-[var(--text-muted)]">{t('时区 (TZ)', 'Timezone (TZ)')}</Label>
            <Input className="w-full mono" value={tz} onChange={(e) => setTZ(e.target.value)} />
          </div>
        </div>

        {installEmby && (
          <>
            <LocalMountsEditor mounts={localMounts} onChange={setLocalMounts} />
            <HeroSwitch
              checked={hwTranscode}
              onChange={setHwTranscode}
              label={
                defaults.driAvailable
                  ? t('直通 /dev/dri 核显硬解 (宿主机已检测到 /dev/dri)', 'Pass through /dev/dri HW transcode (detected)')
                  : t('直通 /dev/dri 核显硬解 (未检测到 /dev/dri，直连通常无需开启)', 'Pass through /dev/dri HW transcode (not detected)')
              }
            />
          </>
        )}

        <p className="text-[11px] text-[var(--text-subtle)] leading-relaxed">
          {t(
            '部署后两容器会自动加入同一 Docker 网络并共享 /media：先打开 QMediaSync 扫码绑定 115 并将 STRM 同步到 /media，再进入 Emby 添加 /media 媒体库即可实现 302 直连播放。',
            'Both containers share one Docker network and /media: open QMediaSync to bind 115 & sync .strm files into /media, then add /media in Emby for 302 direct playback.',
          )}
        </p>

        {(installEmby || installQMS) && (
          <div className="p-2.5 rounded-xl bg-amber-500/10 border border-amber-500/30 space-y-2 text-[11px]">
            {installQMS && (
              <p className="text-amber-700 dark:text-amber-400 leading-relaxed">
                {t(
                  'QMediaSync 重装若保留旧配置或内置数据库可能导致容器报错重启；如遇到启动失败请勾选清空对应配置目录。',
                  'Keeping stale QMediaSync config/DB files on reinstall may cause crash loops; check below to wipe if needed.',
                )}
              </p>
            )}
            {installEmby && (
              <HeroCheckbox
                checked={purgeEmbyData}
                onChange={setPurgeEmbyData}
                label={t('部署前清空 Emby 配置目录 ({dir})', 'Purge Emby config dir ({dir})', {
                  dir: emby?.config_dir || '/opt/emby-115/emby/config',
                })}
              />
            )}
            {installQMS && (
              <HeroCheckbox
                checked={purgeQmsData}
                onChange={setPurgeQmsData}
                label={t('部署前清空 QMediaSync 配置目录 ({dir})', 'Purge QMediaSync config dir ({dir})', {
                  dir: qms?.config_dir || '/opt/emby-115/qmediasync/config',
                })}
              />
            )}
            <HeroCheckbox
              checked={purgeMedia}
              onChange={setPurgeMedia}
              label={t('同时清空共享媒体 / STRM 目录 ({dir})（请谨慎）', 'Also purge shared media dir ({dir}) (caution!)', {
                dir: mediaDir.trim() || '/opt/emby-115/media',
              })}
            />
          </div>
        )}

        <div className="flex justify-end gap-2 pt-1">
          <Button size="sm" variant="outline" onPress={onClose}>
            {t('取消', 'Cancel')}
          </Button>
          <Button size="sm" variant={anyPurge ? 'danger' : 'primary'} type="submit" isDisabled={submitting}>
            {anyPurge ? t('清空数据并部署', 'Purge & Deploy') : t('开始组合部署', 'Start Combo Deploy')}
          </Button>
        </div>
      </form>
    </Modal>
    {confirmDialog}
    </>
  )
}

export function EmbyUninstallModal({
  target,
  onClose,
  onUninstalled,
  toast,
}: {
  target: 'emby' | 'qmediasync' | null
  onClose: () => void
  onUninstalled: () => void
  toast: (m: string, err?: boolean) => void
}) {
  const { t } = useI18n()
  const [purgeData, setPurgeData] = useState(false)
  const [purgeMedia, setPurgeMedia] = useState(false)
  const [submitting, setSubmitting] = useState(false)

  useEffect(() => {
    if (target) {
      setPurgeData(false)
      setPurgeMedia(false)
    }
  }, [target])

  if (!target) return null

  const confirm = async () => {
    setSubmitting(true)
    try {
      const ep = target === 'emby' ? '/api/v1/tools/emby/uninstall' : '/api/v1/tools/qmediasync/uninstall'
      await api(ep, {
        method: 'POST',
        confirm: true,
        body: JSON.stringify({ purge_data: purgeData, purge_media: purgeMedia }),
      })
      onClose()
      toast(t('已提交卸载任务', 'Uninstall task started'))
      onUninstalled()
    } finally {
      setSubmitting(false)
    }
  }

  return (
    <Modal
      title={target === 'emby' ? t('确认卸载 Emby Server', 'Uninstall Emby Server') : t('确认卸载 QMediaSync', 'Uninstall QMediaSync')}
      onClose={onClose}
      widthClass="max-w-md"
    >
      <div className="space-y-4">
        <p className="text-[12px] text-[var(--text-muted)] leading-relaxed">
          {target === 'emby'
            ? t('将强制停止并删除 Emby Server Docker 容器。自定义本地文件夹映射目录不会被删除。', 'This will stop and remove the Emby Server Docker container. Custom local folder mount directories will not be deleted.')
            : t('将强制停止并删除 QMediaSync Docker 容器。', 'This will stop and remove the QMediaSync Docker container.')}
        </p>
        <div className="space-y-2">
          <HeroCheckbox
            checked={purgeData}
            onChange={setPurgeData}
            label={
              target === 'emby'
                ? t('同时删除 Emby 配置目录', 'Also delete Emby config directory')
                : t('同时删除 QMediaSync 配置目录', 'Also delete QMediaSync config directory')
            }
          />
          <HeroCheckbox
            checked={purgeMedia}
            onChange={setPurgeMedia}
            label={t('同时删除共享媒体 / STRM 目录 (两容器共用，请谨慎)', 'Also delete shared media / STRM directory (shared!)')}
          />
        </div>
        <div className="flex justify-end gap-2 pt-1">
          <Button size="sm" variant="outline" onPress={onClose}>
            {t('取消', 'Cancel')}
          </Button>
          <Button size="sm" variant="danger" isDisabled={submitting} onPress={confirm}>
            {t('确认卸载', 'Confirm Uninstall')}
          </Button>
        </div>
      </div>
    </Modal>
  )
}
