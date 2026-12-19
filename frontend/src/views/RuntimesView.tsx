import { useEffect, useState } from 'react'
import { Button, Card, Chip, Input, Label, Spinner } from '@heroui/react'
import { api, fmtTime, getCached } from '../lib/api'
import { useI18n } from '../lib/i18n'
import { useHashTab } from '../lib/nav'
import {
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

interface InstalledVer {
  version: string
  tag: string
  path: string
  active: boolean
}

interface VenvItem {
  id: string
  path: string
  version: string
  created_at: number
}

interface LangOverview {
  lang: string
  active: string
  mirror: string
  corepack: boolean
  installed: InstalledVer[]
  venvs?: VenvItem[]
}

interface CatalogVer {
  version: string
  tag: string
  lts?: boolean
}

export function RuntimesView({ toast, role = 'admin' }: { toast: (m: string, err?: boolean) => void; role?: 'admin' | 'viewer' }) {
  const isViewer = role === 'viewer'
  const { t } = useI18n()
  const { confirm, confirmDialog } = useConfirmDialog()
  const [lang, setLang] = useHashTab<'node' | 'python' | 'go'>('node', ['node', 'python', 'go'])

  const cachedOv = getCached<LangOverview>(`/api/v1/runtimes/${lang}`)
  const cachedCat = getCached<{ versions: (string | CatalogVer)[] }>(`/api/v1/catalog/versions?target=${lang}`)
  const initCat: CatalogVer[] = (cachedCat?.versions || []).map((v) =>
    typeof v === 'string' ? { version: v, tag: '' } : v,
  )

  const [loaded, setLoaded] = useState(() => Boolean(cachedOv))
  const [data, setData] = useState<LangOverview | null>(() => cachedOv ?? null)
  const [catalog, setCatalog] = useState<CatalogVer[]>(() => initCat)
  const [selectedVer, setSelectedVer] = useState(() => initCat[0]?.version || '')
  const [mirrorInput, setMirrorInput] = useState(() => cachedOv?.mirror || '')
  const [venvModal, setVenvModal] = useState(false)
  const [venvPath, setVenvPath] = useState('/opt/apps/demo/.venv')
  const [venvVer, setVenvVer] = useState('3.13')
  const [installingVer, setInstallingVer] = useState(false)

  const load = async (l = lang, refreshCat = false) => {
    const cOv = getCached<LangOverview>(`/api/v1/runtimes/${l}`)
    const cCat = getCached<{ versions: (string | CatalogVer)[] }>(`/api/v1/catalog/versions?target=${l}`)
    if (cOv) {
      setData(cOv)
      setMirrorInput(cOv.mirror || '')
      setLoaded(true)
    } else {
      setLoaded(false)
    }
    if (cCat && !refreshCat) {
      const vers: CatalogVer[] = (cCat.versions || []).map((v) =>
        typeof v === 'string' ? { version: v, tag: '' } : v,
      )
      setCatalog(vers)
      if (vers[0]) setSelectedVer(vers[0].version)
    }
    try {
      const [ov, cat] = await Promise.all([
        api<LangOverview>(`/api/v1/runtimes/${l}`),
        api<{ versions: (string | CatalogVer)[] }>(`/api/v1/catalog/versions?target=${l}${refreshCat ? '&refresh=1' : ''}`),
      ])
      setData(ov)
      setMirrorInput(ov.mirror || '')
      const vers: CatalogVer[] = (cat.versions || []).map((v) =>
        typeof v === 'string' ? { version: v, tag: '' } : v,
      )
      setCatalog(vers)
      if (vers[0]) setSelectedVer(vers[0].version)
      setLoaded(true)
    } catch (e) {
      setLoaded(true)
      toast(e instanceof Error ? e.message : String(e), true)
    }
  }

  useEffect(() => {
    load(lang)
    const onTaskDone = () => {
      setInstallingVer(false)
      load(lang)
    }
    const onNode = () => load(lang)
    window.addEventListener('panel:task-finished', onTaskDone)
    window.addEventListener('panel:node-changed', onNode)
    return () => {
      window.removeEventListener('panel:task-finished', onTaskDone)
      window.removeEventListener('panel:node-changed', onNode)
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [lang])

  return (
    <PageShell>
      <PageToolbar>
        <HeroTabs
          value={lang}
          onChange={(k) => setLang(k as typeof lang)}
          items={[
            { key: 'node', label: 'Node.js' },
            { key: 'python', label: 'Python (uv)' },
            { key: 'go', label: 'Go' },
          ]}
        />

        <div className="flex flex-wrap sm:flex-nowrap items-center gap-2 w-full sm:w-auto">
          {!isViewer && (
            <div className="w-full sm:w-44 shrink-0">
              <HeroSelect
                size="sm"
                value={selectedVer}
                onChange={setSelectedVer}
                options={catalog.map((v) => ({
                  value: v.version,
                  label: `${v.version}${v.tag ? ` · ${v.tag}` : ''}`,
                }))}
              />
            </div>
          )}
          <Button size="sm" variant="outline" className="shrink-0" onPress={() => load(lang, true)}>
            {t('刷新上游版本', 'Refresh Catalog')}
          </Button>
          {!isViewer && (
            <Button
              size="sm"
              variant="primary"
              className="shrink-0"
              isDisabled={installingVer || !selectedVer}
              onPress={async () => {
                setInstallingVer(true)
                try {
                  await api(`/api/v1/runtimes/${lang}/install`, {
                    method: 'POST',
                    body: JSON.stringify({ version: selectedVer }),
                  })
                  toast(t('已发起安装 {lang} {ver} 任务', 'Install started for {lang} {ver}', { lang, ver: selectedVer }))
                } catch {
                  setInstallingVer(false)
                }
              }}
            >
              {installingVer && <Spinner size="sm" color="current" />}
              <span>{installingVer ? t('正在安装中...', 'Installing...') : t('+ 安装所选版本', '+ Install Selected')}</span>
            </Button>
          )}
        </div>
      </PageToolbar>

      {/* Active & Mirror Strip */}
      <Card className="shrink-0 bg-[var(--bg-elevated)] border border-[var(--border)] rounded-2xl px-4 py-3 flex flex-col lg:flex-row lg:items-center lg:justify-between gap-3 shadow-xs">
        <div className="flex items-center gap-2.5 mono text-[12px] shrink-0 whitespace-nowrap">
          <span className="text-[var(--text-muted)]">{t('当前默认版本:', 'Default Version:')}</span>
          <Chip size="sm" variant="soft" className="mono gap-1.5">
            <StatusDot ok={!!data?.active} />
            <span>{data?.active || t('未设置', 'Not Set')}</span>
          </Chip>
        </div>

        <div className="flex flex-wrap sm:flex-nowrap items-center gap-2.5 w-full lg:w-auto">
          {lang === 'node' && (
            isViewer ? (
              <Chip size="sm" variant="soft" className="mono">
                Corepack: {data?.corepack ? t('已启用') : t('未开启', 'Disabled')}
              </Chip>
            ) : (
              <HeroSwitch
                className="shrink-0 whitespace-nowrap"
                checked={!!data?.corepack}
                onChange={async (checked) => {
                  await api(`/api/v1/runtimes/node/mirror`, {
                    method: 'PUT',
                    body: JSON.stringify({ mirror: mirrorInput, corepack: checked }),
                  })
                  toast(checked ? t('Corepack 已启用', 'Corepack enabled') : t('Corepack 已关闭', 'Corepack disabled'))
                  load()
                }}
                label="Corepack (pnpm/yarn)"
              />
            )
          )}
          <Input
            className="mono h-8 flex-1 sm:flex-none sm:w-64 min-w-[180px]"
            placeholder={t('包镜像源 URL', 'Package Registry Mirror URL')}
            value={mirrorInput}
            disabled={isViewer}
            onChange={(e) => setMirrorInput(e.target.value)}
          />
          {!isViewer && (
            <Button
              size="sm"
              variant="outline"
              className="shrink-0"
              onPress={async () => {
                await api(`/api/v1/runtimes/${lang}/mirror`, {
                  method: 'PUT',
                  body: JSON.stringify({ mirror: mirrorInput }),
                })
                toast(t('包管理镜像源已更新', 'Package mirror updated'))
              }}
            >
              {t('应用镜像源', 'Apply Mirror')}
            </Button>
          )}
        </div>
      </Card>

      {/* Installed Versions + Optional .venv */}
      {!loaded ? (
        <LoadingCard rows={6} />
      ) : (
        <div className="flex-1 min-h-0 flex flex-col gap-3">
          <ViewportCard>
            <div className="table-wrap">
              <table className="panel-table">
                <thead>
                  <tr>
                    <th>{t('版本号', 'Version')}</th>
                    <th>{t('安装路径', 'Install Path')}</th>
                    <th>{t('状态')}</th>
                    {!isViewer && <th className="text-right">{t('操作')}</th>}
                  </tr>
                </thead>
                <tbody>
                  {(data?.installed || []).length === 0 && (
                    <tr>
                      <td colSpan={isViewer ? 3 : 4} className="text-center text-[var(--text-subtle)] py-12">
                        {t('尚未安装任何 {lang} 版本，可从右上角官方列表选择安装', 'No {lang} versions installed. Select one above to install.', { lang })}
                      </td>
                    </tr>
                  )}
                  {(data?.installed || []).map((v) => (
                    <tr key={v.version}>
                      <td className="mono font-semibold">{v.version}</td>
                      <td className="mono text-[var(--text-muted)]">{v.path}</td>
                      <td className="mono">
                        <StatusDot ok={v.active} /> {v.active ? t('当前主版本', 'Active Default') : t('已就绪', 'Ready')}
                      </td>
                      {!isViewer && (
                        <td className="text-right whitespace-nowrap">
                          <div className="inline-flex items-center gap-1">
                            {!v.active && (
                              <Button
                                size="sm"
                                variant="primary"
                                onPress={async () => {
                                  await api(`/api/v1/runtimes/${lang}/use`, {
                                    method: 'POST',
                                    body: JSON.stringify({ version: v.version }),
                                  })
                                  toast(t('已切换默认 {lang} 为 {ver}', 'Switched default {lang} to {ver}', { lang, ver: v.version }))
                                  load()
                                }}
                              >
                                {t('设为主版本', 'Set Default')}
                              </Button>
                            )}
                            <Button
                              size="sm"
                              variant="outline"
                              onPress={() => {
                                confirm({
                                  title: t('卸载运行时版本', 'Uninstall Runtime'),
                                  message: t('确认卸载 {lang} {ver}？', 'Uninstall {lang} {ver}?', { lang, ver: v.version }),
                                  danger: true,
                                  onConfirm: async () => {
                                    await api(`/api/v1/runtimes/${lang}/${v.version}`, { method: 'DELETE' })
                                    toast(t('已卸载 {ver}', 'Uninstalled {ver}', { ver: v.version }))
                                    load()
                                  },
                                })
                              }}
                            >
                              {t('卸载')}
                            </Button>
                          </div>
                        </td>
                      )}
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </ViewportCard>

          {lang === 'python' && (
            <ViewportCard
              header={
                <>
                  <span className="font-semibold text-[12px]">{t('Python 虚拟环境 (.venv)', 'Python Virtual Environments (.venv)')}</span>
                  {!isViewer && (
                    <Button size="sm" variant="primary" onPress={() => setVenvModal(true)}>
                      {t('+ 新建 .venv', '+ Create .venv')}
                    </Button>
                  )}
                </>
              }
            >
              <div className="table-wrap">
                <table className="panel-table">
                  <thead>
                    <tr>
                      <th>{t('路径', 'Path')}</th>
                      <th>{t('Python 版本', 'Python Version')}</th>
                      <th>{t('创建时间')}</th>
                      {!isViewer && <th className="text-right">{t('操作')}</th>}
                    </tr>
                  </thead>
                  <tbody>
                    {(data?.venvs || []).length === 0 && (
                      <tr>
                        <td colSpan={isViewer ? 3 : 4} className="text-center text-[var(--text-subtle)] py-10">
                          {t('暂无登记的 .venv 项目虚拟环境', 'No .venv environments registered')}
                        </td>
                      </tr>
                    )}
                    {(data?.venvs || []).map((ve) => (
                      <tr key={ve.id}>
                        <td className="mono font-medium">{ve.path}</td>
                        <td className="mono">{ve.version}</td>
                        <td className="mono text-[var(--text-muted)]">{fmtTime(ve.created_at)}</td>
                        {!isViewer && (
                          <td className="text-right whitespace-nowrap">
                            <Button
                              size="sm"
                              variant="outline"
                              onPress={() => {
                                confirm({
                                  title: t('删除 Python 虚拟环境', 'Delete Python Venv'),
                                  message: t('确认删除虚拟环境 {path}？', 'Delete virtual environment {path}?', { path: ve.path }),
                                  danger: true,
                                  onConfirm: async () => {
                                    await api(`/api/v1/runtimes/python/venvs/${ve.id}`, { method: 'DELETE' })
                                    toast(t('已删除虚拟环境', 'Virtual environment deleted'))
                                    load()
                                  },
                                })
                              }}
                            >
                              {t('删除')}
                            </Button>
                          </td>
                        )}
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </ViewportCard>
          )}
        </div>
      )}

      {venvModal && (
        <Modal title={t('创建 Python .venv 虚拟环境', 'Create Python .venv')} onClose={() => setVenvModal(false)} widthClass="max-w-md">
          <div className="space-y-3">
            <div>
              <Label className="block text-[11px] text-[var(--text-muted)] mb-1">{t('目标路径', 'Target Path')}</Label>
              <Input className="mono h-8 w-full" value={venvPath} onChange={(e) => setVenvPath(e.target.value)} />
            </div>
            <div>
              <Label className="block text-[11px] text-[var(--text-muted)] mb-1">{t('Python 版本', 'Python Version')}</Label>
              <Input className="mono h-8 w-full" value={venvVer} onChange={(e) => setVenvVer(e.target.value)} />
            </div>
            <div className="flex justify-end gap-2">
              <Button size="sm" variant="outline" onPress={() => setVenvModal(false)}>
                {t('取消')}
              </Button>
              <Button
                size="sm"
                variant="primary"
                onPress={async () => {
                  await api('/api/v1/runtimes/python/venvs', {
                    method: 'POST',
                    body: JSON.stringify({ venv_path: venvPath, version: venvVer }),
                  })
                  toast(t('虚拟环境已创建', 'Virtual environment created'))
                  setVenvModal(false)
                  load()
                }}
              >
                {t('创建', 'Create')}
              </Button>
            </div>
          </div>
        </Modal>
      )}
      {confirmDialog}
    </PageShell>
  )
}
