import { useState } from 'react'
import { Button, Card, Spinner } from '@heroui/react'
import { ChevronDown, ChevronRight, Maximize2, Sparkles, Square, Trash2, X } from 'lucide-react'
import { api, fmtTime } from '../lib/api'
import { useI18n } from '../lib/i18n'
import { navigateTo } from '../lib/nav'
import { AutoScrollPre, Modal, StatusChip } from './UiPrimitives'

export interface TaskItem {
  id: string
  node_id: string
  task_type: string
  title: string
  status: string
  log_text: string
  started_at: number
  finished_at: number
}

export function TasksDrawer({
  open,
  onClose,
  tasks,
  setTasks,
  isViewer,
  onRefresh,
  onTriggerAI,
}: {
  open: boolean
  onClose: () => void
  tasks: TaskItem[]
  setTasks: React.Dispatch<React.SetStateAction<TaskItem[]>>
  isViewer: boolean
  onRefresh: () => void
  onTriggerAI?: (prompt: string) => void
}) {
  const { lang, t } = useI18n()
  const [zoomTaskId, setZoomTaskId] = useState<string | null>(null)
  const [taskCollapseOverrides, setTaskCollapseOverrides] = useState<Record<string, boolean>>({})
  const [cancellingId, setCancellingId] = useState<string | null>(null)

  const runningTasksCount = tasks.filter((item) => item.status === 'running').length
  const zoomedTask = zoomTaskId ? tasks.find((item) => item.id === zoomTaskId) : null

  const cancelTask = async (id: string) => {
    setCancellingId(id)
    try {
      await api(`/api/v1/tasks/${encodeURIComponent(id)}/cancel`, { method: 'POST', nodeId: 'local' })
      onRefresh()
    } finally {
      setCancellingId(null)
    }
  }

  return (
    <>
      {open && (
        <div
          className="fixed inset-0 z-40 flex justify-end bg-black/40 lg:static lg:inset-auto lg:z-auto lg:bg-transparent"
          onClick={(e) => {
            if (e.target === e.currentTarget) onClose()
          }}
        >
          <aside className="w-full sm:w-[420px] lg:w-[420px] h-full shrink-0 border-l border-[var(--border)] bg-[var(--bg-elevated)] flex flex-col shadow-2xl lg:shadow-none">
            <div className="h-11 px-3.5 border-b border-[var(--border)] flex items-center justify-between gap-2">
              <div className="flex items-center gap-2">
                <span className="font-semibold text-[12px]">{t('后台实时任务流', 'Background Task Stream')}</span>
                {runningTasksCount > 0 && <Spinner size="sm" color="current" />}
              </div>
              <div className="flex items-center gap-1.5">
                <Button
                  size="sm"
                  variant="outline"
                  onPress={() => {
                    onClose()
                    navigateTo('crons', 'history')
                  }}
                >
                  {t('全部历史', 'History')}
                </Button>
                {!isViewer && (
                  <Button
                    size="sm"
                    variant="outline"
                    onPress={async () => {
                      await api('/api/v1/tasks', { method: 'DELETE', nodeId: 'local' })
                      const remainingRunning = new Set(tasks.filter((item) => item.status === 'running').map((item) => item.id))
                      setTaskCollapseOverrides((prev) => {
                        const next: Record<string, boolean> = {}
                        for (const [id, val] of Object.entries(prev)) {
                          if (remainingRunning.has(id)) next[id] = val
                        }
                        return next
                      })
                      setTasks((prev) => prev.filter((item) => item.status === 'running'))
                    }}
                  >
                    <Trash2 className="w-3 h-3" />
                    <span>{t('清空', 'Clear')}</span>
                  </Button>
                )}
                <Button size="sm" variant="outline" isIconOnly onPress={onClose} aria-label={t('关闭任务抽屉', 'Close tasks drawer')}>
                  <X className="w-3.5 h-3.5" />
                </Button>
              </div>
            </div>
            <div className="flex-1 overflow-y-auto p-3 space-y-3">
              {tasks.length === 0 && (
                <div className="text-[12px] text-[var(--text-subtle)] text-center py-8 mono">{t('暂无后台任务记录', 'No background tasks')}</div>
              )}
              {tasks.map((task) => {
                const collapsed = task.id in taskCollapseOverrides ? taskCollapseOverrides[task.id] : task.status === 'done'
                const toggle = () => setTaskCollapseOverrides((prev) => ({ ...prev, [task.id]: !collapsed }))
                return (
                  <Card key={task.id} className={`bg-[var(--surface-2)] border border-[var(--border)] rounded-xl ${collapsed ? 'px-3 py-2.5 space-y-1' : 'p-3 space-y-2'}`}>
                    <button
                      type="button"
                      aria-expanded={!collapsed}
                      onClick={toggle}
                      className="w-full flex items-center justify-between gap-2 text-left cursor-pointer"
                    >
                      <span className="flex items-center gap-1.5 min-w-0">
                        {collapsed ? (
                          <ChevronRight className="w-3.5 h-3.5 shrink-0 text-[var(--text-subtle)]" />
                        ) : (
                          <ChevronDown className="w-3.5 h-3.5 shrink-0 text-[var(--text-subtle)]" />
                        )}
                        <span className="font-medium text-[12px] truncate">{task.title}</span>
                      </span>
                      <span className="shrink-0">
                        <StatusChip status={task.status} />
                      </span>
                    </button>
                    <div className="pl-5 flex items-center justify-between gap-2 text-[10px] text-[var(--text-subtle)] mono">
                      <span>
                        {task.node_id} · {fmtTime(task.started_at)}
                      </span>
                      <div className="flex items-center gap-2">
                        {!isViewer && task.status === 'running' && (
                          <button
                            type="button"
                            disabled={cancellingId === task.id}
                            className="inline-flex items-center gap-1 text-amber-600 hover:underline cursor-pointer disabled:opacity-50"
                            onClick={() => cancelTask(task.id)}
                          >
                            <Square className="w-2.5 h-2.5" /> {t('取消任务', 'Cancel Task')}
                          </button>
                        )}
                        <button
                          type="button"
                          className="inline-flex items-center gap-1 hover:text-[var(--text)] cursor-pointer"
                          onClick={() => setZoomTaskId(task.id)}
                        >
                          <Maximize2 className="w-3 h-3" /> {t('放大日志', 'Expand Logs')}
                        </button>
                      </div>
                    </div>
                    {!collapsed && task.log_text && <AutoScrollPre text={task.log_text} className="max-h-44" />}
                    {!collapsed && task.status === 'failed' && onTriggerAI && (
                      <div className="flex justify-end">
                        <Button
                          size="sm"
                          variant="outline"
                          onPress={() =>
                            onTriggerAI(
                              lang === 'en'
                                ? `Background task "${task.title}" failed. Diagnose the cause and provide fix commands:\n${(task.log_text || '').slice(-1200)}`
                                : `后台任务 "${task.title}" 失败，请诊断原因并给出修复命令：\n${(task.log_text || '').slice(-1200)}`,
                            )
                          }
                        >
                          <Sparkles className="w-3 h-3" /> {t('AI 诊断失败原因', 'AI Diagnose Failure')}
                        </Button>
                      </div>
                    )}
                  </Card>
                )
              })}
            </div>
          </aside>
        </div>
      )}

      {zoomedTask && (
        <Modal
          title={`${t('实时终端日志', 'Live Terminal Logs')} · ${zoomedTask.title} (${zoomedTask.status})`}
          onClose={() => setZoomTaskId(null)}
          widthClass="max-w-4xl"
        >
          <div className="space-y-3">
            <div className="flex flex-wrap items-center justify-between gap-2 text-[11px] mono text-[var(--text-muted)]">
              <span>
                {t('任务 ID', 'Task ID')}: {zoomedTask.id} · {t('节点', 'Node')}: {zoomedTask.node_id} · {t('开始于', 'Started')} {fmtTime(zoomedTask.started_at)}
              </span>
              <div className="flex items-center gap-2">
                {!isViewer && zoomedTask.status === 'running' && (
                  <Button
                    size="sm"
                    variant="danger"
                    isDisabled={cancellingId === zoomedTask.id}
                    onPress={() => cancelTask(zoomedTask.id)}
                  >
                    {t('取消任务', 'Cancel Task')}
                  </Button>
                )}
                <StatusChip status={zoomedTask.status} />
              </div>
            </div>
            <AutoScrollPre text={zoomedTask.log_text || 'waiting for output...'} className="h-[60vh] text-[12px]" />
          </div>
        </Modal>
      )}
    </>
  )
}
