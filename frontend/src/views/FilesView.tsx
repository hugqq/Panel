import React, { useEffect, useRef, useState } from 'react'
import { Button, Card, Chip, Input, TextArea } from '@heroui/react'
import { Terminal } from '@xterm/xterm'
import { FitAddon } from '@xterm/addon-fit'
import { ArrowLeft, ArrowRight, Columns2, FileText, Folder, Plus, RefreshCw, Search, Square, Terminal as TermIcon, Trash2, Upload } from 'lucide-react'
import { api, downloadURL, fmtBytes, fmtTime, getActiveNodeId, wsURL } from '../lib/api'
import { useI18n } from '../lib/i18n'
import {
  ConfirmDialog,
  HeroCheckbox,
  HeroProgress,
  HeroSelect,
  HeroTabs,
  Modal,
  PageShell,
  ViewportCard,
  useConfirmDialog,
} from '../components/UiPrimitives'
import { NodeSummary } from '../components/Shell'

interface FileEntry {
  name: string
  path: string
  is_dir: boolean
  hidden: boolean
  perm: string
  size: number
  mtime: number
}

interface SearchMatch {
  path: string
  name: string
  line?: number
  snippet?: string
}

interface SnapshotItem {
  id: string
  target_path: string
  content: string
  created_by: string
  created_at: number
}

interface TrashItem {
  id: string
  original_path: string
  trash_path: string
  size_bytes: number
  deleted_by: string
  deleted_at: number
}

interface PaneState {
  nodeId: string
  cwd: string
  pathInput: string
  entries: FileEntry[]
  selected: string[]
  loading: boolean
}

interface TransferJob {
  id: string
  name: string
  target: string
  progress: number
  status: 'uploading' | 'done' | 'failed'
  error?: string
}

interface DragPayload {
  fromPane: 'left' | 'right'
  nodeId: string
  paths: string[]
}

function joinPath(dir: string, name: string): string {
  const sep = dir.includes('\\') ? '\\' : '/'
  if (!dir || dir === sep) return `${sep}${name}`
  return dir.endsWith(sep) ? `${dir}${name}` : `${dir}${sep}${name}`
}

function parentOf(p: string): string {
  const sep = p.includes('\\') ? '\\' : '/'
  const idx = Math.max(p.lastIndexOf('/'), p.lastIndexOf('\\'))
  if (idx <= 0) return sep
  return p.slice(0, idx)
}

function splitCrumbs(p: string): { label: string; full: string }[] {
  if (!p || p === '/') return [{ label: '/', full: '/' }]
  const isWin = p.includes('\\')
  const clean = p.replace(/\\/g, '/')
  const parts = clean.split('/').filter(Boolean)
  const out: { label: string; full: string }[] = []
  if (!isWin) {
    out.push({ label: '/', full: '/' })
    let cur = ''
    for (const part of parts) {
      cur += '/' + part
      out.push({ label: part, full: cur })
    }
  } else {
    let cur = ''
    for (const part of parts) {
      cur = cur ? `${cur}\\${part}` : part
      out.push({ label: part, full: cur })
    }
  }
  return out
}

interface DroppedFile {
  file: File
  relPath: string
}

async function readEntryFiles(entry: FileSystemEntry, prefix = ''): Promise<DroppedFile[]> {
  if (entry.isFile) {
    return new Promise((resolve) => {
      ;(entry as FileSystemFileEntry).file(
        (file) => resolve([{ file, relPath: prefix ? `${prefix}/${file.name}` : file.name }]),
        () => resolve([]),
      )
    })
  }
  if (entry.isDirectory) {
    const reader = (entry as FileSystemDirectoryEntry).createReader()
    const all: FileSystemEntry[] = []
    const readBatch = (): Promise<void> =>
      new Promise((resolve) => {
        reader.readEntries(
          (batch) => {
            if (batch.length === 0) resolve()
            else {
              all.push(...batch)
              readBatch().then(resolve)
            }
          },
          () => resolve(),
        )
      })
    await readBatch()
    const nextPrefix = prefix ? `${prefix}/${entry.name}` : entry.name
    const nested = await Promise.all(all.map((e) => readEntryFiles(e, nextPrefix)))
    return nested.flat()
  }
  return []
}

async function collectDroppedFiles(dt: DataTransfer): Promise<DroppedFile[]> {
  if (dt.items && dt.items.length > 0) {
    const entries: FileSystemEntry[] = []
    for (let i = 0; i < dt.items.length; i++) {
      const item = dt.items[i] as DataTransferItem & { webkitGetAsEntry?: () => FileSystemEntry | null }
      const entry = item.webkitGetAsEntry?.()
      if (entry) entries.push(entry)
    }
    if (entries.length > 0) {
      const nested = await Promise.all(entries.map((e) => readEntryFiles(e)))
      return nested.flat()
    }
  }
  const files: DroppedFile[] = []
  for (let i = 0; i < dt.files.length; i++) {
    const f = dt.files[i]
    files.push({ file: f, relPath: f.name })
  }
  return files
}

export function FilesView({
  toast,
  skin,
}: {
  toast: (m: string, err?: boolean) => void
  skin: 'white' | 'black'
}) {
  const { t } = useI18n()
  const [dualPane, setDualPane] = useState(() => (typeof window !== 'undefined' ? window.innerWidth >= 1024 : true))
  const [activePane, setActivePane] = useState<'left' | 'right'>('left')
  const [showHidden, setShowHidden] = useState(true)
  const [nodes, setNodes] = useState<NodeSummary[]>([
    { id: 'local', name: 'local', is_local: true, public_ip: '127.0.0.1', status: 'online', latency_ms: 0 },
  ])

  const [panes, setPanes] = useState<{ left: PaneState; right: PaneState }>({
    left: { nodeId: getActiveNodeId(), cwd: '', pathInput: '', entries: [], selected: [], loading: false },
    right: { nodeId: getActiveNodeId(), cwd: '/opt/panel', pathInput: '/opt/panel', entries: [], selected: [], loading: false },
  })

  const dragRef = useRef<DragPayload | null>(null)
  const [dropHover, setDropHover] = useState<{ pane: 'left' | 'right'; dir: string; external: boolean } | null>(null)
  const [transfers, setTransfers] = useState<TransferJob[]>([])

  const [ctxMenu, setCtxMenu] = useState<{ x: number; y: number; pane: 'left' | 'right'; entry: FileEntry } | null>(null)

  const [trashMode, setTrashMode] = useState(false)
  const [trashItems, setTrashItems] = useState<TrashItem[]>([])
  const [openTabs, setOpenTabs] = useState<{ path: string; name: string; content: string; dirty: boolean; nodeId: string; readOnly?: boolean }[]>([])
  const [activeTabKey, setActiveTabKey] = useState('')
  const [editorExpanded, setEditorExpanded] = useState(false)

  const [searchOpen, setSearchOpen] = useState(false)
  const [searchQ, setSearchQ] = useState('')
  const [searchResults, setSearchResults] = useState<SearchMatch[]>([])

  const [newModal, setNewModal] = useState<{ pane: 'left' | 'right'; isFile: boolean } | null>(null)
  const [newName, setNewName] = useState('')

  const [renameModal, setRenameModal] = useState<{ pane: 'left' | 'right'; entry: FileEntry; val: string } | null>(null)
  const [chmodEntry, setChmodEntry] = useState<{ pane: 'left' | 'right'; entry: FileEntry } | null>(null)
  const [chmodVal, setChmodVal] = useState('0755')
  const [chmodRec, setChmodRec] = useState(false)
  const [chownEntry, setChownEntry] = useState<{ pane: 'left' | 'right'; entry: FileEntry } | null>(null)
  const [chownOwner, setChownOwner] = useState('')
  const [chownGroup, setChownGroup] = useState('')
  const [chownRec, setChownRec] = useState(false)
  const [trashOverwrite, setTrashOverwrite] = useState(false)

  const [remoteModal, setRemoteModal] = useState(false)
  const [remoteUrl, setRemoteUrl] = useState('')
  const [snapsModal, setSnapsModal] = useState<SnapshotItem[] | null>(null)
  const [delTarget, setDelTarget] = useState<{ pane: 'left' | 'right'; paths: string[]; label: string } | null>(null)

  const [termOpen, setTermOpen] = useState(false)
  const termContainerRef = useRef<HTMLDivElement>(null)
  const termInstanceRef = useRef<Terminal | null>(null)
  const skinRef = useRef(skin)
  skinRef.current = skin
  const { confirm, confirmDialog } = useConfirmDialog()
  const uploadLeftRef = useRef<HTMLInputElement>(null)
  const uploadRightRef = useRef<HTMLInputElement>(null)

  const loadPane = async (paneKey: 'left' | 'right', targetPath?: string, nodeOverride?: string) => {
    const cur = panes[paneKey]
    const nId = nodeOverride ?? cur.nodeId
    const p = targetPath !== undefined ? targetPath : cur.cwd
    setPanes((prev) => ({ ...prev, [paneKey]: { ...prev[paneKey], loading: true, nodeId: nId } }))
    try {
      const q = new URLSearchParams()
      if (p) q.set('path', p)
      q.set('hidden', showHidden ? '1' : '0')
      const res = await api<{ path: string; items: FileEntry[] }>(`/api/v1/files/list?${q.toString()}`, { nodeId: nId, silentError: true })
      const resolvedPath = res.path || p || '/'
      setPanes((prev) => ({
        ...prev,
        [paneKey]: {
          nodeId: nId,
          cwd: resolvedPath,
          pathInput: resolvedPath,
          entries: res.items || [],
          selected: [],
          loading: false,
        },
      }))
    } catch (e) {
      if (p && p !== '/') {
        try {
          const fallback = await api<{ path: string; items: FileEntry[] }>(`/api/v1/files/list?path=/&hidden=${showHidden ? '1' : '0'}`, {
            nodeId: nId,
            silentError: true,
          })
          setPanes((prev) => ({
            ...prev,
            [paneKey]: {
              nodeId: nId,
              cwd: fallback.path || '/',
              pathInput: fallback.path || '/',
              entries: fallback.items || [],
              selected: [],
              loading: false,
            },
          }))
          return
        } catch {
          // ignore
        }
      }
      setPanes((prev) => ({ ...prev, [paneKey]: { ...prev[paneKey], loading: false } }))
      toast(e instanceof Error ? e.message : String(e), true)
    }
  }

  const refreshBoth = () => {
    loadPane('left')
    if (dualPane) loadPane('right')
  }

  useEffect(() => {
    api<NodeSummary[]>('/api/v1/nodes', { nodeId: 'local', silentError: true })
      .then((nl) => {
        if (Array.isArray(nl) && nl.length > 0) setNodes(nl)
      })
      .catch(() => {})
    const jumpPath = sessionStorage.getItem('panel:files-jump-path')
    if (jumpPath) {
      sessionStorage.removeItem('panel:files-jump-path')
      loadPane('left', jumpPath)
    } else {
      loadPane('left', '')
    }
    loadPane('right', '/opt/panel')
    const onTaskDone = () => refreshBoth()
    const onGlobalNode = (ev: Event) => {
      const nid = (ev as CustomEvent<string>).detail || 'local'
      loadPane('left', '', nid)
    }
    const onNodesUpdated = (ev: Event) => {
      const list = (ev as CustomEvent<NodeSummary[]>).detail
      if (Array.isArray(list) && list.length > 0) setNodes(list)
    }
    const closeCtx = () => setCtxMenu(null)
    window.addEventListener('panel:task-finished', onTaskDone)
    window.addEventListener('panel:node-changed', onGlobalNode)
    window.addEventListener('panel:nodes-updated', onNodesUpdated)
    window.addEventListener('click', closeCtx)
    return () => {
      window.removeEventListener('panel:task-finished', onTaskDone)
      window.removeEventListener('panel:node-changed', onGlobalNode)
      window.removeEventListener('panel:nodes-updated', onNodesUpdated)
      window.removeEventListener('click', closeCtx)
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [showHidden])

  useEffect(() => {
    if (!termOpen || !termContainerRef.current) return
    const termNodeId = panes[activePane].nodeId
    const cwdForTerm = panes[activePane].cwd || '/'
    const term = new Terminal({
      fontSize: 12,
      fontFamily: 'ui-monospace, Consolas, monospace',
      theme: skinRef.current === 'black' ? { background: '#09090b', foreground: '#fafafa' } : { background: '#ffffff', foreground: '#09090b', cursor: '#09090b' },
    })
    termInstanceRef.current = term
    const fit = new FitAddon()
    term.loadAddon(fit)
    term.open(termContainerRef.current)
    fit.fit()

    const ws = new WebSocket(wsURL(`/ws/v1/ssh/terminal?cwd=${encodeURIComponent(cwdForTerm)}`, termNodeId))
    ws.binaryType = 'arraybuffer'
    ws.onopen = () => {
      ws.send(JSON.stringify({ type: 'resize', cols: term.cols, rows: term.rows }))
    }
    ws.onmessage = (ev) => {
      if (ev.data instanceof ArrayBuffer) term.write(new Uint8Array(ev.data))
      else term.write(String(ev.data))
    }
    term.onData((d) => {
      if (ws.readyState === WebSocket.OPEN) ws.send(d)
    })
    const onResize = () => {
      fit.fit()
      if (ws.readyState === WebSocket.OPEN) {
        ws.send(JSON.stringify({ type: 'resize', cols: term.cols, rows: term.rows }))
      }
    }
    window.addEventListener('resize', onResize)
    return () => {
      window.removeEventListener('resize', onResize)
      ws.close()
      termInstanceRef.current = null
      term.dispose()
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [termOpen, panes[activePane].nodeId])

  useEffect(() => {
    if (!termInstanceRef.current) return
    termInstanceRef.current.options.theme =
      skin === 'black' ? { background: '#09090b', foreground: '#fafafa' } : { background: '#ffffff', foreground: '#09090b', cursor: '#09090b' }
  }, [skin])

  const uploadDroppedFiles = async (paneKey: 'left' | 'right', targetDir: string, items: DroppedFile[]) => {
    const nodeId = panes[paneKey].nodeId
    let okCount = 0
    for (const item of items) {
      const id = `up_${Date.now()}_${Math.random().toString(36).slice(2, 7)}`
      setTransfers((prev) => [{ id, name: item.relPath, target: `${targetDir}`, progress: 0, status: 'uploading' }, ...prev.slice(0, 19)])
      try {
        await new Promise<void>((resolve, reject) => {
          const xhr = new XMLHttpRequest()
          xhr.open('POST', '/api/v1/files/upload')
          xhr.withCredentials = true
          xhr.setRequestHeader('X-Node-ID', nodeId)
          xhr.upload.onprogress = (ev) => {
            if (ev.lengthComputable) {
              const pct = Math.min(99, Math.round((ev.loaded / ev.total) * 100))
              setTransfers((prev) => prev.map((j) => (j.id === id ? { ...j, progress: pct } : j)))
            }
          }
          xhr.onload = () => {
            if (xhr.status >= 200 && xhr.status < 300) resolve()
            else reject(new Error(xhr.responseText || `HTTP ${xhr.status}`))
          }
          xhr.onerror = () => reject(new Error('network error'))
          const fd = new FormData()
          fd.append('dir', targetDir)
          fd.append('rel_path', item.relPath)
          fd.append('file', item.file)
          xhr.send(fd)
        })
        okCount++
        setTransfers((prev) => prev.map((j) => (j.id === id ? { ...j, progress: 100, status: 'done' } : j)))
      } catch (e) {
        const msg = e instanceof Error ? e.message : String(e)
        setTransfers((prev) => prev.map((j) => (j.id === id ? { ...j, status: 'failed', error: msg } : j)))
        toast(t('上传失败 {name}: {msg}', 'Upload failed {name}: {msg}', { name: item.relPath, msg }), true)
      }
    }
    if (okCount > 0) {
      toast(t('已上传 {n} 个文件至 {dir}', 'Uploaded {n} file(s) to {dir}', { n: okCount, dir: targetDir }))
      loadPane(paneKey, panes[paneKey].cwd)
    }
  }

  const transferBetweenPanes = async (
    payload: DragPayload,
    toPane: 'left' | 'right',
    destDir: string,
    moveMode: boolean,
  ) => {
    const destNodeId = panes[toPane].nodeId
    if (payload.fromPane === toPane && payload.nodeId === destNodeId) {
      const cleanPaths = payload.paths.filter((p) => parentOf(p) !== destDir && p !== destDir)
      if (cleanPaths.length === 0) return
      await api('/api/v1/files/move', { method: 'POST', nodeId: destNodeId, body: JSON.stringify({ paths: cleanPaths, dest_dir: destDir }) })
      toast(t('已移动 {n} 项到 {dir}', 'Moved {n} item(s) to {dir}', { n: cleanPaths.length, dir: destDir }))
      loadPane(toPane, panes[toPane].cwd)
      return
    }
    if (payload.nodeId === destNodeId) {
      const endpoint = moveMode ? '/api/v1/files/move' : '/api/v1/files/copy'
      await api(endpoint, { method: 'POST', nodeId: destNodeId, body: JSON.stringify({ paths: payload.paths, dest_dir: destDir }) })
      toast(
        moveMode
          ? t('已移动 {n} 项到 {dir}', 'Moved {n} item(s) to {dir}', { n: payload.paths.length, dir: destDir })
          : t('已复制 {n} 项到 {dir}', 'Copied {n} item(s) to {dir}', { n: payload.paths.length, dir: destDir }),
      )
      loadPane('left', panes.left.cwd)
      loadPane('right', panes.right.cwd)
      return
    }
    for (const srcPath of payload.paths) {
      const name = srcPath.split(/[\\/]/).pop() || 'file'
      await api('/api/v1/files/transfer-node', {
        method: 'POST',
        nodeId: payload.nodeId,
        body: JSON.stringify({
          source_path: srcPath,
          target_node_id: destNodeId,
          dest_path: joinPath(destDir, name),
        }),
      })
    }
    toast(t('已跨节点传输 {n} 项至 {node}:{dir}', 'Transferred {n} item(s) to {node}:{dir}', { n: payload.paths.length, node: destNodeId, dir: destDir }))
    loadPane(toPane, panes[toPane].cwd)
  }

  const handlePaneDrop = async (e: React.DragEvent, toPane: 'left' | 'right', targetDir: string) => {
    e.preventDefault()
    e.stopPropagation()
    setDropHover(null)

    const payload = dragRef.current
    dragRef.current = null
    if (payload && payload.paths.length > 0) {
      await transferBetweenPanes(payload, toPane, targetDir, e.shiftKey)
      return
    }

    if (e.dataTransfer && (e.dataTransfer.files?.length > 0 || e.dataTransfer.items?.length > 0)) {
      const dropped = await collectDroppedFiles(e.dataTransfer)
      if (dropped.length > 0) {
        await uploadDroppedFiles(toPane, targetDir, dropped)
      }
    }
  }

  const openFile = async (paneKey: 'left' | 'right', entry: FileEntry) => {
    const nodeId = panes[paneKey].nodeId
    if (entry.is_dir) {
      loadPane(paneKey, entry.path)
      return
    }
    const tabKey = `${nodeId}::${entry.path}`
    const existing = openTabs.find((t) => `${t.nodeId}::${t.path}` === tabKey)
    if (existing) {
      setActiveTabKey(tabKey)
      return
    }
    let res: { content: string; size?: number; truncated?: boolean }
    let readOnly = false
    try {
      res = await api<{ content: string; size?: number; truncated?: boolean }>(`/api/v1/files/content?path=${encodeURIComponent(entry.path)}`, { nodeId, silentError: true })
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err)
      if (!/4\s*MiB|limit/i.test(msg) && entry.size <= 4 * 1024 * 1024) {
        toast(msg, true)
        return
      }
      res = await api<{ content: string; size?: number; truncated?: boolean }>(`/api/v1/files/content?path=${encodeURIComponent(entry.path)}&tail=500`, { nodeId })
      readOnly = true
      toast(t('文件超过 4 MiB，已切换为末尾 500 行只读预览', 'File > 4 MiB; loaded tail 500 lines (read-only)'))
    }
    setOpenTabs((prev) => [...prev, { path: entry.path, name: entry.name, content: res.content, dirty: false, nodeId, readOnly }])
    setActiveTabKey(tabKey)
  }

  const activeTab = openTabs.find((t) => `${t.nodeId}::${t.path}` === activeTabKey)
  const saveActiveTab = async () => {
    if (!activeTab) return
    if (activeTab.readOnly) {
      toast(t('大文件末尾预览为只读模式，禁止直接保存', 'Tail preview is read-only; saving disabled'), true)
      return
    }
    await api('/api/v1/files/content', {
      method: 'PUT',
      nodeId: activeTab.nodeId,
      body: JSON.stringify({ path: activeTab.path, content: activeTab.content }),
    })
    setOpenTabs((tabs) => tabs.map((t) => (`${t.nodeId}::${t.path}` === `${activeTab.nodeId}::${activeTab.path}` ? { ...t, dirty: false } : t)))
    toast(t('已保存 {name} (历史快照已归档)', 'Saved {name} (snapshot archived)', { name: activeTab.name }))
  }

  const loadTrash = async () => {
    const items = await api<TrashItem[]>('/api/v1/files/trash', { nodeId: panes[activePane].nodeId })
    setTrashItems(items || [])
  }

  const renderPane = (paneKey: 'left' | 'right') => {
    const st = panes[paneKey]
    const otherPane: 'left' | 'right' = paneKey === 'left' ? 'right' : 'left'
    const isActive = activePane === paneKey
    const isHoverPane = dropHover?.pane === paneKey && dropHover.dir === st.cwd
    const uploadRef = paneKey === 'left' ? uploadLeftRef : uploadRightRef
    const crumbs = splitCrumbs(st.cwd)

    return (
      <Card
        className={`flex-1 min-h-[320px] md:min-h-0 flex flex-col bg-[var(--bg-elevated)] border rounded-2xl overflow-hidden shadow-xs p-0 gap-0 transition-colors relative ${
          isActive ? 'border-[var(--text)]' : 'border-[var(--border)]'
        }`}
        style={
          isHoverPane
            ? { outline: '2px dashed var(--text)', outlineOffset: '-2px', background: 'var(--surface)' }
            : undefined
        }
        onClick={() => setActivePane(paneKey)}
        onDragOver={(e) => {
          e.preventDefault()
          e.stopPropagation()
          const ext = e.dataTransfer.types.includes('Files') && !dragRef.current
          if (dropHover?.pane !== paneKey || dropHover?.dir !== st.cwd || dropHover?.external !== ext) {
            setDropHover({ pane: paneKey, dir: st.cwd, external: ext })
          }
        }}
        onDragLeave={(e) => {
          if (!e.currentTarget.contains(e.relatedTarget as Node)) {
            setDropHover((cur) => (cur?.pane === paneKey ? null : cur))
          }
        }}
        onDrop={(e) => handlePaneDrop(e, paneKey, st.cwd)}
      >
        {/* Pane Header */}
        <div className="shrink-0 px-3 py-2 border-b border-[var(--border)] bg-[var(--surface-2)]/70 flex flex-wrap items-center justify-between gap-1.5">
          <div className="flex items-center gap-2 min-w-0">
            <span className="mono text-[11px] font-semibold whitespace-nowrap">
              {isActive ? '●' : '○'} {paneKey === 'left' ? t('本地 / 左侧', 'Left Pane') : t('右侧栏', 'Right Pane')}
            </span>
            <div className="w-36 sm:w-44">
              <HeroSelect
                size="sm"
                value={st.nodeId}
                onChange={(nid) => loadPane(paneKey, paneKey === 'left' ? '' : '/opt/panel', nid)}
                options={nodes.map((n) => ({ value: n.id, label: n.name }))}
              />
            </div>
          </div>
          <div className="flex flex-wrap items-center gap-1">
            {dualPane && st.selected.length > 0 && (
              <Button
                size="sm"
                variant="primary"
                onPress={() =>
                  transferBetweenPanes({ fromPane: paneKey, nodeId: st.nodeId, paths: st.selected }, otherPane, panes[otherPane].cwd, false)
                }
              >
                {paneKey === 'left' ? (
                  <>
                    {t('复制到右栏', 'Copy to Right')} <ArrowRight className="w-3 h-3" />
                  </>
                ) : (
                  <>
                    <ArrowLeft className="w-3 h-3" /> {t('复制到左栏', 'Copy to Left')}
                  </>
                )}
              </Button>
            )}
            <Button
              size="sm"
              variant="outline"
              onPress={() => {
                setNewName('')
                setNewModal({ pane: paneKey, isFile: true })
              }}
            >
              <Plus className="w-3 h-3" /> {t('文件')}
            </Button>
            <Button
              size="sm"
              variant="outline"
              onPress={() => {
                setNewName('')
                setNewModal({ pane: paneKey, isFile: false })
              }}
            >
              {t('目录', 'Folder')}
            </Button>
            <Button size="sm" variant="outline" onPress={() => uploadRef.current?.click()}>
              <Upload className="w-3 h-3" /> {t('上传')}
            </Button>
            <input
              ref={uploadRef}
              type="file"
              multiple
              className="hidden"
              onChange={async (e) => {
                const fl = e.target.files
                if (!fl || fl.length === 0) return
                const list: DroppedFile[] = Array.from(fl).map((file) => ({ file, relPath: file.name }))
                await uploadDroppedFiles(paneKey, st.cwd, list)
                e.target.value = ''
              }}
            />
            <Button size="sm" variant="outline" isIconOnly onPress={() => loadPane(paneKey, st.cwd)} aria-label={t('刷新')}>
              <RefreshCw className={`w-3 h-3 ${st.loading ? 'animate-spin' : ''}`} />
            </Button>
          </div>
        </div>

        {/* Breadcrumbs + Path Input */}
        <div className="shrink-0 px-3 py-1.5 border-b border-[var(--border)] flex flex-wrap items-center gap-1.5 bg-[var(--bg)]">
          <Button size="sm" variant="outline" className="mono h-6 min-w-0 px-2" onPress={() => loadPane(paneKey, parentOf(st.cwd))}>
            ..
          </Button>
          <div className="flex flex-wrap items-center gap-0.5 text-[11px] mono">
            {crumbs.map((c, idx) => (
              <React.Fragment key={c.full}>
                {idx > 1 && <span className="text-[var(--text-subtle)]">/</span>}
                <button
                  className={`px-1.5 py-0.5 rounded hover:bg-[var(--surface-hover)] cursor-pointer ${
                    dropHover?.pane === paneKey && dropHover.dir === c.full ? 'bg-[var(--accent)] text-[var(--accent-fg)]' : ''
                  }`}
                  onClick={() => loadPane(paneKey, c.full)}
                  onDragOver={(e) => {
                    e.preventDefault()
                    e.stopPropagation()
                    setDropHover({ pane: paneKey, dir: c.full, external: false })
                  }}
                  onDrop={(e) => handlePaneDrop(e, paneKey, c.full)}
                >
                  {c.label}
                </button>
              </React.Fragment>
            ))}
          </div>
          <Input
            className="mono h-6 text-[11px] flex-1 min-w-[120px]"
            value={st.pathInput}
            onChange={(e) => setPanes((prev) => ({ ...prev, [paneKey]: { ...prev[paneKey], pathInput: e.target.value } }))}
            onKeyDown={(e) => {
              if (e.key === 'Enter') loadPane(paneKey, st.pathInput.trim())
            }}
          />
        </div>

        {/* Batch Selection Bar */}
        {st.selected.length > 0 && (
          <div className="shrink-0 px-3 py-1.5 border-b border-[var(--border)] bg-[var(--surface)] flex flex-wrap items-center justify-between gap-1 text-[11px] mono">
            <span>{t('已选 {n} 项', '{n} selected', { n: st.selected.length })}</span>
            <div className="flex gap-1.5">
              <Button
                size="sm"
                variant="outline"
                onPress={async () => {
                  const dest = joinPath(st.cwd, `archive_${Math.floor(Date.now() / 1000)}.tar.gz`)
                  await api('/api/v1/files/compress', { method: 'POST', nodeId: st.nodeId, body: JSON.stringify({ paths: st.selected, dest }) })
                  toast(t('已打包至 {dest}', 'Archived to {dest}', { dest }))
                  loadPane(paneKey, st.cwd)
                }}
              >
                {t('打包 .tar.gz', 'Archive .tar.gz')}
              </Button>
              <Button
                size="sm"
                variant="outline"
                onPress={() => setDelTarget({ pane: paneKey, paths: st.selected, label: `${st.selected.length} ${t('项文件/目录', 'items')}` })}
              >
                {t('批量删除', 'Delete Selected')}
              </Button>
              <Button size="sm" variant="outline" onPress={() => setPanes((prev) => ({ ...prev, [paneKey]: { ...prev[paneKey], selected: [] } }))}>
                {t('取消')}
              </Button>
            </div>
          </div>
        )}

        {/* File Table — Fills Remaining Pane Height */}
        <div className="flex-1 min-h-0 overflow-auto">
          <table className="panel-table">
            <thead>
              <tr>
                <th className="w-7">
                  <input
                    type="checkbox"
                    checked={st.entries.length > 0 && st.selected.length === st.entries.length}
                    onChange={(e) =>
                      setPanes((prev) => ({
                        ...prev,
                        [paneKey]: { ...prev[paneKey], selected: e.target.checked ? st.entries.map((x) => x.path) : [] },
                      }))
                    }
                  />
                </th>
                <th>{t('名称', 'Name')}</th>
                <th className="hidden sm:table-cell">{t('权限', 'Perm')}</th>
                <th>{t('大小', 'Size')}</th>
                <th className="text-right">{t('操作')}</th>
              </tr>
            </thead>
            <tbody>
              {st.entries.length === 0 && (
                <tr>
                  <td colSpan={5} className="text-center text-[var(--text-subtle)] py-12 mono text-[11px]">
                    {t('目录为空 — 可直接从桌面拖入文件或文件夹上传到此处', 'Empty directory — drag and drop files or folders here to upload')}
                  </td>
                </tr>
              )}
              {st.entries.map((en) => {
                const isFolderDrop = en.is_dir && dropHover?.pane === paneKey && dropHover.dir === en.path
                return (
                  <tr
                    key={en.path}
                    draggable
                    style={isFolderDrop ? { outline: '1.5px dashed var(--text)', background: 'var(--surface-hover)' } : undefined}
                    onDragStart={(e) => {
                      const paths = st.selected.includes(en.path) ? st.selected : [en.path]
                      dragRef.current = { fromPane: paneKey, nodeId: st.nodeId, paths }
                      e.dataTransfer.effectAllowed = 'copyMove'
                      e.dataTransfer.setData('text/plain', en.name)
                    }}
                    onDragEnd={() => {
                      dragRef.current = null
                      setDropHover(null)
                    }}
                    onDragOver={(e) => {
                      if (!en.is_dir) return
                      e.preventDefault()
                      e.stopPropagation()
                      const ext = e.dataTransfer.types.includes('Files') && !dragRef.current
                      setDropHover({ pane: paneKey, dir: en.path, external: ext })
                    }}
                    onDrop={(e) => {
                      if (!en.is_dir) return
                      handlePaneDrop(e, paneKey, en.path)
                    }}
                    onContextMenu={(e) => {
                      e.preventDefault()
                      setActivePane(paneKey)
                      setCtxMenu({ x: e.clientX, y: e.clientY, pane: paneKey, entry: en })
                    }}
                  >
                    <td>
                      <input
                        type="checkbox"
                        checked={st.selected.includes(en.path)}
                        onChange={(e) =>
                          setPanes((prev) => ({
                            ...prev,
                            [paneKey]: {
                              ...prev[paneKey],
                              selected: e.target.checked
                                ? [...prev[paneKey].selected, en.path]
                                : prev[paneKey].selected.filter((p) => p !== en.path),
                            },
                          }))
                        }
                      />
                    </td>
                    <td>
                      <button
                        className="flex items-center gap-1.5 mono font-medium hover:underline cursor-pointer text-left"
                        onClick={() => openFile(paneKey, en)}
                      >
                        {en.is_dir ? <Folder className="w-3.5 h-3.5 shrink-0" /> : <FileText className="w-3.5 h-3.5 shrink-0 text-[var(--text-muted)]" />}
                        <span className="truncate max-w-[140px] sm:max-w-[220px]">{en.name}</span>
                      </button>
                    </td>
                    <td className="hidden sm:table-cell">
                      <button
                        className="mono text-[11px] text-[var(--text-muted)] hover:text-[var(--text)] cursor-pointer"
                        onClick={() => {
                          setChmodEntry({ pane: paneKey, entry: en })
                          setChmodVal(en.perm || '0755')
                        }}
                      >
                        {en.perm}
                      </button>
                    </td>
                    <td className="mono text-[11px] text-[var(--text-muted)]">{en.is_dir ? '-' : fmtBytes(en.size)}</td>
                    <td className="text-right whitespace-nowrap">
                      <div className="inline-flex items-center gap-1">
                        <Button size="sm" variant="outline" onPress={() => setRenameModal({ pane: paneKey, entry: en, val: en.name })}>
                          {t('改名', 'Rename')}
                        </Button>
                        {!en.is_dir && (
                          <a
                            className="panel-btn panel-btn-sm"
                            href={downloadURL(`/api/v1/files/download?path=${encodeURIComponent(en.path)}`, panes[paneKey].nodeId)}
                            download={en.name}
                          >
                            {t('下载')}
                          </a>
                        )}
                        <Button size="sm" variant="outline" onPress={() => setDelTarget({ pane: paneKey, paths: [en.path], label: en.name })}>
                          {t('删除')}
                        </Button>
                      </div>
                    </td>
                  </tr>
                )
              })}
            </tbody>
          </table>
        </div>

        {dropHover?.pane === paneKey && (
          <div className="pointer-events-none shrink-0 px-3 py-1 bg-[var(--accent)] text-[var(--accent-fg)] mono text-[11px] text-center">
            {dropHover.external
              ? t('释放鼠标上传文件/目录到 {dir}', 'Drop to upload into {dir}', { dir: dropHover.dir })
              : t('释放执行移动/复制 (按住 Shift 为移动) → {dir}', 'Drop to copy/move (hold Shift to move) → {dir}', { dir: dropHover.dir })}
          </div>
        )}
      </Card>
    )
  }

  return (
    <PageShell>
      {/* Top FTP Toolbar */}
      <Card className="shrink-0 bg-[var(--bg-elevated)] border border-[var(--border)] rounded-2xl p-2.5 flex flex-row flex-wrap items-center justify-between gap-2 shadow-xs">
        <div className="flex flex-wrap items-center gap-2">
          <HeroTabs
            value={dualPane ? 'dual' : 'single'}
            onChange={(k) => setDualPane(k === 'dual')}
            items={[
              {
                key: 'dual',
                label: (
                  <>
                    <Columns2 className="w-3 h-3" /> {t('FTP 双栏', 'Dual Pane')}
                  </>
                ),
              },
              {
                key: 'single',
                label: (
                  <>
                    <Square className="w-3 h-3" /> {t('单栏', 'Single')}
                  </>
                ),
              },
            ]}
          />
          {['/', '/root', '/opt/panel', '/var/log'].map((bm) => (
            <button
              key={bm}
              className="cursor-pointer"
              onClick={() => {
                setTrashMode(false)
                loadPane(activePane, bm)
              }}
            >
              <Chip size="sm" variant="soft" className="mono hover:bg-[var(--surface-hover)]">
                {bm}
              </Chip>
            </button>
          ))}
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <Button size="sm" variant="outline" onPress={() => setSearchOpen(true)}>
            <Search className="w-3 h-3" /> {t('搜索 / Grep', 'Search / Grep')}
          </Button>
          <div className="h-7 px-2.5 rounded-lg border border-[var(--border)] bg-[var(--bg-elevated)] flex items-center">
            <HeroCheckbox checked={showHidden} onChange={setShowHidden} label=".dotfiles" />
          </div>
          <Button size="sm" variant="outline" onPress={() => setRemoteModal(true)}>
            {t('远程拉取', 'Remote Fetch')}
          </Button>
          <Button
            size="sm"
            variant={trashMode ? 'primary' : 'outline'}
            onPress={() => {
              if (!trashMode) loadTrash()
              setTrashMode((v) => !v)
            }}
          >
            <Trash2 className="w-3 h-3" /> {t('回收站', 'Trash')}
          </Button>
          <Button size="sm" variant={termOpen ? 'primary' : 'outline'} onPress={() => setTermOpen((v) => !v)}>
            <TermIcon className="w-3 h-3" /> {t('内嵌终端', 'Terminal')}
          </Button>
        </div>
      </Card>

      {/* Main Workspace: Trash OR Full-Height FTP Panes */}
      {trashMode ? (
        <ViewportCard
          header={
            <>
              <span className="font-semibold text-[12px]">{t('面板回收站', 'Panel Trash')}</span>
              <div className="flex flex-wrap items-center gap-2">
                <HeroCheckbox
                  checked={trashOverwrite}
                  onChange={setTrashOverwrite}
                  label={t('还原时覆盖同名目标', 'Overwrite on restore')}
                />
                <Button
                  size="sm"
                  variant="outline"
                  onPress={() => {
                    confirm({
                      title: t('清空回收站', 'Empty Trash'),
                      message: t('确认彻底清空当前节点回收站中的全部文件？此操作不可撤销。', 'Permanently empty all items in trash on this node?'),
                      danger: true,
                      onConfirm: async () => {
                        await api('/api/v1/files/trash', { method: 'DELETE', confirm: true, nodeId: panes[activePane].nodeId })
                        toast(t('回收站已清空', 'Trash emptied'))
                        loadTrash()
                      },
                    })
                  }}
                >
                  {t('清空回收站', 'Empty Trash')}
                </Button>
              </div>
            </>
          }
        >
          <div className="table-wrap">
            <table className="panel-table">
              <thead>
                <tr>
                  <th>{t('原路径', 'Original Path')}</th>
                  <th>{t('体积', 'Size')}</th>
                  <th>{t('删除时间', 'Deleted')}</th>
                  <th className="text-right">{t('操作')}</th>
                </tr>
              </thead>
              <tbody>
                {trashItems.length === 0 && (
                  <tr>
                    <td colSpan={4} className="text-center text-[var(--text-subtle)] py-12">
                      {t('回收站为空', 'Trash is empty')}
                    </td>
                  </tr>
                )}
                {trashItems.map((it) => (
                  <tr key={it.id}>
                    <td className="mono">{it.original_path}</td>
                    <td className="mono">{fmtBytes(it.size_bytes)}</td>
                    <td className="mono text-[var(--text-muted)]">{fmtTime(it.deleted_at)}</td>
                    <td className="text-right whitespace-nowrap">
                      <div className="inline-flex items-center gap-1.5">
                        <Button
                          size="sm"
                          variant="primary"
                          onPress={async () => {
                            await api(`/api/v1/files/trash/${it.id}/restore`, {
                              method: 'POST',
                              nodeId: panes[activePane].nodeId,
                              body: JSON.stringify({ overwrite: trashOverwrite }),
                            })
                            toast(t('已恢复原路径', 'Restored to original path'))
                            loadTrash()
                            refreshBoth()
                          }}
                        >
                          {t('还原')}
                        </Button>
                        <Button
                          size="sm"
                          variant="outline"
                          onPress={() => {
                            confirm({
                              title: t('彻底删除回收站条目', 'Delete Trash Item'),
                              message: t('确认永久删除 {path}？此操作不可恢复。', 'Permanently delete {path}?', { path: it.original_path }),
                              danger: true,
                              onConfirm: async () => {
                                await api(`/api/v1/files/trash/${it.id}`, {
                                  method: 'DELETE',
                                  confirm: true,
                                  nodeId: panes[activePane].nodeId,
                                })
                                toast(t('已彻底删除', 'Permanently deleted'))
                                loadTrash()
                              },
                            })
                          }}
                        >
                          {t('删除')}
                        </Button>
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </ViewportCard>
      ) : (
        <div className={`${activeTab && editorExpanded ? 'hidden' : 'flex-1 min-h-0 grid'} gap-3 ${dualPane ? 'grid-cols-1 xl:grid-cols-2' : 'grid-cols-1'}`}>
          {renderPane('left')}
          {dualPane && renderPane('right')}
        </div>
      )}

      {/* Multi-tab Editor */}
      {activeTab && (
        <Card className={`${editorExpanded ? 'flex-1 min-h-0' : 'shrink-0 h-[42vh] min-h-[280px]'} bg-[var(--bg-elevated)] border border-[var(--border)] rounded-2xl flex flex-col overflow-hidden p-0 gap-0 shadow-xs`}>
          <div className="flex items-center justify-between px-3 py-2 border-b border-[var(--border)] bg-[var(--surface-2)]/70 gap-2 flex-wrap">
            <div className="flex items-center gap-1 flex-wrap">
              {openTabs.map((tab) => {
                const tk = `${tab.nodeId}::${tab.path}`
                return (
                <div
                  key={tk}
                  className={`flex items-center gap-1.5 px-2.5 py-1 rounded-lg text-[11px] mono cursor-pointer ${
                    tk === activeTabKey ? 'bg-[var(--accent-bg)] text-[var(--accent-fg)]' : 'panel-badge'
                  }`}
                  onClick={() => setActiveTabKey(tk)}
                >
                  <span>
                    {tab.name}
                    {tab.readOnly ? ' (RO)' : tab.dirty ? ' *' : ''}
                  </span>
                  <span
                    className="opacity-70 hover:opacity-100"
                    onClick={(e) => {
                      e.stopPropagation()
                      const rest = openTabs.filter((x) => `${x.nodeId}::${x.path}` !== tk)
                      setOpenTabs(rest)
                      if (rest.length === 0) setEditorExpanded(false)
                      if (activeTabKey === tk) setActiveTabKey(rest[0] ? `${rest[0].nodeId}::${rest[0].path}` : '')
                    }}
                  >
                    ×
                  </span>
                </div>
                )
              })}
            </div>
            <div className="flex items-center gap-1.5">
              <Button size="sm" variant="outline" onPress={() => setEditorExpanded((v) => !v)}>
                {editorExpanded ? t('收起编辑', 'Collapse') : t('展开编辑', 'Expand')}
              </Button>
              <Button
                size="sm"
                variant="outline"
                onPress={async () => {
                  const snaps = await api<SnapshotItem[]>(`/api/v1/snapshots?path=${encodeURIComponent(activeTab.path)}`, { nodeId: activeTab.nodeId })
                  setSnapsModal(snaps || [])
                }}
              >
                {t('历史快照 (5)', 'Snapshots (5)')}
              </Button>
              <Button size="sm" variant="primary" isDisabled={!!activeTab.readOnly} onPress={saveActiveTab}>
                {activeTab.readOnly ? t('只读预览', 'Read-Only') : t('保存 (Ctrl+S)', 'Save (Ctrl+S)')}
              </Button>
            </div>
          </div>
          <TextArea
            spellCheck={false}
            readOnly={!!activeTab.readOnly}
            className="flex-1 w-full h-full min-h-0 p-3.5 bg-[var(--bg)] text-[var(--text)] mono text-[12px] leading-relaxed border-0 rounded-none resize-none shadow-none outline-none"
            value={activeTab.content}
            onKeyDown={(e) => {
              if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 's') {
                e.preventDefault()
                saveActiveTab()
              }
            }}
            onChange={(e) => {
              if (activeTab.readOnly) return
              const v = e.target.value
              setOpenTabs((tabs) => tabs.map((t) => (`${t.nodeId}::${t.path}` === activeTabKey ? { ...t, content: v, dirty: true } : t)))
            }}
          />
        </Card>
      )}

      {/* FTP Transfer Queue */}
      {transfers.length > 0 && (
        <Card className="shrink-0 bg-[var(--bg-elevated)] border border-[var(--border)] rounded-2xl p-2.5 space-y-1.5 shadow-xs">
          <div className="flex items-center justify-between text-[11px] font-semibold">
            <span>{t('FTP 传输队列', 'Transfer Queue')}</span>
            <Button size="sm" variant="outline" onPress={() => setTransfers([])}>
              {t('清空队列', 'Clear Queue')}
            </Button>
          </div>
          <div className="space-y-1 max-h-28 overflow-y-auto">
            {transfers.map((tr) => (
              <div key={tr.id} className="panel-surface px-2.5 py-1 flex items-center justify-between gap-3 mono text-[11px]">
                <span className="truncate flex-1">
                  {tr.name} → {tr.target}
                </span>
                <HeroProgress value={tr.progress} ariaLabel={tr.name} className="w-20 sm:w-28 shrink-0" />
                <span className="shrink-0">{tr.status === 'done' ? t('完成', 'Done') : tr.status === 'failed' ? t('失败', 'Failed') : `${tr.progress}%`}</span>
              </div>
            ))}
          </div>
        </Card>
      )}

      {/* Inline Bottom Terminal */}
      {termOpen && (
        <Card className="shrink-0 bg-[var(--bg-elevated)] border border-[var(--border)] rounded-2xl overflow-hidden p-0 gap-0 shadow-xs">
          <div className="px-3 py-1.5 border-b border-[var(--border)] flex items-center justify-between text-[11px] mono bg-[var(--surface-2)]">
            <span>{t('终端', 'Terminal')} · {panes[activePane].cwd || '/'}</span>
            <Button size="sm" variant="outline" onPress={() => setTermOpen(false)}>
              {t('收起', 'Collapse')}
            </Button>
          </div>
          <div ref={termContainerRef} className="h-52 w-full p-1" />
        </Card>
      )}

      {/* Right-Click Context Menu */}
      {ctxMenu && (
        <div
          className="fixed z-50 panel-card py-1 w-44 shadow-md text-[12px]"
          style={{ left: Math.min(ctxMenu.x, Math.max(8, window.innerWidth - 188)), top: Math.min(ctxMenu.y, Math.max(8, window.innerHeight - 280)) }}
          onClick={(e) => e.stopPropagation()}
        >
          <button
            className="w-full text-left px-3 py-1.5 hover:bg-[var(--surface-hover)] cursor-pointer"
            onClick={() => {
              openFile(ctxMenu.pane, ctxMenu.entry)
              setCtxMenu(null)
            }}
          >
            {ctxMenu.entry.is_dir ? t('打开目录', 'Open Folder') : t('编辑文本', 'Edit Text')}
          </button>
          <button
            className="w-full text-left px-3 py-1.5 hover:bg-[var(--surface-hover)] cursor-pointer"
            onClick={() => {
              setRenameModal({ pane: ctxMenu.pane, entry: ctxMenu.entry, val: ctxMenu.entry.name })
              setCtxMenu(null)
            }}
          >
            {t('重命名', 'Rename')}
          </button>
          {dualPane && (
            <button
              className="w-full text-left px-3 py-1.5 hover:bg-[var(--surface-hover)] cursor-pointer"
              onClick={() => {
                const other: 'left' | 'right' = ctxMenu.pane === 'left' ? 'right' : 'left'
                transferBetweenPanes(
                  { fromPane: ctxMenu.pane, nodeId: panes[ctxMenu.pane].nodeId, paths: [ctxMenu.entry.path] },
                  other,
                  panes[other].cwd,
                  false,
                )
                setCtxMenu(null)
              }}
            >
              {t('复制到对侧栏', 'Copy to Other Pane')}
            </button>
          )}
          <button
            className="w-full text-left px-3 py-1.5 hover:bg-[var(--surface-hover)] cursor-pointer"
            onClick={() => {
              setChmodEntry({ pane: ctxMenu.pane, entry: ctxMenu.entry })
              setChmodVal(ctxMenu.entry.perm || '0755')
              setCtxMenu(null)
            }}
          >
            {t('修改权限 (chmod)', 'Permissions (chmod)')}
          </button>
          <button
            className="w-full text-left px-3 py-1.5 hover:bg-[var(--surface-hover)] cursor-pointer"
            onClick={() => {
              setChownEntry({ pane: ctxMenu.pane, entry: ctxMenu.entry })
              setChownOwner('')
              setChownGroup('')
              setChownRec(false)
              setCtxMenu(null)
            }}
          >
            {t('修改所有者 (chown)', 'Owner (chown)')}
          </button>
          {!ctxMenu.entry.is_dir && (ctxMenu.entry.name.endsWith('.tar.gz') || ctxMenu.entry.name.endsWith('.zip')) && (
            <button
              className="w-full text-left px-3 py-1.5 hover:bg-[var(--surface-hover)] cursor-pointer"
              onClick={async () => {
                const p = ctxMenu.pane
                await api('/api/v1/files/extract', {
                  method: 'POST',
                  nodeId: panes[p].nodeId,
                  body: JSON.stringify({ archive: ctxMenu.entry.path, dest_dir: panes[p].cwd }),
                })
                toast(t('解压完成', 'Extracted'))
                loadPane(p, panes[p].cwd)
                setCtxMenu(null)
              }}
            >
              {t('解压到当前目录', 'Extract Here')}
            </button>
          )}
          <button
            className="w-full text-left px-3 py-1.5 hover:bg-[var(--surface-hover)] cursor-pointer"
            onClick={() => {
              setDelTarget({ pane: ctxMenu.pane, paths: [ctxMenu.entry.path], label: ctxMenu.entry.name })
              setCtxMenu(null)
            }}
          >
            {t('删除至回收站', 'Move to Trash')}
          </button>
        </div>
      )}

      {searchOpen && (
        <Modal title={`${t('搜索 / Grep', 'Search / Grep')} · ${panes[activePane].cwd}`} onClose={() => setSearchOpen(false)} widthClass="max-w-xl">
          <div className="space-y-3">
            <div className="flex gap-2">
              <Input className="mono h-8 flex-1" placeholder={t('输入文件名或关键词...', 'Filename or pattern...')} value={searchQ} onChange={(e) => setSearchQ(e.target.value)} />
              <Button
                size="sm"
                variant="primary"
                onPress={async () => {
                  const p = panes[activePane]
                  const res = await api<SearchMatch[]>(
                    `/api/v1/files/search?path=${encodeURIComponent(p.cwd)}&q=${encodeURIComponent(searchQ)}`,
                    { nodeId: p.nodeId },
                  )
                  setSearchResults(res || [])
                }}
              >
                {t('搜索', 'Search')}
              </Button>
            </div>
            <div className="max-h-72 overflow-y-auto space-y-1">
              {searchResults.map((m, i) => (
                <div key={i} className="panel-surface p-2 text-[11px] mono">
                  <div className="font-semibold">
                    {m.path}
                    {m.line ? `:${m.line}` : ''}
                  </div>
                  {m.snippet && <div className="text-[var(--text-muted)] truncate">{m.snippet}</div>}
                </div>
              ))}
            </div>
          </div>
        </Modal>
      )}

      {newModal && (
        <Modal title={newModal.isFile ? t('新建空文件', 'New File') : t('新建目录', 'New Folder')} onClose={() => setNewModal(null)} widthClass="max-w-sm">
          <div className="space-y-3">
            <Input
              className="mono h-8 w-full"
              placeholder={newModal.isFile ? 'example.conf' : 'my-dir'}
              value={newName}
              onChange={(e) => setNewName(e.target.value)}
              autoFocus
            />
            <div className="flex justify-end gap-2">
              <Button size="sm" variant="outline" onPress={() => setNewModal(null)}>
                {t('取消')}
              </Button>
              <Button
                size="sm"
                variant="primary"
                onPress={async () => {
                  const p = panes[newModal.pane]
                  await api('/api/v1/files/mkdir', {
                    method: 'POST',
                    nodeId: p.nodeId,
                    body: JSON.stringify({ path: joinPath(p.cwd, newName.trim()), is_file: newModal.isFile }),
                  })
                  toast(t('创建成功', 'Created'))
                  setNewModal(null)
                  loadPane(newModal.pane, p.cwd)
                }}
              >
                {t('确定', 'Create')}
              </Button>
            </div>
          </div>
        </Modal>
      )}

      {renameModal && (
        <Modal title={`${t('重命名', 'Rename')} · ${renameModal.entry.name}`} onClose={() => setRenameModal(null)} widthClass="max-w-sm">
          <div className="space-y-3">
            <Input className="mono h-8 w-full" value={renameModal.val} onChange={(e) => setRenameModal({ ...renameModal, val: e.target.value })} autoFocus />
            <div className="flex justify-end gap-2">
              <Button size="sm" variant="outline" onPress={() => setRenameModal(null)}>
                {t('取消')}
              </Button>
              <Button
                size="sm"
                variant="primary"
                onPress={async () => {
                  const p = panes[renameModal.pane]
                  const newPath = joinPath(parentOf(renameModal.entry.path), renameModal.val.trim())
                  await api('/api/v1/files/rename', {
                    method: 'POST',
                    nodeId: p.nodeId,
                    body: JSON.stringify({ old_path: renameModal.entry.path, new_path: newPath }),
                  })
                  toast(t('已重命名', 'Renamed'))
                  setRenameModal(null)
                  loadPane(renameModal.pane, p.cwd)
                }}
              >
                {t('确认')}
              </Button>
            </div>
          </div>
        </Modal>
      )}

      {chmodEntry && (
        <Modal title={`${t('修改权限', 'Permissions')} · ${chmodEntry.entry.name}`} onClose={() => setChmodEntry(null)} widthClass="max-w-sm">
          <div className="space-y-3">
            <Input className="mono h-8 w-full" value={chmodVal} onChange={(e) => setChmodVal(e.target.value)} placeholder="0755" />
            <HeroCheckbox checked={chmodRec} onChange={setChmodRec} label={t('递归应用到子目录与文件 (-R)', 'Apply recursively (-R)')} />
            <div className="flex justify-end gap-2">
              <Button size="sm" variant="outline" onPress={() => setChmodEntry(null)}>
                {t('取消')}
              </Button>
              <Button
                size="sm"
                variant="primary"
                onPress={async () => {
                  const p = panes[chmodEntry.pane]
                  await api('/api/v1/files/chmod', {
                    method: 'POST',
                    nodeId: p.nodeId,
                    body: JSON.stringify({ path: chmodEntry.entry.path, mode: chmodVal, recursive: chmodRec }),
                  })
                  toast(t('权限已更新', 'Permissions updated'))
                  setChmodEntry(null)
                  loadPane(chmodEntry.pane, p.cwd)
                }}
              >
                {t('应用', 'Apply')}
              </Button>
            </div>
          </div>
        </Modal>
      )}

      {chownEntry && (
        <Modal title={`${t('修改所有者', 'Change Owner')} · ${chownEntry.entry.name}`} onClose={() => setChownEntry(null)} widthClass="max-w-sm">
          <div className="space-y-3">
            <Input className="mono h-8 w-full" value={chownOwner} onChange={(e) => setChownOwner(e.target.value)} placeholder={t('用户 / UID e.g. www-data', 'Owner / UID e.g. www-data')} />
            <Input className="mono h-8 w-full" value={chownGroup} onChange={(e) => setChownGroup(e.target.value)} placeholder={t('用户组 / GID (可选)', 'Group / GID (optional)')} />
            <HeroCheckbox checked={chownRec} onChange={setChownRec} label={t('递归应用到子目录与文件 (-R)', 'Apply recursively (-R)')} />
            <div className="flex justify-end gap-2">
              <Button size="sm" variant="outline" onPress={() => setChownEntry(null)}>
                {t('取消')}
              </Button>
              <Button
                size="sm"
                variant="primary"
                onPress={async () => {
                  const p = panes[chownEntry.pane]
                  await api('/api/v1/files/chown', {
                    method: 'POST',
                    nodeId: p.nodeId,
                    body: JSON.stringify({
                      path: chownEntry.entry.path,
                      owner: chownOwner.trim(),
                      group: chownGroup.trim(),
                      recursive: chownRec,
                    }),
                  })
                  toast(t('所有者已更新', 'Owner updated'))
                  setChownEntry(null)
                  loadPane(chownEntry.pane, p.cwd)
                }}
              >
                {t('应用', 'Apply')}
              </Button>
            </div>
          </div>
        </Modal>
      )}

      {remoteModal && (
        <Modal title={t('远程拉取 URL / Git 仓库到 {dir}', 'Remote Fetch URL / Git to {dir}', { dir: panes[activePane].cwd })} onClose={() => setRemoteModal(false)} widthClass="max-w-md">
          <div className="space-y-3">
            <Input
              className="mono h-8 w-full"
              placeholder={t('https://github.com/user/repo.git 或安装包直链', 'https://github.com/user/repo.git or file URL')}
              value={remoteUrl}
              onChange={(e) => setRemoteUrl(e.target.value)}
            />
            <div className="flex justify-end gap-2">
              <Button size="sm" variant="outline" onPress={() => setRemoteModal(false)}>
                {t('取消')}
              </Button>
              <Button
                size="sm"
                variant="primary"
                onPress={async () => {
                  const p = panes[activePane]
                  await api('/api/v1/files/remote-download', {
                    method: 'POST',
                    nodeId: p.nodeId,
                    body: JSON.stringify({ url: remoteUrl.trim(), dest_dir: p.cwd }),
                  })
                  toast(t('已提交后台拉取任务', 'Remote download task started'))
                  setRemoteModal(false)
                }}
              >
                {t('开始拉取', 'Start Download')}
              </Button>
            </div>
          </div>
        </Modal>
      )}

      {snapsModal && (
        <Modal title={t('配置文件历史快照 (最近 5 次)', 'Config Snapshots (Latest 5)')} onClose={() => setSnapsModal(null)} widthClass="max-w-xl">
          <div className="space-y-2.5">
            {snapsModal.length === 0 && <div className="text-[12px] text-[var(--text-subtle)]">{t('暂无历史快照', 'No snapshots')}</div>}
            {snapsModal.map((sp) => (
              <div key={sp.id} className="panel-surface p-2.5 space-y-2">
                <div className="flex items-center justify-between text-[11px] mono">
                  <span>
                    {fmtTime(sp.created_at)} · by {sp.created_by}
                  </span>
                  <Button
                    size="sm"
                    variant="primary"
                    onPress={() => {
                      confirm({
                        title: t('回滚文件快照', 'Rollback Snapshot'),
                        message: t('确认将该文件回滚到 {time} 的历史快照？未保存修改将被覆盖。', 'Rollback file to snapshot from {time}?', { time: fmtTime(sp.created_at) }),
                        danger: true,
                        onConfirm: async () => {
                          await api('/api/v1/snapshots/rollback', { method: 'POST', nodeId: activeTab?.nodeId, body: JSON.stringify({ id: sp.id }) })
                          setOpenTabs((tabs) => tabs.map((t) => (`${t.nodeId}::${t.path}` === activeTabKey ? { ...t, content: sp.content, dirty: false, readOnly: false } : t)))
                          toast(t('已回滚至该快照版本', 'Rolled back to snapshot'))
                          setSnapsModal(null)
                        },
                      })
                    }}
                  >
                    {t('回滚此版本', 'Rollback')}
                  </Button>
                </div>
                <pre className="mono text-[10px] bg-[var(--bg)] border border-[var(--border)] rounded p-2 max-h-28 overflow-auto">
                  {sp.content.slice(0, 600)}
                </pre>
              </div>
            ))}
          </div>
        </Modal>
      )}

      <ConfirmDialog
        open={!!delTarget}
        title={t('移入回收站', 'Move to Trash')}
        message={t('将 "{label}" 移入面板回收站？', 'Move "{label}" to panel trash?', { label: delTarget?.label || '' })}
        onCancel={() => setDelTarget(null)}
        onConfirm={async () => {
          if (!delTarget) return
          const p = panes[delTarget.pane]
          await api('/api/v1/files/delete', { method: 'POST', confirm: true, nodeId: p.nodeId, body: JSON.stringify({ paths: delTarget.paths, permanent: false }) })
          toast(t('已移入回收站', 'Moved to trash'))
          setDelTarget(null)
          loadPane(delTarget.pane, p.cwd)
        }}
      />
      {confirmDialog}
    </PageShell>
  )
}
