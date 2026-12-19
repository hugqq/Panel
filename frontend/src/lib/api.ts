export interface ApiEnvelope<T = unknown> {
  code: number
  data: T
  message: string
}

const NODE_STORAGE_KEY = 'panel_active_node_id'

function readStoredNodeId(): string {
  try {
    return localStorage.getItem(NODE_STORAGE_KEY) || 'local'
  } catch {
    return 'local'
  }
}

let activeNodeId = readStoredNodeId()
const responseCache = new Map<string, unknown>()

export function getActiveNodeId(): string {
  return activeNodeId
}

export function setActiveNodeId(id: string) {
  activeNodeId = id || 'local'
  try {
    localStorage.setItem(NODE_STORAGE_KEY, activeNodeId)
  } catch {
    // ignore storage errors
  }
}

export function getCached<T = unknown>(path: string, nodeId?: string): T | undefined {
  return responseCache.get(`${nodeId ?? activeNodeId}:${path}`) as T | undefined
}

export function clearApiCache() {
  responseCache.clear()
}

export class ApiError extends Error {
  code: number
  status: number
  constructor(message: string, code = -1, status = 400) {
    super(message)
    this.code = code
    this.status = status
  }
}

export interface ApiOptions extends RequestInit {
  confirm?: boolean
  nodeId?: string
  raw?: boolean
  silentError?: boolean
}

export async function api<T = unknown>(path: string, opts: ApiOptions = {}): Promise<T> {
  const headers = new Headers(opts.headers || {})
  if (!(opts.body instanceof FormData) && opts.body && !headers.has('Content-Type')) {
    headers.set('Content-Type', 'application/json')
  }
  headers.set('X-Node-ID', opts.nodeId ?? activeNodeId)
  headers.set('X-Requested-With', 'Panel')
  if (opts.confirm) {
    headers.set('X-Confirm-Action', 'true')
  }

  try {
    const res = await fetch(path, {
      ...opts,
      headers,
      credentials: 'same-origin',
    })

    if (res.status === 401 && !path.startsWith('/api/v1/auth/login') && !path.startsWith('/api/v1/auth/2fa')) {
      window.dispatchEvent(new CustomEvent('panel:unauthorized'))
    }

    if (opts.raw) {
      if (!res.ok) {
        throw new ApiError(await res.text(), res.status, res.status)
      }
      return res as unknown as T
    }

    const text = await res.text()
    let parsed: ApiEnvelope<T> | null = null
    try {
      parsed = JSON.parse(text) as ApiEnvelope<T>
    } catch {
      if (!res.ok) {
        throw new ApiError(text || res.statusText, res.status, res.status)
      }
      return text as unknown as T
    }

    if (!res.ok || (parsed && parsed.code !== 0)) {
      throw new ApiError(parsed?.message || res.statusText, parsed?.code ?? res.status, res.status)
    }

    const d = parsed.data as unknown as { id?: unknown } | null
    if (d && typeof d === 'object' && typeof d.id === 'string' && d.id.startsWith('tsk_')) {
      window.dispatchEvent(new CustomEvent('panel:task-started', { detail: parsed.data }))
    }

    const method = (opts.method || 'GET').toUpperCase()
    if (method === 'GET' && !opts.raw) {
      responseCache.set(`${opts.nodeId ?? activeNodeId}:${path}`, parsed.data)
    }

    return parsed.data
  } catch (err) {
    if (!opts.silentError) {
      const msg = err instanceof Error ? err.message : String(err)
      if (!path.startsWith('/api/v1/auth/me') || !msg.includes('authentication required')) {
        window.dispatchEvent(new CustomEvent('panel:api-error', { detail: msg }))
      }
    }
    throw err
  }
}

export function wsURL(path: string, nodeId?: string): string {
  const proto = window.location.protocol === 'https:' ? 'wss:' : 'ws:'
  const sep = path.includes('?') ? '&' : '?'
  const nid = nodeId ?? activeNodeId
  const nodeParam = nid && nid !== 'local' ? `${sep}node_id=${encodeURIComponent(nid)}` : ''
  return `${proto}//${window.location.host}${path}${nodeParam}`
}

export function downloadURL(path: string, nodeId?: string): string {
  const nid = nodeId ?? activeNodeId
  if (!nid || nid === 'local' || path.includes('node_id=')) {
    return path
  }
  const sep = path.includes('?') ? '&' : '?'
  return `${path}${sep}node_id=${encodeURIComponent(nid)}`
}

export async function copyText(text: string): Promise<boolean> {
  if (window.isSecureContext && navigator.clipboard?.writeText) {
    try {
      await navigator.clipboard.writeText(text)
      return true
    } catch {
      // fall through to legacy textarea copy
    }
  }
  const ta = document.createElement('textarea')
  ta.value = text
  ta.setAttribute('readonly', '')
  ta.style.position = 'fixed'
  ta.style.opacity = '0'
  document.body.appendChild(ta)
  ta.select()
  let ok = false
  try {
    ok = document.execCommand('copy')
  } finally {
    document.body.removeChild(ta)
  }
  return ok
}

export function fmtBytes(bytes?: number | null): string {
  const n = Number(bytes || 0)
  if (n <= 0) return '0 B'
  const units = ['B', 'KiB', 'MiB', 'GiB', 'TiB']
  const i = Math.min(units.length - 1, Math.floor(Math.log(n) / Math.log(1024)))
  const v = n / Math.pow(1024, i)
  return `${v >= 100 || i === 0 ? v.toFixed(0) : v.toFixed(1)} ${units[i]}`
}

export function fmtBps(bps?: number | null): string {
  const n = Number(bps || 0)
  if (n < 1024) return `${Math.round(n)} B/s`
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB/s`
  return `${(n / (1024 * 1024)).toFixed(2)} MB/s`
}

export function fmtTime(ts?: number | null): string {
  if (!ts) return '-'
  const d = new Date(ts * 1000)
  const pad = (x: number) => String(x).padStart(2, '0')
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())} ${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}`
}

export async function streamAIChat(
  scene: string,
  context: string,
  messages: { role: string; content: string }[],
  onDelta: (chunk: string) => void,
  onDone: () => void,
  onError: (msg: string) => void,
  opts?: { providerId?: string; signal?: AbortSignal },
) {
  try {
    const res = await fetch('/api/v1/ai/chat/stream', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-Node-ID': activeNodeId,
        'X-Requested-With': 'Panel',
      },
      credentials: 'same-origin',
      signal: opts?.signal,
      body: JSON.stringify({
        scene,
        context,
        messages,
        ...(opts?.providerId ? { provider_id: opts.providerId } : {}),
      }),
    })
    if (!res.ok || !res.body) {
      onError(await res.text())
      return
    }
    const reader = res.body.getReader()
    const dec = new TextDecoder()
    let buf = ''
    while (true) {
      const { value, done } = await reader.read()
      if (done) break
      buf += dec.decode(value, { stream: true })
      const lines = buf.split('\n')
      buf = lines.pop() || ''
      for (const rawLine of lines) {
        const line = rawLine.trim()
        if (!line.startsWith('data:')) continue
        const payload = line.slice(5).trim()
        if (payload === '[DONE]') {
          onDone()
          return
        }
        try {
          const obj = JSON.parse(payload)
          if (obj.error) {
            onError(obj.error.message || JSON.stringify(obj.error))
            return
          }
          const delta = obj.choices?.[0]?.delta?.content
          if (typeof delta === 'string') {
            onDelta(delta)
          }
        } catch {
          // ignore non-json comments
        }
      }
    }
    onDone()
  } catch (e) {
    if (e instanceof DOMException && e.name === 'AbortError') {
      return
    }
    onError(e instanceof Error ? e.message : String(e))
  }
}
