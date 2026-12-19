import { useEffect, useRef } from 'react'
import { Terminal } from '@xterm/xterm'
import { FitAddon } from '@xterm/addon-fit'
import { wsURL } from '../lib/api'

export function XTermPanel({
  wsPath,
  skin = 'black',
  reconnectKey = 0,
  className = '',
  initialInput = '',
  onInitialSent,
  onStatusChange,
  onSocketReady,
}: {
  wsPath: string
  skin?: 'white' | 'black'
  reconnectKey?: string | number
  className?: string
  initialInput?: string
  onInitialSent?: () => void
  onStatusChange?: (status: 'connecting' | 'open' | 'closed') => void
  onSocketReady?: (send: (data: string) => void) => void
}) {
  const containerRef = useRef<HTMLDivElement>(null)
  const termRef = useRef<Terminal | null>(null)
  const skinRef = useRef(skin)
  skinRef.current = skin
  const initialRef = useRef(initialInput)
  initialRef.current = initialInput
  const onInitialRef = useRef(onInitialSent)
  onInitialRef.current = onInitialSent
  const onStatusRef = useRef(onStatusChange)
  onStatusRef.current = onStatusChange
  const onSocketReadyRef = useRef(onSocketReady)
  onSocketReadyRef.current = onSocketReady

  useEffect(() => {
    const container = containerRef.current
    if (!container) return

    const term = new Terminal({
      cursorBlink: true,
      fontSize: 13,
      fontFamily: 'ui-monospace, "Cascadia Code", Consolas, monospace',
      theme: skinRef.current === 'black'
        ? { background: '#09090b', foreground: '#f4f4f5', cursor: '#f4f4f5' }
        : { background: '#111114', foreground: '#f4f4f5', cursor: '#fafafa' },
    })
    termRef.current = term
    const fit = new FitAddon()
    term.loadAddon(fit)
    term.open(container)
    fit.fit()

    onStatusRef.current?.('connecting')
    const ws = new WebSocket(wsURL(wsPath))
    ws.binaryType = 'arraybuffer'

    const sendRaw = (data: string) => {
      if (ws.readyState === WebSocket.OPEN) {
        ws.send(data)
      }
    }

    ws.onopen = () => {
      onStatusRef.current?.('open')
      onSocketReadyRef.current?.(sendRaw)
      ws.send(JSON.stringify({ type: 'resize', cols: term.cols, rows: term.rows }))
      if (initialRef.current) {
        ws.send(initialRef.current.replace(/[\r\n]+$/g, ''))
        onInitialRef.current?.()
      }
    }
    ws.onmessage = (ev) => {
      if (ev.data instanceof ArrayBuffer) {
        term.write(new Uint8Array(ev.data))
      } else {
        term.write(String(ev.data))
      }
    }
    ws.onclose = () => {
      onStatusRef.current?.('closed')
    }
    ws.onerror = () => {
      onStatusRef.current?.('closed')
    }

    const disp = term.onData((d) => {
      sendRaw(d)
    })

    const syncSize = () => {
      try {
        fit.fit()
        if (ws.readyState === WebSocket.OPEN) {
          ws.send(JSON.stringify({ type: 'resize', cols: term.cols, rows: term.rows }))
        }
      } catch {
        // ignore transient layout errors
      }
    }
    const ro = new ResizeObserver(syncSize)
    ro.observe(container)
    window.addEventListener('resize', syncSize)

    return () => {
      disp.dispose()
      ro.disconnect()
      window.removeEventListener('resize', syncSize)
      if (ws.readyState === WebSocket.OPEN || ws.readyState === WebSocket.CONNECTING) {
        ws.close()
      }
      termRef.current = null
      term.dispose()
    }
  }, [wsPath, reconnectKey])

  useEffect(() => {
    if (!termRef.current) return
    termRef.current.options.theme = skin === 'black'
      ? { background: '#09090b', foreground: '#f4f4f5', cursor: '#f4f4f5' }
      : { background: '#111114', foreground: '#f4f4f5', cursor: '#fafafa' }
  }, [skin])

  return <div ref={containerRef} className={`w-full h-full min-h-[260px] ${className}`} />
}
