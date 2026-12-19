import { useEffect, useRef, useState } from 'react'
import { getActiveNodeId } from '../lib/api'

export function useVisibilityInterval(callback: () => void, delayMs: number | null, immediateOnVisible = true) {
  const savedCb = useRef(callback)
  savedCb.current = callback

  useEffect(() => {
    if (delayMs === null || delayMs <= 0) return
    let id: ReturnType<typeof setInterval> | null = null

    const start = () => {
      if (id !== null || document.hidden) return
      id = setInterval(() => {
        if (!document.hidden) savedCb.current()
      }, delayMs)
    }

    const stop = () => {
      if (id !== null) {
        clearInterval(id)
        id = null
      }
    }

    const onVis = () => {
      if (document.hidden) {
        stop()
      } else {
        if (immediateOnVisible) savedCb.current()
        start()
      }
    }

    if (!document.hidden) start()
    document.addEventListener('visibilitychange', onVis)
    return () => {
      stop()
      document.removeEventListener('visibilitychange', onVis)
    }
  }, [delayMs, immediateOnVisible])
}

export function useActiveNodeId(): string {
  const [nodeId, setNodeId] = useState<string>(() => getActiveNodeId())

  useEffect(() => {
    const sync = (ev: Event) => {
      const detail = (ev as CustomEvent<string | undefined>).detail
      setNodeId(detail || getActiveNodeId())
    }
    window.addEventListener('panel:node-changed', sync)
    return () => window.removeEventListener('panel:node-changed', sync)
  }, [])

  return nodeId
}
