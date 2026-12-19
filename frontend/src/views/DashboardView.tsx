import { useEffect, useRef, useState } from 'react'
import { Card } from '@heroui/react'
import { Activity, Box, Cpu, Globe, HardDrive, MemoryStick, Network, CalendarClock, ShieldCheck } from 'lucide-react'
import { api, fmtBps, fmtBytes, getCached, wsURL } from '../lib/api'
import { useActiveNodeId } from '../hooks/useVisibilityInterval'
import { useI18n } from '../lib/i18n'
import { navigateTo } from '../lib/nav'
import { HeroProgress, HeroTabs, PageShell, StatusDot, ViewportCard } from '../components/UiPrimitives'
import { NavKey } from '../components/Shell'

interface Sample {
  ts: number
  cpu_pct: number
  mem_pct: number
  mem_used_bytes: number
  mem_total_bytes: number
  load1: number
  load5: number
  load15: number
  net_rx_bps: number
  net_tx_bps: number
  disk_read_bps: number
  disk_write_bps: number
}

interface TopProc {
  pid: number
  name: string
  user: string
  cpu_pct: number
  rss: number
}

interface Overview {
  hostname: string
  os: string
  platform: string
  kernel: string
  arch: string
  uptime_text: string
  cpu_cores: number
  disk_used: number
  disk_total: number
  disk_pct: number
  swap_active: boolean
  swap_label: string
  latest: Sample
  series: Sample[]
  top_processes: TopProc[]
}

function drawDualLineChart(
  canvas: HTMLCanvasElement | null,
  series: Sample[],
  getA: (s: Sample) => number,
  getB: (s: Sample) => number,
  fixedMax?: number,
  skin?: 'white' | 'black',
) {
  if (!canvas) return
  const ctx = canvas.getContext('2d')
  if (!ctx) return
  const rect = canvas.getBoundingClientRect()
  const w = Math.max(240, Math.floor(rect.width))
  const h = Math.max(140, Math.floor(rect.height))
  const dpr = window.devicePixelRatio || 1
  if (canvas.width !== w * dpr || canvas.height !== h * dpr) {
    canvas.width = w * dpr
    canvas.height = h * dpr
  }
  ctx.setTransform(dpr, 0, 0, dpr, 0, 0)
  ctx.clearRect(0, 0, w, h)

  const fg = skin === 'black' ? '#fafafa' : '#09090b'
  const muted = skin === 'black' ? '#71717a' : '#71717a'
  const grid = skin === 'black' ? '#27272a' : '#e4e4e7'

  const padL = 42
  const padR = 10
  const padT = 10
  const padB = 18
  const pw = w - padL - padR
  const ph = h - padT - padB

  const pts = series.slice(-60)
  let maxVal = fixedMax || 100
  if (!fixedMax) {
    maxVal = 1024
    for (const s of pts) {
      maxVal = Math.max(maxVal, getA(s) * 1.15, getB(s) * 1.15)
    }
  }

  ctx.strokeStyle = grid
  ctx.lineWidth = 1
  ctx.fillStyle = muted
  ctx.font = '10px ui-monospace, monospace'
  ctx.textAlign = 'right'
  ctx.textBaseline = 'middle'

  for (let i = 0; i <= 4; i++) {
    const ratio = i / 4
    const y = padT + ph * ratio
    ctx.beginPath()
    ctx.moveTo(padL, y)
    ctx.lineTo(w - padR, y)
    ctx.stroke()
    const val = maxVal * (1 - ratio)
    const label = fixedMax ? `${Math.round(val)}%` : val >= 1024 * 1024 ? `${(val / 1048576).toFixed(1)}M` : `${Math.round(val / 1024)}K`
    ctx.fillText(label, padL - 6, y)
  }

  if (pts.length < 2) return

  const plot = (getter: (s: Sample) => number, dashed: boolean) => {
    ctx.save()
    ctx.strokeStyle = fg
    ctx.lineWidth = 1.6
    ctx.setLineDash(dashed ? [4, 3] : [])
    ctx.beginPath()
    pts.forEach((s, idx) => {
      const x = padL + (idx / Math.max(1, pts.length - 1)) * pw
      const v = Math.min(maxVal, Math.max(0, getter(s)))
      const y = padT + ph - (v / maxVal) * ph
      if (idx === 0) ctx.moveTo(x, y)
      else ctx.lineTo(x, y)
    })
    ctx.stroke()
    ctx.restore()
  }

  plot(getB, true)
  plot(getA, false)
}

export function DashboardView({
  skin,
  onNavigate,
}: {
  skin: 'white' | 'black'
  onNavigate: (nav: NavKey) => void
}) {
  const { t } = useI18n()
  const activeNodeId = useActiveNodeId()
  const cachedOv = getCached<Overview>('/api/v1/metrics/overview')
  const [ov, setOv] = useState<Overview | null>(() => cachedOv ?? null)
  const [range, setRange] = useState<'live' | '1h' | '6h' | '24h' | '7d'>('live')
  const [series, setSeries] = useState<Sample[]>(() => cachedOv?.series || [])
  const [summary, setSummary] = useState({ containersRunning: 0, containersTotal: 0, sites: 0, forwards: 0, fwOn: false, crons: 0 })
  const [trafficSum, setTrafficSum] = useState<{
    counted_bytes: number
    limit_bytes: number
    used_pct: number
    rx_bytes: number
    tx_bytes: number
    config: { enabled: boolean; reset_day: number }
  } | null>(null)

  const cpuCanvasRef = useRef<HTMLCanvasElement>(null)
  const netCanvasRef = useRef<HTMLCanvasElement>(null)

  const loadAll = async () => {
    try {
      const data = await api<Overview>('/api/v1/metrics/overview')
      setOv(data)
      if (range === 'live') {
        setSeries(data.series || [])
      }
      Promise.allSettled([
        api<{ items?: { state: string }[] }>('/api/v1/docker/containers'),
        api<{ items?: unknown[] }>('/api/v1/websites'),
        api<unknown[]>('/api/v1/forwards'),
        api<{ enabled: boolean }>('/api/v1/firewall/status'),
        api<unknown[]>('/api/v1/crons'),
        api<{ counted_bytes: number; limit_bytes: number; used_pct: number; rx_bytes: number; tx_bytes: number; config: { enabled: boolean; reset_day: number } }>('/api/v1/network/traffic', { silentError: true }),
      ]).then(([dc, ws, fw, fwall, cr, tr]) => {
        const cItems = dc.status === 'fulfilled' && Array.isArray(dc.value.items) ? dc.value.items : []
        setSummary({
          containersRunning: cItems.filter((c) => c.state === 'running').length,
          containersTotal: cItems.length,
          sites: ws.status === 'fulfilled' && Array.isArray(ws.value.items) ? ws.value.items.length : 0,
          forwards: fw.status === 'fulfilled' && Array.isArray(fw.value) ? fw.value.length : 0,
          fwOn: fwall.status === 'fulfilled' ? !!fwall.value.enabled : false,
          crons: cr.status === 'fulfilled' && Array.isArray(cr.value) ? cr.value.length : 0,
        })
        if (tr.status === 'fulfilled' && tr.value) {
          setTrafficSum(tr.value)
        }
      })
    } catch {
      // ignore initial fail
    }
  }

  useEffect(() => {
    loadAll()
    const onNodeChange = () => loadAll()
    window.addEventListener('panel:node-changed', onNodeChange)
    return () => window.removeEventListener('panel:node-changed', onNodeChange)
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [])

  useEffect(() => {
    let cancelled = false
    setSeries([])
    if (range === 'live') {
      const ws = new WebSocket(wsURL('/ws/v1/metrics/live', activeNodeId))
      ws.onmessage = (ev) => {
        if (cancelled) return
        try {
          const sample = JSON.parse(ev.data) as Sample
          setOv((prev) => (prev ? { ...prev, latest: sample } : prev))
          setSeries((prev) => [...prev.slice(-59), sample])
        } catch {
          // ignore
        }
      }
      return () => {
        cancelled = true
        ws.close()
      }
    } else {
      api<Sample[]>(`/api/v1/metrics/history?range=${range}`, { nodeId: activeNodeId }).then((rows) => {
        if (!cancelled && Array.isArray(rows)) setSeries(rows)
      })
      return () => {
        cancelled = true
      }
    }
  }, [range, activeNodeId])

  useEffect(() => {
    const drawAll = () => {
      drawDualLineChart(cpuCanvasRef.current, series, (s) => s.cpu_pct, (s) => s.mem_pct, 100, skin)
      drawDualLineChart(netCanvasRef.current, series, (s) => s.net_tx_bps, (s) => s.net_rx_bps, undefined, skin)
    }
    drawAll()
    window.addEventListener('resize', drawAll)
    return () => window.removeEventListener('resize', drawAll)
  }, [series, skin])

  const latest = ov?.latest

  return (
    <PageShell className="overflow-y-auto md:overflow-hidden">
      {/* 4 KPI Cards */}
      <div className="shrink-0 grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3">
        <Card className="bg-[var(--bg-elevated)] border border-[var(--border)] rounded-2xl p-3.5 space-y-2 shadow-xs">
          <div className="flex items-center justify-between text-[11px] text-[var(--text-muted)]">
            <span className="flex items-center gap-1.5 font-medium">
              <Cpu className="w-3.5 h-3.5" /> CPU
            </span>
            <span className="mono">{ov?.cpu_cores || 0} vCPU</span>
          </div>
          <div className="text-[22px] font-semibold mono leading-none tracking-tight">{(latest?.cpu_pct ?? 0).toFixed(1)}%</div>
          <HeroProgress value={latest?.cpu_pct || 0} ariaLabel="CPU Usage" />
        </Card>

        <Card className="bg-[var(--bg-elevated)] border border-[var(--border)] rounded-2xl p-3.5 space-y-2 shadow-xs">
          <div className="flex items-center justify-between text-[11px] text-[var(--text-muted)]">
            <span className="flex items-center gap-1.5 font-medium">
              <MemoryStick className="w-3.5 h-3.5" /> {t('内存', 'Memory')}
            </span>
            <span className="mono">
              {fmtBytes(latest?.mem_used_bytes)} / {fmtBytes(latest?.mem_total_bytes)}
            </span>
          </div>
          <div className="text-[22px] font-semibold mono leading-none tracking-tight">{(latest?.mem_pct ?? 0).toFixed(1)}%</div>
          <HeroProgress value={latest?.mem_pct || 0} ariaLabel="Memory Usage" />
        </Card>

        <Card className="bg-[var(--bg-elevated)] border border-[var(--border)] rounded-2xl p-3.5 space-y-2 shadow-xs">
          <div className="flex items-center justify-between text-[11px] text-[var(--text-muted)]">
            <span className="flex items-center gap-1.5 font-medium">
              <Activity className="w-3.5 h-3.5" /> {t('负载 (1/5/15)', 'Load (1/5/15)')}
            </span>
            <span className="mono">CORES {ov?.cpu_cores || 0}</span>
          </div>
          <div className="text-[22px] font-semibold mono leading-none tracking-tight">{(latest?.load1 ?? 0).toFixed(2)}</div>
          <div className="text-[11px] text-[var(--text-muted)] mono">
            {(latest?.load1 ?? 0).toFixed(2)} / {(latest?.load5 ?? 0).toFixed(2)} / {(latest?.load15 ?? 0).toFixed(2)}
          </div>
        </Card>

        <Card className="bg-[var(--bg-elevated)] border border-[var(--border)] rounded-2xl p-3.5 space-y-2 shadow-xs">
          <div className="flex items-center justify-between text-[11px] text-[var(--text-muted)]">
            <span className="flex items-center gap-1.5 font-medium">
              <HardDrive className="w-3.5 h-3.5" /> {t('磁盘 /', 'Disk /')}
            </span>
            <span className="mono">
              {fmtBytes(ov?.disk_used)} / {fmtBytes(ov?.disk_total)}
            </span>
          </div>
          <div className="flex items-baseline justify-between">
            <span className="text-[22px] font-semibold mono leading-none tracking-tight">{(ov?.disk_pct ?? 0).toFixed(1)}%</span>
            <button
              className="mono text-[11px] text-[var(--text-muted)] hover:text-[var(--text)] cursor-pointer underline"
              onClick={() => onNavigate('disks')}
            >
              {ov?.swap_active ? ov.swap_label : '[!] Swap 0B'}
            </button>
          </div>
          <HeroProgress value={ov?.disk_pct || 0} ariaLabel="Disk Usage" />
        </Card>
      </div>

      {/* Charts */}
      <div className="shrink-0 grid grid-cols-1 lg:grid-cols-2 gap-3">
        <Card className="bg-[var(--bg-elevated)] border border-[var(--border)] rounded-2xl p-3.5 shadow-xs">
          <div className="flex flex-wrap items-center justify-between gap-2 mb-2.5">
            <div className="flex items-center gap-2 text-[12px] font-semibold">
              <span>{t('CPU / 内存趋势', 'CPU / Memory Trend')}</span>
              <span className="mono text-[11px] font-normal text-[var(--text-subtle)]">— CPU · -- MEM</span>
            </div>
            <HeroTabs
              value={range}
              onChange={(k) => setRange(k as typeof range)}
              items={(['live', '1h', '6h', '24h', '7d'] as const).map((r) => ({
                key: r,
                label: <span className="mono uppercase text-[11px]">{r}</span>,
              }))}
            />
          </div>
          <canvas ref={cpuCanvasRef} className="w-full h-36 sm:h-40 block" />
        </Card>

        <Card className="bg-[var(--bg-elevated)] border border-[var(--border)] rounded-2xl p-3.5 shadow-xs">
          <div className="flex items-center justify-between mb-2.5 h-9">
            <div className="flex items-center gap-2 text-[12px] font-semibold">
              <span>{t('网络吞吐', 'Network Throughput')}</span>
              <span className="mono text-[11px] font-normal text-[var(--text-subtle)]">— TX · -- RX</span>
            </div>
            <div className="mono text-[11px] text-[var(--text-muted)]">
              RX {fmtBps(latest?.net_rx_bps)} · TX {fmtBps(latest?.net_tx_bps)}
            </div>
          </div>
          <canvas ref={netCanvasRef} className="w-full h-36 sm:h-40 block" />
        </Card>
      </div>

      {/* Module Status Strip */}
      <div className="shrink-0 grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-6 gap-3">
        <Card
          onClick={() => navigateTo('network', 'traffic')}
          className="bg-[var(--bg-elevated)] border border-[var(--border)] hover:border-[var(--border-strong)] rounded-2xl p-3 text-left transition-colors cursor-pointer shadow-xs"
        >
          <div className="flex items-center justify-between text-[11px] text-[var(--text-muted)]">
            <span>{t('本月流量', 'Monthly Traffic')}</span>
            <span className="mono text-[10px]">
              {trafficSum?.config?.enabled ? `${trafficSum.used_pct.toFixed(0)}%` : `R${trafficSum?.config?.reset_day || 1}`}
            </span>
          </div>
          <div className="text-[14px] font-semibold mono mt-1 truncate">
            {fmtBytes((trafficSum?.rx_bytes || 0) + (trafficSum?.tx_bytes || 0))}
          </div>
          {trafficSum?.config?.enabled && (
            <HeroProgress value={trafficSum.used_pct} ariaLabel="Monthly Quota" className="mt-1.5" />
          )}
        </Card>
        <Card
          onClick={() => onNavigate('containers')}
          className="bg-[var(--bg-elevated)] border border-[var(--border)] hover:border-[var(--border-strong)] rounded-2xl p-3 text-left transition-colors cursor-pointer shadow-xs"
        >
          <div className="flex items-center justify-between text-[11px] text-[var(--text-muted)]">
            <span>{t('容器运行', 'Containers')}</span>
            <Box className="w-3.5 h-3.5" />
          </div>
          <div className="text-[15px] font-semibold mono mt-1">
            {summary.containersRunning}/{summary.containersTotal}
          </div>
        </Card>
        <Card
          onClick={() => onNavigate('websites')}
          className="bg-[var(--bg-elevated)] border border-[var(--border)] hover:border-[var(--border-strong)] rounded-2xl p-3 text-left transition-colors cursor-pointer shadow-xs"
        >
          <div className="flex items-center justify-between text-[11px] text-[var(--text-muted)]">
            <span>{t('站点数量', 'Websites')}</span>
            <Globe className="w-3.5 h-3.5" />
          </div>
          <div className="text-[15px] font-semibold mono mt-1">{summary.sites}</div>
        </Card>
        <Card
          onClick={() => navigateTo('network', 'forward')}
          className="bg-[var(--bg-elevated)] border border-[var(--border)] hover:border-[var(--border-strong)] rounded-2xl p-3 text-left transition-colors cursor-pointer shadow-xs"
        >
          <div className="flex items-center justify-between text-[11px] text-[var(--text-muted)]">
            <span>{t('端口转发', 'Port Forwards')}</span>
            <Network className="w-3.5 h-3.5" />
          </div>
          <div className="text-[15px] font-semibold mono mt-1">{summary.forwards} {t('条', '')}</div>
        </Card>
        <Card
          onClick={() => navigateTo('network', 'firewall')}
          className="bg-[var(--bg-elevated)] border border-[var(--border)] hover:border-[var(--border-strong)] rounded-2xl p-3 text-left transition-colors cursor-pointer shadow-xs"
        >
          <div className="flex items-center justify-between text-[11px] text-[var(--text-muted)]">
            <span>{t('主机防火墙', 'Firewall')}</span>
            <ShieldCheck className="w-3.5 h-3.5" />
          </div>
          <div className="text-[15px] font-semibold mono mt-1 flex items-center gap-2">
            <StatusDot ok={summary.fwOn} />
            {summary.fwOn ? t('运行中', 'Active') : t('已关闭', 'Disabled')}
          </div>
        </Card>
        <Card
          onClick={() => onNavigate('crons')}
          className="bg-[var(--bg-elevated)] border border-[var(--border)] hover:border-[var(--border-strong)] rounded-2xl p-3 text-left transition-colors cursor-pointer shadow-xs"
        >
          <div className="flex items-center justify-between text-[11px] text-[var(--text-muted)]">
            <span>{t('计划任务', 'Cron Jobs')}</span>
            <CalendarClock className="w-3.5 h-3.5" />
          </div>
          <div className="text-[15px] font-semibold mono mt-1">{summary.crons} {t('项', '')}</div>
        </Card>
      </div>

      {/* Top Processes — Fills Remaining Viewport Height */}
      <ViewportCard
        className="min-h-[180px]"
        header={
          <>
            <span className="font-semibold text-[12px]">{t('Top 进程占用', 'Top Processes')}</span>
            <button className="text-[11px] text-[var(--text-muted)] hover:text-[var(--text)] cursor-pointer" onClick={() => onNavigate('processes')}>
              {t('全部 →', 'View All →')}
            </button>
          </>
        }
      >
        <div className="table-wrap">
          <table className="panel-table">
            <thead>
              <tr>
                <th>PID</th>
                <th>{t('进程', 'Process')}</th>
                <th>{t('用户', 'User')}</th>
                <th>CPU</th>
                <th>{t('RSS 内存', 'RSS Memory')}</th>
              </tr>
            </thead>
            <tbody>
              {(ov?.top_processes || []).map((p) => (
                <tr key={p.pid}>
                  <td className="mono">{p.pid}</td>
                  <td className="mono font-medium">{p.name}</td>
                  <td className="mono text-[var(--text-muted)]">{p.user}</td>
                  <td className="mono">{p.cpu_pct.toFixed(1)}%</td>
                  <td className="mono">{fmtBytes(p.rss)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </ViewportCard>
    </PageShell>
  )
}
