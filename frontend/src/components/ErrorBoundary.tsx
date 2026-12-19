import React from 'react'
import { Button, Card } from '@heroui/react'
import { AlertTriangle, RefreshCw } from 'lucide-react'

interface ErrorBoundaryState {
  hasError: boolean
  errorMsg: string
}

export class ErrorBoundary extends React.Component<{ children: React.ReactNode }, ErrorBoundaryState> {
  state: ErrorBoundaryState = { hasError: false, errorMsg: '' }

  static getDerivedStateFromError(error: unknown): ErrorBoundaryState {
    return {
      hasError: true,
      errorMsg: error instanceof Error ? error.message : String(error),
    }
  }

  componentDidCatch(error: unknown, info: React.ErrorInfo) {
    console.error('[Panel ErrorBoundary]', error, info)
  }

  render() {
    if (!this.state.hasError) {
      return this.props.children
    }
    return (
      <div className="flex-1 min-h-[260px] flex items-center justify-center p-4">
        <Card className="max-w-md w-full bg-[var(--bg-elevated)] border border-[var(--border-strong)] rounded-2xl p-6 space-y-4 shadow-lg">
          <div className="flex items-center gap-2.5 text-[14px] font-semibold">
            <AlertTriangle className="w-4 h-4 text-amber-500 shrink-0" />
            <span>页面渲染异常 / Render Error</span>
          </div>
          <div className="mono text-[11px] text-[var(--text-muted)] bg-[var(--surface)] border border-[var(--border)] rounded-lg p-3 break-words">
            {this.state.errorMsg || 'Unexpected UI error'}
          </div>
          <div className="flex justify-end gap-2">
            <Button
              size="sm"
              variant="outline"
              onPress={() => this.setState({ hasError: false, errorMsg: '' })}
            >
              重试 / Retry
            </Button>
            <Button size="sm" variant="primary" onPress={() => window.location.reload()}>
              <RefreshCw className="w-3.5 h-3.5" />
              刷新页面 / Reload
            </Button>
          </div>
        </Card>
      </div>
    )
  }
}
