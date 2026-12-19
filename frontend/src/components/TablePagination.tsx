import { Button } from '@heroui/react'
import { ChevronLeft, ChevronRight } from 'lucide-react'
import { useI18n } from '../lib/i18n'
import { HeroSelect } from './UiPrimitives'

export function TablePagination({
  page,
  pageSize,
  total,
  onPageChange,
  onPageSizeChange,
  pageSizes = [20, 50, 100, 200],
  className = '',
}: {
  page: number
  pageSize: number
  total: number
  onPageChange: (page: number) => void
  onPageSizeChange?: (size: number) => void
  pageSizes?: number[]
  className?: string
}) {
  const { t } = useI18n()
  const safeSize = Math.max(1, pageSize)
  const totalPages = Math.max(1, Math.ceil(total / safeSize))
  const curPage = Math.min(Math.max(1, page), totalPages)

  return (
    <div className={`flex flex-wrap items-center justify-between gap-2.5 text-[11px] text-[var(--text-muted)] ${className}`}>
      <div className="mono flex items-center gap-2">
        <span>{t('共 {n} 条', '{n} total', { n: total })}</span>
        <span>·</span>
        <span>{t('第 {p}/{t} 页', 'Page {p}/{t}', { p: curPage, t: totalPages })}</span>
      </div>
      <div className="flex items-center gap-1.5">
        {onPageSizeChange && (
          <HeroSelect
            size="sm"
            ariaLabel={t('每页条数', 'Page size')}
            value={String(safeSize)}
            onChange={(v) => {
              const n = Number(v)
              if (Number.isFinite(n) && n > 0) onPageSizeChange(n)
            }}
            options={pageSizes.map((s) => ({ value: String(s), label: `${s} / page` }))}
            className="w-24"
          />
        )}
        <Button
          size="sm"
          variant="outline"
          isDisabled={curPage <= 1}
          onPress={() => onPageChange(curPage - 1)}
          aria-label={t('上一页', 'Previous page')}
          className="h-7 px-2"
        >
          <ChevronLeft className="w-3.5 h-3.5" />
          <span className="hidden sm:inline">{t('上一页', 'Prev')}</span>
        </Button>
        <Button
          size="sm"
          variant="outline"
          isDisabled={curPage >= totalPages}
          onPress={() => onPageChange(curPage + 1)}
          aria-label={t('下一页', 'Next page')}
          className="h-7 px-2"
        >
          <span className="hidden sm:inline">{t('下一页', 'Next')}</span>
          <ChevronRight className="w-3.5 h-3.5" />
        </Button>
      </div>
    </div>
  )
}
