import { useEffect, useRef, useState } from 'react'
import type { Sample } from './api'
import { Table, when } from './ui'

/** One series, one axis. Hover or arrow keys read exact values; a table view holds the same data. */
export function LineChart({ samples, value, format, title, floor }: { samples: Sample[]; value: (s: Sample) => number; format: (v: number) => string; title: string; floor: number }) {
  const box = useRef<HTMLDivElement>(null)
  const [w, setW] = useState(480)
  const [at, setAt] = useState<number | null>(null)
  useEffect(() => {
    if (!box.current) return
    const o = new ResizeObserver(([e]) => e && setW(Math.max(220, e.contentRect.width)))
    o.observe(box.current)
    return () => o.disconnect()
  }, [])
  const H = 150, L = 56, R = 10, T = 10, B = 24
  const max = Math.max(floor, ...samples.map(value)) * 1.05
  const x = (i: number) => L + (i / Math.max(1, samples.length - 1)) * (w - L - R)
  const y = (v: number) => T + (1 - v / max) * (H - T - B)
  const last = samples.at(-1), hit = at === null ? undefined : samples[Math.min(at, samples.length - 1)]
  const clock = (s: Sample) => new Date(s.ts).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: '2-digit' })
  const move = (d: number) => setAt((i) => Math.min(samples.length - 1, Math.max(0, (i ?? samples.length - 1) + d)))
  return (
    <figure className="min-w-0">
      <figcaption className="mb-1 flex justify-between gap-3 text-sm"><span className="text-soft">{title}</span>
        <span className="tabular-nums">{hit ? `${clock(hit)}  ${format(value(hit))}` : last ? `Now ${format(value(last))}` : ''}</span></figcaption>
      <div ref={box}>
        {samples.length < 2 ? <p className="grid h-[150px] place-items-center text-sm text-soft">Collecting samples from the monitor…</p> : (
          <svg width={w} height={H} role="img" tabIndex={0} aria-label={`${title}. Latest ${last ? format(value(last)) : 'none'}. Use the arrow keys to read values.`}
            onPointerMove={(e) => { const r = e.currentTarget.getBoundingClientRect(); setAt(Math.min(samples.length - 1, Math.max(0, Math.round(((e.clientX - r.left - L) / (w - L - R)) * (samples.length - 1))))) }}
            onPointerLeave={() => setAt(null)} onBlur={() => setAt(null)}
            onKeyDown={(e) => { if (e.key === 'ArrowLeft') { e.preventDefault(); move(-1) } if (e.key === 'ArrowRight') { e.preventDefault(); move(1) } }}>
            {[0, 0.5, 1].map((f) => <g key={f}><line x1={L} x2={w - R} y1={y((max / 1.05) * f)} y2={y((max / 1.05) * f)} stroke="var(--color-line)" /><text x={L - 8} y={y((max / 1.05) * f) + 4} textAnchor="end" fontSize="12" fill="var(--color-soft)">{format((max / 1.05) * f)}</text></g>)}
            <path d={samples.map((s, i) => `${i ? 'L' : 'M'}${x(i).toFixed(1)},${y(value(s)).toFixed(1)}`).join('')} fill="none" stroke="var(--color-accent)" strokeWidth="2" strokeLinejoin="round" />
            <text x={L} y={H - 6} fontSize="12" fill="var(--color-soft)">{samples[0] && clock(samples[0])}</text>
            <text x={w - R} y={H - 6} fontSize="12" textAnchor="end" fill="var(--color-soft)">{last && clock(last)}</text>
            {hit && at !== null && <g><line x1={x(at)} x2={x(at)} y1={T} y2={H - B} stroke="var(--color-soft)" /><circle cx={x(at)} cy={y(value(hit))} r="4.5" fill="var(--color-accent)" stroke="var(--color-panel)" strokeWidth="2" /></g>}
          </svg>)}
      </div>
      <details className="mt-1 text-sm"><summary className="cursor-pointer text-soft hover:text-ink">View as table</summary>
        <div className="max-h-52 overflow-y-auto"><Table label={title} head={['Time', title]}>{samples.slice(-30).reverse().map((s) => <tr key={s.ts}><td>{when(s.ts)}</td><td className="tabular-nums">{format(value(s))}</td></tr>)}</Table></div></details>
    </figure>
  )
}
