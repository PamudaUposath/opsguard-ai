import type { ReactNode } from 'react'

type Tone = 'good' | 'warn' | 'bad' | 'info' | 'mute'
const TONE: Record<Tone, [string, string]> = {
  good: ['text-good', 'M3 8.5l3.2 3L13 4.8'], warn: ['text-warn', 'M8 2.5l6 11H2zM8 6.5v3.5M8 11.8v.4'],
  bad: ['text-bad', 'M4 4l8 8M12 4l-8 8'], info: ['text-accent', 'M8 4.5V8l2.5 1.8M8 1.8a6.2 6.2 0 100 12.4A6.2 6.2 0 008 1.8'],
  mute: ['text-soft', 'M3.5 8h9'],
}
const STATUS: Record<string, [Tone, string]> = {
  healthy: ['good', 'Healthy'], degraded: ['warn', 'Degraded'], unhealthy: ['bad', 'Unhealthy'], unreachable: ['bad', 'Unreachable'],
  open: ['bad', 'Open'], resolved: ['good', 'Resolved'], critical: ['bad', 'Critical'], high: ['warn', 'High'],
  queued: ['info', 'Queued'], running: ['info', 'Running'], completed: ['good', 'Completed'], failed: ['bad', 'Failed'],
  pending: ['warn', 'Awaiting decision'], approved: ['info', 'Approved, not yet used'], expired: ['mute', 'Expired'],
  rejected: ['bad', 'Rejected'], consumed: ['good', 'Used'], succeeded: ['good', 'Verified healthy'],
  allow: ['good', 'Allowed'], deny: ['bad', 'Denied'], ok: ['good', 'OK'], error: ['bad', 'Error'],
  duplicate: ['mute', 'Repeat skipped'], limit: ['warn', 'Limit reached'], 'refused:not_offered': ['bad', 'Refused'],
}
/** Status is always icon + word; colour only reinforces it. */
export function Status({ value }: { value: string }) {
  const [tone, label] = STATUS[value] ?? (['mute', value] as [Tone, string])
  const [cls, d] = TONE[tone]
  return (
    <span className="inline-flex items-center gap-1.5 whitespace-nowrap font-medium">
      <svg viewBox="0 0 16 16" className={`size-4 shrink-0 ${cls}`} fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true"><path d={d} /></svg>
      {label}
    </span>
  )
}

export function Page({ title, intro, children, actions }: { title: string; intro?: ReactNode; children: ReactNode; actions?: ReactNode }) {
  return (
    <>
      <header className="mb-6 flex flex-wrap items-end justify-between gap-4">
        <div className="min-w-0"><h1 className="text-2xl font-semibold tracking-tight">{title}</h1>{intro && <p className="mt-1 max-w-[70ch] text-soft">{intro}</p>}</div>
        {actions}
      </header>
      <div className="grid gap-6">{children}</div>
    </>
  )
}
export function Panel({ title, children, aside }: { title?: ReactNode; children: ReactNode; aside?: ReactNode }) {
  return (
    <section className="min-w-0 rounded-lg border border-line bg-panel p-4 sm:p-5">
      {title && <div className="mb-3 flex flex-wrap items-center justify-between gap-2"><h2 className="text-base font-semibold">{title}</h2>{aside}</div>}
      {children}
    </section>
  )
}
export function Button({ kind = 'plain', ...p }: { kind?: 'primary' | 'plain' | 'danger' } & React.ButtonHTMLAttributes<HTMLButtonElement>) {
  const look = { primary: 'bg-[#1b64be] text-white hover:bg-[#2370cd]', plain: 'border border-line bg-raised hover:border-soft', danger: 'border border-bad text-bad hover:bg-bad/10' }[kind]
  return <button type="button" {...p} className={`min-h-10 rounded-md px-4 py-2 text-sm font-semibold transition-colors ${look}`} />
}
export function Load({ data, error, empty, children }: { data: unknown; error: string | null; empty?: string | false; children: ReactNode }) {
  return (
    <>
      {error && <Notice ok={false}>{error}{data ? ' Showing the last data received.' : ''}</Notice>}
      {!data && !error && <p role="status" className="text-soft">Loading…</p>}
      {!!data && (empty ? <p className="text-soft">{empty}</p> : children)}
    </>
  )
}
export function Notice({ ok, children }: { ok: boolean; children: ReactNode }) {
  return <p role={ok ? 'status' : 'alert'} className={`my-2 rounded-md border px-3 py-2 text-sm ${ok ? 'border-good/60' : 'border-bad/70'}`}><b className={ok ? 'text-good' : 'text-bad'}>{ok ? 'Done. ' : 'Problem. '}</b>{children}</p>
}
export function Fields({ items }: { items: [string, ReactNode][] }) {
  return <dl className="grid gap-x-6 gap-y-2 sm:grid-cols-[max-content_1fr]">{items.map(([k, v]) => <div key={k} className="contents"><dt className="text-soft">{k}</dt><dd className="mb-2 min-w-0 break-words sm:mb-0">{v}</dd></div>)}</dl>
}
export function Table({ head, children, label }: { head: string[]; children: ReactNode; label: string }) {
  return (
    <div className="overflow-x-auto" tabIndex={0} role="region" aria-label={label}>
      <table className="w-full text-left text-sm"><thead><tr>{head.map((h) => <th key={h} scope="col" className="border-b border-line py-2 pr-4 font-medium whitespace-nowrap text-soft">{h}</th>)}</tr></thead>
        <tbody className="[&_td]:border-b [&_td]:border-line/60 [&_td]:py-2.5 [&_td]:pr-4 [&_td]:align-top">{children}</tbody></table>
    </div>
  )
}
export const when = (iso: string | null) => iso ? new Date(iso).toLocaleString(undefined, { month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit', second: '2-digit' }) : 'Not yet'
export const pct = (v: number) => `${Math.round(v * 100)}%`
export const ms = (v: number) => `${v >= 100 ? Math.round(v) : v.toFixed(1)} ms`
/** Subjects are opaque ThunderID IDs; keep them readable but still checkable. */
export function Who({ id, type }: { id: string | null; type?: string }) {
  if (!id) return <span className="text-soft">Nobody yet</span>
  return <span title={id}><span className="font-mono text-[13px] break-all">{id.length > 24 ? `${id.slice(0, 8)}…${id.slice(-4)}` : id}</span>{type && <span className="text-soft"> ({type})</span>}</span>
}
