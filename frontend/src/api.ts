import { useCallback, useEffect, useRef, useState } from 'react'

export type ServiceName = 'orders' | 'payments' | 'inventory'
export interface Me { subject: string; client_id: string; identity_type: string; scopes: string[]
  can: { approve: boolean; investigate: boolean; audit: boolean; demo: boolean; logs: boolean; restart: boolean } }
export interface Metrics { requests_total: number; window_requests: number; error_rate: number
  latency_p95_ms: number; latency_mean_ms: number; cpu_pct: number; memory_pct: number }
export interface Service { service: ServiceName; status: string; restarts?: number; metrics: Metrics | null }
export interface Sample { ts: string; status: string; error_rate: number; latency_p95_ms: number; latency_mean_ms: number }
export interface LogLine { ts: string; level: string; message: string; injected?: boolean }
export interface Signal { signal: string; value: string | number; threshold: string | number }
export interface Incident { id: number; service: ServiceName; severity: string; summary: string; signals: Signal[]
  status: 'open' | 'resolved'; created_at: string; resolved_at: string | null; resolution: string | null }
export interface Investigation { id: number; incident_id: number; status: string; requested_by: string; agent: string | null
  report: { root_cause: string; evidence: string[]; uncertainty: string; proposed_action: string; rationale: string; model?: string } | null
  tool_calls: { tool: string; args: Record<string, unknown>; outcome: string }[] | null
  error: string | null; created_at: string; started_at: string | null; finished_at: string | null }
export interface RecoveryRequest { id: number; incident_id: number; service: ServiceName; action: 'restart'; rationale: string
  proposed_by: string; requested_by: string; status: 'pending' | 'approved' | 'expired' | 'rejected' | 'consumed'
  created_at: string; decided_by: string | null; decided_at: string | null; decision_note: string | null
  expires_at: string | null; executed_by: string | null; executed_at: string | null
  outcome_status: 'succeeded' | 'failed' | null
  outcome: { verification?: { health_status: string; probe_status_codes: number[] }; error?: string } | null }
export interface AuditEvent { id: number; ts: string; correlation_id: string; actor: string; actor_type: string
  action: string; target: string; incident_id: number | null; decision: 'allow' | 'deny'; reason: string }
export interface Timeline { incident: Incident; investigations: Investigation[]; recovery_requests: RecoveryRequest[]; audit: AuditEvent[] | null }

export class ApiError extends Error {
  constructor(public status: number, public reason: string) { super(reason) }
}

const REASONS: Record<string, string> = {
  self_approval: 'You requested this investigation, so someone else must decide on its proposal.',
  request_mismatch: 'The request changed since you opened it. Nothing was approved.',
  incident_not_open: 'This incident is already resolved.',
  investigation_already_active: 'An investigation is already queued or running for this incident.',
  service_unreachable: 'The simulated service did not respond. Check that it is running.',
  csrf_header_missing: 'The request was refused by the cross-site check. Reload the page and try again.',
}
export function explain(e: unknown): string {
  if (e instanceof ApiError) {
    if (e.reason.startsWith('missing_scope:')) return `Your role does not include the ${e.reason.slice(14)} permission.`
    if (e.reason.startsWith('request_not_pending:')) return `This request was already ${e.reason.slice(20)}.`
    return REASONS[e.reason] ?? `The server refused the request (${e.status}: ${e.reason}).`
  }
  return 'Cannot reach the OpsGuard API. Check that it is running, then try again.'
}

export async function api<T>(path: string, body?: unknown, method = body === undefined ? 'GET' : 'POST'): Promise<T> {
  const r = await fetch(path, {
    method, credentials: 'same-origin',
    headers: { 'X-Requested-With': 'OpsGuard', ...(body !== undefined ? { 'Content-Type': 'application/json' } : {}) },
    body: body !== undefined ? JSON.stringify(body) : undefined,
  })
  const data: unknown = await r.json().catch(() => null)
  if (!r.ok) {
    if (r.status === 401) window.dispatchEvent(new Event('opsguard:signed-out'))
    const detail = (data as { detail?: unknown } | null)?.detail
    throw new ApiError(r.status, typeof detail === 'string' ? detail : 'unexpected_response')
  }
  return data as T
}

/** Load a path and refresh it. Keeps the last good data on screen if a refresh fails, and says so. */
export function usePoll<T>(path: string | null, every = 3000) {
  const [state, set] = useState<{ path: string | null; data: T | null; error: string | null }>({ path, data: null, error: null })
  const live = useRef(path)
  live.current = path
  const reload = useCallback(async () => {
    if (!path) return
    try {
      const data = await api<T>(path)
      if (live.current === path) set({ path, data, error: null })
    } catch (e) {
      if (live.current === path) set((s) => ({ path, data: s.path === path ? s.data : null, error: explain(e) }))
    }
  }, [path])
  useEffect(() => {
    void reload()
    const t = setInterval(() => { if (!document.hidden) void reload() }, every)
    return () => clearInterval(t)
  }, [reload, every])
  const current = state.path === path
  return { data: current ? state.data : null, error: current ? state.error : null, reload }
}

export function useAction() {
  const [busy, setBusy] = useState(false)
  const [message, setMessage] = useState<{ ok: boolean; text: string } | null>(null)
  const run = async (fn: () => Promise<string>) => {
    setBusy(true); setMessage(null)
    try { setMessage({ ok: true, text: await fn() }) } catch (e) { setMessage({ ok: false, text: explain(e) }) } finally { setBusy(false) }
  }
  return { busy, message, run }
}
