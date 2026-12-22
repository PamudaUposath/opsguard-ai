import { useEffect, useState } from 'react'
import { Navigate, NavLink, Route, Routes, useLocation, useSearchParams } from 'react-router'
import { api, ApiError, explain, type Me } from './api'
import { ApprovalsPage } from './pages/Approvals'
import { AuditPage } from './pages/Audit'
import { IncidentPage, IncidentsPage } from './pages/Incidents'
import { InvestigationsPage } from './pages/Investigations'
import { Overview } from './pages/Overview'
import { ServicesPage } from './pages/Services'
import { SettingsPage } from './pages/Settings'
import { Button, Notice } from './ui'

const NAV: [string, string][] = [['/', 'Overview'], ['/services', 'Services'], ['/incidents', 'Incidents'], ['/investigations', 'Investigations'], ['/approvals', 'Approvals'], ['/audit', 'Audit'], ['/settings', 'Settings']]
export const roleName = (me: Me) => me.can.approve ? 'Administrator access' : me.can.investigate ? 'Developer access' : 'Limited access'

export default function App() {
  const [me, setMe] = useState<Me | null | undefined>(undefined)
  const [down, setDown] = useState<string | null>(null)
  const { pathname } = useLocation()
  const check = () => { setDown(null); api<Me>('/api/me').then(setMe).catch((e) => { if (e instanceof ApiError && e.status === 401) setMe(null); else setDown(explain(e)) }) }
  useEffect(() => {
    check()
    const out = () => setMe(null)
    window.addEventListener('opsguard:signed-out', out)
    return () => window.removeEventListener('opsguard:signed-out', out)
  }, [])
  if (down) return <main className="mx-auto max-w-lg p-8"><Notice ok={false}>{down}</Notice><Button onClick={check}>Try again</Button></main>
  if (me === undefined) return <p role="status" className="p-8 text-soft">Loading…</p>
  if (me === null) return pathname === '/signin' ? <SignIn /> : <Navigate to="/signin" replace />

  const signOut = () => api('/api/auth/logout', {}).catch(() => undefined).finally(() => setMe(null))
  return (
    <div className="min-h-dvh lg:grid lg:grid-cols-[220px_1fr]">
      <a href="#main" className="sr-only focus:not-sr-only focus:absolute focus:z-10 focus:bg-raised focus:p-3">Skip to content</a>
      <aside className="border-b border-line bg-panel lg:sticky lg:top-0 lg:flex lg:h-dvh lg:flex-col lg:border-r lg:border-b-0">
        <div className="flex items-center justify-between gap-3 px-4 pt-3 lg:block lg:px-5 lg:pt-6 lg:pb-4"><span className="text-lg font-semibold">OpsGuard AI</span>
          <div className="lg:hidden"><Button onClick={signOut}>Sign out</Button></div></div>
        <nav aria-label="Main" className="flex gap-1 overflow-x-auto px-2 py-2 lg:flex-col lg:px-3">
          {NAV.map(([to, label]) => <NavLink key={to} to={to} end={to === '/'} className={({ isActive }) => `rounded-md px-3 py-2 whitespace-nowrap ${isActive ? 'bg-raised font-semibold' : 'text-soft hover:text-ink'}`}>{label}</NavLink>)}
        </nav>
        <div className="mt-auto hidden px-5 pb-6 text-sm lg:block"><p className="font-medium">{roleName(me)}</p><p className="mb-3 truncate font-mono text-xs text-soft" title={me.subject}>{me.subject}</p><Button onClick={signOut}>Sign out</Button></div>
      </aside>
      <main id="main" className="mx-auto w-full max-w-[1180px] min-w-0 px-4 py-6 sm:px-8 sm:py-8">
        <Routes>
          <Route path="/" element={<Overview me={me} />} />
          <Route path="/services" element={<ServicesPage me={me} />} />
          <Route path="/incidents" element={<IncidentsPage />} />
          <Route path="/incidents/:id" element={<IncidentPage me={me} />} />
          <Route path="/investigations" element={<InvestigationsPage />} />
          <Route path="/approvals" element={<ApprovalsPage me={me} />} />
          <Route path="/audit" element={<AuditPage me={me} />} />
          <Route path="/settings" element={<SettingsPage me={me} />} />
          <Route path="*" element={<Navigate to="/" replace />} />
        </Routes>
        <footer className="mt-10 border-t border-line pt-4 text-sm text-soft">All services, metrics and failures are simulated. Built by Pamu Tech.</footer>
      </main>
    </div>
  )
}

const SIGNIN_ERRORS: Record<string, string> = {
  invalid_state: 'That sign-in link expired or was already used. Start again.',
  signin_failed: 'ThunderID did not complete the sign-in. Try again.',
  client_not_allowlisted: 'This ThunderID application is not allowed to use OpsGuard. Check DASHBOARD_CLIENT_ID.',
}
function SignIn() {
  const [q] = useSearchParams()
  const [cfg, setCfg] = useState<{ signin_available: boolean; issuer: string | null } | null>(null)
  const [err, setErr] = useState<string | null>(null)
  useEffect(() => { api<{ signin_available: boolean; issuer: string | null }>('/api/config').then(setCfg).catch((e) => setErr(explain(e))) }, [])
  const code = q.get('error')
  return (
    <main className="grid min-h-dvh place-items-center p-6">
      <div className="w-full max-w-md">
        <h1 className="text-3xl font-semibold tracking-tight">OpsGuard AI</h1>
        <p className="mt-2 text-lg text-soft">Autonomous intelligence. Controlled authority.</p>
        <div className="mt-8 rounded-lg border border-line bg-panel p-5">
          {code && <Notice ok={false}>{SIGNIN_ERRORS[code] ?? `Sign-in was refused (${code.slice(0, 60)}).`}</Notice>}
          {err && <Notice ok={false}>{err}</Notice>}
          {cfg?.signin_available && <><a href="/api/auth/login" className="block rounded-md bg-[#1b64be] px-4 py-3 text-center font-semibold text-white hover:bg-[#2370cd]">Sign in with ThunderID</a>
            <p className="mt-3 text-sm text-soft">You will sign in at {cfg.issuer}. What you can do here depends on the role ThunderID gives you.</p></>}
          {cfg && !cfg.signin_available && <><h2 className="font-semibold">Sign-in is not set up yet</h2><p className="mt-1 text-soft">Create the OpsGuard Dashboard application in ThunderID, add its ID to .env as DASHBOARD_CLIENT_ID, then restart OpsGuard. The steps are in docs/setup.md.</p></>}
        </div>
      </div>
    </main>
  )
}
