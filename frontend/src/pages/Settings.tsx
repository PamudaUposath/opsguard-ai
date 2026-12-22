import { usePoll, type Me } from '../api'
import { Fields, Load, Page, Panel } from '../ui'

interface System { identity_provider?: string; api_audience?: string; mcp_resource?: string; model?: string; approval_ttl_seconds?: number; agents: { investigator_client_id: string | null; recovery_client_id: string | null } }
const mono = (v?: string | null) => v ? <span className="font-mono text-[13px] break-all">{v}</span> : <span className="text-soft">Not configured</span>
export function SettingsPage({ me }: { me: Me }) {
  const { data, error } = usePoll<System>('/api/system', 15000)
  return <Page title="Settings" intro="Read-only. Configuration lives in .env, and roles are managed in ThunderID.">
    <Panel title="Your identity"><Fields items={[['Subject', mono(me.subject)], ['Identity type', me.identity_type], ['Permissions in your token', <ul className="font-mono text-[13px]">{me.scopes.map((s) => <li key={s}>{s}</li>)}</ul>], ['Can restart services', 'No. Only the recovery agent can, and only with an approval.']]} /></Panel>
    <Panel title="System"><Load data={data} error={error}>{data && <Fields items={[['Identity provider', mono(data.identity_provider)], ['API audience', mono(data.api_audience)], ['MCP audience', mono(data.mcp_resource)], ['Investigator client ID', mono(data.agents.investigator_client_id)], ['Recovery client ID', mono(data.agents.recovery_client_id)], ['Local AI model', mono(data.model)], ['Approval lifetime', data.approval_ttl_seconds ? `${data.approval_ttl_seconds} seconds` : 'Not configured']]} />}</Load></Panel></Page>
}
