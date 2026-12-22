import { Link } from 'react-router'
import { usePoll, type Investigation } from '../api'
import { Fields, Load, Page, Panel, Status, when, Who } from '../ui'

const FAIL: Record<string, string> = { time_limit: 'The model ran out of time.', iteration_limit: 'The model reached its step limit without an answer.', unparseable_answer: 'The model’s answer could not be read.', abandoned_by_agent: 'The agent stopped before it finished.', incident_resolved: 'The incident was resolved before the investigation started.', 'submit_refused:ToolError': 'The server refused the agent’s result.' }

export function Report({ v }: { v: Investigation }) {
  const r = v.report
  return (
    <div className="grid gap-4">
      <Status value={v.status} />
      {v.status === 'queued' && <p className="text-soft">Waiting for the investigator agent to pick this up.</p>}
      {v.status === 'running' && <p className="text-soft">The investigator is gathering evidence with its read-only tools.</p>}
      {v.error && <p>{FAIL[v.error] ?? (v.error.startsWith('model_error') ? 'The local AI model could not be reached.' : v.error)} No recovery was proposed.</p>}
      {r && !v.error && <Fields items={[['Likely root cause', r.root_cause], ['Evidence', <ul className="list-disc pl-4">{r.evidence.map((e, i) => <li key={i}>{e}</li>)}</ul>], ['Uncertainty', r.uncertainty || 'None stated by the model'], ['Proposed action', r.proposed_action === 'restart' ? 'Restart the service' : 'No action'], ['Reasoning', r.rationale]]} />}
      {!!v.tool_calls?.length && <details><summary className="cursor-pointer text-sm text-soft hover:text-ink">{v.tool_calls.length} tool {v.tool_calls.length === 1 ? 'call' : 'calls'} by the model</summary><ul className="mt-2 grid gap-1 text-sm">{v.tool_calls.map((c, i) => <li key={i} className="flex flex-wrap gap-x-3"><Status value={c.outcome} /><span className="font-mono text-[13px] break-all">{c.tool}({JSON.stringify(c.args)})</span></li>)}</ul></details>}
      <p className="text-sm text-soft">Requested by <Who id={v.requested_by} />. Investigated by <Who id={v.agent} type="investigator" />{r?.model && ` using ${r.model}`}.</p>
    </div>
  )
}
export function InvestigationsPage() {
  const { data, error } = usePoll<{ investigations: Investigation[] }>('/api/investigations')
  return <Page title="Investigations" intro="The investigator agent signs in with its own ThunderID identity. It can read evidence and propose a restart, and nothing more.">
    <Load data={data} error={error} empty={data?.investigations.length === 0 && 'No investigations yet. One starts automatically when an incident opens.'}>{data?.investigations.map((v) => <Panel key={v.id} title={<Link to={`/incidents/${v.incident_id}`} className="underline decoration-line underline-offset-4 hover:decoration-ink">Incident {v.incident_id}</Link>} aside={<span className="text-sm text-soft">{when(v.created_at)}</span>}><Report v={v} /></Panel>)}</Load></Page>
}
