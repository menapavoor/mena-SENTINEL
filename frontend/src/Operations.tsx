import { lazy, Suspense, useState, type FormEvent } from 'react'
import { Activity, ArrowUpRight, Database, FlaskConical, Gauge, Network, Play, Radar, Server, SlidersHorizontal, Wifi } from 'lucide-react'
import type { Alert, Connection, Health, Rule, NetworkRule, Run, Scenario, Settings } from './api'
import { request } from './api'
import { AlertTable, Badge, Empty, Panel, ruleTitles } from './ui'

const Evaluation = lazy(() => import('./Evaluation').then(module => ({ default: module.Evaluation })))

const fieldValue = (value: number) => Number.isNaN(value) ? '' : value

const scenarioInfo = {
  normal: { title: 'Normal traffic', description: 'Routine connections to a single destination port.', expected: 'No detections', icon: Activity },
  port_scan: { title: 'Port scan', description: 'Connection attempts across distinct ports on one host.', expected: 'Port scan', icon: Radar },
  connection_rate: { title: 'Connection rate', description: 'A burst of connections to one destination port.', expected: 'Connection rate', icon: Gauge },
  combined: { title: 'Combined detections', description: 'Distinct destination ports and a sustained burst from one source.', expected: 'Port scan and connection rate', icon: Network },
}

export function Simulation({ scenarios, loading, refresh, onSelect }: {
  scenarios?: Scenario[]; loading: boolean; refresh: () => Promise<void>; onSelect: (alert: Alert) => void
}) {
  const [selected, setSelected] = useState<Scenario>('normal')
  const [running, setRunning] = useState(false)
  const [run, setRun] = useState<{ scenario: Scenario; data: Run }>()
  const [error, setError] = useState('')
  async function execute() {
    setRunning(true)
    setError('')
    setRun(undefined)
    try {
      const data = await request<Run>(`/api/simulation/start/${selected}`, { method: 'POST' })
      setRun({ scenario: selected, data })
      void refresh()
    } catch (err) {
      setError((err as Error).message)
    } finally {
      setRunning(false)
    }
  }
  const processed = run?.data.events.filter(event => event.disposition === 'processed').length
  const late = run?.data.events.filter(event => event.disposition === 'late').length
  const duplicate = run?.data.events.filter(event => event.disposition === 'duplicate').length
  return <div className="page-stack">
    <div className="notice"><FlaskConical size={17} /><span>Simulation writes synthetic records to the same IDS pipeline without transmitting network packets.</span></div>
    <Panel title="Synthetic scenarios" caption="Choose a scenario and run it through the detection engine" icon={FlaskConical}>
      {scenarios?.length ? <fieldset className="scenario-grid" aria-label="Synthetic scenarios" disabled={running}>
        {scenarios.filter(name => name in scenarioInfo).map(name => {
          const { title, description, expected, icon: Icon } = scenarioInfo[name]
          return <label key={name} className={`scenario ${name === selected ? 'selected' : ''}`}>
            <input type="radio" name="scenario" checked={name === selected} onChange={() => setSelected(name)} />
            <Icon size={20} /><strong>{title}</strong><span>{description}</span><small>Default baseline · {expected}</small>
          </label>
        })}
      </fieldset> : <Empty loading={loading}>Simulation scenarios are unavailable.</Empty>}
      <div className="panel-actions"><button className="button primary" onClick={() => void execute()} disabled={running || !scenarios?.includes(selected)}>
        <Play size={16} />{running ? 'Running scenario…' : 'Run scenario'}
      </button><span>Baseline expectations assume default settings and a fresh window.</span></div>
      {error && <p role="alert" className="inline-error">{error}</p>}
    </Panel>
    <Panel title="Execution results" caption={run && scenarioInfo[run.scenario].title} icon={Activity}>
      {run ? <>
        <dl className="run-figures">
          <div><dt>Submitted</dt><dd>{run.data.events.length}</dd></div><div><dt>Processed</dt><dd>{processed}</dd></div>
          <div><dt>Late</dt><dd>{late}</dd></div><div><dt>Duplicates</dt><dd>{duplicate}</dd></div>
          <div><dt>Highest alert risk</dt><dd>{run.data.alerts.length ? Math.max(...run.data.alerts.map(alert => alert.risk.score)) : '—'}</dd></div>
        </dl>
        <div className="run-summary"><p><strong>Expected at baseline</strong> {scenarioInfo[run.scenario].expected}</p>
          <p><strong>Actual detections</strong> {[...new Set(run.data.alerts.map(alert => ruleTitles[alert.detection_type]))].join(', ') || 'None observed'}</p></div>
        <AlertTable alerts={run.data.alerts} loading={false} onSelect={onSelect} empty="This run returned no alerts." />
      </> : <Empty loading={running}>Run a scenario to see measured results.</Empty>}
    </Panel>
    <Suspense fallback={<Empty loading>Loading evaluation</Empty>}><Evaluation /></Suspense>
  </div>
}

export function SystemSettings({ settings, health, backendFailed, connection, loading, refresh }: {
  settings?: Settings; health?: Health; backendFailed: boolean; connection: Connection; loading: boolean; refresh: () => Promise<void>
}) {
  const [draft, setDraft] = useState<Settings>()
  const [busy, setBusy] = useState(false)
  const [result, setResult] = useState('')
  const [error, setError] = useState('')
  const current = draft ?? settings
  const rules: (NetworkRule | 'authentication')[] = ['port_scan', 'connection_rate', 'authentication']
  const ruleFields: { key: keyof Rule; title: string; min: number; max?: number }[] = [
    { key: 'threshold', title: 'Detection threshold', min: 1 },
    { key: 'window_seconds', title: 'Window (seconds)', min: 1, max: 86400 },
    { key: 'weight', title: 'Risk weight', min: 0, max: 100 },
  ]
  async function save(event: FormEvent) {
    event.preventDefault()
    if (!draft) return
    setBusy(true)
    setError('')
    setResult('')
    try {
      await request<Settings>('/api/settings', { method: 'PUT', body: JSON.stringify(draft) })
      await refresh()
      setDraft(undefined)
      setResult('Settings saved.')
    } catch (err) {
      setError((err as Error).message)
    } finally {
      setBusy(false)
    }
  }
  const services = [
    { title: 'Backend', status: backendFailed ? 'Unavailable' : health?.status === 'ok' ? 'Operational' : 'Checking', good: !backendFailed && health?.status === 'ok', icon: Server },
    { title: 'SQLite database', status: backendFailed ? 'Unverified' : health?.database === 'ok' ? 'Operational' : 'Checking', good: !backendFailed && health?.database === 'ok', icon: Database },
    { title: 'WebSocket', status: connection, good: connection === 'Connected', icon: Wifi },
  ]
  return <div className="page-stack">
    <Panel title="Service status" caption="Local API, storage, and streaming connectivity" icon={Server}
      action={<a className="button small" href="/docs" target="_blank" rel="noreferrer">API documentation <ArrowUpRight size={15} /></a>}>
      <div className="service-grid">{services.map(({ title, status, good, icon: Icon }) => <div key={title}><Icon size={18} /><strong>{title}</strong>
        <Badge tone={good ? 'low' : 'high'}>{status}</Badge></div>)}</div>
    </Panel>
    <Panel title="Detection settings" caption="Saving changes starts new detection windows and preserves recorded history" icon={SlidersHorizontal}>
      {current ? <form onSubmit={event => void save(event)} className="settings-form">
        <div className="equal-grid">{rules.map(rule => <fieldset key={rule} disabled={busy}><legend>{rule === 'authentication' ? ruleTitles.authentication_failure : ruleTitles[rule]}</legend>
          {rule === 'authentication' && <label>Enabled<input type="checkbox" checked={current.authentication_enabled}
            onChange={event => setDraft({ ...current, authentication_enabled: event.target.checked })} /></label>}
          {ruleFields.map(({ key, title, min, max }) => <label key={key}>{title}
            <input required type="number" min={min} max={max} value={fieldValue(current[rule][key])}
              onChange={event => setDraft({ ...current, [rule]: { ...current[rule], [key]: event.target.valueAsNumber } })} />
          </label>)}
        </fieldset>)}</div>
        <div className="equal-grid">
          <fieldset disabled={busy}><legend>Event handling</legend>
            <label>Alert cooldown (seconds)<input required type="number" min={0} max={86400} value={fieldValue(current.cooldown_seconds)}
              onChange={event => setDraft({ ...current, cooldown_seconds: event.target.valueAsNumber })} /></label>
            <label>Retransmission window (seconds)<input required type="number" min={0} max={86400} value={fieldValue(current.retransmission_seconds)}
              onChange={event => setDraft({ ...current, retransmission_seconds: event.target.valueAsNumber })} /></label>
          </fieldset>
          <fieldset disabled={busy}><legend>Severity minimum scores</legend>
            {(['Medium', 'High', 'Critical'] as const).map((name, index) => <label key={name}>{name}
              <input required type="number" min={1} max={100} value={fieldValue(current.severity_thresholds[index])}
                onChange={event => {
                  const severity_thresholds: Settings['severity_thresholds'] = [...current.severity_thresholds]
                  severity_thresholds[index] = event.target.valueAsNumber
                  setDraft({ ...current, severity_thresholds })
                }} /></label>)}
          </fieldset>
        </div>
        <div className="settings-actions"><button className="button primary" disabled={!draft || busy}>{busy ? 'Saving…' : 'Save settings'}</button>
          <button type="button" className="button" disabled={!draft || busy} onClick={() => { setDraft(undefined); setError(''); setResult('') }}>Discard changes</button>
          {result && <span role="status">{result}</span>}{error && <span className="error-text" role="alert">{error}</span>}</div>
      </form> : <Empty loading={loading}>Detection settings are unavailable.</Empty>}
    </Panel>
  </div>
}
