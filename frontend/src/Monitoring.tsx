import { useEffect, useState } from 'react'
import { Activity, Crosshair, Radio, ShieldAlert, Waves } from 'lucide-react'
import type { Alert, NetworkEvent, RiskHistory, NetworkRule, Settings, SourceRisk } from './api'
import { request } from './api'
import { AlertTable, Badge, Empty, Filter, Panel, SearchBox, dateLabel, ruleTitles, severityOrder } from './ui'

const all = (label: string) => ({ label, value: '' })

export function LiveMonitoring({ events, loading }: { events?: NetworkEvent[]; loading: boolean }) {
  const [query, setQuery] = useState('')
  const [protocol, setProtocol] = useState('')
  const [mode, setMode] = useState('')
  const [page, setPage] = useState(0)
  const rows = (events ?? []).filter(event =>
    (!protocol || event.protocol === protocol) &&
    (!mode || mode === event.capture_mode) &&
    (!query || [event.source_ip, event.destination_ip, event.source_port, event.destination_port,
      event.protocol, event.event_source, event.disposition].join(' ').toLowerCase().includes(query.trim().toLowerCase())))
  const shownPage = Math.min(page, Math.max(0, Math.ceil(rows.length / 25) - 1))
  const formatAddress = (ip: string, port: number | null) =>
    port === null ? ip : `${ip.includes(':') ? `[${ip}]` : ip}:${port}`
  return <div className="page-stack">
    <div className="notice"><Radio size={17} /><span>Live records come from the selected interface. Simulation and integration records are labeled separately.</span></div>
    <Panel title="Network event stream" caption="Latest 500 stored records · UTC" icon={Waves}>
      <div className="filters">
        <SearchBox label="Search IP, port or source" value={query} onChange={value => { setQuery(value); setPage(0) }} />
        <Filter label="Protocol" value={protocol} onChange={value => { setProtocol(value); setPage(0) }} options={[all('All protocols'), 'TCP', 'UDP', 'ICMP', 'ICMPV6']} />
        <Filter label="Capture mode" value={mode} onChange={value => { setMode(value); setPage(0) }} options={[all('All modes'), { label: 'Live', value: 'live' },
          { label: 'Simulation', value: 'simulation' }, { label: 'Integration', value: 'integration' }]} />
      </div>
      {!rows.length ? <Empty loading={loading}>{!events ? 'Stored events are unavailable.' : events.length ? 'No events match these filters.' : 'No network records received yet.'}</Empty> :
        <><div className="table-shell"><table>
          <thead><tr><th>Timestamp (UTC)</th><th>Source</th><th>Destination</th><th>Protocol</th><th>Source mode</th><th>Disposition</th></tr></thead>
          <tbody>{rows.slice(shownPage * 25, shownPage * 25 + 25).map(event => <tr key={event.event_id}>
            <td className="mono muted">{dateLabel(event.timestamp)}</td>
            <td className="mono">{formatAddress(event.source_ip, event.source_port)}</td>
            <td className="mono">{formatAddress(event.destination_ip, event.destination_port)}</td>
            <td><Badge>{event.protocol}</Badge></td>
            <td><Badge tone={event.capture_mode === 'simulation' ? 'blue' : event.capture_mode === 'live' ? 'low' : 'neutral'}>
              {event.capture_mode.charAt(0).toUpperCase() + event.capture_mode.slice(1)}</Badge>
              <span className="row-meta">{event.event_source}</span></td>
            <td><Badge tone={event.disposition === 'late' ? 'high' : 'low'}>{event.disposition === 'late' ? 'Late' : 'Processed'}</Badge></td>
          </tr>)}</tbody>
        </table></div><div className="pagination">
          <span>{shownPage * 25 + 1}–{Math.min(rows.length, (shownPage + 1) * 25)} of {rows.length}</span>
          <button className="button small" disabled={shownPage === 0} onClick={() => setPage(shownPage - 1)}>Previous</button>
          <button className="button small" disabled={(shownPage + 1) * 25 >= rows.length} onClick={() => setPage(shownPage + 1)}>Next</button>
        </div></>}
    </Panel>
  </div>
}

export function Detection({ settings, risks, alerts, loading, onSelect }: {
  settings?: Settings; risks?: SourceRisk[]; alerts?: Alert[]; loading: boolean; onSelect: (alert: Alert) => void
}) {
  const [source, setSource] = useState('')
  const [history, setHistory] = useState<RiskHistory>()
  const [error, setError] = useState('')
  const rules: NetworkRule[] = ['port_scan', 'connection_rate']
  const latestRisk = risks?.find(item => item.source_ip === source)
  useEffect(() => {
    if (!source) return
    const controller = new AbortController()
    request<RiskHistory>(`/api/risk-scores/${encodeURIComponent(source)}`, { signal: controller.signal })
      .then(setHistory).catch((err: Error) => { if (!controller.signal.aborted) setError(err.message) })
    return () => controller.abort()
  }, [source, latestRisk?.score])
  return <div className="page-stack">
    <div className="equal-grid">{rules.map(rule => <Panel key={rule} title={ruleTitles[rule]} icon={rule === 'port_scan' ? Crosshair : Activity}
      caption={rule === 'port_scan' ? 'Distinct destination ports per source and host' : 'Connection attempts per source'}>
      <dl className="rule-values">
        <div><dt>Threshold</dt><dd>{settings?.[rule].threshold ?? '—'}</dd></div>
        <div><dt>Window</dt><dd>{settings ? `${settings[rule].window_seconds}s` : '—'}</dd></div>
        <div><dt>Risk weight</dt><dd>{settings ? `+${settings[rule].weight}` : '—'}</dd></div>
      </dl></Panel>)}</div>
    <Panel title="Current source risk" caption="Scores expire as detections age out" icon={Crosshair}>
      {!risks?.length ? <Empty loading={loading}>{risks ? 'No sources have been scored yet.' : 'Source risk is unavailable.'}</Empty> :
        <div className="table-shell"><table><thead><tr><th>Source IP</th><th>Risk</th><th>Severity</th><th>Active contributions</th></tr></thead>
          <tbody>{[...risks].sort((a, b) => b.score - a.score).map(risk => <tr key={risk.source_ip}>
            <td><button className="text-button mono" onClick={() => { setError(''); setHistory(undefined); setSource(source === risk.source_ip ? '' : risk.source_ip) }}>{risk.source_ip}</button></td>
            <td className="mono">{risk.score} / 100</td><td><Badge tone={risk.severity}>{risk.severity}</Badge></td>
            <td>{risk.contributions.map(([rule, weight]) => `${ruleTitles[rule]} +${weight}`).join(' · ') || 'None active'}</td>
          </tr>)}</tbody>
        </table></div>}
      {source && <div className="history-block"><h3>Risk history <span className="mono">{source}</span></h3>
        {error ? <p role="alert" className="error-text">{error}</p> : history ? <ul>{history.history.map((entry, index) =>
          <li key={`${entry.timestamp}:${index}`}><span className="mono">{dateLabel(entry.timestamp)} UTC</span><Badge tone={entry.severity}>{entry.score} · {entry.severity}</Badge>
            <span>{entry.contributions.map(([rule, weight]) => `${ruleTitles[rule]} +${weight}`).join(' · ') || 'No active contributions'}</span></li>)}</ul> : <p>Loading history…</p>}</div>}
    </Panel>
    <Panel title="Detection evidence" caption="Select a detection to inspect the supporting records" icon={ShieldAlert}>
      <AlertTable alerts={alerts?.slice(0, 10) ?? []} loading={loading} onSelect={onSelect} empty={alerts ? 'No detections recorded.' : 'Detection evidence is unavailable.'} />
    </Panel>
  </div>
}

export function Alerts({ alerts, loading, onSelect }: { alerts?: Alert[]; loading: boolean; onSelect: (alert: Alert) => void }) {
  const [query, setQuery] = useState('')
  const [severity, setSeverity] = useState('')
  const [status, setStatus] = useState('')
  const filtered = (alerts ?? []).filter(alert => (!severity || severity === alert.risk.severity) && (!status || status === alert.status)
    && [alert.alert_id, alert.source_ip, alert.destination_ip, alert.data_source, ruleTitles[alert.detection_type], alert.description]
      .join(' ').toLowerCase().includes(query.trim().toLowerCase()))
  return <Panel title="Incident history" caption={alerts ? `${filtered.length} of ${alerts.length} stored incidents` : undefined} icon={ShieldAlert}>
    <div className="filters">
      <SearchBox label="Search incidents or IP addresses" value={query} onChange={setQuery} />
      <Filter label="Severity" value={severity} onChange={setSeverity} options={[all('All severities'), ...severityOrder]} />
      <Filter label="Alert status" value={status} onChange={setStatus} options={[all('All statuses'), 'New', 'Acknowledged', 'Investigating', 'Resolved', 'False positive']} />
    </div>
    <AlertTable alerts={filtered} loading={loading} onSelect={onSelect}
      empty={!alerts ? 'Incident history is unavailable.' : alerts.length ? 'No incidents match these filters.' : 'No incidents recorded.'} />
  </Panel>
}
