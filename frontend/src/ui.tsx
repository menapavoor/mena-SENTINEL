import type { ReactNode } from 'react'
import { Activity, Inbox, Search, type LucideIcon } from 'lucide-react'
import type { Alert, Severity } from './api'

export const severityOrder: Severity[] = ['Critical', 'High', 'Medium', 'Low']
export const severityColors = { Critical: '#ef4444', High: '#f59e0b', Medium: '#38bdf8', Low: '#22c55e' }
export const ruleTitles = { port_scan: 'Port scan', connection_rate: 'Connection rate', authentication_failure: 'Authentication failures' }
export const sourceMode = (source: string) => source.startsWith('simulation:') ? 'Simulation'
  : source.startsWith('scapy:') || source === 'journald:sshd' ? 'Live' : 'Integration'
export const timeLabel = (value: string) => new Date(value).toLocaleTimeString('en-GB', { timeZone: 'UTC' })
export const dateLabel = (value: string) => new Date(value).toLocaleString('en-GB', { timeZone: 'UTC' })
export const count = (value?: number) => value?.toLocaleString() ?? '—'

export function Panel({ title, caption, icon: Icon, action, children, className = '' }: {
  title: string; caption?: string; icon?: LucideIcon; action?: ReactNode; children: ReactNode; className?: string
}) {
  return <section className={`panel ${className}`}>
    <header className="panel-header">
      <div>{Icon && <Icon size={17} />}<div><h2>{title}</h2>{caption && <p>{caption}</p>}</div></div>
      {action}
    </header>
    {children}
  </section>
}

export function Badge({ children, tone = 'neutral' }: { children: ReactNode; tone?: string }) {
  return <span className={`badge tone-${tone.toLowerCase()}`}>{children}</span>
}

export function Empty({ children, loading = false }: { children: ReactNode; loading?: boolean }) {
  const Icon = loading ? Activity : Inbox
  return <div className="empty"><Icon size={24} /><p>{loading ? 'Loading data…' : children}</p></div>
}

export function Filter({ label, value, onChange, options, disabled }: {
  label: string; value: string; onChange: (value: string) => void;
  options: (string | { label: string; value: string })[]; disabled?: boolean
}) {
  return <select aria-label={label} disabled={disabled} value={value} onChange={event => onChange(event.target.value)}>
    {options.map(option => typeof option === 'string'
      ? <option key={option}>{option}</option>
      : <option key={option.value} value={option.value}>{option.label}</option>)}
  </select>
}

export function SearchBox({ label, value, onChange }: {
  label: string; value: string; onChange: (value: string) => void
}) {
  return <label className="search"><Search size={16} /><input type="search" aria-label={label}
    placeholder={label} value={value} onChange={event => onChange(event.target.value)} /></label>
}

export function AlertTable({ alerts, onSelect, loading, empty = 'No incidents recorded.' }: {
  alerts: Alert[]; onSelect: (alert: Alert) => void; loading: boolean; empty?: string
}) {
  if (!alerts.length) return <Empty loading={loading}>{empty}</Empty>
  return <div className="table-shell"><table>
    <thead><tr><th>Detection</th><th>Source IP</th><th>Severity</th><th>Risk</th><th>Status</th><th>Detected (UTC)</th></tr></thead>
    <tbody>{alerts.map(alert => <tr key={alert.alert_id}>
      <td><button className="text-button" onClick={() => onSelect(alert)}>{ruleTitles[alert.detection_type]}</button>
        <span className="row-meta">{sourceMode(alert.data_source)}</span></td>
      <td className="mono">{alert.source_ip}</td>
      <td><Badge tone={alert.risk.severity}>{alert.risk.severity}</Badge></td>
      <td className="mono">{alert.risk.score}</td>
      <td>{alert.status}</td>
      <td className="mono muted">{dateLabel(alert.detected_at)}</td>
    </tr>)}</tbody>
  </table></div>
}

export function Evidence({ alert }: { alert: Alert }) {
  const evidence = alert.evidence
  return <>
    <dl className="detail-grid">
      <div><dt>Source IP</dt><dd>{alert.source_ip}</dd></div>
      <div><dt>Destination IP</dt><dd>{alert.destination_ip ?? 'Multiple or unspecified'}</dd></div>
      <div><dt>Observations</dt><dd>{evidence.count} / {evidence.threshold} threshold</dd></div>
      <div><dt>Window</dt><dd>{evidence.window}s</dd></div>
      {evidence.connections_per_second !== null && <div><dt>Connections per second</dt><dd>{evidence.connections_per_second.toFixed(2)}</dd></div>}
      <div><dt>Occurrences</dt><dd>{alert.occurrence_count}</dd></div>
      <div><dt>First seen (UTC)</dt><dd>{dateLabel(alert.first_seen)}</dd></div>
      <div><dt>Last seen (UTC)</dt><dd>{dateLabel(alert.last_seen)}</dd></div>
      <div><dt>Evidence start (UTC)</dt><dd>{dateLabel(evidence.first_seen)}</dd></div>
      <div><dt>Evidence end (UTC)</dt><dd>{dateLabel(evidence.latest_seen)}</dd></div>
      <div><dt>Data source</dt><dd>{alert.data_source}</dd></div>
    </dl>
    {evidence.destination_ports.length > 0 && <p className="evidence-list"><strong>Destination ports</strong> <span className="mono">{evidence.destination_ports.join(', ')}</span></p>}
    {evidence.destination_hosts.length > 0 && <p className="evidence-list"><strong>Destination hosts</strong> <span className="mono">{evidence.destination_hosts.join(', ')}</span></p>}
    <p className="evidence-list"><strong>Recommended response</strong> {alert.recommended_response}</p>
  </>
}
