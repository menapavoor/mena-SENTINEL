import { Activity, ArrowRight, ChartNoAxesCombined, Radio, ShieldAlert, Target, TriangleAlert } from 'lucide-react'
import { Area, AreaChart, CartesianGrid, Cell, Pie, PieChart, ResponsiveContainer, Tooltip, XAxis, YAxis } from 'recharts'
import type { Alert, NetworkEvent, SourceRisk, Stats } from './api'
import { AlertTable, Empty, Panel, count, severityColors, severityOrder } from './ui'

const axis = { fill: '#94a3b8', fontSize: 11 }
const tooltip = { background: '#101a2a', border: '1px solid #233247', borderRadius: 8, color: '#f1f5f9', fontSize: 12 }

function activity(events: NetworkEvent[], alerts: Alert[]) {
  const horizon = 5 * 60_000
  const latest = Math.max(...events.map(event => Date.parse(event.timestamp)))
  const end = Math.floor(latest / horizon) * horizon
  const byMinute = new Map<number, { events: number; alerts: number }>()
  const record = (timestamp: string, key: 'events' | 'alerts') => {
    const bucket = Math.floor(Date.parse(timestamp) / horizon) * horizon
    const counts = byMinute.get(bucket) ?? { events: 0, alerts: 0 }
    counts[key]++
    byMinute.set(bucket, counts)
  }
  events.forEach(event => record(event.timestamp, 'events'))
  alerts.forEach(alert => record(alert.detected_at, 'alerts'))
  return Array.from({ length: 12 }, (_, index) => {
    const start = end - (11 - index) * horizon
    const time = new Date(start).toLocaleTimeString('en-GB', { hour: '2-digit', minute: '2-digit', timeZone: 'UTC' })
    return { time, ...(byMinute.get(start) ?? { events: 0, alerts: 0 }) }
  })
}

export function Overview({ stats, events, alerts, risks, loading, onSelect, openAlerts }: {
  stats?: Stats; events?: NetworkEvent[]; alerts?: Alert[]; risks?: SourceRisk[]; loading: boolean;
  onSelect: (alert: Alert) => void; openAlerts: () => void
}) {
  const critical = alerts?.filter(alert => alert.risk.severity === 'Critical' &&
    !['Resolved', 'False positive'].includes(alert.status)).length
  const risk = risks && Math.max(0, ...risks.map(source => source.score))
  const cards = [
    { title: 'Processed events', value: count(stats?.processed_events), caption: 'Accepted by the detection engine', icon: Activity, color: 'teal' },
    { title: 'Total alerts', value: count(stats?.alerts), caption: 'Persisted incident history', icon: ShieldAlert, color: 'blue' },
    { title: 'Open critical alerts', value: count(critical), caption: 'Excludes resolved and false positives', icon: TriangleAlert, color: 'red' },
    { title: 'Highest current risk', value: count(risk), caption: `${count(stats?.scored_sources)} scored sources · 100 max`, icon: Target, color: 'amber' },
  ]
  const distribution = severityOrder.map(name => ({ name, value: alerts?.filter(alert => alert.risk.severity === name).length }))
  const chart = events?.length ? activity(events, alerts ?? []) : []
  return <div className="page-stack">
    <div className="metrics">{cards.map(({ title, value, caption, icon: Icon, color }) =>
      <section key={title} className="metric panel">
        <div className="metric-top"><span>{title}</span><span className={`metric-icon ${color}`}><Icon size={17} /></span></div>
        <div className="metric-number mono">{value}</div><p>{caption}</p>
      </section>)}</div>
    <div className="overview-grid">
      <Panel title="Network activity" caption="5-minute buckets around the latest event · UTC" icon={ChartNoAxesCombined}>
        {chart.length ? <>
          <div className="chart-legend"><span><i />Events</span><span><i />Alerts</span></div>
          <div className="activity-chart"><ResponsiveContainer width="100%" height="100%">
            <AreaChart data={chart} margin={{ left: 0, right: 12, top: 10, bottom: 2 }}>
              <defs><linearGradient id="event-fill" x1="0" y1="0" x2="0" y2="1">
                <stop offset="0%" stopColor="#00d4aa" stopOpacity={0.28} /><stop offset="100%" stopColor="#00d4aa" stopOpacity={0} />
              </linearGradient></defs>
              <CartesianGrid stroke="#233247" strokeDasharray="3 4" vertical={false} />
              <XAxis dataKey="time" tick={axis} tickLine={false} axisLine={false} minTickGap={24} />
              <YAxis tick={axis} tickLine={false} axisLine={false} width={34} allowDecimals={false} />
              <Tooltip contentStyle={tooltip} labelStyle={{ color: '#f1f5f9' }} />
              <Area isAnimationActive={false} name="Events" dataKey="events" stroke="#00d4aa" fill="url(#event-fill)" strokeWidth={2} />
              <Area isAnimationActive={false} name="Alerts" dataKey="alerts" stroke="#38bdf8" fill="none" strokeWidth={2} />
            </AreaChart>
          </ResponsiveContainer></div>
          <p className="chart-note">Based on the latest {events?.length} stored events.</p>
        </> : <Empty loading={loading}>{events ? 'Activity will appear once the backend receives events.' : 'Event history is unavailable.'}</Empty>}
      </Panel>
      <Panel title="Severity distribution" caption="All recorded alerts" icon={Radio}>
        {alerts?.length ? <div className="donut-wrap">
          <div className="donut"><ResponsiveContainer width="100%" height="100%">
            <PieChart><Pie isAnimationActive={false} data={distribution} dataKey="value" nameKey="name" innerRadius="72%" outerRadius="94%" startAngle={90} endAngle={-270}
              stroke="none" paddingAngle={distribution.filter(item => item.value).length > 1 ? 3 : 0}>
              {distribution.map(item => <Cell key={item.name} fill={severityColors[item.name]} />)}
            </Pie><Tooltip contentStyle={tooltip} /></PieChart>
          </ResponsiveContainer><div className="donut-label"><strong className="mono">{alerts.length}</strong><span>Alerts</span></div></div>
          <ul className="distribution">{distribution.map(item => <li key={item.name}>
            <span><i style={{ background: severityColors[item.name] }} />{item.name}</span><strong className="mono">{item.value}</strong>
          </li>)}</ul>
        </div> : <Empty loading={loading}>{alerts ? 'No alerts to classify yet.' : 'Alert history is unavailable.'}</Empty>}
      </Panel>
    </div>
    <Panel title="Recent incidents" caption="Latest alerts across all data sources" icon={ShieldAlert}
      action={<button className="button small" onClick={openAlerts}>View all alerts <ArrowRight size={14} /></button>}>
      <AlertTable alerts={alerts?.slice(0, 5) ?? []} loading={loading} onSelect={onSelect}
        empty={alerts ? 'No incidents recorded. Run a synthetic scenario to exercise the detection engine.' : 'Alert history is unavailable.'} />
    </Panel>
  </div>
}
