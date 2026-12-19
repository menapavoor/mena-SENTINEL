import { lazy, Suspense, useEffect, useRef, useState, type FormEvent } from 'react'
import { createRoot } from 'react-dom/client'
import {
  Activity, ArrowUpRight, ChevronRight, CircleHelp, FlaskConical, LayoutDashboard,
  Radio, RefreshCw, ScanLine, Settings2, Shield, ShieldAlert, X,
} from 'lucide-react'
import { request, useDashboard, type Alert, type AlertStatus } from './api'
import { Alerts, Detection, LiveMonitoring } from './Monitoring'
import { Simulation, SystemSettings } from './Operations'
import { Badge, Empty, Evidence, Filter, ruleTitles, sourceMode, timeLabel } from './ui'
import '@fontsource-variable/inter/wght.css'
import { CollectionControls } from './CollectionControls'
import './styles.css'

const Overview = lazy(() => import('./Overview').then(module => ({ default: module.Overview })))

const pages = {
  overview: { title: 'Security Overview', nav: 'Overview', icon: LayoutDashboard, subtitle: 'Detection activity, current risk, and recent incidents.' },
  monitoring: { title: 'Live Monitoring', nav: 'Live Monitoring', icon: Activity, subtitle: 'Inspect incoming network records and their detection disposition.' },
  detection: { title: 'Detection & Risk', nav: 'Detection & Risk', icon: ScanLine, subtitle: 'Review configured rules, score contributions, and supporting evidence.' },
  alerts: { title: 'Security Alerts', nav: 'Security Alerts', icon: ShieldAlert, subtitle: 'Investigate and triage incidents reported by the detection engine.' },
  simulation: { title: 'Simulation & Evaluation', nav: 'Simulation & Evaluation', icon: FlaskConical, subtitle: 'Exercise detection rules with reproducible synthetic scenarios.' },
  settings: { title: 'Settings & System', nav: 'Settings & System', icon: Settings2, subtitle: 'Configure the detection engine and check local service health.' },
}
type Page = keyof typeof pages
const pageList = Object.keys(pages) as Page[]
const currentPage = (): Page => pageList.find(page => page === location.hash.slice(1)) ?? 'overview'
const statuses: AlertStatus[] = ['New', 'Acknowledged', 'Investigating', 'Resolved', 'False positive']

function AlertDialog({ alert, close, onUpdated }: { alert: Alert; close: () => void; onUpdated: (alert: Alert) => void }) {
  const dialog = useRef<HTMLDialogElement>(null)
  const [status, setStatus] = useState<AlertStatus>()
  const [saving, setSaving] = useState(false)
  const [error, setError] = useState('')
  const value = status ?? alert.status
  useEffect(() => { dialog.current?.showModal() }, [])
  async function submit(event: FormEvent) {
    event.preventDefault()
    setSaving(true)
    setError('')
    try {
      const updated = await request<Alert>(`/api/alerts/${alert.alert_id}/status`, {
        method: 'PATCH', body: JSON.stringify({ status: value }),
      })
      onUpdated(updated)
      setStatus(undefined)
    } catch (err) {
      setError((err as Error).message)
    } finally {
      setSaving(false)
    }
  }
  return <dialog ref={dialog} onCancel={close} className="alert-dialog" aria-labelledby="incident-title">
    <div className="dialog-header"><div><h2 id="incident-title">{ruleTitles[alert.detection_type]}</h2><p>{alert.description}</p></div>
      <button className="button icon-button" onClick={close} aria-label="Close alert details"><X size={20} /></button></div>
    <div className="dialog-content">
      <div className="badge-row"><Badge tone={alert.risk.severity}>{alert.risk.severity} · Risk {alert.risk.score}</Badge>
        <Badge>{alert.status}</Badge><Badge tone="blue">{sourceMode(alert.data_source)}</Badge></div>
      <Evidence alert={alert} />
      <p className="evidence-list"><strong>Risk contributions</strong> {alert.risk.contributions.map(([rule, weight]) => `${ruleTitles[rule]} +${weight}`).join(' · ') || 'None'}</p>
      <form onSubmit={event => void submit(event)} className="dialog-actions">
        <Filter label="Update alert status" value={value} onChange={next => setStatus(next as AlertStatus)} options={statuses} />
        <button className="button primary" disabled={saving || value === alert.status}>{saving ? 'Saving…' : 'Save status'}</button>
      </form>
      {error && <p role="alert" className="error-text">{error}</p>}
    </div>
  </dialog>
}

function App() {
  const [page, setPage] = useState(currentPage)
  const [selectedAlert, setSelectedAlert] = useState<Alert>()
  const { data, errors, loading, connection, lastRead, refresh } = useDashboard()
  const { title, subtitle } = pages[page]
  const alert = selectedAlert
  useEffect(() => {
    const update = () => { setPage(currentPage()); setSelectedAlert(undefined); window.scrollTo(0, 0) }
    window.addEventListener('hashchange', update)
    return () => window.removeEventListener('hashchange', update)
  }, [])
  return <div className="shell">
    <aside className="sidebar">
      <a className="brand" href="#overview"><span className="brand-mark"><Shield size={23} strokeWidth={1.9} /></span>
        <span><strong>SENTINEL</strong><small>Intrusion Detection</small></span></a>
      <div className="nav-group">
        <nav aria-label="Main navigation">{pageList.map(key => {
          const { nav, icon: Icon } = pages[key]
          return <a key={key} href={`#${key}`} title={nav} aria-label={nav} aria-current={page === key ? 'page' : undefined}>
            <Icon size={18} /><span>{nav}</span>{page === key && <ChevronRight className="nav-arrow" size={14} />}
          </a>
        })}</nav>
      </div>
      <div className="sidebar-footer">
        <a href="/docs" target="_blank" rel="noreferrer" title="API documentation"><CircleHelp size={17} /><span>API documentation</span><ArrowUpRight size={13} /></a>
        <div className="local-label"><span className="status-dot" /><span>Local instance</span></div>
      </div>
    </aside>
    <main>
      <div className="topbar"><div className="breadcrumb"><Shield size={15} /><span>Security operations</span><ChevronRight size={13} /><strong>{pages[page].nav}</strong></div>
        <div className="top-controls">
          <span className={`stream ${connection === 'Connected' ? 'connected' : ''}`} aria-label={`WebSocket ${connection.toLowerCase()}`}><span className="status-dot" />{connection === 'Connected' ? 'Stream connected' : connection}</span>
          <button className="button icon-button" title="Refresh data" aria-label="Refresh data" onClick={() => void refresh()}><RefreshCw size={16} /></button>
        </div>
      </div>
      <div className="workspace">
        <header className="page-heading">
          <div><h1>{title}</h1><p>{subtitle}</p></div>
          {page === 'overview' && <a className="button primary" href="#simulation"><FlaskConical size={17} />Run simulation</a>}
        </header>
        {errors.length > 0 && <div className="notice notice-error" role="alert"><Radio size={17} />
          <span>Could not refresh {errors.join(', ')}. Previously loaded values may be stale.</span>
          <button className="button small" onClick={() => void refresh()}>Retry</button></div>}
        {connection !== 'Connected' && <div className="notice disconnected"><Activity size={16} />
          <span>{connection === 'Connecting' ? 'Connecting to the live stream.' : 'Live stream disconnected. Reconnecting automatically. REST polling remains active.'}</span></div>}
        {page === 'overview' && <Suspense fallback={<Empty loading>Loading overview</Empty>}>
          <Overview {...data} loading={loading} onSelect={setSelectedAlert} openAlerts={() => { location.hash = 'alerts' }} />
        </Suspense>}
        {page === 'monitoring' && <div className="page-stack">
          <CollectionControls interfaces={data.interfaces} capture={data.capture} authentication={data.authentication}
            refresh={refresh} />
          <LiveMonitoring events={data.events} loading={loading} />
        </div>}
        {page === 'detection' && <Detection {...data} loading={loading} onSelect={setSelectedAlert} />}
        {page === 'alerts' && <Alerts alerts={data.alerts} loading={loading} onSelect={setSelectedAlert} />}
        {page === 'simulation' && <Simulation scenarios={data.scenarios} loading={loading} refresh={refresh} onSelect={setSelectedAlert} />}
        {page === 'settings' && <SystemSettings settings={data.settings} health={data.health} backendFailed={errors.includes('health')}
          connection={connection} loading={loading} refresh={refresh} />}
        <footer className="workspace-footer"><span>All timestamps shown in UTC</span>{lastRead && <span className="mono">Last refreshed {timeLabel(lastRead.toISOString())}</span>}</footer>
      </div>
    </main>
    {alert && <AlertDialog key={alert.alert_id} alert={alert} close={() => setSelectedAlert(undefined)}
      onUpdated={updated => { setSelectedAlert(updated); void refresh() }} />}
  </div>
}

createRoot(document.getElementById('root')!).render(<App />)
