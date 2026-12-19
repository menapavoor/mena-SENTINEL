import { useState } from 'react'
import { KeyRound, Radio } from 'lucide-react'
import { request, type AuthenticationStatus, type CollectorStatus } from './api'
import { Badge, Filter, Panel } from './ui'

const names = { idle: 'Stopped', running: 'Running', starting: 'Starting', permission_denied: 'Permission denied', error: 'Error' }

function statusBadge(status?: CollectorStatus) {
  return <Badge tone={status?.state === 'running' ? 'low' : status?.error ? 'critical' : 'neutral'}>
    {status ? names[status.state] : 'Unknown'}
  </Badge>
}

export function CollectionControls({ interfaces, capture, authentication, refresh }: {
  interfaces?: string[]; capture?: CollectorStatus; authentication?: AuthenticationStatus;
  refresh: () => Promise<void>;
}) {
  const [selected, setSelected] = useState('')
  const [busy, setBusy] = useState<'monitor' | 'authentication'>()
  const [errors, setErrors] = useState<{ monitor?: string; authentication?: string }>({})
  const running = capture?.state === 'running'
  const authRunning = authentication?.state === 'running'
  async function control(service: 'monitor' | 'authentication', start: boolean) {
    setBusy(service)
    setErrors(previous => ({ ...previous, [service]: undefined }))
    try {
      await request(`/api/${service}/${start ? 'start' : 'stop'}`, {
        method: 'POST',
        body: service === 'monitor' && start ? JSON.stringify({ interface: selected }) : undefined,
      })
    } catch (error) {
      setErrors(previous => ({ ...previous, [service]: (error as Error).message }))
    } finally {
      await refresh()
      setBusy(undefined)
    }
  }
  const captureError = errors.monitor || capture?.error
  const authError = errors.authentication || authentication?.error
  return <div className="equal-grid">
    <Panel title="Packet capture" caption="Select an authorized lab interface" icon={Radio} action={statusBadge(capture)}>
      <div className="panel-actions">
        <Filter label="Authorized lab interface" value={running ? capture?.interface ?? '' : selected} onChange={setSelected}
          options={[{ label: 'Select interface', value: '' }, ...(interfaces ?? [])]} disabled={running || !!busy} />
        <button className="button primary" disabled={!!busy || !capture || (!running && !interfaces?.includes(selected))}
          onClick={() => void control('monitor', !running)}>
          {busy === 'monitor' ? 'Working…' : running ? 'Stop capture' : 'Start capture'}
        </button>
      </div>
      {captureError ? <p role="alert" className="inline-error">{captureError}</p> :
        <p className="inline-error muted">{capture?.records ?? 0} records processed in this session.</p>}
    </Panel>
    <Panel title="SSH authentication" caption="Authorized system journal" icon={KeyRound}
      action={authentication?.journal_available ? statusBadge(authentication) : <Badge tone="high">Unavailable</Badge>}>
      <div className="panel-actions">
        <button className="button" disabled={!!busy || (!authRunning && (!authentication?.journal_available || !authentication.enabled))}
          onClick={() => void control('authentication', !authRunning)}>
          {busy === 'authentication' ? 'Working…' : authRunning ? 'Stop journal monitoring' : 'Start journal monitoring'}
        </button>
      </div>
      {authError ? <p role="alert" className="inline-error">{authError}</p> :
        <p className="inline-error muted">{authentication?.unavailable_reason ??
          (authentication?.enabled ? `${authentication.records} failures processed in this session.` : 'Authentication detector is disabled.')}</p>}
    </Panel>
  </div>
}
