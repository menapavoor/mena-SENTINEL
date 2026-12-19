import { useCallback, useEffect, useRef, useState } from 'react'

export type Severity = 'Low' | 'Medium' | 'High' | 'Critical'
export type AlertStatus = 'New' | 'Acknowledged' | 'Investigating' | 'Resolved' | 'False positive'
export type Scenario = 'normal' | 'port_scan' | 'connection_rate' | 'combined'
export type NetworkRule = 'port_scan' | 'connection_rate'
export type RuleName = NetworkRule | 'authentication_failure'
export type CollectorStatus = {
  state: 'idle' | 'starting' | 'running' | 'permission_denied' | 'error';
  error: string | null; interface: string | null; records: number;
}
export type AuthenticationStatus = CollectorStatus & {
  enabled: boolean; journal_available: boolean; unavailable_reason: string | null;
}
export type Risk = { score: number; severity: Severity; contributions: [RuleName, number][] }
export type SourceRisk = Risk & { source_ip: string }
export type RiskHistory = SourceRisk & { history: (Risk & { timestamp: string })[] }
export type Evidence = {
  count: number; threshold: number; window: number; first_seen: string; latest_seen: string;
  destination_ports: number[]; destination_hosts: string[]; connections_per_second: number | null;
}
export type Alert = {
  alert_id: string; detection_type: RuleName; source_ip: string; destination_ip: string | null;
  detected_at: string; risk: Risk; description: string; evidence: Evidence; recommended_response: string;
  status: AlertStatus; first_seen: string; last_seen: string; occurrence_count: number; data_source: string;
}
export type NetworkEvent = {
  event_id: string; timestamp: string; source_ip: string; destination_ip: string;
  source_port: number | null; destination_port: number | null; protocol: string;
  packet_size: number; tcp_flags: string | null; event_type: string; event_source: string;
  capture_mode: string; disposition: 'processed' | 'late';
}
export type Stats = {
  processed_events: number; late_events: number; alerts: number; scored_sources: number; watermark: string | null;
}
export type Rule = { window_seconds: number; threshold: number; weight: number }
export type Settings = Record<NetworkRule, Rule> & {
  authentication: Rule; authentication_enabled: boolean; cooldown_seconds: number; retransmission_seconds: number; severity_thresholds: [number, number, number];
}
export type Run = {
  events: { event_id: string; disposition: 'processed' | 'late' | 'duplicate' }[];
  alerts: Alert[];
}
export type Health = { status: string; database: string }
export type Connection = 'Connecting' | 'Connected' | 'Reconnecting'

export async function request<T>(path: string, options: RequestInit = {}): Promise<T> {
  const response = await fetch(path, {
    ...options,
    headers: options.body ? { 'Content-Type': 'application/json', ...options.headers } : options.headers,
  })
  if (!response.ok) {
    const payload = await response.json().catch(() => null)
    const detail = payload?.detail
    const message = Array.isArray(detail)
      ? detail.map(({ loc, msg }) => `${loc.slice(1).join(' · ')} ${msg}`).join('; ')
      : detail
    throw new Error(typeof message === 'string' ? message : `Request failed (HTTP ${response.status})`)
  }
  return response.json() as Promise<T>
}

async function history<T>(path: string, signal: AbortSignal): Promise<T[]> {
  const rows: T[] = []
  for (let offset = 0; ; offset += 500) {
    const page = await request<T[]>(`${path}?limit=500&offset=${offset}`, { signal })
    rows.push(...page)
    if (page.length < 500) return rows
  }
}

type Dashboard = {
  stats?: Stats; events?: NetworkEvent[]; alerts?: Alert[]; risks?: SourceRisk[];
  settings?: Settings; health?: Health; scenarios?: Scenario[];
  interfaces?: string[]; capture?: CollectorStatus; authentication?: AuthenticationStatus;
}
const readDashboard = (signal: AbortSignal) => ({
  stats: request<Stats>('/api/statistics', { signal }),
  events: request<NetworkEvent[]>('/api/events?limit=500', { signal }),
  alerts: history<Alert>('/api/alerts', signal),
  risks: history<SourceRisk>('/api/risk-scores', signal),
  settings: request<Settings>('/api/settings', { signal }),
  health: request<Health>('/api/health', { signal }),
  scenarios: request<Scenario[]>('/api/simulation/scenarios', { signal }),
  interfaces: request<string[]>('/api/interfaces', { signal }),
  capture: request<CollectorStatus>('/api/monitor/status', { signal }),
  authentication: request<AuthenticationStatus>('/api/authentication/status', { signal }),
})

export function useDashboard() {
  const [data, setData] = useState<Dashboard>({})
  const [loading, setLoading] = useState(true)
  const [errors, setErrors] = useState<string[]>([])
  const [connection, setConnection] = useState<Connection>('Connecting')
  const [lastRead, setLastRead] = useState<Date>()
  const active = useRef<AbortController>(null)

  const refresh = useCallback(async () => {
    active.current?.abort()
    const controller = new AbortController()
    active.current = controller
    const requests = readDashboard(controller.signal)
    const keys = Object.keys(requests) as (keyof Dashboard)[]
    const results = await Promise.allSettled(keys.map(key => requests[key]))
    if (controller.signal.aborted) return
    const updated = Object.fromEntries(results.flatMap((result, index) =>
      result.status === 'fulfilled' ? [[keys[index], result.value]] : []))
    const unavailable = keys.filter((_, index) => results[index].status === 'rejected')
    setData(previous => ({ ...previous, ...updated }))
    setErrors(unavailable)
    setLoading(false)
    if (!unavailable.length) setLastRead(new Date())
  }, [])

  useEffect(() => {
    let socket: WebSocket | undefined
    let retry: number | undefined
    let update: number | undefined
    let disposed = false
    let delay = 500
    function connect() {
      const scheme = location.protocol === 'https:' ? 'wss:' : 'ws:'
      socket = new WebSocket(`${scheme}//${location.host}/ws/live`)
      socket.onopen = () => {
        delay = 500
        setConnection('Connected')
      }
      socket.onmessage = () => {
        window.clearTimeout(update)
        update = window.setTimeout(() => void refresh(), 100)
      }
      socket.onclose = () => {
        if (disposed) return
        setConnection('Reconnecting')
        retry = window.setTimeout(connect, delay)
        delay = Math.min(delay * 2, 8000)
      }
    }
    void refresh()
    connect()
    const poll = window.setInterval(() => void refresh(), 5000)
    return () => {
      disposed = true
      socket?.close()
      active.current?.abort()
      window.clearTimeout(retry)
      window.clearTimeout(update)
      window.clearInterval(poll)
    }
  }, [refresh])

  return { data, errors, loading, connection, lastRead, refresh }
}
