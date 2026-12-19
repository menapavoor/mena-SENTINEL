import { useEffect, useState } from 'react'
import { ChartNoAxesCombined, Download, Gauge } from 'lucide-react'
import { Bar, BarChart, CartesianGrid, ResponsiveContainer, Tooltip, XAxis, YAxis } from 'recharts'
import { request } from './api'
import { Empty, Filter, Panel, dateLabel } from './ui'

type Metrics = {
  tp: number; tn: number; fp: number; fn: number; precision: number | null; recall: number | null;
  f1: number | null; accuracy: number | null; false_positive_rate: number | null;
  mean_detection_latency_ms: number | null; latency_samples: number; events: number;
  throughput_events_per_second: number; cpu_seconds: number; cpu_percent_one_core: number;
  peak_python_bytes: number;
}
type Split = 'tuning' | 'evaluation'
type Configuration = Record<Split, Metrics> & {
  name: string; port_scan_threshold: number; connection_rate_threshold: number;
}
type Report = {
  dataset_version: number; seeds: Record<Split, number>; traces_per_split: number;
  tuning_selected: string; process_peak_rss_bytes: number; measured_at: string;
  configurations: Configuration[];
}

const displayedName = (name: string) => name[0].toUpperCase() + name.slice(1)
const percentage = (value: number | null) => value === null ? '—' : `${(value * 100).toFixed(1)}%`
const mib = (bytes: number) => `${(bytes / 2 ** 20).toFixed(2)} MiB`
const percentTick = (value: number) => `${Math.round(value * 100)}%`

export function Evaluation() {
  const [report, setReport] = useState<Report | null>()
  const [error, setError] = useState('')
  const [running, setRunning] = useState(false)
  const [split, setSplit] = useState<Split>('evaluation')
  const [configuration, setConfiguration] = useState('default')
  useEffect(() => {
    const controller = new AbortController()
    request<Report | null>('/api/evaluation/results', { signal: controller.signal })
      .then(setReport).catch((failure: Error) => {
        if (!controller.signal.aborted) { setReport(null); setError(failure.message) }
      })
    return () => controller.abort()
  }, [])

  async function run() {
    setRunning(true)
    setError('')
    try {
      setReport(await request<Report>('/api/evaluation/run', { method: 'POST' }))
    } catch (failure) {
      setError((failure as Error).message)
    } finally {
      setRunning(false)
    }
  }

  const active = report?.configurations.find(item => item.name === configuration)
  const metrics = active?.[split]
  const chart = report?.configurations.map(item => ({ name: displayedName(item.name), f1: item[split].f1,
    falsePositiveRate: item[split].false_positive_rate }))
  return <>
    <Panel title="Academic evaluation" caption="Labelled synthetic traces with separate tuning and held-out evaluation" icon={Gauge}
      action={<button className="button primary" disabled={running || report === undefined} onClick={() => void run()}>
        {running ? 'Measuring…' : 'Run evaluation'}
      </button>}>
      {error && <p role="alert" className="inline-error">{error}</p>}
      {!report || !metrics || !active ? <Empty loading={report === undefined || running}>Run a benchmark to measure classification and processing performance.</Empty> : <>
        <div className="panel-actions">
          <Filter label="Dataset split" value={split} onChange={value => setSplit(value as Split)} options={[
            { label: 'Held-out evaluation', value: 'evaluation' }, { label: 'Tuning', value: 'tuning' },
          ]} />
          <Filter label="Threshold configuration" value={configuration} onChange={setConfiguration}
            options={report.configurations.map(item => ({ label: displayedName(item.name), value: item.name }))} />
          <a className="button small" href="/api/evaluation/export/csv" download><Download size={14} />CSV</a>
          <a className="button small" href="/api/evaluation/export/json" download><Download size={14} />JSON</a>
        </div>
        <dl className="run-figures">
          <div><dt>Precision</dt><dd>{percentage(metrics.precision)}</dd></div>
          <div><dt>Recall</dt><dd>{percentage(metrics.recall)}</dd></div>
          <div><dt>F1</dt><dd>{percentage(metrics.f1)}</dd></div>
          <div><dt>Accuracy</dt><dd>{percentage(metrics.accuracy)}</dd></div>
          <div><dt>False-positive rate</dt><dd>{percentage(metrics.false_positive_rate)}</dd></div>
        </dl>
        <div className="table-shell"><table aria-label="Confusion matrix">
          <thead><tr><th scope="col">Confusion matrix</th><th scope="col">Predicted suspicious</th><th scope="col">Predicted normal</th></tr></thead>
          <tbody>
            <tr><th scope="row">Labelled suspicious</th><td className="mono">TP {metrics.tp}</td><td className="mono">FN {metrics.fn}</td></tr>
            <tr><th scope="row">Labelled normal</th><td className="mono">FP {metrics.fp}</td><td className="mono">TN {metrics.tn}</td></tr>
          </tbody>
        </table></div>
        <div className="history-block">
          <h3>Processing measurements</h3>
          <ul className="mono">
            <li>{metrics.events.toLocaleString()} events · {Math.round(metrics.throughput_events_per_second).toLocaleString()} events/s</li>
            <li>{metrics.cpu_seconds.toFixed(4)} CPU seconds · {metrics.cpu_percent_one_core.toFixed(1)}% of one core</li>
            <li>{mib(metrics.peak_python_bytes)} peak Python allocations · {mib(report.process_peak_rss_bytes)} run peak RSS</li>
            <li>{metrics.mean_detection_latency_ms === null ? 'No true-positive latency samples' :
              `${metrics.mean_detection_latency_ms.toFixed(1)} ms mean event-time detection latency · ${metrics.latency_samples} true positives`}</li>
          </ul>
          <p className="muted">Dataset v{report.dataset_version} · seed {report.seeds[split]} · {report.traces_per_split} traces · measured {dateLabel(report.measured_at)} UTC</p>
        </div>
      </>}
    </Panel>
    {report && <Panel title="Threshold comparison" caption={`Selected on tuning data: ${displayedName(report.tuning_selected)}`} icon={ChartNoAxesCombined}>
      <div className="chart-legend"><span><i />F1</span><span><i />False-positive rate</span></div>
      <div className="activity-chart"><ResponsiveContainer width="100%" height="100%">
        <BarChart data={chart} margin={{ left: 5, right: 12, top: 8, bottom: 2 }}>
          <CartesianGrid stroke="#233247" strokeDasharray="3 4" vertical={false} />
          <XAxis dataKey="name" tick={{ fill: '#94a3b8', fontSize: 11 }} />
          <YAxis domain={[0, 1]} tickFormatter={percentTick} tick={{ fill: '#94a3b8', fontSize: 11 }} width={47} />
          <Tooltip formatter={value => percentage(Number(value))} cursor={{ fill: '#ffffff09' }}
            contentStyle={{ background: '#101a2a', border: '1px solid #233247', borderRadius: 8 }} />
          <Bar name="F1" dataKey="f1" fill="#00d4aa" radius={[4, 4, 0, 0]} isAnimationActive={false} />
          <Bar name="False-positive rate" dataKey="falsePositiveRate" fill="#38bdf8" radius={[4, 4, 0, 0]} isAnimationActive={false} />
        </BarChart>
      </ResponsiveContainer></div>
      <div className="table-shell"><table aria-label="Threshold comparison">
        <thead><tr><th>Configuration</th><th>Port scan</th><th>Connection rate</th><th>F1</th><th>False-positive rate</th></tr></thead>
        <tbody>{report.configurations.map(item => <tr key={item.name}>
          <td>{displayedName(item.name)}</td><td className="mono">{item.port_scan_threshold}</td>
          <td className="mono">{item.connection_rate_threshold}</td><td className="mono">{percentage(item[split].f1)}</td>
          <td className="mono">{percentage(item[split].false_positive_rate)}</td>
        </tr>)}</tbody>
      </table></div>
    </Panel>}
  </>
}
