import { useId } from 'react';
import { formatTrafficBytes } from './LiveNetworkFlow';

export interface TrafficActivityPoint { at: number; rx: number; tx: number }

export function TrafficActivityChart({ points, availability, title = 'Network activity', className = '' }: {
  points: TrafficActivityPoint[];
  availability: 'live' | 'waiting' | 'unavailable' | 'simulation';
  title?: string;
  className?: string;
}) {
  const id = useId();
  const data = availability === 'simulation' ? [] : points.filter(point => Number.isFinite(point.at) && Number.isFinite(point.rx) && Number.isFinite(point.tx) && point.rx >= 0 && point.tx >= 0).slice(-24).sort((left, right) => left.at - right.at);
  const latest = data.at(-1);
  const peak = Math.max(1, ...data.map(point => point.rx + point.tx));
  const start = data[0]?.at ?? 0;
  const span = Math.max(1, (latest?.at ?? start) - start);
  const coordinates = data.map((point, index) => ({ x: data.length === 1 ? 200 : 30 + (point.at - start) / span * 354, y: 164 - (point.rx + point.tx) / peak * 124, index }));
  const path = coordinates.map((point, index) => {
    if (!index) return `M${point.x} ${point.y}`;
    const previous = coordinates[index - 1]; const mid = (previous.x + point.x) / 2;
    return `C${mid} ${previous.y} ${mid} ${point.y} ${point.x} ${point.y}`;
  }).join(' ');
  const value = latest && availability === 'live' ? `${formatTrafficBytes(latest.rx + latest.tx)}/s` : '--';
  return <section className={`traffic-activity-chart ${availability !== 'live' ? 'traffic-chart-paused' : ''} ${className}`} aria-label={title}>
    <div className="traffic-chart-heading"><h2>{title}</h2><span>Peer traffic</span></div>
    <div className="traffic-chart-value"><strong aria-label={value === '--' ? 'Not measured' : undefined}>{value}</strong><span>{latest && availability === 'live' ? 'Current throughput' : 'Awaiting measurements'}</span></div>
    <svg viewBox="0 0 410 204" role="img" aria-label={data.length ? 'Measured peer throughput history' : 'No measured throughput history'}>
      <defs><linearGradient id={`${id}-fill`} x1="0" y1="0" x2="0" y2="1"><stop stopColor="#ffffff" stopOpacity=".55" /><stop offset="1" stopColor="#ffffff" stopOpacity="0" /></linearGradient></defs>
      <path d="M30 40h354M30 81h354M30 122h354M30 164h354M30 28v144M118 28v144M206 28v144M294 28v144M384 28v144" className="traffic-chart-grid" />
      {coordinates.length > 1 && <><path d={`${path} L384 164 L30 164 Z`} fill={`url(#${id}-fill)`} /><path d={path} className="traffic-chart-line" /></>}
      {coordinates.map(point => <circle key={`${data[point.index].at}-${point.index}`} cx={point.x} cy={point.y} r="2.5" className="traffic-chart-point" />)}
      {data.length > 0 && <><text x="30" y="192" className="traffic-chart-axis">{new Date(start).toLocaleTimeString(undefined, { hour: '2-digit', minute: '2-digit' })}</text><text x="384" y="192" textAnchor="end" className="traffic-chart-axis">{new Date(latest!.at).toLocaleTimeString(undefined, { hour: '2-digit', minute: '2-digit' })}</text></>}
    </svg>
    {!data.length && <span className="traffic-chart-empty">No measured history yet</span>}
    <span className="traffic-chart-caption">{data.length ? `${data.length} measured samples` : availability === 'simulation' ? 'Simulation does not measure traffic' : 'Native peer samples only'}</span>
  </section>;
}
