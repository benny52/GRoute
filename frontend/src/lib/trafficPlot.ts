import type { TrafficPoint, TrafficRate } from '../api';

const duration = 600_000;
const stale = 5000;

export function mergeTraffic(prev: TrafficPoint[], next: TrafficPoint[], now: number): TrafficPoint[] {
  const last = prev[prev.length - 1]?.at;
  const reset = last > now || next[0]?.at <= last;
  return (reset ? next : prev.concat(next)).filter(p => p.at >= now - duration);
}

const series = [
  { key: 'vpn', direction: 'up', label: 'VPN · отправлено', color: 'sent' },
  { key: 'vpn', direction: 'down', label: 'VPN · получено', color: 'received' },
  { key: 'direct', direction: 'up', label: 'Напрямую · отправлено', color: 'direct-sent' },
  { key: 'direct', direction: 'down', label: 'Напрямую · получено', color: 'direct-received' },
] as const;

function niceCeiling(max: number) {
  const unit = max >= 1024 ** 2 ? 1024 ** 2 : 1024;
  const base = Math.pow(10, Math.floor(Math.log10(Math.max(1, max / unit)))) * unit;
  return ([1, 2, 4, 5, 8, 10].find(n => n * base >= max) ?? 10) * base;
}

export function trafficPlot(points: TrafficPoint[], now: number, direct: boolean) {
  const shown = series.slice(0, direct ? 4 : 2);
  let max = 0;
  for (const p of points) {
    for (const s of shown) max = Math.max(max, p[s.key]?.[s.direction] ?? 0);
  }
  const ceiling = niceCeiling(max);
  const last = points[points.length - 1];
  const recent = last && now - last.at <= stale ? last : undefined;
  const end = recent?.at ?? now;
  const start = end - duration;

  // One horizontal unit is one second. Missing samples start a new segment.
  function curve(key: 'vpn' | 'direct', direction: keyof TrafficRate) {
    let path = '', area = '', firstX = '', lastX = '', previous = 0;
    function close() {
      if (firstX) area += 'L' + lastX + ',80L' + firstX + ',80Z';
      firstX = '';
    }
    for (const p of points) {
      const rate = p[key]?.[direction];
      if (rate === undefined || p.at - previous > stale) close();
      if (rate === undefined) continue;
      const x = ((p.at - start) / 1000).toFixed(2);
      const y = (80 * (1 - rate / ceiling)).toFixed(2);
      const step = (firstX ? 'L' : 'M') + x + ',' + y;
      if (!firstX) firstX = x;
      lastX = x;
      path += step;
      area += step;
      previous = p.at;
    }
    close();
    return { path, area, current: recent?.[key]?.[direction] };
  }
  return { start, end, ceiling, lines: shown.map(s => ({ ...s, ...curve(s.key, s.direction) })) };
}
