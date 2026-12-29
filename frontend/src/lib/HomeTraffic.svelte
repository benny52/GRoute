<script lang="ts">
  import { onMount } from 'svelte';
  import { api, type TrafficPoint } from '../api';
  import { every } from '../poll';
  import { formatSpeed } from './tunnelSpeeds';
  import { mergeTraffic, trafficPlot } from './trafficPlot';

  const pref = 'groute.home.showDirect';
  let direct = $state(false);
  let points = $state.raw<TrafficPoint[]>([]);
  let now = $state(Date.now());
  let error = $state(false);
  let cursor = $state<number | null>(null);
  const plot = $derived(trafficPlot(points, now, direct));
  const minutes = new Intl.DateTimeFormat('ru-RU', { hour: '2-digit', minute: '2-digit' });
  const seconds = new Intl.DateTimeFormat('ru-RU', { hour: '2-digit', minute: '2-digit', second: '2-digit' });

  onMount(() => {
    try { direct = localStorage.getItem(pref) === '1'; } catch { /* session only */ }
    let busy = false, disposed = false;
    async function refresh() {
      if (busy) return;
      busy = true;
      const after = points[points.length - 1]?.at ?? 0;
      try {
        const batch = await api.HomeTraffic(after > Date.now() ? 0 : after);
        if (disposed) return;
        now = Date.now();
        points = mergeTraffic(points, batch ?? [], now);
        error = false;
      } catch {
        if (disposed) return;
        now = Date.now();
        points = mergeTraffic(points, [], now);
        error = true;
      } finally {
        busy = false;
      }
    }
    void refresh();
    const stop = every(refresh, 1000);
    return () => { disposed = true; stop(); };
  });

  function toggle(e: Event) {
    direct = (e.currentTarget as HTMLInputElement).checked;
    try { localStorage.setItem(pref, direct ? '1' : '0'); } catch { /* session only */ }
  }

  function pointAt(e: PointerEvent) {
    const rect = (e.currentTarget as HTMLElement).getBoundingClientRect();
    cursor = Math.max(0, Math.min(1, (e.clientX - rect.left) / rect.width));
  }
  const picked = $derived.by(() => {
    if (cursor === null) return;
    const at = plot.start + cursor * (plot.end - plot.start);
    let closest: TrafficPoint | undefined;
    let delta = 1500;
    for (const p of points) {
      const dt = Math.abs(p.at - at);
      if (dt < delta) { closest = p; delta = dt; }
    }
    return closest;
  });
</script>

<section class="card history" aria-label="Скорость трафика за последние 10 минут">
  <div class="summary">
    <div class="legends">
      {#each plot.lines as line, i (line.color)}
        {#if i % 2 === 0}<b>{line.key === 'vpn' ? 'VPN' : 'Напрямую'}</b>{/if}
        <span class="rate {line.color}" class:dashed={line.key === 'direct'} title={line.label}>
          <i></i>{line.direction === 'up' ? '↑' : '↓'} {formatSpeed(line.current)}
        </span>
      {/each}
    </div>
    <label><input type="checkbox" checked={direct} onchange={toggle} /> Показывать прямой трафик</label>
  </div>

  <div class="chart">
    <div class="scale" aria-hidden="true">
      <span>{formatSpeed(plot.ceiling)}</span>
      <span>{formatSpeed(plot.ceiling / 2)}</span>
      <span>0</span>
    </div>
    <div class="plot" role="img" aria-label="Скорость отправки и получения за 10 минут"
      onpointermove={pointAt} onpointerleave={() => cursor = null}>
      <svg viewBox="0 0 600 80" preserveAspectRatio="none" aria-hidden="true">
        <defs>
          {#each plot.lines.slice(0, 2) as line (line.color)}
            <linearGradient id="traffic-{line.color}" class={line.color} x1="0" x2="0" y1="0" y2="100%">
              <stop stop-color="currentColor" stop-opacity=".26" />
              <stop offset="1" stop-color="currentColor" stop-opacity=".025" />
            </linearGradient>
          {/each}
        </defs>
        <path class="grid" d="M0 0H600 M0 40H600 M0 80H600" />
        {#each plot.lines as line (line.color)}
          {#if line.key === 'vpn' && line.area}
            <path d={line.area} fill="url(#traffic-{line.color})" />
          {/if}
          {#if line.path}
            <path class="curve {line.color}" class:dashed={line.key === 'direct'} d={line.path} />
          {/if}
        {/each}
      </svg>
      {#each plot.lines as line (line.color)}
        {#if line.current !== undefined}
          <i class="latest {line.color}" style:bottom={100 * line.current / plot.ceiling + '%'}></i>
        {/if}
      {/each}
      {#if error || points.length < 2}
        <span class="waiting">{error ? 'Не удалось получить данные' : 'Ждём первых измерений…'}</span>
      {/if}
      {#if cursor !== null && picked}
        <div class="marker" style:--cursor={cursor * 100 + '%'}>
          <div class="hint" class:left={cursor > .5}>
            <strong>{seconds.format(picked.at)}</strong>
            {#each plot.lines as line (line.color)}
              <span class={line.color}>{line.label} <b>{formatSpeed(picked[line.key]?.[line.direction])}</b></span>
            {/each}
          </div>
        </div>
      {/if}
    </div>
    <span class="duration">10 минут</span>
    <div class="times">
      {#each [0, 2, 4, 6, 8, 10] as n}
        <span style:left={n * 10 + '%'}>{minutes.format(plot.start + n * 60000)}</span>
      {/each}
    </div>
  </div>
  {#if direct && points.length >= 2 && !error && plot.lines[2].current === undefined}
    <p class="small muted">Сейчас нет измерения прямого трафика. «—» означает, что данные недоступны.</p>
  {/if}
</section>

<style>
  .history { min-width: 0; padding-block: 14px 12px; container-type: inline-size; }
  .rate, label { display: flex; align-items: center; }
  .summary { display: grid; grid-template-columns: minmax(0, 1fr) max-content; align-items: center; gap: 8px 16px; font-size: 13px; }
  .legends { display: grid; grid-template-columns: max-content repeat(2, minmax(0, 9.3em)); gap: 4px 14px; }
  .rate { gap: 5px; font-weight: 650; font-variant-numeric: tabular-nums; white-space: nowrap; }
  .rate i { width: 16px; border-top: 2px solid; }
  .rate.dashed i { border-top-style: dashed; }
  label { cursor: pointer; gap: 6px; margin-left: auto; }
  label input { margin: 0; }
  .sent { color: #c06405; color: light-dark(#a45000, #ffb148); }
  .received { color: #1881e0; color: light-dark(#0867b6, #52baff); }
  .direct-sent { color: #9867db; color: light-dark(#7d39bf, #c197ff); }
  .direct-received { color: #109a82; color: light-dark(#007961, #3cdfb6); }
  .chart { display: grid; grid-template-columns: 74px minmax(0, 1fr); gap: 7px 12px; margin-top: 16px; color: var(--muted); font-size: 11px; font-variant-numeric: tabular-nums; }
  .scale { display: flex; justify-content: space-between; }
  .times { position: relative; }
  .times span { position: absolute; width: max-content; white-space: nowrap; transform: translateX(-50%); }
  .times span:first-child { transform: none; }
  .times span:last-child { transform: translateX(-100%); }
  .scale { flex-direction: column; align-items: flex-end; white-space: nowrap; margin: -7px 0; }
  .duration { text-align: right; }
  .plot { position: relative; height: clamp(68px, 10vh, 108px); cursor: crosshair; }
  svg { width: 100%; height: 100%; display: block; overflow: visible; }
  .grid, .curve { fill: none; vector-effect: non-scaling-stroke; }
  .grid { stroke: var(--border); }
  .curve { stroke: currentColor; stroke-width: 1.65; stroke-linejoin: round; }
  .curve.dashed { stroke-dasharray: 5 3; }
  .latest { position: absolute; right: 0; width: 5px; height: 5px; border-radius: 50%; background: currentColor; transform: translateY(50%); }
  .marker, .waiting { position: absolute; inset: 0; pointer-events: none; }
  .waiting { display: grid; place-items: center; font-size: 12px; }
  .marker { z-index: 1; }
  .marker::before { content: ''; position: absolute; left: var(--cursor); top: 0; bottom: 0; border-left: 1px solid var(--muted); }
  .hint { position: absolute; left: calc(var(--cursor) + 10px); top: 0; display: grid; gap: 2px; padding: 8px 12px; border: 1px solid var(--border); background: var(--surface); color: var(--text); border-radius: var(--radius-sm); box-shadow: var(--shadow); white-space: nowrap; font-size: 12px; }
  .hint.left { right: calc(100% - var(--cursor) + 10px); left: auto; }
  .hint span { display: flex; justify-content: space-between; gap: 12px; }
  p { margin: 6px 0 0; }
  @container (max-width: 535px) {
    .summary { grid-template-columns: minmax(0, 1fr); }
    label { margin-left: 0; }
  }
  @container (max-width: 495px) {
    .legends { font-size: 12px; gap: 4px 8px; grid-template-columns: max-content repeat(2, max-content); }
    .rate i { display: none; }
    .times span:nth-child(2), .times span:nth-child(5) { display: none; }
  }
  @container (max-width: 640px) {
    .hint, .hint.left { left: 50%; right: auto; top: 80%; transform: translateX(-50%); }
  }
</style>
