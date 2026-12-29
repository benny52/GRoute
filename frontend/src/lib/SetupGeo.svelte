<script lang="ts">
  import { onMount } from 'svelte';
  import { api, errText, type WizardGeoPlan } from '../api';
  import { loadGeo } from '../geo.svelte';
  import { hide } from '../state.svelte';
  import AssignmentDialog from './AssignmentDialog.svelte';

  let { onready, onskip }: { onready: () => void; onskip: () => void } = $props();
  let phase = $state<'checking' | 'downloading' | 'attention'>('checking');
  let plan = $state<WizardGeoPlan | null>(null);
  let error = $state('');
  let visible = $state(false);
  let progress = $state<[number, number]>([0, 0]);
  let mounted = false;

  onMount(() => {
    mounted = true;
    void prepare();
    return () => { mounted = false; };
  });

  // Poll serially. Leaving this attempt also invalidates an in-flight
  // progress response, so it cannot affect the next attempt.
  $effect(() => {
    if (phase !== 'downloading') return;
    let active = true;
    let timer: ReturnType<typeof setTimeout>;
    async function poll() {
      try {
        const info = await api.GeoInfo();
        if (active && info.busy) progress = info.progress;
      } catch {} // PrepareWizardGeo reports the outcome of the download.
      if (active) timer = setTimeout(poll, 650);
    }
    void poll();
    return () => { active = false; clearTimeout(timer); };
  });

  async function prepare() {
    phase = 'checking';
    error = '';
    progress = [0, 0];
    try {
      const needed = await api.WizardGeoPlan();
      if (!mounted) return;
      plan = needed;
      if (needed.files.length) {
        visible = true;
        phase = 'downloading';
        try {
          await api.PrepareWizardGeo();
        } catch (e) {
          if (!mounted) return;
          error = errText(e);
        }
        if (!mounted) return;
        // One file can succeed while another fails. Only the final
        // compiled rules describe which lists are still unavailable.
        plan = null;
        const result = await api.WizardGeoPlan();
        if (!mounted) return;
        plan = result;
        void loadGeo(true);
        if (!error && result.files.length) error = 'Не все нужные базы удалось подготовить.';
      }
      if (!error && !plan.warnings.length) {
        onready();
        return;
      }
    } catch (e) {
      if (!mounted) return;
      error = [error, errText(e)].filter(Boolean).join(' ');
    }
    phase = 'attention';
    visible = true;
  }
</script>

{#if visible}
  <AssignmentDialog title="Подготовка баз правил" onclose={onskip} locked>
    {#if phase === 'attention'}
      {#if error}<p class="note error" role="alert">{hide(error)}</p>{/if}
      {#if plan?.warnings.length}
        <p><b>Состояние выбранных списков</b></p>
        <ul>{#each plan.warnings as warning}<li>{hide(warning)}</li>{/each}</ul>
      {/if}
      <p class="muted small">Правила сохранены. Обновить базы позже можно в настройках, в разделе «Базы правил».</p>
      <div class="row end">
        <button onclick={onskip}>Завершить без обновления</button>
        <button class="primary" onclick={prepare}>Повторить</button>
      </div>
    {:else if phase === 'downloading' && plan}
      <p class="muted small">Загружаем базы для выбранных списков.</p>
      {#each plan.files as file}
        {@const value = progress[file === 'geosite.dat' ? 0 : 1]}
        <div class="file">
          <span>{file === 'geosite.dat' ? 'Сайты' : 'IP-адреса'} · {file}</span>
          <span class="percent">{value > 0 ? Math.round(value * 100) + ' %' : ''}</span>
          <div class="track" role="progressbar" aria-label={file} aria-valuemin={0} aria-valuemax={100}
            aria-valuenow={value > 0 ? Math.round(value * 100) : undefined}>
            {#if value > 0}
              <span class="fill" style:transform={'scaleX(' + Math.min(value, 1) + ')'}></span>
            {:else}
              <span class="waiting"></span>
            {/if}
          </div>
        </div>
      {/each}
    {:else}
      <p role="status">Проверяем базы для выбранных правил…</p>
    {/if}
  </AssignmentDialog>
{:else}
  <p class="muted" role="status">Проверяем базы для выбранных правил…</p>
{/if}

<style>
  .file { display: grid; grid-template-columns: 1fr auto; gap: 6px 12px; margin-block: 12px; }
  .percent { font-variant-numeric: tabular-nums; }
  .track { grid-column: 1 / -1; height: 8px; border-radius: 4px; background: var(--border); overflow: hidden; }
  .track span { display: block; height: 100%; background: var(--accent); border-radius: inherit; }
  .fill { transform-origin: left; transition: transform 650ms linear; }
  .waiting { width: 30%; animation: glide 2.4s ease-in-out infinite alternate; }
  @keyframes glide { to { transform: translateX(233.333%); } }
  @media (prefers-reduced-motion: reduce) { .fill { transition: none; } .waiting { animation: none; opacity: 0.6; } }
  ul { max-height: 32vh; overflow: auto; padding-inline-start: 22px; overflow-wrap: anywhere; }
</style>
