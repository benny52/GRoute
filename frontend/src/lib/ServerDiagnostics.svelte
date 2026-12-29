<script lang="ts">
  import { onMount } from 'svelte';
  import { api, errText, type ServiceCheckState, type ServiceResult, type SpeedProvider, type SpeedTestState } from '../api';
  import { ui, hide, serverLabel } from '../state.svelte';
  import { every } from '../poll';
  import Icon from './Icon.svelte';

  let { go }: { go: (id: string) => void } = $props();
  const providers = { speedtest: 'Speedtest', yandex: 'Яндекс Интернетометр' };
  const labels = {
    idle: 'Не проверялся', waiting: 'В очереди', checking: 'Проверяем…', available: 'Сайт доступен',
    restricted: 'Доступ ограничен', failed: 'Ошибка', unknown: 'Доступ не подтверждён', cancelled: 'Остановлено',
  };
  let chosen = $state('');
  let speed = $state.raw<SpeedTestState>();
  let checks = $state.raw<ServiceCheckState>();
  let busy = $state(false);
  let actionError = $state('');
  let readError = $state('');
  let seq = 0;
  let polling = false;
  const running = $derived(!!speed?.running || !!checks?.running);
  const target = $derived(speed?.running ? speed.profileId : checks?.running ? checks.profileId : chosen);
  const profile = $derived(ui.profiles.find(p => p.id === target) ?? (running ? undefined :
    ui.profiles.find(p => p.id === ui.status?.mainId || p.main) ?? ui.profiles[0]));
  const disabled = $derived(busy || running || !profile || !checks || !speed || !!readError);
  const items = $derived<ServiceResult[]>((checks?.items ?? []).map(item =>
    checks?.profileId === profile?.id ? item : { id: item.id, name: item.name, state: 'idle' }));
  const pending = $derived(items.filter(i => i.state === 'waiting' || i.state === 'checking').length);

  async function refresh() {
    const id = ++seq;
    polling = true;
    try {
      const [nextSpeed, nextChecks] = await Promise.all([api.SpeedTestState(), api.ServiceCheckState()]);
      if (id !== seq) return;
      if (nextSpeed.running) chosen = nextSpeed.profileId;
      else if (nextChecks.running) chosen = nextChecks.profileId;
      else if (!chosen) chosen = nextChecks.profileId || nextSpeed.profileId;
      speed = nextSpeed;
      checks = nextChecks;
      readError = '';
    } catch (e) {
      if (id === seq) readError = errText(e);
    } finally {
      if (id === seq) polling = false;
    }
  }

  onMount(() => {
    let profiles = ui.profiles;
    void refresh();
    const stop = every(() => {
      if (!polling && !busy && (running || readError || profiles !== ui.profiles)) {
        profiles = ui.profiles;
        void refresh();
      }
    }, 550);
    return () => { seq++; stop(); };
  });

  async function run(action: () => Promise<void>) {
    if (busy) return;
    busy = true;
    actionError = '';
    seq++;
    try { await action(); } catch (e) { actionError = errText(e); }
    await refresh();
    busy = false;
  }

  function measure(provider: SpeedProvider) {
    const id = profile?.id;
    if (!disabled && id) void run(() => api.StartSpeedTest(id, provider));
  }

  function check(id: string) {
    const server = profile?.id;
    if (!disabled && server) void run(() => api.StartServiceChecks(server, id));
  }
</script>

<div class="diagnostics">
  <header>
    <h1>Скорость и сервисы</h1>
    <p class="muted">Для проверки выберите один сервер. Основной сервер и правила останутся прежними.</p>
  </header>

  {#if readError || actionError}
    <div role="alert" class="note error">{hide(actionError || readError)}</div>
  {/if}
  {#if !ui.profiles.length && !running}
    <section class="card row">
      <b class="grow">Добавьте сервер, чтобы начать проверку</b>
      <button class="primary" onclick={() => go('servers')}>Перейти к серверам <Icon name="arrow" size={16} /></button>
    </section>
  {:else}
    <section class="card measure">
      <label for="diagnostic-server">Сервер для проверки</label>
      <select id="diagnostic-server" disabled={busy || running} value={profile?.id ?? ''}
        onchange={e => { chosen = e.currentTarget.value; actionError = ''; }}>
        {#if running && !profile}<option value="">Сервер удалён</option>{/if}
        {#each ui.profiles as p (p.id)}
          <option value={p.id}>{serverLabel(p)}</option>
        {/each}
      </select>
      <div class="speed">
        <h2><Icon name="gauge" /> Замер скорости</h2>
        {#if speed?.running}
          <div class="row">
            <span class="grow"><b>{speed.provider && providers[speed.provider]}</b> · Отдельное окно Edge</span>
            <button disabled={busy} onclick={() => run(() => api.StopSpeedTest())}>Остановить замер</button>
          </div>
        {:else}
          <div class="providers">
            <button disabled={disabled} onclick={() => measure('speedtest')}>Speedtest <Icon name="external" size={15} /></button>
            <button disabled={disabled} onclick={() => measure('yandex')}>Яндекс Интернетометр <Icon name="external" size={15} /></button>
          </div>
        {/if}
        {#if speed?.error && speed.profileId === profile?.id}
          <div role="alert" class="note error">{hide(speed.error)}</div>
        {/if}
        <p class="small muted">
          {#if speed?.running}
            Дождитесь открытия сайта и запустите тест. Чтобы закончить, закройте окно Edge.
          {:else}
            Сайт откроется в отдельном окне Edge и покажет результат. Замер расходует трафик сервера.
          {/if}
        </p>
      </div>
    </section>

    <section class="card services">
      <div class="row">
        <h2 class="grow"><Icon name="globe" /> Доступность сервисов</h2>
        {#if checks?.running}
          <span class="muted small" aria-live="polite">Осталось проверить {pending}</span>
          <button class="primary" disabled={busy} onclick={() => run(() => api.StopServiceChecks())}>Остановить</button>
        {:else}
          <button class="primary" disabled={disabled} onclick={() => check('')}>Проверить все</button>
        {/if}
      </div>
      <p class="muted small">Проверяем открытие сайта без входа в аккаунт. Доступ к контенту может отличаться.</p>
      <div class="catalog">
        {#each items as item (item.id)}
          <article data-state={item.state}>
            <div class="item-head">
              <strong>{item.name}</strong>
              <button class="one" disabled={disabled} aria-label={'Проверить ' + item.name}
                onclick={() => check(item.id)}>Проверить</button>
            </div>
            <div class="outcome" class:working={item.state === 'checking'}>
              <i></i>{labels[item.state]}
              {#if item.region}<span class="region" title="Регион по данным сервиса">{item.region}</span>{/if}
            </div>
            {#if item.detail && item.state !== 'available' && item.state !== 'cancelled'}
              <p class="small muted">{item.detail}</p>
            {/if}
          </article>
        {:else}
          {#if !readError}<span class="muted">Загружаем список…</span>{/if}
        {/each}
      </div>
    </section>
  {/if}
</div>

<style>
  .diagnostics { display: grid; gap: 16px; grid-template-columns: minmax(0, 1fr); overflow-wrap: anywhere; }
  p { margin: 5px 0 0; }
  h2 { display: flex; align-items: center; gap: 8px; margin: 0; min-width: max-content; }
  .measure { display: grid; grid-template-columns: max-content minmax(0, 1fr); align-items: center; gap: 14px; }
  label { font-weight: 600; }
  select { width: 100%; }
  .speed { grid-column: 1 / -1; display: flex; align-items: center; gap: 8px 18px; flex-wrap: wrap; border-top: 1px solid var(--border); padding-top: 14px; }
  .providers { display: flex; gap: 8px; flex-wrap: wrap; }
  .providers button { border-color: var(--border); font-weight: 600; gap: 10px; }
  .providers button:hover:not(:disabled), .one:hover:not(:disabled) { color: var(--accent); background: var(--accent-soft); border-color: var(--accent); }
  .speed p, .speed .note { flex-basis: 100%; margin: 0; }
  .speed .row { flex: 1; min-width: min(100%, 360px); }
  .services { container-type: inline-size; }
  .catalog { display: grid; gap: 10px; margin-top: 15px; grid-template-columns: repeat(2, minmax(0, 1fr)); }
  article { padding: 11px 14px; border: 1px solid var(--border); border-radius: var(--radius-sm); }
  .item-head, .outcome { display: flex; align-items: center; gap: 7px; }
  .item-head { justify-content: space-between; }
  .one { font-size: 12.5px; padding: 4px 10px; }
  .outcome { margin-top: 6px; color: var(--muted); font-size: 13px; font-weight: 550; }
  .outcome i { flex: none; width: 7px; height: 7px; border-radius: 50%; background: currentColor; }
  .region { margin-left: auto; font-size: 12px; color: var(--text); background: var(--surface-2); border-radius: 4px; padding: 0 5px; }
  [data-state='available'] .outcome { color: var(--direct); color: light-dark(#08753d, var(--direct)); }
  [data-state='failed'] .outcome, [data-state='restricted'] .outcome { color: var(--block); }
  [data-state='unknown'] .outcome { color: var(--warn); }
  .working { color: var(--accent); }
  @media (max-width: 640px) {
    .measure { grid-template-columns: minmax(0, 1fr); gap: 8px; }
    h2 { min-width: 200px; }
    .providers button { flex: 1; }
  }
  @container (max-width: 477px) {
    .catalog { grid-template-columns: minmax(0, 1fr); }
  }
  @container (min-width: 982px) {
    .catalog { grid-template-columns: repeat(4, minmax(0, 1fr)); }
  }
</style>
