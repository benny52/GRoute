<script lang="ts">
  import { onMount } from 'svelte';
  import { api, errText, fmtBytes, type ProfileSummary, type Profile, type ImportResult } from '../api';
  import AssignmentReview from './AssignmentReview.svelte';
  import ServerAssignments from './ServerAssignments.svelte';
  import { ui, hide } from '../state.svelte';
  import Icon from './Icon.svelte';
  import ProfileEditor from './ProfileEditor.svelte';
  import CheckProfile from './CheckProfile.svelte';
  import Help from './Help.svelte';
  import Groups from './Groups.svelte';
  import { batch, cancelBatch, checkAll } from './batchCheck.svelte';

  let { onchange }: { onchange: () => void } = $props();

  // groups: the page has two tabs, «Серверы» and «Группы» (remembered).
  function storedTab(): 'servers' | 'groups' {
    try {
      return localStorage.getItem('hyroute.serversTab') === 'groups' ? 'groups' : 'servers';
    } catch {
      return 'servers';
    }
  }
  let tab = $state(storedTab());
  function setTab(t: 'servers' | 'groups') {
    tab = t;
    try {
      localStorage.setItem('hyroute.serversTab', t);
    } catch {}
  }
  // Groups are edited in the full interface; the simple one only picks
  // them as targets.
  const view = $derived(ui.expert ? tab : 'servers');

  // The list is the shared one: App reloads it on every change the backend
  // reports, a background subscription update included, so the page never
  // shows (and moves by) a list that is no longer there.
  const list = $derived(ui.profiles);
  let adding = $state(false);
  let text = $state('');
  let result = $state<ImportResult | null>(null);
  let error = $state('');
  let info = $state('');
  let editing = $state<Profile | null>(null);
  let editingSource = $state(''); // the subscription name of the edited server
  let checking = $state<ProfileSummary | null>(null);
  let removing = $state<ProfileSummary | null>(null);
  let usage = $state<ProfileSummary | null>(null);
  let transferring = $state<(ProfileSummary & { duplicateId?: string }) | null>(null);

  async function load() {
    try {
      ui.profiles = await api.Profiles();
    } catch (e) {
      error = errText(e);
    }
  }

  onMount(load);

  async function after() {
    await load();
    onchange();
  }

  let confPicker = $state<HTMLInputElement>();

  async function readConf(input: HTMLInputElement) {
    const file = input.files?.[0];
    input.value = '';
    if (!file) return;
    error = '';
    if (file.size > 256 * 1024) {
      error = 'Размер файла AmneziaWG превышает 256 КБ.';
      return;
    }
    try {
      text = await file.text();
    } catch {
      error = 'Не удалось прочитать файл конфигурации.';
    }
  }

  async function doImport(fromClipboard: boolean) {
    error = '';
    info = '';
    result = null;
    try {
      result = fromClipboard ? await api.ImportClipboard() : await api.ImportURIs(text);
      // The clipboard import leaves the field alone. After the field's own
      // import it keeps only the links that failed, to fix them in place
      // (added and already known ones are done with).
      if (!fromClipboard && result.added.length > 0) text = failedLinks(text, result.errors);
      await after();
      if (!fromClipboard && !result.added.length && result.skipped.length && !result.errors.length) text = '';
      if ((result.added.length || result.skipped.length) && !result.errors.length && !result.warnings.length) adding = false;
      if (result.added.length) info = `Добавлено серверов: ${result.added.length} — ${result.added.map((p) => p.name).join(', ')}`;
    } catch (e) {
      error = errText(e);
    }
  }

  // failedLinks returns the hysteria2:// / hy2:// / vless:// links of text that the
  // import errors ("ссылка N: …", N counting those links) name, one per
  // line. It splits links the way the backend's splitLinks does; text it
  // finds no links in (a base64 list) gives ''.
  function failedLinks(text: string, errors: string[]): string {
    const bad = new Set(errors.map((e) => Number(/^ссылка (\d+):/.exec(e)?.[1])));
    const out: string[] = [];
    let n = 0;
    for (const line of text.trim().split(/[\r\n]+/)) {
      // Go's \s: a link starts a line or follows a space or tab.
      const starts = [...line.matchAll(/(?:^|[\t\f ])([A-Za-z][A-Za-z0-9+.\-]*:\/\/)/g)];
      starts.forEach((m, i) => {
        const scheme = m[1].slice(0, -3).toLowerCase();
        if (!['hysteria2', 'hy2', 'vless', 'vpn', 'amneziawg'].includes(scheme)) return;
        n++;
        const end = i + 1 < starts.length ? starts[i + 1].index : line.length;
        if (bad.has(n)) out.push(line.slice(m.index + m[0].length - m[1].length, end).trim());
      });
    }
    return out.join('\n');
  }

  async function run(f: () => Promise<unknown>, ok = '') {
    error = '';
    info = '';
    try {
      await f();
      info = ok;
      await after();
    } catch (e) {
      error = errText(e);
    }
  }

  async function edit(p: ProfileSummary) {
    try {
      editing = await api.Profile(p.id);
      editingSource = p.source ? p.sourceName : '';
    } catch (e) {
      error = errText(e);
    }
  }

  function create() {
    adding = false;
    editingSource = '';
    editing = { id: '', name: '', host: '', ports: '443', auth: '', tls: {}, obfs: {}, hop: {}, bandwidth: {}, congestion: {}, quic: {}, pinServerIP: true };
  }

  // move shifts a server one place up (-1) or down (+1) from where it is
  // now: MoveProfile takes an absolute index, and a background
  // subscription update may have reordered the list since it was shown.
  function move(id: string, by: -1 | 1) {
    run(async () => {
      const cur = await api.Profiles();
      const i = cur.findIndex((x) => x.id === id);
      if (i < 0) throw new Error('Сервер уже удалён');
      if (i + by >= 0 && i + by < cur.length) await api.MoveProfile(id, i + by);
    });
  }

  // HyRoute Server, the panel for one's own Hysteria servers: started on
  // this computer and opened in the browser.
  let panelBusy = $state(false);
  let panelError = $state('');
  async function openPanel() {
    panelBusy = true;
    panelError = '';
    try {
      await api.OpenServerPanel();
    } catch (e) {
      panelError = errText(e);
    } finally {
      panelBusy = false;
    }
  }

  function remove(p: ProfileSummary) {
    removing = p;
  }

  function tunnel(id: string) {
    return ui.status?.tunnels?.find((t) => t.id === id);
  }

  const stateText: Record<string, string> = { connected: 'работает', connecting: 'подключается', failed: 'ошибка', stopped: 'остановлен' };
  function tone(state: string): string {
    return state === 'connected' ? 'ok' : state === 'connecting' ? 'wait' : 'bad';
  }
</script>

{#snippet tabs()}
  {#if ui.expert}
    <div class="seg tabs" role="tablist">
      <button role="tab" aria-selected={view === 'servers'} class:on={view === 'servers'} onclick={() => setTab('servers')}>Серверы</button>
      <button role="tab" aria-selected={view === 'groups'} class:on={view === 'groups'} onclick={() => setTab('groups')}>Группы</button>
    </div>
  {/if}
{/snippet}

<div class="page-wrap">
  <header>
    <div>
      <h1>Серверы</h1>
      {#if view === 'servers'}
        <p class="muted sub">Серверы Hysteria 2, VLESS и AmneziaWG. Звёздочкой отмечен основной сервер.</p>
      {/if}
    </div>
    {#if view === 'servers'}
      <Help id="servers" title="Что здесь">
        <p>
          Здесь все серверы вашего VPN-сервиса. <b>Звёздочка</b> отмечает основной сервер, выбранный на главной.
          Его используют правила с назначением «Основной сервер».
        </p>
        <ul>
          <li><b>«Проверить»</b> покажет, работает ли сервер и сколько времени занимает ответ контрольного сервиса после подключения.</li>
          <li>Новый сервер: «Добавить сервер» и вставьте ссылку <code>hysteria2://…</code> или <code>vless://…</code>. Для AmneziaWG откройте файл <code>.conf</code> или вставьте ссылку <code>vpn://…</code> или <code>amneziawg://…</code>. Ссылка подписки (<code>https://…</code>) добавляется на странице «Подписки».</li>
          <li>Серверы из подписки обновляются сами, их не нужно добавлять заново.</li>
        </ul>
      </Help>
    {/if}
  </header>
  {#if view === 'groups'}
    {@render tabs()}
    <Groups {onchange} />
  {:else}
  <div class="list">
    <div class="toolbar">
      {@render tabs()}
      <button class="primary check-button" disabled={batch.running ? batch.stopping || batch.done === batch.total : !list.length || !!checking}
        onclick={() => batch.running ? cancelBatch() : checkAll(list.map(p => p.id))}>
        <Icon name={batch.running ? 'x' : 'zap'} size={16} />
        {batch.running ? (batch.stopping ? 'Отмена…' : `Отменить проверку · ${batch.done} из ${batch.total}`) : 'Проверить все серверы'}
      </button>
      <button class="primary add-button" aria-expanded={adding} onclick={() => (adding = !adding)}><Icon name="plus" size={16} />Добавить сервер</button>
    </div>
    {#if batch.cancelled}<span class="small muted" role="status">Проверка отменена · проверено {batch.done} из {batch.total}</span>{/if}
    {#if batch.error}<div class="note error" role="alert">{hide(batch.error)}</div>{/if}

    {#if adding}
      <section class="card">
        <h2>Добавить сервер</h2>
        <textarea rows="4" class:masked={ui.privacy} placeholder="Ссылки серверов по одной на строку или конфигурация AmneziaWG, Clash, sing-box, Xray" bind:value={text}></textarea>
        <div class="row" style="margin-top: 10px">
          <button class="primary" onclick={() => doImport(false)} disabled={!text.trim()}>Добавить</button>
          <input hidden type="file" accept=".conf,text/plain" bind:this={confPicker} onchange={(e) => readConf(e.currentTarget)} />
          <button onclick={() => confPicker?.click()}>Открыть .conf</button>
          <button onclick={() => doImport(true)}><Icon name="clipboard" size={16} />Из буфера обмена</button>
          <div class="grow"></div>
          <button class="ghost" onclick={create}>Заполнить вручную</button>
        </div>
        <p class="muted small">Ссылка подписки (https://…) добавляется на странице «Подписки».</p>
      </section>
    {/if}

    {#if result}
      {#each result.warnings as w}<div class="note warn">{hide(w)}</div>{/each}
      {#if result.skipped.length}
        <div class="note info">
          Не добавлены — такие серверы уже есть:
          <ul class="skipped">{#each result.skipped as w}<li>{hide(w)}</li>{/each}</ul>
        </div>
      {/if}
      {#each result.errors as w}<div class="note error">{hide(w)}</div>{/each}
    {/if}
    {#if error}<div class="note error">{hide(error)}</div>{/if}
    {#if info}<div class="note ok">{hide(info)}</div>{/if}

    {#if list.length === 0}
      <div class="card empty">
        <Icon name="server" size={28} />
        <div><b>Серверов пока нет.</b><p class="muted">Нажмите «Добавить сервер» и вставьте ссылку от вашего VPN.</p></div>
      </div>
    {/if}

    {#each list as p, i (p.id)}
      {@const t = tunnel(p.id)}
      <div class="srv card" class:main={p.main} class:missing={p.missing}>
        {#if p.main}<span class="star" role="img" aria-label="Основной сервер" title="Основной сервер выбран на главной">
          <Icon name="star" size={18} />
        </span>{/if}
        <div class="grow info">
          <div class="name ellipsis" title={hide(p.name)}>{hide(p.name)}</div>
          <div class="meta">
            <span class="mono ellipsis" title={hide(p.server)}>{hide(p.server)}</span>
            {#if p.source}<span class="badge" title={hide(p.sourceName)}><Icon name="rss" size={11} /><span>{hide(p.sourceName)}</span></span>{/if}
            {#if p.missing}<span class="badge warn-b" title="Сервер пропал из подписки, но его используют правила">нет в подписке</span>{/if}
            {#if p.duplicateOf && p.duplicateSub && !p.source}
              <span class="badge warn-b" title="Тот же адрес, пароль и настройки, что у «{hide(p.duplicateOf)}» из подписки «{hide(p.duplicateSub)}»: та копия обновляется вместе с подпиской">есть в подписке «{hide(p.duplicateSub)}»</span>
              <button class="link small" onclick={() => (transferring = p)}>Перенести назначения и удалить копию</button>
            {:else if p.duplicateOf}<span class="badge warn-b" title="Тот же адрес, пароль и настройки, что у «{hide(p.duplicateOf)}»: копию можно удалить">дубль «{hide(p.duplicateOf)}»</span>{/if}
            {#if p.protocol === 'vless'}<span class="badge" title="VLESS через Xray">VLESS · {p.transport}</span>{/if}
            {#if p.protocol === 'amneziawg'}<span class="badge">AmneziaWG</span>{/if}
            {#if p.flow}<span class="badge" title={p.flow}>Vision</span>{/if}
            {#if p.obfs}<span class="badge">{p.obfs}</span>{/if}
            {#if p.pinned}<span class="badge" title="Сертификат проверяется по отпечатку">pin</span>{:else if p.insecure}<span class="badge warn-b" title="Сертификат не проверяется">insecure</span>{/if}
          </div>
          {#if batch.states[p.id] === 'checking'}<span class="small muted">Проверяем…</span>
          {:else if batch.states[p.id] === 'queued'}<span class="small muted">В очереди</span>
          {:else if batch.results[p.id]}
            {@const result = batch.results[p.id]}
            <strong class="check-result" class:ok={result.ok}><Icon name={result.ok ? 'check' : 'x'} size={15} />{hide(result.label)}</strong>
          {/if}
        </div>
        {#if t}
          <div class="state" title={hide(t.message)}>
            <span class="dot {tone(t.state)}"></span>{stateText[t.state] ?? t.state}
            <span class="faint small mono">↓ {fmtBytes(t.recv)}</span>
          </div>
        {/if}
        <button class="link small usage" onclick={() => (usage = p)}>Где используется</button>
        <button class="check-button" disabled={batch.running} onclick={() => (checking = p)} title="Запустить и проверить: подключение, внешний IP, задержка, UDP"><Icon name="zap" size={15} />Проверить</button>
        <div class="acts">
          <button class="icon" onclick={() => edit(p)} title="Изменить"><Icon name="edit" size={16} /></button>
          <button class="icon" onclick={() => run(() => api.CopyURI(p.id), 'Ссылка скопирована (в ней пароль сервера)')} title="Копировать ссылку"><Icon name="copy" size={16} /></button>
          <button class="icon" onclick={() => move(p.id, -1)} disabled={i === 0} title="Выше"><Icon name="up" size={16} /></button>
          <button class="icon" onclick={() => move(p.id, 1)} disabled={i === list.length - 1} title="Ниже"><Icon name="down" size={16} /></button>
          <button class="icon danger" onclick={() => remove(p)} aria-label={`Удалить сервер «${hide(p.name)}»`} title="Удалить"><Icon name="trash" size={16} /></button>
        </div>
      </div>
    {/each}
  </div>

  {#if !ui.portable}
  <section class="card own">
    <Icon name="server" size={22} />
    <div class="grow">
      <b>Свой сервер Hysteria</b>
      <p class="muted small">
        Панель HyRoute Server сама ставит Hysteria на ваш VPS по SSH, настраивает её и выдаёт ссылки для HyRoute. Она работает на этом компьютере и
        открывается в браузере; остановить — закрыть её окно на панели задач.
      </p>
      {#if panelError}<div class="note error">{panelError}</div>{/if}
    </div>
    <button onclick={openPanel} disabled={panelBusy}>{panelBusy ? 'Запуск…' : 'Открыть панель'}</button>
  </section>
  {/if}
  {/if}
</div>

{#if checking}
  <CheckProfile profile={checking} onclose={() => (checking = null)} />
{/if}

{#if usage}<ServerAssignments profile={usage} onclose={() => (usage = null)} />{/if}
{#if removing}
  <AssignmentReview request={{ operation: 'deleteServer', source: removing.id }} title={`Удалить сервер «${hide(removing.name)}»?`}
    confirmLabel="Всё равно удалить" onclose={() => (removing = null)}
    onapplied={() => { removing = null; info = 'Сервер удалён.'; void after(); }} />
{/if}

{#if transferring}
  <AssignmentReview request={{ operation: 'transfer', source: transferring.id, target: transferring.duplicateId }}
    title={`Перенести назначения «${hide(transferring.name)}» на сервер из подписки «${hide(transferring.duplicateSub)}»?`}
    confirmLabel="Перенести назначения и удалить копию" onclose={() => (transferring = null)}
    onapplied={() => { transferring = null; info = 'Назначения перенесены. Ручная копия удалена.'; void after(); }} />
{/if}

{#if editing}
  <ProfileEditor
    profile={editing}
    sourceName={editingSource}
    onclose={() => (editing = null)}
    onsaved={() => {
      editing = null;
      after();
    }}
  />
{/if}

<style>
  .page-wrap { display: grid; gap: 16px; min-width: 0; container-type: inline-size; }
  .tabs { justify-self: start; }
  header { display: grid; grid-template-columns: minmax(0,1fr) auto; align-items: center; gap: 8px 12px; }
  header :global(.help) { grid-column: 1 / -1; }
  .sub { margin: 4px 0 0; }
  textarea { width: 100%; }
  .list { display: grid; grid-template-columns: auto minmax(0,1fr) auto auto auto auto; gap: 8px 12px; }
  .list > * { grid-column: 1 / -1; }
  .toolbar, .srv { display: grid; grid-column: 1 / -1; grid-template-columns: subgrid; align-items: center; }
  .toolbar { padding-inline: 15px; }
  .toolbar .tabs { grid-column: 1 / 5; }
  .add-button { grid-column: 6; justify-self: end; }
  .srv { padding: 12px 14px; }
  .srv .star { grid-column: 1; }
  .srv .info { grid-column: 2; }
  .srv .state { grid-column: 3; }
  .srv .usage { grid-column: 4; }
  .check-button { grid-column: 5; }
  .srv .acts { grid-column: 6; }
  .check-result { display: flex; gap: 5px; align-items: center; font-weight: 700; color: color-mix(in srgb, var(--block) 85%, var(--text)); overflow-wrap: anywhere; }
  .check-result :global(svg) { flex: none; }
  .check-result.ok { color: color-mix(in srgb, var(--direct) 80%, var(--text)); }
  .srv.main { border-color: color-mix(in srgb, var(--accent) 55%, var(--border)); }
  .srv.missing { border-style: dashed; }
  .skipped { margin: 4px 0 0; padding-left: 18px; }
  .star { color: var(--warn); }
  .star :global(svg) { fill: currentColor; }
  .info { display: grid; grid-template-columns: minmax(0, 1fr); gap: 3px; }
  .name { font-weight: 650; font-size: 14.5px; }
  .meta { display: flex; gap: 6px; align-items: center; flex-wrap: wrap; font-size: 12px; color: var(--muted); }
  .meta .badge { max-width: 100%; white-space: normal; overflow-wrap: anywhere; }
  .meta .badge :global(svg) { flex: none; }
  .warn-b { color: var(--warn); }
  .state { display: flex; align-items: center; gap: 6px; font-size: 13px; white-space: nowrap; }
  .acts { display: flex; }
  .usage { flex: none; }
  .info { min-width: 0; }
  @container (max-width: 840px) {
    .toolbar .tabs { grid-column: 1; }
    .add-button { grid-column: 3; }
    .list { grid-template-columns: minmax(0,1fr) auto auto; }
    .check-button { grid-column: 2; }
    .srv .check-button { grid-row: 3; }
    .srv .info { grid-area: 1 / 1 / 2 / -1; }
    .srv .star { grid-area: 1 / 3; align-self: start; justify-self: end; }
    .srv.main .info { padding-right: 22px; }
    .srv .state { grid-area: 2 / 1 / 3 / -1; }
    .srv .usage { grid-area: 3 / 1; justify-self: end; }
    .srv .acts { grid-area: 3 / 3; justify-content: flex-end; }
  }
  @container (max-width: 540px) {
    .toolbar .tabs { grid-column: 1 / -1; }
    .toolbar { row-gap: 8px; }
  }
  .empty { display: flex; gap: 16px; align-items: center; color: var(--muted); }
  .own { display: flex; gap: 14px; align-items: center; color: var(--muted); }
  .own b { color: var(--text); }
  .own p { margin: 4px 0 0; }
  .own .note { margin-top: 8px; }
  .empty b { color: var(--text); }
  .empty p { margin: 4px 0 0; }
  textarea.masked { -webkit-text-security: disc; }
</style>
