<script lang="ts">
  import { onMount, tick } from 'svelte';
  import { api, onEvent, errText, reportUnsaved, type BackupMsg, type Updates } from './api';
  import { ui, hide, setPrivacy, applyTheme, noteSettingsRev, setExpert, setupDone, setupStep } from './state.svelte';
  import { pruneSubAcks, subAlerts } from './state.svelte'; // subinfo
  import { noteBackup, startRestore } from './state.svelte'; // backup
  import { every, setWindowShown } from './poll';
  import Icon from './lib/Icon.svelte';
  import Home from './lib/Home.svelte';
  import Rules from './lib/Rules.svelte';
  import Profiles from './lib/Profiles.svelte';
  import ServerDiagnostics from './lib/ServerDiagnostics.svelte';
  import Subscriptions from './lib/Subscriptions.svelte';
  import ConnectionViews from './lib/ConnectionViews.svelte';
  import Logs from './lib/Logs.svelte';
  import System from './lib/System.svelte';
  import Lists from './lib/Lists.svelte';
  import Proxies from './lib/Proxies.svelte';
  import Stats from './lib/Stats.svelte';
  import UpdateDialog from './lib/UpdateDialog.svelte';
  import Toasts from './lib/Toasts.svelte';
  import Setup from './lib/Setup.svelte';
  import Networks from './lib/Networks.svelte'; // netmodes
  import { netText } from './state.svelte'; // netmodes
  import { toast } from './toast.svelte'; // netmodes
  import { netAt } from './api'; // netmodes
  import BackupRestore from './lib/BackupRestore.svelte'; // backup
  import BackupSave from './lib/BackupSave.svelte';
  import AssignmentDialog from './lib/AssignmentDialog.svelte';
  import Zapret from './lib/Zapret.svelte'; // zapret

  const brandIcon = new URL('../../build/windows/icon.png', import.meta.url).href;

  // expert: the page is shown only in the full interface; windows: not on macOS.
  const pages: { id: string; label: string; icon: string; expert?: boolean; windows?: boolean }[] = [
    { id: 'home', label: 'Главная', icon: 'home' },
    { id: 'rules', label: 'Правила', icon: 'rules' },
    { id: 'servers', label: 'Серверы', icon: 'server' },
    { id: 'diagnostics', label: 'Скорость и сервисы', icon: 'gauge', windows: true },
    { id: 'subs', label: 'Подписки', icon: 'rss' },
    { id: 'dpi', label: 'Обход DPI', icon: 'shield' }, // zapret (Windows) and «Telegram без VPN» (both)
    { id: 'proxies', label: 'Прокси', icon: 'zap', expert: true },
    { id: 'networks', label: 'Сети', icon: 'wifi', expert: true }, // netmodes
    { id: 'lists', label: 'Списки', icon: 'database', expert: true },
    { id: 'connections', label: 'Соединения', icon: 'activity' },
    { id: 'stats', label: 'Статистика', icon: 'chart' }, // stats: collected in both modes, so shown in both
    { id: 'logs', label: 'Журнал', icon: 'log', expert: true },
    { id: 'settings', label: 'Настройки', icon: 'settings' },
  ];
  const shown = $derived(pages.filter((p) => (ui.expert || !p.expert) && !(ui.mac && p.windows)));

  function stored(): string {
    try {
      let v = localStorage.getItem('hyroute.page');
      if (v === 'traffic') v = 'stats'; // stats: the page of version 1.2
      return pages.some((p) => p.id === v) ? v! : 'home';
    } catch {
      return 'home';
    }
  }

  let stay = $state(stored());
  // A page the simple mode hides opens Главная (the stored one stays for
  // the full interface).
  const page = $derived(shown.some((p) => p.id === stay) ? stay : 'home');
  let setup = $state(false);
  let beforeSetup = $state<'' | 'ask' | 'save'>('');
  let savedBeforeSetup = $state(false);
  let setupOpener: HTMLElement | null = null;

  function requestSetup() {
    setupOpener = document.activeElement instanceof HTMLElement ? document.activeElement : null;
    savedBeforeSetup = false;
    beforeSetup = 'ask';
  }

  async function cancelSetup() {
    beforeSetup = '';
    await tick();
    setupOpener?.focus();
    setupOpener = null;
  }

  function openSetup() {
    setupOpener = null;
    beforeSetup = '';
    setup = true;
  }

  function backupBeforeSetup(path: string, warnings: BackupMsg[] = []) {
    if (!path) {
      beforeSetup = 'ask';
      return;
    }
    noteBackup('Резервная копия сохранена:', path, warnings);
    savedBeforeSetup = true;
    openSetup();
  }
  let actionError = $state('');
  let statusError = $state('');
  let updates = $state<Updates | null>(null);
  let notice = $state('');
  let showUpdate = $state(false);
  let resumedVersion = $state('');
  let offerRouting = $state(false);
  let restoringVPN = $state(false);
  let coreLater = $state(false);

  function go(id: string) {
    stay = id;
    try {
      localStorage.setItem('hyroute.page', id);
    } catch {}
  }

  async function refresh() {
    try {
      ui.status = await api.Status();
      noteSettingsRev(ui.status.settingsRev);
      pruneSubAcks(ui.status); // subinfo: only after a successful poll
      statusError = '';
    } catch (e) {
      statusError = errText(e);
    }
  }

  let firstProfiles = true;
  async function refreshProfiles() {
    let loaded = true;
    try {
      ui.profiles = await api.Profiles();
    } catch {
      loaded = false;
    }
    try {
      ui.groups = (await api.Groups()).groups;
    } catch {}
    if (!loaded || !firstProfiles) return;
    firstProfiles = false;
    // Settings that did not load (profiles.json of another user or machine)
    // look like a new copy: no servers. Nothing is decided then: the full
    // interface for this run only, and no setup over the banner that says
    // what is wrong.
    let status = ui.status;
    if (!status)
      try {
        status = await api.Status();
      } catch {}
    if (status?.loadError) {
      if (ui.expert === null) ui.expert = true;
      return;
    }
    // Before the simple mode there was only the full interface: a copy that
    // already has servers keeps it. A new one starts simple.
    if (ui.expert === null) setExpert(ui.profiles.length > 0);
    // The setup opens by itself on the first start of the simple mode, and
    // in either mode where it stopped: after the restart «Установить» makes
    // in the middle of it, or a quit.
    if (setupStep() !== '') openSetup();
    else if (!ui.expert && !setupDone() && ui.profiles.length === 0) {
      // A subscription can have no supported servers. A fresh copy also has
      // one implicit ruleset, with no rules and the direct default action.
      let offerBackup = true;
      try {
        const [rulesets, subscriptions] = await Promise.all([api.Rulesets(), api.Subscriptions()]);
        offerBackup = !!rulesets.error || rulesets.saved || rulesets.list.some((r) => r.rules > 0 || r.defaultAction !== 'direct')
          || subscriptions.length > 0 || ui.groups.length > 0;
      } catch {}
      if (setup || beforeSetup || setupDone()) return;
      if (offerBackup) requestSetup();
      else openSetup();
    }
  }

  let updateRequest = 0;
  async function refreshUpdates() {
    const request = ++updateRequest;
    try {
      const u = await api.Updates();
      if (request === updateRequest) updates = u;
    } catch {}
  }

  async function resumeConfirmedUpdate() {
    try {
      const version = await api.ResumeAppUpdate();
      if (!version) return;
      const result = await api.CheckUpdates();
      ++updateRequest;
      updates = result;
      if (result.app?.version !== version) {
        actionError = result.appError || 'Предложение обновления изменилось. Проверьте обновления в настройках.';
        return;
      }
      resumedVersion = version;
      showUpdate = true;
    } catch (e) {
      actionError = errText(e);
    }
  }

  async function restoreUpdateVPN() {
    restoringVPN = true;
    try {
      await api.RestoreUpdateVPN();
      offerRouting = false;
    } catch (e) {
      actionError = errText(e);
    } finally {
      restoringVPN = false;
    }
  }

  onMount(() => {
    api.Platform().then((p) => {
      ui.mac = p === 'macos';
      ui.installed = p === 'windows-groute-installed';
      ui.portable = p === 'windows-portable' || ui.installed;
      if (ui.portable) {
        void resumeConfirmedUpdate();
        api.CanRestoreUpdateVPN().then(offer => (offerRouting = offer)).catch(() => {});
      }
    }).catch(() => {});
    applyTheme();
    refresh();
    refreshProfiles();
    refreshUpdates();
    api.StartupNotice().then((n) => (notice = n)).catch(() => {});
    const stop = every(refresh, 1000);
    const stopUpdates = every(refreshUpdates, 3000);
    const off = onEvent('status', () => {
      refresh();
      refreshProfiles();
    });
    // In the tray or minimized: the pages stop polling (poll.ts).
    const offWindow = onEvent('window', (on) => setWindowShown(on !== false));
    // The settings changed (payload: the new revision): pages holding a
    // copy of the rules reload.
    const offSettings = onEvent('settings', (r) => noteSettingsRev(r));
    return () => {
      stop();
      stopUpdates();
      off();
      offWindow();
      offSettings();
    };
  });

  // Closing the window asks about unsaved edits (the window process).
  $effect(() => reportUnsaved(ui.unsaved));

  const st = $derived(ui.status);
  const online = $derived(st != null && st.state !== 'disconnected' && !(st.state === 'error' && !st.stats));
  // A kill switch block closes the internet whatever the state: the window
  // opened at logon on the last page must not say just «Отключено».
  const blocking = $derived(st?.killSwitch === 'blocking');
  const tone = $derived.by(() => {
    if (blocking) return 'bad';
    if (!st || st.state === 'disconnected') return 'off';
    if (st.state === 'error' || st.state === 'tunnel-down') return 'bad';
    if (st.state === 'connected' && !st.noTunnel) return 'ok';
    return 'wait';
  });
  const stateText: Record<string, string> = {
    off: 'Отключено',
    ok: 'Подключено',
    wait: 'Подключение…',
    bad: 'Есть проблема',
  };

  async function reconnect() {
    try {
      await api.Reconnect();
    } catch (e) {
      actionError = errText(e);
    }
    refresh();
  }

  // netmodes: a network rule acted (a new state.at) while the window is
  // visible. The texts are thunks: Privacy mode re-renders a shown toast.
  // netSeen survives the feature being off (status.net absent), so turning
  // it on again or a restore does not toast an old action.
  let netSeen: string | null = null; // null until the first status with net
  $effect(() => {
    const n = ui.status?.net;
    if (!n) return;
    const at = netAt(n)?.toISOString() ?? '';
    const first = netSeen === null;
    if (!first && (!at || at <= (netSeen ?? ''))) return;
    netSeen = at;
    if (first || !at || document.visibilityState !== 'visible') return;
    const cur = n;
    toast({
      text: () => netText(cur.text || `Правило сети «${cur.rule}» не выполнено`, cur),
      detail: cur.error ? () => hide(netText(cur.error, cur)) : undefined,
      tone: cur.error ? 'error' : 'info',
      actions: ui.expert ? [{ label: () => 'Сети', run: () => go('networks') }] : [],
    });
  });

  // The kill switch banner on the pages without their own note (Главная
  // and Настройки have one): the same actions as the card on Главная.
  let ksBusy = $state(false);
  async function ksConnect() {
    ksBusy = true;
    try {
      if (online) await api.Reconnect();
      else await api.Connect();
    } catch (e) {
      actionError = errText(e);
    }
    ksBusy = false;
    refresh();
  }

  async function ksRelease() {
    try {
      await api.ReleaseKillSwitch();
    } catch (e) {
      actionError = errText(e);
    }
    refresh();
  }

  // installCore serves the banner and Settings. updates.coreBusy comes only
  // with the next poll, and a second click before it would get «нет
  // доступного обновления ядра» while the first install goes on.
  let coreInstalling = $state(false);
  // The same for the Xray core, offered only with VLESS servers.
  let xrayInstalling = $state(false);
  let xrayLater = $state(false);
  const hasVLESS = $derived(ui.profiles.some((p) => p.protocol === 'vless'));
  const availableUpdates = $derived([
    updates?.app && !updates.appSkipped,
    !updates?.coreError && updates?.coreUpdate,
    !updates?.xray?.error && updates?.xray?.update,
    !updates?.awg?.error && updates?.awg?.update,
  ].filter(Boolean).length);
  function badge(id: string) {
    if (id === 'rules') return st?.warnings?.length ?? 0;
    if (id === 'subs') return subAlerts().length;
    return id === 'settings' ? availableUpdates : 0;
  }
  async function installXray() {
    xrayInstalling = true;
    try {
      await api.InstallXray();
    } finally {
      xrayInstalling = false;
      refreshUpdates();
    }
  }
  async function installCore() {
    coreInstalling = true;
    try {
      await api.InstallCore();
    } finally {
      coreInstalling = false;
      refreshUpdates();
    }
  }
</script>

<div class="app" inert={setup || !!beforeSetup}>
  <aside>
    <div class="brand">
      <img class="logo" src={brandIcon} alt="" width="30" height="30" />
      GRoute
    </div>
    <div class="compact-nav">
      <select aria-label="Раздел" value={page} onchange={(e) => go(e.currentTarget.value)}>
        {#each shown as p (p.id)}
          {@const count = badge(p.id)}
          <option value={p.id}>{p.label}{count ? ' (' + count + ')' : ''}</option>
        {/each}
      </select>
    </div>
    <nav>
      {#each shown as p (p.id)}
        {@const count = badge(p.id)}
        <button class="nav" class:active={page === p.id} onclick={() => go(p.id)}>
          <Icon name={p.icon} />
          <span>{p.label}</span>
          {#if count}
            <span class="count" class:warn={p.id !== 'settings'} title={p.id === 'subs' ? 'Подписки, которые скоро закончатся или закончились' : undefined}>{count}</span>
          {/if}
        </button>
      {/each}
    </nav>
    <div class="grow"></div>
    <button class="side-status tone-{tone}" onclick={() => go('home')} title="Главная">
      <span class="dot"></span>
      <span class="ellipsis">{blocking ? 'Интернет закрыт' : st?.noTunnel && tone === 'wait' ? 'Без туннеля' : stateText[tone]}</span>
    </button>
    <button
      class="nav privacy"
      class:on={ui.privacy}
      aria-label="Скрыть данные"
      aria-pressed={ui.privacy}
      onclick={() => setPrivacy(!ui.privacy)}
      title="Скрыть IP-адреса, сайты, адреса серверов и ссылки подписок (для скриншотов и отправки логов)"
    >
      <Icon name={ui.privacy ? 'eye-off' : 'eye'} />
      <span>{ui.privacy ? 'Данные скрыты' : 'Скрыть данные'}</span>
    </button>
  </aside>

  <main tabindex="-1">
    <div class="banners">
      {#if actionError}
        <div class="note error row"><span class="grow">{hide(actionError)}</span><button class="icon" onclick={() => (actionError = '')}><Icon name="x" size={16} /></button></div>
      {/if}
      {#if statusError}
        <div class="note error row"><span class="grow">{hide(statusError)}</span><button class="icon" onclick={() => (statusError = '')}><Icon name="x" size={16} /></button></div>
      {/if}
      {#if notice}
        <div class="note ok row"><span class="grow">{notice}</span><button class="icon" onclick={() => (notice = '')}><Icon name="x" size={16} /></button></div>
      {/if}
      {#if st?.loadError}
        <div class="note error row">
          <span class="grow">Настройки не загружены: {netText(st.loadError)}</span>
          <button onclick={startRestore}>Восстановить из копии…</button>
        </div>
      {/if}
      {#if blocking && page !== 'home'}
        <div class="note warn row">
          <span class="grow">Kill switch закрыл интернет: GRoute перестал маршрутизировать трафик без команды «Отключить». Подключитесь снова или откройте интернет.</span>
          <button class="primary" onclick={ksConnect} disabled={ksBusy || st?.state === 'starting' || ui.profiles.length === 0}>Подключиться</button>
          <button onclick={ksRelease}>Открыть интернет</button>
        </div>
      {/if}
      {#if page === 'home' && updates?.app && !updates.appSkipped}
        <div class="note info row">
          <Icon name="download" size={16} />
          <span class="grow">Доступна {updates.app.version.includes('-beta.') ? 'бета-версия' : 'новая версия'} GRoute. У вас {updates.current}.</span>
          <button class="primary" onclick={() => (showUpdate = true)}>Обновить до {updates.app.version.replace(/^v/, '')}</button>
        </div>
      {/if}
      {#if offerRouting && !online}
        <div class="note info row">
          <span class="grow">Перед обновлением VPN был подключён. Для восстановления соединения потребуются права администратора.</span>
          <button class="primary" disabled={restoringVPN} onclick={restoreUpdateVPN}>Восстановить VPN</button>
        </div>
      {/if}
      {#if !ui.portable && updates?.coreUpdate && !coreLater}
        <div class="note info row">
          <Icon name="download" size={16} />
          <span class="grow">Доступно ядро Hysteria <b>{updates.coreUpdate.version}</b> (сейчас {updates.core.version}).{online ? ' Текущие соединения не прервутся.' : ''}</span>
          <button class="primary" onclick={() => installCore().catch((e) => (actionError = errText(e)))} disabled={updates.coreBusy || coreInstalling}>
            {updates.coreBusy || coreInstalling ? `Загрузка ${Math.round(updates.coreProgress * 100)}%` : 'Обновить'}
          </button>
          <button class="ghost" onclick={() => (coreLater = true)}>Позже</button>
        </div>
      {/if}
      {#if !ui.portable && updates?.xray?.update && hasVLESS && !xrayLater}
        <div class="note info row">
          <Icon name="download" size={16} />
          <span class="grow"
            >Доступно ядро Xray <b>{updates.xray.update.version}</b> для серверов VLESS (сейчас {updates.xray.info.version}). Перед переключением оно проверит
            настройки ваших серверов.</span
          >
          <button class="primary" onclick={() => installXray().catch((e) => (actionError = errText(e)))} disabled={updates.xray.busy || xrayInstalling}>
            {updates.xray.busy || xrayInstalling ? `Загрузка ${Math.round(updates.xray.progress * 100)}%` : 'Обновить'}
          </button>
          <button class="ghost" onclick={() => (xrayLater = true)}>Позже</button>
        </div>
      {/if}
      {#if updates?.xray?.needsReconnect && online && hasVLESS}
        <div class="note warn row"><span class="grow">Ядро Xray обновлено и заработает после переподключения.</span><button onclick={reconnect}>Переподключить</button></div>
      {/if}
      {#if updates?.coreNeedsReconnect && online}
        <div class="note warn row"><span class="grow">Ядро Hysteria обновлено и заработает после переподключения.</span><button onclick={reconnect}>Переподключить</button></div>
      {/if}
    </div>

    {#key page}
    <div class="page">
      {#key ui.reloadKey}
      {#if page === 'home'}
        <Home {go} onsetup={requestSetup} />
      {:else if page === 'rules'}
        <Rules />
      {:else if page === 'servers'}
        <Profiles onchange={refreshProfiles} />
      {:else if page === 'diagnostics'}
        <ServerDiagnostics {go} />
      {:else if page === 'subs'}
        <Subscriptions onchange={refreshProfiles} />
      {:else if page === 'proxies'}
        <Proxies />
      {:else if page === 'networks'}
        <Networks {go} />
      {:else if page === 'dpi'}
        <Zapret {go} />
      {:else if page === 'lists'}
        <Lists />
      {:else if page === 'connections'}
        <ConnectionViews {go} />
      {:else if page === 'stats'}
        <Stats />
      {:else if page === 'logs'}
        <Logs />
      {:else}
        <System {updates} onupdates={refreshUpdates} oninstall={() => (showUpdate = true)} {installCore} {coreInstalling} onsetup={requestSetup} />
      {/if}
      {/key}
    </div>
    {/key}
  </main>
  <Toasts />
</div>

{#if ui.restore}
  <BackupRestore onclose={() => (ui.restore = false)} />
{/if}

{#if beforeSetup === 'ask'}
  <AssignmentDialog title="Сохранить настройки перед запуском мастера?" onclose={cancelSetup}>
    <p>Копия позволит вернуть серверы, подписки и правила, если новая настройка вам не подойдёт.</p>
    <div class="actions">
      <button onclick={cancelSetup}>Отмена</button>
      <button onclick={openSetup}>Продолжить без копии</button>
      <button class="primary" onclick={() => (beforeSetup = 'save')}>Сохранить копию и продолжить</button>
    </div>
  </AssignmentDialog>
{:else if beforeSetup === 'save'}
  <BackupSave onclose={backupBeforeSetup} />
{:else if setup}
  <Setup {go} {savedBeforeSetup} onclose={() => (setup = false)} />
{:else if showUpdate && updates?.app}
  {#key updates.app.version}
    <UpdateDialog {updates} resume={resumedVersion} onclose={() => { showUpdate = false; resumedVersion = ''; }} onchange={refreshUpdates} />
  {/key}
{/if}

<style>
  .app { display: flex; height: 100%; }

  aside {
    width: 212px;
    flex: none;
    display: flex;
    flex-direction: column;
    gap: 4px;
    padding: 16px 12px;
    background: var(--surface);
    border-right: 1px solid var(--border);
  }

  .brand { display: flex; align-items: center; gap: 10px; font-weight: 700; font-size: 16px; padding: 4px 8px 16px; letter-spacing: 0.2px; }
  .logo { flex: none; }

  .compact-nav { display: none; }
  nav { display: flex; flex-direction: column; gap: 2px; min-height: 0; overflow-y: auto; }
  .brand, .nav, .side-status { flex: none; }

  .nav {
    justify-content: flex-start;
    gap: 12px;
    background: transparent;
    padding: 9px 12px;
    color: var(--muted);
    font-weight: 500;
    width: 100%;
  }
  .nav:hover:not(:disabled) { background: var(--surface-2); color: var(--text); }
  .nav.active { background: var(--accent-soft); color: var(--accent); font-weight: 600; }
  :global(:root[data-accent='rainbow']) .nav.active {
    background: linear-gradient(90deg, rgba(255, 77, 77, 0.14), rgba(77, 184, 255, 0.14), rgba(166, 77, 255, 0.16));
  }

  .count { margin-left: auto; font-size: 11px; min-width: 18px; height: 18px; border-radius: 9px; background: var(--accent); color: #fff; display: grid; place-items: center; padding: 0 5px; }
  .count.warn { background: var(--warn); }

  .side-status {
    justify-content: flex-start;
    gap: 10px;
    padding: 10px 12px;
    background: var(--surface-2);
    font-weight: 600;
    font-size: 13px;
    min-width: 0;
  }
  .tone-ok .dot { background: var(--direct); box-shadow: 0 0 0 4px color-mix(in srgb, var(--direct) 20%, transparent); }
  .tone-wait .dot { background: var(--warn); }
  .tone-bad .dot { background: var(--block); }

  .privacy.on { color: var(--accent); }

  main { flex: 1; min-width: 0; min-height: 0; display: flex; flex-direction: column; }
  .banners { padding-inline: 28px; max-height: 35%; overflow: auto; }
  .banners .note { margin: 0 0 8px; overflow-wrap: anywhere; }
  .banners .note:first-child { margin-top: 14px; }
  .banners .grow { flex-basis: 220px; }
  .page { flex: 1; min-height: 0; overflow: auto; padding: 24px 28px 28px; }

  /* The window height includes the macOS title bar. Leave the status and
     privacy toggle in view even if the section list needs to scroll. */
  @media (max-height: 700px) {
    aside { padding-block: 10px; gap: 2px; }
    .brand { padding-block: 0 6px; }
    nav { gap: 1px; }
    .nav { padding-block: clamp(4px, calc(4vh - 17px), 9px); }
    .side-status { padding-block: 6px; }
    .page { padding-block: 16px; }
  }

  @media (max-width: 800px) {
    .app { flex-direction: column; }
    aside {
      width: 100%;
      flex-direction: row;
      align-items: center;
      padding: 8px 12px;
      gap: 8px;
      border: 0;
      border-bottom: 1px solid var(--border);
    }
    nav, aside > .grow { display: none; }
    .brand { padding: 0; }
    .compact-nav { display: block; flex: 1; min-width: 0; }
    .compact-nav select { width: 100%; max-width: 250px; }
    .privacy { width: auto; }
    .page { padding: 16px; }
    .banners { padding-inline: 16px; }
  }
  @media (max-width: 600px) {
    .brand, .privacy span { display: none; }
    .privacy, .side-status { padding: 7px; }
    .side-status { max-width: 48%; gap: 6px; }
    .page { padding: 12px; }
    .banners { padding-inline: 12px; }
  }
</style>
