<script lang="ts">
  // The user opens this dialog from Home or Settings.
  import { onDestroy, onMount } from 'svelte';
  import { api, errText, fmtBytes, type Updates } from '../api';

  let { updates, onclose, onchange, resume = '' }: { updates: Updates; onclose: () => void; onchange: () => void; resume?: string } = $props();

  let error = $state('');
  let applying = $state(false);
  // busy is set at once: updates.appStage reaches "downloading" only with
  // the next poll, and until then «Позже» and «Обновить» must be off.
  let busy = $state(false);
  // The download may take long (slow network, up to 20 minutes): «Скрыть»
  // closes the dialog and it goes on. A closed dialog never installs; the
  // package waits for «Установить…» in Settings.
  const downloading = $derived(!applying && (busy || updates.appStage === 'downloading'));
  let closed = false;
  onDestroy(() => (closed = true));
  onMount(() => {
    if (resume && resume === updates.app?.version) void start();
  });

  async function start() {
    busy = true;
    error = '';
    try {
      const version = updates.app!.version;
      if (await api.ApproveAppUpdate(version)) return;
      if (updates.appStage !== 'ready') await api.DownloadAppVersion(version);
      // Install only from an open dialog, never behind the user's back:
      // the downloaded update stays ready for «Установить…» in Settings.
      if (!closed) {
        applying = true;
        await api.ApplyAppUpdate(); // HyRoute exits; the updater takes over
      }
    } catch (e) {
      error = errText(e);
      applying = false;
    }
    busy = false;
    onchange();
  }

  async function later() {
    try {
      await api.SkipAppVersion(updates.app!.version);
    } catch {}
    onclose();
  }
</script>

{#if updates.app}
  <div class="backdrop">
    <div class="dialog panel" role="dialog" aria-labelledby="client-update-title">
      <h2 id="client-update-title">Обновление GRoute</h2>
      <p>Сейчас <b>{updates.current}</b> → новая версия <b>{updates.app.version}</b> <span class="muted">({fmtBytes(updates.app.size)})</span></p>
      <div class="notes">{updates.app.notes || 'Описание изменений не приложено.'}</div>
      {#if updates.appStage === 'downloading' || (busy && !applying)}
        <div class="bar"><div style="width: {Math.round(updates.appProgress * 100)}%"></div></div>
        <p class="muted">Загрузка и проверка SHA256… Окно можно скрыть: загрузка продолжится, установить обновление можно будет в «Настройках».</p>
      {:else if applying}
        <p class="muted">GRoute завершает работу для установки обновления.</p>
      {:else}
        <p class="muted small">
          GRoute на время установки остановит маршрутизацию и перезапустится с вашими настройками. Если новая версия не запустится, программа вернёт прежнюю.
        </p>
      {/if}
      {#if error}<div class="note error">{error}</div>{/if}
      <div class="row end">
        {#if downloading}
          <button onclick={onclose}>Скрыть</button>
        {:else}
          <button onclick={later} disabled={busy || applying}>Позже</button>
        {/if}
        <button class="primary" onclick={start} disabled={busy || applying || updates.appStage === 'downloading'}>Обновить</button>
      </div>
    </div>
  </div>
{/if}

<style>
  /* Keep the confirmation above the main window. */
  .backdrop { position: fixed; inset: 0; background: rgba(0, 0, 0, 0.45); display: grid; place-items: center; z-index: 50; }
  .dialog { width: min(640px, 92vw); max-height: 88vh; overflow: auto; }
  .notes { white-space: pre-wrap; background: var(--panel-2); border-radius: 6px; padding: 10px 12px; max-height: 280px; overflow: auto; font-size: 13px; user-select: text; margin-bottom: 10px; }
  .bar { height: 6px; background: var(--panel-2); border-radius: 3px; overflow: hidden; }
  .bar div { height: 100%; background: var(--accent); }
  .small { font-size: 12px; }
  .end { justify-content: flex-end; }
</style>
