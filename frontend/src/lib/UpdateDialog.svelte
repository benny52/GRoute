<script lang="ts">
  // The user opens this dialog from Home or Settings.
  import { onDestroy, onMount } from 'svelte';
  import { api, errText, fmtBytes, type Updates } from '../api';

  let { updates, onclose, onchange, resume = '' }: { updates: Updates; onclose: () => void; onchange: () => void; resume?: string } = $props();

  let error = $state('');
  let applying = $state(false);
  let approving = $state(false);
  // busy is set at once: updates.appStage reaches "downloading" only with
  // the next poll, and until then «Позже» and «Обновить» must be off.
  let busy = $state(false);
  // The download may take long (slow network, up to 20 minutes): «Скрыть»
  // closes the dialog and it goes on. A closed dialog never installs; the
  // package waits for «Установить…» in Settings.
  const downloading = $derived(!approving && !applying && (busy || updates.appStage === 'downloading'));
  let closed = false;
  onDestroy(() => (closed = true));
  onMount(() => {
    if (resume && resume === updates.app?.version) void start();
  });

  // An offer can arrive while the power button or another editor has
  // focus. A native modal also makes dialogs *outside* .app inert.
  function present(dialog: HTMLDialogElement) {
    const previous = document.activeElement;
    dialog.showModal();
    // Enter must neither postpone the update nor install it by default.
    dialog.querySelector('h2')?.focus({ preventScroll: true });
    // Editors behind the offer have window-level Tab and Escape handlers.
    function key(event: KeyboardEvent) {
      event.stopPropagation();
    }
    dialog.addEventListener('keydown', key);
    return {
      destroy() {
        dialog.removeEventListener('keydown', key);
        dialog.close();
        // Svelte may already have detached the node, in which case the
        // browser does not restore the element focused before showModal.
        if (document.activeElement === document.body && previous instanceof HTMLElement && previous.isConnected) {
          previous.focus({ preventScroll: true });
        }
      },
    };
  }

  async function start() {
    if (closed || busy || applying || !updates.app || updates.appStage === 'downloading') return;
    busy = true;
    error = '';
    try {
      const version = updates.app.version;
      approving = true;
      if (await api.ApproveAppUpdate(version)) return;
      approving = false;
      if (updates.appStage !== 'ready') await api.DownloadAppVersion(version);
      // Install only from an open dialog, never behind the user's back:
      // the downloaded update stays ready for «Установить…» in Settings.
      if (!closed && version === updates.app?.version) {
        applying = true;
        await api.ApplyAppUpdate(); // GRoute exits; the updater takes over
      }
    } catch (e) {
      approving = false;
      error = errText(e);
      applying = false;
    }
    busy = false;
    onchange();
  }

  function dismiss() {
    if (closed || approving || applying) return;
    closed = true;
    onclose();
  }

  async function later() {
    if (closed || busy || applying || !updates.app) return;
    const version = updates.app.version;
    dismiss();
    try {
      await api.SkipAppVersion(version);
    } catch {
      // The offer remains available if saving the preference failed.
    }
    onchange();
  }
</script>

{#if updates.app}
  <dialog class="dialog panel" use:present aria-labelledby="client-update-title" oncancel={(e) => { e.preventDefault(); dismiss(); }}>
    <h2 id="client-update-title" tabindex="-1">Обновление GRoute</h2>
    <p>Сейчас <b>{updates.current}</b> → {updates.app.version.includes('-beta.') ? 'бета-версия из dev' : 'новая версия'} <b>{updates.app.version}</b> <span class="muted">({fmtBytes(updates.app.size)})</span></p>
    <!-- svelte-ignore a11y_no_noninteractive_tabindex -->
    <div class="notes" tabindex="0" role="region" aria-label="Описание изменений">{updates.app.notes || 'Описание изменений не приложено.'}</div>
    {#if approving}
      <p class="muted">Проверяем права на обновление. Если Windows запросит подтверждение, разрешите или отмените установку.</p>
    {:else if downloading}
      <div class="bar"><div style="width: {Math.round(updates.appProgress * 100)}%"></div></div>
      <p class="muted">Загружаем файлы и проверяем SHA-256. Если скрыть окно, загрузка продолжится. Завершить установку можно в «Настройках».</p>
    {:else if applying}
      <p class="muted">GRoute завершает работу для установки обновления.</p>
    {:else}
      <p class="muted small">
        GRoute на время установки остановит маршрутизацию и перезапустится с вашими настройками. Если новая версия не запустится, программа вернёт прежнюю.
      </p>
    {/if}
    {#if error}<div class="note error" role="alert">{error}</div>{/if}
    <div class="row end">
      {#if downloading}
        <button onclick={dismiss}>Скрыть</button>
      {:else}
        <button onclick={later} disabled={busy || applying}>Позже</button>
      {/if}
      <button class="primary" onclick={start} disabled={busy || applying || updates.appStage === 'downloading'}>Обновить</button>
    </div>
  </dialog>
{/if}

<style>
  dialog::backdrop { background: rgba(0, 0, 0, 0.45); }
  .dialog[open] { display: flex; flex-direction: column; color: var(--text); width: min(640px, 92vw); max-height: 88vh; overflow: auto; overflow-wrap: anywhere; }
  h2:focus { outline: none; }
  .dialog > :not(.notes) { flex: none; }
  p { margin: 0 0 12px; }
  .note.error { max-height: 18vh; overflow: auto; }
  .notes { min-height: 48px; margin-bottom: 12px; white-space: pre-wrap; background: var(--panel-2); border-radius: 6px; padding: 10px 12px; max-height: 280px; overflow: auto; font-size: 13px; user-select: text; }
  .bar { height: 6px; background: var(--panel-2); border-radius: 3px; overflow: hidden; }
  .bar div { height: 100%; background: var(--accent); }
  .small { font-size: 12px; }
  .end { flex-wrap: wrap; justify-content: flex-end; }
</style>
