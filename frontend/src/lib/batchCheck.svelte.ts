import { api, errText, formatResponseMs, type CheckResult } from '../api';

export const batch = $state({
  running: false, done: 0, total: 0,
  states: {} as Record<string, 'queued' | 'checking'>,
  stopping: false, cancelled: false, error: '',
  results: {} as Record<string, { ok: boolean; label: string }>,
});

let token = 0;
let ending: Promise<void> | undefined;
let sequence = 0;
const attempts = new Map<string, number>();
const pending = new Map<string, { attempt: number; promise: Promise<CheckResult> }>();

function beginAttempt(id: string): number {
  const attempt = ++sequence;
  attempts.set(id, attempt);
  return attempt;
}

function summarize(result: CheckResult) {
  const failed = result.steps?.find(step => !step.ok && !step.skip);
  const detail = failed?.detail || failed?.name || 'соединение не прошло проверку';
  return { ok: result.ok, label: result.ok
    ? 'Работает' + (result.responseMs != null ? ' · отклик ' + formatResponseMs(result.responseMs) : '')
    : 'Ошибка: ' + detail };
}

// A closed dialog leaves its bounded check running. Reopening the same
// profile joins that request, while a newer batch owns its own results.
export function checkOne(id: string): Promise<CheckResult> {
  const existing = pending.get(id);
  if (existing && attempts.get(id) === existing.attempt) return existing.promise;
  const attempt = beginAttempt(id);
  batch.states[id] = 'checking';
  const promise = api.CheckProfile(id).then(result => {
    if (attempts.get(id) === attempt) batch.results[id] = summarize(result);
    return result;
  }).catch(error => {
    if (attempts.get(id) === attempt) batch.results[id] = { ok: false, label: 'Ошибка: ' + errText(error) };
    throw error;
  }).finally(() => {
    if (attempts.get(id) === attempt) delete batch.states[id];
    if (pending.get(id)?.attempt === attempt) pending.delete(id);
  });
  pending.set(id, { attempt, promise });
  return promise;
}

function endBatch() {
  if (!token) return;
  ending ??= api.EndCheckBatch(token).catch(error => {
    batch.error = errText(error);
  });
  return ending;
}

export function cancelBatch() {
  if (!batch.running || batch.stopping || batch.done === batch.total) return;
  batch.stopping = true;
  void endBatch();
}

export async function checkAll(ids: string[]) {
  if (batch.running || !ids.length) return;
  batch.running = true;
  batch.done = 0;
  batch.total = ids.length;
  batch.results = {};
  batch.cancelled = false;
  batch.error = '';
  const runAttempts = new Map(ids.map(id => [id, beginAttempt(id)]));
  try {
    token = await api.BeginCheckBatch();
    for (const id of ids) {
      if (attempts.get(id) === runAttempts.get(id)) batch.states[id] = 'queued';
    }
    let next = 0;
    async function worker() {
      while (!batch.stopping && next < ids.length) {
        const id = ids[next++];
        if (attempts.get(id) === runAttempts.get(id)) batch.states[id] = 'checking';
        try {
          const result = await api.CheckBatchProfile(token, id);
          if (batch.stopping) return;
          if (attempts.get(id) === runAttempts.get(id)) batch.results[id] = summarize(result);
        } catch (error) {
          if (batch.stopping) return;
          if (attempts.get(id) === runAttempts.get(id)) batch.results[id] = { ok: false, label: 'Ошибка: ' + errText(error) };
        }
        if (attempts.get(id) === runAttempts.get(id)) delete batch.states[id];
        batch.done++;
      }
    }
    await Promise.all(Array.from({ length: Math.min(ids.length, 6) }, worker));
  } catch (error) {
    batch.error = errText(error);
  } finally {
    await endBatch();
    token = 0;
    ending = undefined;
    batch.cancelled = batch.stopping;
    batch.stopping = false;
    for (const id of ids) {
      if (attempts.get(id) === runAttempts.get(id)) delete batch.states[id];
    }
    batch.running = false;
  }
}
