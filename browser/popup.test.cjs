// Stub Chrome APIs and DOM; do not connect to GRoute or change any rules.
const assert = require('node:assert/strict');
const { readFileSync } = require('node:fs');
const { join } = require('node:path');
const { test } = require('node:test');
const vm = require('node:vm');

test('successful edit refreshes the popup after clearing old failures', async () => {
  const nodes = new Map();
  const makeNode = () => ({
    children: [], value: '', options: [], addEventListener() {},
    setAttribute(k, v) { this[k] = v; }, remove() {},
    append(...kids) { this.children.push(...kids); this.options.push(...kids); },
    replaceChildren(...kids) { this.children = kids; this.options = [...kids]; },
  });
  const document = {
    getElementById(id) { if (!nodes.has(id)) nodes.set(id, makeNode()); return nodes.get(id); },
    createElement: makeNode,
  };
  let clear;
  let infoRequested = 0;
  const newInfo = {
    state: 'connected', ruleset: 'test', targets: [], sites: [
      { host: 'page.example', label: 'page.example', route: { to: 'direct' } },
      { host: 'cdn.example', label: 'cdn.example', route: { to: 'direct' } },
    ],
  };
  const chrome = {
    tabs: { query: () => new Promise(() => {}) },
    runtime: {
      sendNativeMessage(_host, req, reply) {
        if (req.cmd === 'browser-add') reply({ ok: true, result: { added: 1, moved: 0, rule: 'test', lost: [] } });
        else if (req.cmd === 'browser-info') {
          infoRequested++;
          reply({ ok: true, result: newInfo });
        }
      },
      sendMessage(msg) {
        assert.equal(msg.type, 'clear-errors');
        return new Promise((resolve) => { clear = resolve; });
      },
    },
  };
  const ctx = vm.createContext({ chrome, document, URL });
  vm.runInContext(readFileSync(join(__dirname, 'extension/popup.js'), 'utf8'), ctx);
  vm.runInContext(`
    state.tabId = 1;
    state.top = 'page.example';
    state.hosts = { 'page.example': { n: 1, err: '' }, 'cdn.example': { n: 1, err: 'net::ERR_CONNECTION_RESET' } };
    state.info = { state: 'connected' };
    state.checked = new Set(['cdn.example']);
  `, ctx);
  const pending = vm.runInContext("send('direct', 'напрямую', false)", ctx);
  // Native edit completed; storage clear is delayed by the extension worker.
  await new Promise(setImmediate);
  assert.equal(typeof clear, 'function');
  const early = infoRequested;
  clear({ hosts: { 'page.example': { n: 1, err: '' }, 'cdn.example': { n: 1, err: '' } } });
  await pending;
  assert.equal(early, 0, 'refresh ran before the new host snapshot arrived');
  assert.equal(infoRequested, 1);
  assert.equal(vm.runInContext("state.checked.has('cdn.example')", ctx), false);
  assert.equal(vm.runInContext("rows().find(r => r.key === 'cdn.example').err", ctx), '');
});
