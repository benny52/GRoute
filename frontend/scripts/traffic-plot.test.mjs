// Run with node --experimental-strip-types --test scripts/traffic-plot.test.mjs
import test from 'node:test';
import assert from 'node:assert/strict';
import { trafficPlot, mergeTraffic } from '../src/lib/trafficPlot.ts';

const vpn = { up: 1024, down: 2048 };
const direct = { up: 0, down: 65536 };
test('direct traffic is opt-in and does not change the VPN values', () => {
  const points = [{ at: 1000, vpn, direct }, { at: 2000, vpn, direct }];
  const a = trafficPlot(points, 2000, false);
  const b = trafficPlot(points, 2000, true);
  assert.equal(a.lines.length, 2);
  assert.equal(b.lines.length, 4);
  assert.ok(a.ceiling < direct.down && b.ceiling >= direct.down);
  assert.deepEqual(b.lines.map(l => l.current), [1024, 2048, 0, 65536]);
  assert.ok(b.lines.every(l => l.path && !l.path.includes('NaN')));
});
test('a pause or a missing measurement breaks the curve without changing zero to missing', () => {
  const points = [{ at: 1000, vpn, direct }, { at: 2000, direct }, { at: 3000, vpn, direct }, { at: 10000, vpn }];
  const plot = trafficPlot(points, 10000, true);
  assert.equal(plot.lines[0].path.match(/M/g).length, 3);
  assert.equal(plot.lines[2].path.match(/M/g).length, 1);
  assert.equal(plot.lines[2].current, undefined);
  assert.equal(trafficPlot(points, 16000, false).lines[0].current, undefined);
  assert.equal(trafficPlot([{ at: 0, direct }], 0, true).lines[2].current, 0);
});
test('trim the rolling ten-minute window, clear it on a clock rollback', () => {
  const list = [{ at: 1, vpn }, { at: 1000, vpn }];
  assert.deepEqual(mergeTraffic(list, [{ at: 601000, vpn }], 601000).map(p => p.at), [1000, 601000]);
  assert.deepEqual(mergeTraffic(list, [], 700000), []);
  assert.deepEqual(mergeTraffic(list, [{ at: 100, vpn }], 100).map(p => p.at), [100]);
});
