'use strict';

// Exercise the packaged LuCI form without requiring a live OpenWrt installation.
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const test = require('node:test');
const vm = require('node:vm');

const viewFile = path.join(__dirname, '../openwrt/luci-app-uarf/htdocs',
    'luci-static/resources/view/uarf.js');
const source = fs.readFileSync(viewFile, 'utf8');

function loadForm(summary = async () => ({}), editable = true) {
  const options = {};
  const callbacks = new Set();
  const attached = new Set();
  const status = {};
  class FormMap {
    section(type) {
      if (type === 'typed') return status;
      return {
        tab() {},
        taboption(tab, kind, name) {
          options[name] = {value() {}, depends() {}, formvalue() {
            return this.input ?? this.default;
          }};
          return options[name];
        },
      };
    }
    render() {}
  }
  const view = vm.runInNewContext('(function() {\n' + source + '\n})()', {
    _: text => text,
    E: (tag, attrs, children) => ({
      children,
      replaceChildren(child) { this.children = [child]; },
    }),
    L: {hasViewPermission: () => editable, resolveDefault: (promise, fallback) => promise.catch(() => fallback)},
    rpc: {declare: spec => {
      assert.equal(spec.object, 'luci.uarf');
      assert.equal(spec.method, 'summary_v2');
      assert.equal(spec.params, undefined);
      return summary;
    }},
    document: {body: {contains: element => attached.has(element)}},
    poll: {add: fn => callbacks.add(fn), remove: fn => callbacks.delete(fn)},
    view: {extend: obj => obj},
    widgets: {},
    form: {Map: FormMap, TypedSection: 'typed'},
  });
  const bar = view.render();
  return {bar, options, status, callbacks, attached};
}

test('queue fields agree on canonical numbers and the last queue', () => {
  const {options: {queue_start: start, queues}} = loadForm();
  for (const [first, count, ok] of [
    ['0', '1', true], ['65535', '1', true], ['65532', '4', true],
    ['65533', '4', false], ['1', '5', false], ['1', '17', false], ['0', '0', false],
    ['01', '1', false], ['2x', '1', false], ['10', '02', false],
  ]) {
    start.input = first;
    queues.input = count;
    assert.equal(start.validate('main', first) === true, ok);
    assert.equal(queues.validate('main', count) === true, ok);
  }
});

test('interface and port lists match the service allowlists', () => {
  const {options} = loadForm();
  const valid = (name, value) => options[name].validate('main', value) === true;
  assert.ok(valid('lan_iface', 'br-lan'));
  assert.ok(!valid('lan_iface', '..'));
  assert.ok(!valid('flow_devices', ', '));
  assert.ok(valid('flow_devices', 'lan1, lan2'));
  assert.ok(!valid('desync_ports', ', '));
  assert.ok(!valid('desync_ports', '0'));
  assert.ok(valid('desync_ports', '1,2,3,4,5,6,7,8,8'));
  assert.ok(!valid('desync_ports', '1,2,3,4,5,6,7,8,9'));
  assert.ok(!valid('custom_ua', 'line\nbreak'));
});

test('a late poll cannot update or remove a replacement view', async () => {
  let resolve;
  const pending = new Promise(done => { resolve = done; });
  const {status, callbacks, attached} = loadForm(() => pending);
  const oldBar = status.render();
  attached.add(oldBar);
  const [oldPoll] = callbacks;
  const request = oldPoll();
  attached.delete(oldBar);
  const nextBar = status.render();
  attached.add(nextBar);
  resolve({schema_version: 2, state: 'running'});
  await request;
  await oldPoll();
  assert.equal(nextBar.children[0].children, 'Collecting data…');
  assert.equal(callbacks.size, 1);
  const [nextPoll] = callbacks;
  await nextPoll();
  const label = nextBar.children[0];
  assert.equal(label.children[0].children[0].children, 'UARF RUNNING');
  attached.delete(nextBar);
  await nextPoll();
  assert.equal(callbacks.size, 0);
});

test('RPC errors, stopped services and managed workers have distinct labels', async () => {
  const denied = async () => { throw new Error('denied'); };
  for (const [list, expected] of [
    [denied, 'STATUS UNAVAILABLE'],
    [async () => ({state: 'running'}), 'STATUS UNAVAILABLE'],
    [async () => ({schema_version: 2, state: 'stale'}), 'STATUS UNAVAILABLE'],
    [async () => ({schema_version: 2, state: 'stopped'}), 'NOT RUNNING'],
    [async () => ({schema_version: 2, state: 'managed'}), 'MANAGED BY CAMPUSGUARD'],
  ]) {
    const {status, callbacks, attached} = loadForm(list);
    const bar = status.render();
    attached.add(bar);
    const [poll] = callbacks;
    await poll();
    assert.equal(bar.children[0].children[0].children[0].children, 'UARF ' + expected);
  }
});

test('all view strings have template and Simplified Chinese entries', () => {
  const po = path.join(__dirname, '../openwrt/luci-app-uarf/po');
  const template = fs.readFileSync(path.join(po, 'templates/uarf.pot'), 'utf8');
  const chinese = fs.readFileSync(path.join(po, 'zh_Hans/uarf.po'), 'utf8');
  const strings = new Set(Array.from(source.matchAll(/_\('([^']+)'\)/g), m => m[1]));
  for (const text of strings) {
    const id = 'msgid ' + JSON.stringify(text) + '\n';
    assert.ok(template.includes(id), text);
    assert.ok(chinese.includes(id) && /^msgstr ".+"/.test(chinese.split(id)[1]), text);
  }
});

test('reader never loads configuration or overlaps requests', async () => {
  let finish;
  let calls = 0;
  const {bar, callbacks, attached, options} = loadForm(() => {
    calls++;
    return new Promise(resolve => { finish = resolve; });
  }, false);
  assert.deepEqual(options, {});
  attached.add(bar);
  const [poll] = callbacks;
  const first = poll();
  await poll();
  assert.equal(calls, 1);
  finish({schema_version: 2, state: 'running', nested: {token: 'CANARY'}});
  await first;
  assert.ok(!JSON.stringify(bar).includes('CANARY'));
});

const rpcRoot = path.join(__dirname, '../openwrt/luci-app-uarf/root/usr/share/rpcd');

test('reader ACL allows only the redacted method', () => {
  const acl = JSON.parse(fs.readFileSync(path.join(rpcRoot, 'acl.d/luci-app-uarf.json')));
  for (const role of ['campuswrt-read', 'luci-app-uarf']) {
    assert.deepEqual(acl[role].read, {ubus: {'luci.uarf': ['summary_v2']}});
    assert.equal(acl[role].write, undefined);
  }
  const editor = acl['luci-app-uarf-config'];
  assert.deepEqual(editor.read, {uci: ['uarf']});
  assert.deepEqual(editor.write, {uci: ['uarf']});
  assert.doesNotMatch(source, /callServiceList|service.*list/i);
});

const single = '/var/run/uarf/status.json';
const pc = '/tmp/campusguard/uarf_status_pc.json';
const mb = '/tmp/campusguard/uarf_status_mb.json';
const unknown = {schema_version: 2, state: 'unknown', reason: 'unverified'};

function loadSummary(nextUptime) {
  // Run the packaged handler with adapters for its ucode builtins and private files.
  const handler = fs.readFileSync(path.join(rpcRoot, 'ucode/luci.uarf'), 'utf8')
    .replace(/^import .* from 'fs';$/m, '');
  const files = new Map([
    ['/proc/sys/kernel/random/boot_id', 'current\n'],
    ['/proc/uptime', '123.0 0'],
    ['/proc/123/stat', '123 (uarf ) worker) S ' + '0 '.repeat(18) + '456 0\n'],
  ]);
  const events = [];
  const rpc = vm.runInNewContext('(function() {\n' + handler + '\n})()', {
    access: file => files.has(file),
    readfile: (file, limit) => {
      if ([single, pc, mb, '/proc/uptime'].includes(file)) events.push(file);
      return files.get(file)?.slice(0, limit);
    },
    sleep: ms => {
      events.push(ms);
      files.set('/proc/uptime', nextUptime);
    },
    match: (s, re) => s.match(re), replace: (s, re, to) => s.replace(re, to),
    json: JSON.parse, int: n => Math.trunc(Number(n)), length: s => s.length,
    type: value => Number.isInteger(value) ? 'int' : typeof value,
    trim: s => s.trim(), split: (s, sep) => s.split(sep), index: (a, x) => a.indexOf(x),
  });
  const summary = () => JSON.parse(JSON.stringify(rpc['luci.uarf'].summary_v2.call()));
  const receipt = {
    schema_version: 1, owner: 'ua2f-rs', role: 'single', boot_id: 'current',
    pid: 123, start_ticks: 456, verified_ms: 122500, phase: 'applied', ready: true,
    checks: {workers: true, queues: true, links: true, ecn: true}, applied_generation: 3,
    operation_id: 'a'.repeat(32), session_limit: 4096, queues: 2, pressure: 'normal',
    samples: ['PRIVATE'], target_ua: 'PRIVATE', token: 'PRIVATE',
  };
  const expected = {schema_version: 2, state: 'running', reason: 'ok', applied_generation: 3,
    age_ms: 500, pressure: 'normal', coverage_state: 'unknown', session_limit: 4096, queues: 2};
  return {summary, files, events, receipt, expected};
}

test('summary_v2 returns only bounded aggregate health or an unavailable v2 record', () => {
  const {summary, files, receipt, expected} = loadSummary();
  assert.deepEqual(summary(), unknown);
  files.set(single, JSON.stringify(receipt));
  assert.deepEqual(summary(), expected);
  files.set('/tmp/campusguard/active_mode', 'dual_split');
  files.set(pc, JSON.stringify({...receipt, role: 'pc'}));
  files.set(mb, JSON.stringify({...receipt, role: 'mb', pressure: 'critical'}));
  assert.deepEqual(summary(), {...expected, state: 'managed', pressure: 'critical',
    session_limit: 8192, queues: 4});
  for (const invalid of [{queues: 3}, {session_limit: 4097}, {operation_id: 'b'.repeat(32)},
    {applied_generation: 4}, {boot_id: 'previous'}, {pid: 124}, {start_ticks: 455},
    {verified_ms: 113000}, {samples: ['x'.repeat(4097)]}]) {
    files.set(mb, JSON.stringify({...receipt, role: 'mb', ...invalid}));
    assert.deepEqual(summary(), unknown);
  }
});

test('summary_v2 parses uptime exactly and accepts a spaced process name', () => {
  for (const [uptime, verified_ms, age_ms] of [
    ['123.4 0', 123400, 0], ['123.45 0', 123449, 1],
    ['2.01 0', 2010, 0], ['123.00 0', 113001, 9999],
  ]) {
    const {summary, files, events, receipt, expected} = loadSummary();
    files.set('/proc/uptime', uptime);
    files.set(single, JSON.stringify({...receipt, verified_ms}));
    assert.deepEqual(summary(), {...expected, age_ms});
    assert.deepEqual(events, [single, '/proc/uptime']);
  }
});

test('summary_v2 retries only uptime once for 1–9 ms leads on the same receipt', () => {
  for (let lead = 1; lead < 10; lead++) {
    const {summary, files, events, receipt, expected} = loadSummary('123.01 0');
    files.set(single, JSON.stringify({...receipt, verified_ms: 123000 + lead}));
    assert.deepEqual(summary(), {...expected, age_ms: 10 - lead});
    assert.deepEqual(events, [single, '/proc/uptime', 15, '/proc/uptime']);
  }
});

test('summary_v2 rejects future, expired and unreadable timestamps without extra retries', () => {
  for (const [verified_ms, next, retry] of [
    [123010, '123.02 0', false], [123011, '123.02 0', false],
    [123009, '123.00 0', true], [123001, 'invalid', true], [123001, null, true],
    [113000, '123.02 0', false], [112999, '123.02 0', false],
  ]) {
    const {summary, files, events, receipt} = loadSummary(next);
    files.set(single, JSON.stringify({...receipt, verified_ms}));
    assert.deepEqual(summary(), unknown);
    assert.deepEqual(events, [single, '/proc/uptime', ...(retry ? [15, '/proc/uptime'] : [])]);
  }
});

test('summary_v2 uses one observation for both roles and checks the oldest age after retry', () => {
  for (const stamp of ['verified_ms', 'monotonic_ms', 'instance_start_ms']) {
    const {summary, files, events, receipt, expected} = loadSummary('123.01 0');
    files.set('/tmp/campusguard/active_mode', 'dual_split');
    files.set(pc, JSON.stringify({...receipt, role: 'pc'}));
    files.set(mb, JSON.stringify({...receipt, role: 'mb', [stamp]: 123008}));
    assert.deepEqual(summary(), {...expected, state: 'managed', age_ms: 510,
      session_limit: 8192, queues: 4});
    assert.deepEqual(events, [pc, mb, '/proc/uptime', 15, '/proc/uptime']);

    files.set('/proc/uptime', '123.00 0');
    files.set(pc, JSON.stringify({...receipt, role: 'pc', verified_ms: 113010}));
    assert.deepEqual(summary(), unknown);

    // The later stamp must veto a retry even if the first role only leads by 1 ms.
    events.length = 0;
    files.set('/proc/uptime', '123.00 0');
    files.set(pc, JSON.stringify({...receipt, role: 'pc', verified_ms: 123001}));
    files.set(mb, JSON.stringify({...receipt, role: 'mb', [stamp]: 123010}));
    assert.deepEqual(summary(), unknown);
    assert.deepEqual(events, [pc, mb, '/proc/uptime']);
  }
});
