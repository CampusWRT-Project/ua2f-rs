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

function loadForm(serviceList = async () => ({})) {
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
    L: {resolveDefault: (promise, fallback) => promise.catch(() => fallback)},
    rpc: {declare: () => serviceList},
    document: {body: {contains: element => attached.has(element)}},
    poll: {add: fn => callbacks.add(fn), remove: fn => callbacks.delete(fn)},
    view: {extend: obj => obj},
    widgets: {},
    form: {Map: FormMap, TypedSection: 'typed'},
  });
  view.render();
  return {options, status, callbacks, attached};
}

test('queue fields agree on canonical numbers and the last queue', () => {
  const {options: {queue_start: start, queues}} = loadForm();
  for (const [first, count, ok] of [
    ['0', '1', true], ['65535', '1', true], ['65520', '16', true],
    ['65521', '16', false], ['1', '17', false], ['0', '0', false],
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
  resolve({uarf: {instances: {daemon: {running: true}}}});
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
  const services = command => ({campusguard: {instances: {
    worker: {running: true, command: [command]},
  }}});
  for (const [list, expected] of [
    [denied, 'STATUS UNAVAILABLE'],
    [name => name === 'uarf' ? Promise.resolve({}) : denied(), 'STATUS UNAVAILABLE'],
    [async () => ({}), 'NOT RUNNING'],
    [async () => services('/lib/campusguard/portal_keepalive.sh'), 'NOT RUNNING'],
    [async name => name === 'uarf' ? {} : services('/usr/bin/uarf-core'),
      'MANAGED BY CAMPUSGUARD'],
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
