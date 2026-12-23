import {strict as assert} from 'node:assert';
import {readFile} from 'node:fs/promises';
import {pathToFileURL} from 'node:url';

const root = process.argv[2];
globalThis.fetch = async path => new Response(await readFile(root + '/' + path));
globalThis.self = globalThis;
await import(pathToFileURL(root + '/funclash-worker.js'));
const names = Array.from({length: 20000}, (_, i) => '节点' + i);
const request = {
  op: 'groups', sort: 'delay', all: ['Main'],
  proxies: Object.fromEntries(names.map(name => [name, {type: 'Direct'}])),
  defaultUrl: 'a', delays: {a: {[names.at(-1)]: 1, [names[0]]: -1}},
};
request.proxies.Main = {type: 'Selector', all: names};
const messages = new Map();
await new Promise((resolve, reject) => {
  const timer = setTimeout(() => reject(new Error('worker did not respond')), 15000);
  self.postMessage = ([id, result]) => {
    messages.set(id, id === 7 ? result : JSON.parse(result));
    if (messages.size === 11) {
      clearTimeout(timer);
      resolve();
    }
  };
  [JSON.stringify(request), 'invalid', JSON.stringify({...request, sort: 'none'}),
   JSON.stringify({op: 'quality', ip: '192.0.2.1'}),
   JSON.stringify({op: 'selection', groups: {Main: request.proxies.Main},
       selected: {Main: names[0]}, defaultUrl: 'a', delays: request.delays}),
   JSON.stringify({op: 'selection', groups: {Main: request.proxies.Main},
       selected: {Main: names[0]}, defaultUrl: 'a', batches: [{names: ['Main', ...names]}]}),
   JSON.stringify({op: 'activity', kind: 'logs', query: 'error dial', rows: [
       {LogLevel: 'info', Payload: 'dial'}, {LogLevel: 'error', Payload: 'DIAL example'}]}),
   JSON.stringify({op: 'logSummary', rows: [['invalid', 'error'], ['-', 'error']]}),
   JSON.stringify({op: 'quota', header: 'Upload =1.5;download=2.4e3; total=3; TOTAL=1.073741824E10;expire=200;other=1'}),
   JSON.stringify({op: 'quota', header: 'bad;upload=Infinity;total=9007199254740991;expire=8640000000000'}),
   JSON.stringify({op: 'cidr', include: ['10.0.0.0/8'], exclude: ['10.0.0.0/9'], whole: true})]
    .forEach((text, id) => self.onmessage({data: [id, text]}));
});
assert.deepEqual(messages.get(0), [['Main', [names.at(-1), ...names.slice(1, -1), names[0]]]]);
assert.equal(messages.get(1), null);
assert.deepEqual(messages.get(2), [['Main', names]]);
assert.equal(messages.get(3).start.length, 3);
assert.deepEqual(messages.get(4).selections.Main, [names[0], names[0], null]);
assert.deepEqual(messages.get(4).hidden, {});
assert.equal(messages.get(5).probes.length, names.length);
assert.deepEqual(messages.get(5).probes[0], [names[0], 'a']);
assert.deepEqual(messages.get(6), [1]);
assert.equal(messages.get(7), 'minute,level,count\n-,error,2');
assert.deepEqual(messages.get(8), {upload: 1, download: 2400, total: 10737418240, expire: 200});
assert.deepEqual(messages.get(9), {total: 9007199254740991, expire: 8640000000000});
assert.deepEqual(messages.get(10), ['10.128.0.0/9', '::/0']);
