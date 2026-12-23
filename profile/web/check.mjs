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
    messages.set(id, JSON.parse(result));
    if (messages.size === 4) {
      clearTimeout(timer);
      resolve();
    }
  };
  [JSON.stringify(request), 'invalid', JSON.stringify({...request, sort: 'none'}),
   JSON.stringify({op: 'quality', ip: '192.0.2.1'})]
    .forEach((text, id) => self.onmessage({data: [id, text]}));
});
assert.deepEqual(messages.get(0), [['Main', [names.at(-1), ...names.slice(1, -1), names[0]]]]);
assert.equal(messages.get(1), null);
assert.deepEqual(messages.get(2), [['Main', names]]);
assert.equal(messages.get(3).start.length, 3);
