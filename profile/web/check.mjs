import {strict as assert} from 'node:assert';
import {readFile} from 'node:fs/promises';
import {pathToFileURL} from 'node:url';

const root = process.argv[2];
globalThis.fetch = async path => new Response(await readFile(root + '/' + path));
globalThis.self = globalThis;
await import(pathToFileURL(root + '/groups.js'));
const names = Array.from({length: 20000}, (_, i) => '节点' + i);
const request = {
  sort: 'delay', all: ['Main'],
  proxies: Object.fromEntries(names.map(name => [name, {type: 'Direct'}])),
  defaultUrl: 'a', delays: {a: {[names.at(-1)]: 1, [names[0]]: -1}},
};
request.proxies.Main = {type: 'Selector', all: names};
const messages = new Map();
await new Promise((resolve, reject) => {
  const timer = setTimeout(() => reject(new Error('worker did not respond')), 15000);
  self.postMessage = ([id, result]) => {
    messages.set(id, JSON.parse(result));
    if (messages.size === 3) {
      clearTimeout(timer);
      resolve();
    }
  };
  [JSON.stringify(request), 'invalid', JSON.stringify({...request, sort: 'none'})]
    .forEach((text, id) => self.onmessage({data: [id, text]}));
});
assert.deepEqual(messages.get(0), [['Main', [names.at(-1), ...names.slice(1, -1), names[0]]]]);
assert.equal(messages.get(1), null);
assert.deepEqual(messages.get(2), [['Main', names]]);
