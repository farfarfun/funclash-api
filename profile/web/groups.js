const api = fetch('funclash-api.wasm')
  .then(response => {
    if (!response.ok) throw new Error();
    return response.arrayBuffer();
  })
  .then(bytes => WebAssembly.instantiate(bytes))
  .then(result => result.instance.exports);
const encoder = new TextEncoder();
const decoder = new TextDecoder('utf-8', {fatal: true});

self.onmessage = async ({data: [id, request]}) => {
  try {
    const host = await api;
    const bytes = encoder.encode(request);
    const start = host.input(bytes.length);
    if (!start) throw new Error();
    new Uint8Array(host.memory.buffer, start, bytes.length).set(bytes);
    const size = host.group_order();
    if (!size) throw new Error();
    const result = decoder.decode(new Uint8Array(host.memory.buffer, host.output(), size));
    self.postMessage([id, result]);
  } catch {
    self.postMessage([id, null]);
  }
};
