import 'dart:convert';
import 'dart:js_interop';
import 'dart:typed_data';

@JS('fetch')
external JSPromise<_Response> _fetch(String path);

extension type _Response._(JSObject _) implements JSObject {
  external JSPromise<JSArrayBuffer> arrayBuffer();
}

@JS('WebAssembly.instantiate')
external JSPromise<_Module> _instantiate(JSArrayBuffer bytes);

extension type _Module._(JSObject _) implements JSObject {
  external _Instance get instance;
}

extension type _Instance._(JSObject _) implements JSObject {
  external _Api get exports;
}

extension type _Api._(JSObject _) implements JSObject {
  external _Memory get memory;
  external int input(int length);
  @JS('process_request')
  external int processRequest();
  external int output();
}

extension type _Memory._(JSObject _) implements JSObject {
  external JSArrayBuffer get buffer;
}

@JS('self.onmessage')
external set _receive(JSFunction handler);

@JS('self.postMessage')
external void _send(JSArray<JSAny?> message);

extension type _Request._(JSObject _) implements JSObject {
  external JSArray<JSAny?> get data;
}

Future<_Api> _load() async {
  final response = await _fetch('funclash-api.wasm').toDart;
  final bytes = await response.arrayBuffer().toDart;
  return (await _instantiate(bytes).toDart).instance.exports;
}

Future<_Api>? _api;

Future<void> _run(JSArray<JSAny?> request) async {
  final data = request.toDart;
  JSString? result;
  try {
    final api = await (_api ??= _load());
    final bytes = utf8.encode((data[1] as JSString).toDart);
    final start = api.input(bytes.length);
    if (start == 0) throw StateError('Request too large');
    Uint8List.view(api.memory.buffer.toDart, start, bytes.length).setAll(0, bytes);
    final size = api.processRequest();
    if (size != 0) {
      final output = Uint8List.view(api.memory.buffer.toDart, api.output(), size);
      result = utf8.decode(output).toJS;
    }
  } catch (_) {
    _api = null;
  }
  _send(<JSAny?>[data[0], result].toJS);
}

void main() {
  _receive = ((JSObject event) {
    _run(_Request._(event).data);
  }).toJS;
}
