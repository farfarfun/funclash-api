# FunClash API

Develop this package in [funclash-dev](https://github.com/farfarfun/funclash-dev) with its pinned siblings. The Rust service owns subscriptions, selected routes, persistence and refresh. The API hosts the Flutter panel and exposes authenticated WebSocket commands on `/bridge`.

Send `{"hello":{"protocol":2,"token":"…"}}` as the first text message. The welcome carries `config.service`. Later state changes arrive on `{"c":"core","p":{"service":{…}}}`. Commands use `{"c":"core","p":{"id":"1","method":"panel.setRunning","arguments":true}}`. Replies contain the same string id and either a result or an error. The workspace integration test exercises the protocol with a temporary HTTP subscription.

Treat the link as an administrator credential. Use TLS off the loopback interface. Subscription addresses and proxy credentials are stored in the service data directory. Protect it and keep it outside the web directory.
