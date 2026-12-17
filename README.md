# FunClash API

Develop this package in [funclash-dev](https://github.com/farfarfun/funclash-dev) with its pinned siblings. The Rust service owns subscriptions, selected routes, persistence and refresh. The API hosts the Flutter panel and exposes authenticated WebSocket commands on `/bridge`.

Send `{"hello":{"protocol":2,"token":"…"}}` as the first text message. The welcome carries `config.service`. Later state changes arrive on `{"c":"core","p":{"service":{…}}}`. Commands use `{"c":"core","p":{"id":"1","method":"panel.setRunning","arguments":true}}`. Replies contain the same string id and either a result or an error. The workspace integration test exercises the protocol with a temporary HTTP subscription.

Treat the link as an administrator credential. Use TLS off the loopback interface. Subscription addresses and proxy credentials are stored in the service data directory. Protect it and keep it outside the web directory.

## Shared subscriptions over WebDAV

The service advertises `webDav` in the welcome and subsequent service snapshots. It contains `configured` and, when configured, `auto`, `lastSync` (last successful pull in Unix milliseconds or null) and `failed` (last pull failed). Unchanged checks update the timestamp in memory. Credentials and subscription URLs stay out of snapshots.

| Command | Arguments | Result |
| --- | --- | --- |
| `panel.setWebDav` | `{"uri":"https://dav.example/private/","user":"name","password":"secret"}` or null to forget | true |
| `panel.setWebDavAuto` | boolean | true |
| `panel.backupSubscriptions` | null | count uploaded |
| `panel.restoreSubscriptions` | null | count added |

Use a trusted HTTPS directory with Basic or Digest authentication. HTTP is accepted only on loopback. The service does not follow WebDAV redirects. Protect both the administration connection and the service's private `profiles.json`, which stores the WebDAV password in plaintext. Restrict write access to trusted administrators since the service fetches URLs supplied by the manifest.

An explicit upload replaces `FunClash/subscriptions-v1.json` under that directory. The file contains sensitive subscription links in plaintext. Empty uploads are rejected.

```json
{"version":1,"subscriptions":[{"label":"Home","url":"https://example.org/sub"}]}
```

Pulls add missing URLs and ignore duplicates. All new subscriptions must download and validate before any are saved. The first profile becomes active on an empty service. No existing profiles, selections or listener settings are overwritten. Automatic pulls are off by default and run on startup and every 15 minutes when enabled. There is no automatic upload. The manifest is limited to 2 MiB and 128 entries. A pull allows 120 seconds and 32 MiB of new profile data.

## Standalone service and license

The API and its service package use the [MIT License](LICENSE) in this revision. Prior releases retain their original licensing. The service uses the FunRoute Rust library directly. It owns each active engine and listener and does not require Flutter, the native client bridge or a client checkout. The optional Web panel has its own license.

## Host integration

The CLI calls `serve` for an explicit listener or `managed` for a private ephemeral loopback listener. Both expose the same commands and state. Managed hosts receive a private connection link over a one-shot channel. The CLI owns optional LAN TLS and the desktop lifetime.

The `android` crate provides a JNI library. Android's foreground VPN service starts the API without Web assets. The API requests a tunnel only when a proxy starts. The service applies the engine's routes, MTU and addresses, excludes its own application to avoid routing loops, and transfers ownership of the descriptor to the engine. Managed Android tokens are ephemeral. The assembly repository supplies the Android permission adapter. Flutter source is maintained in [funclash-client](https://github.com/farfarfun/funclash-client).
