# FunClash API

Develop this package in [funclash-dev](https://github.com/farfarfun/funclash-dev) with its pinned siblings. The Rust service owns subscriptions, selected routes, persistence and refresh. The API hosts the Flutter panel and exposes authenticated WebSocket commands on `/bridge`.

Send `{"hello":{"protocol":2,"token":"…"}}` as the first text message. The welcome carries `config.service`. Later state changes arrive on `{"c":"core","p":{"service":{…}}}`. Commands use `{"c":"core","p":{"id":"1","method":"panel.setRunning","arguments":true}}`. Replies contain the same string id and either a result or an error. The workspace integration test exercises the protocol with a temporary HTTP subscription.

Keep the service directory private and outside the web directory. Use TLS off loopback. Only sessions with `welcome.config.owner` can call the following methods.

| Command | Input | Result |
| --- | --- | --- |
| `panel.pair` | Unique label, 1–128 bytes | New random controller token, shown once |
| `panel.devices` | null | Array of IDs and labels |
| `panel.revoke` | ID | true, disconnects all sessions using that credential |

Each link grants control of the service, including subscriptions and backups. Give a different link to each trusted controller. Only SHA-256 digests of controller tokens are stored. Already accepted operations may finish after revocation. The server rejects future calls from that device. Desktop sharing returns the address and fingerprint over the private pipe. The desktop injects the controller token into the URL fragment only after pairing.

## Subscription settings

`panel.editSubscription` takes an `id`, a non-empty `label`, an optional replacement `url` and `settings` with `airportUrl` (public HTTP/S website), `autoUpdate` (boolean) and `intervalMinutes` (positive integer, default 1440). Omit the URL to keep the subscription credential private. Profile summaries include the settings. A failed replacement preserves the saved subscription.

## Shared subscriptions over WebDAV

The service advertises `webDav` in the welcome and subsequent service snapshots. It contains `configured` and, when configured, `auto`, `lastSync` (last successful pull in Unix milliseconds or null) and `failed` (last pull failed). Unchanged checks update the timestamp in memory. Credentials and subscription URLs stay out of snapshots.

| Command | Arguments | Result |
| --- | --- | --- |
| `panel.setWebDav` | `{"uri":"https://dav.example/private/","user":"name","password":"secret","passphrase":"separate backup passphrase"}` or null to forget | true |
| `panel.setWebDavAuto` | boolean | true |
| `panel.backupSubscriptions` | null | count uploaded |
| `panel.restoreSubscriptions` | null | count added |

Use a trusted HTTPS directory with Basic or Digest authentication. HTTP is accepted only on loopback. The service does not follow WebDAV redirects. Use a separate backup passphrase of at least 12 characters on each host sharing the directory. An explicit upload replaces `FunClash/subscriptions-v2.enc`. The encrypted JSON manifest has version 2 and a list of subscription labels, URLs and settings. Each file uses ChaCha20-Poly1305 with a random 12-byte nonce and a key derived with PBKDF2-HMAC-SHA256, 600,000 iterations and a random 16-byte salt. The nonce and salt follow the authenticated ciphertext. Empty uploads are rejected. Do not lose the passphrase.

The service stores profiles and WebDAV credentials in the encrypted `profiles.enc` file. Keep a private backup of the server key separate from the service data.

Pulls add missing URLs and ignore duplicates. All new subscriptions must download and validate before any are saved. The first profile becomes active on an empty service. No existing profiles, selections or listener settings are overwritten. Automatic pulls are off by default and run on startup and every 15 minutes when enabled. There is no automatic upload. The manifest is limited to 2 MiB and 128 entries. A pull allows 120 seconds and 32 MiB of new profile data.

## Standalone service and license

The API and its service package use the [MIT License](LICENSE). The service uses the FunRoute Rust library directly. It owns each active engine and listener and does not require Flutter, the native client bridge or a client checkout. The optional Web panel has its own license.

## Host integration

The CLI calls `serve` for an explicit listener or `managed` for a private ephemeral loopback listener. Both expose the same commands and state. Managed hosts receive a private connection link over a one-shot channel. The CLI owns optional LAN TLS and the desktop lifetime.

The `android` crate provides a JNI library. Android's foreground VPN service starts the API without Web assets. The API requests a tunnel only when a proxy starts. The service applies the engine's routes, MTU and addresses, excludes its own application to avoid routing loops, and transfers ownership of the descriptor to the engine. Managed Android tokens are ephemeral. The assembly repository supplies the Android permission adapter. Flutter source is maintained in [funclash-client](https://github.com/farfarfun/funclash-client).

## Dashboard data

Traffic samples include counts for live connections, recent requests and DNS queries. The authenticated `panel.activity` command accepts `live`, `requests` or `dns`. It returns at most 200 active connections or the latest 100 events in memory. The response omits process paths, credentials and DNS answer bodies. Activity resets with the engine. Only grant access to trusted controllers.

`panel.delays` accepts an active `profileId` and up to six `nodes`. An explicit test probes https://www.gstatic.com/generate_204 through each named outbound and returns milliseconds or null for an unsuccessful probe. Profile summaries optionally expose numeric quota fields from the subscription provider.
