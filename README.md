# FunClash API

Develop this package in [funclash-dev](https://github.com/farfarfun/funclash-dev) with its pinned siblings. The Rust service owns subscriptions, selected routes, persistence and refresh. The API hosts the Flutter panel and exposes authenticated WebSocket commands on `/bridge`.

Send `{"hello":{"protocol":2,"token":"…"}}` as the first text message. The welcome carries `config.service`. Later state changes arrive on `{"c":"core","p":{"service":{…}}}`. Commands use `{"c":"core","p":{"id":"1","method":"panel.setRunning","arguments":true}}`. Replies contain the same string id and either a result or an error. The workspace integration test exercises the protocol with a temporary HTTP subscription.

Keep the service directory private and outside the web directory. Use TLS off loopback. Only sessions with `welcome.config.owner` can call the following methods.

| Command | Input | Result |
| --- | --- | --- |
| `panel.pair` | Unique label, 1–128 bytes | New random controller token, shown once |
| `panel.devices` | null | Array of IDs and labels |
| `panel.audit` | null | Up to 128 recent changes with actor, method, time and outcome |
| `panel.revoke` | ID | true, disconnects all sessions using that credential |

Each link grants control of the service, including subscriptions and backups. Give a different link to each trusted controller. Only SHA-256 digests of controller tokens are stored. Already accepted operations may finish after revocation. The server rejects future calls from that device. Desktop sharing returns the address and fingerprint over the private pipe. The desktop injects the controller token into the URL fragment only after pairing.

## Subscription settings

`panel.editSubscription` takes an `id`, a non-empty `label`, an optional replacement `url` and `settings` with `airportUrl` (public HTTP/S website), `autoUpdate` (boolean) and `intervalMinutes` (1 to 9999999999 minutes, default 1440). Omit the URL to keep the subscription credential private. Profile summaries include the settings. A failed replacement preserves the saved subscription.

### Routing, DNS and added rules

The service keeps subscription groups, rules, sub-rules, hosts, DNS settings and inline or HTTP(S) providers. Listener ports, DNS listeners, LAN access and TUN remain under host control. An invalid profile or a file provider aborts the import. Refresh older subscriptions to populate their routing data. Subscriptions without groups get a default `Proxy` selector containing both top-level nodes and proxy providers. The `all` field in `getProxies` lists only groups in configuration order, including `GLOBAL`.

HTTP(S) proxy providers accept FunRoute subscription data. Rule providers accept YAML, text and MRS. The service downloads them on import and subscription refresh, ignores cache paths, and saves validated snapshots in the encrypted profile store for offline use. A failed refresh leaves the previous profile intact.

When `supportsProviders` and the profile’s `hasProviders` are true, pass the profile ID string to `panel.getProviders`. Each row contains the provider name, type, payload count and last update time in milliseconds. Pass `{"profileId":"1","type":"Proxy","name":"Office","updated":1700000000000}` to `panel.updateProvider`. Rule providers use type `Rule`. Stale updates fail. The panel never receives download URLs or headers. Refresh existing subscriptions once to enable this feature.

The service checks positive provider intervals in seconds on its one-minute refresh loop when automatic subscription updates are enabled. Manual refresh works independently and leaves the subscription timestamp unchanged.

Each subscription allows 64 remote providers, up to 8 MiB per download and 32 MiB total counting the larger of download and serialized payload for each provider. Downloads use DIRECT. Only User-Agent, Accept and Authorization headers are supported and they are dropped on cross-origin redirects. Private addresses are blocked except for an IP literal matching the subscription origin exactly.

When `supportsDnsOverrides` is true, `panel.getDnsOverrides` takes a profile ID string and returns the saved overrides and their revision. It excludes DNS settings supplied by the subscription. Call `panel.setDnsOverrides` with `{"profileId":"1","revision":0,"dns":{"ipv6":true}}` to replace the overrides. An empty DNS object restores subscription defaults. The service rejects stale revisions, listener changes and unsupported fields. DNS revisions are independent of added rules. These settings stay on the device.

When the service snapshot advertises `supportsAddedRules`, call `panel.getAddedRules` with a profile ID string. It returns `{"revision":0,"rules":[]}` for a new profile. Replace that ordered list with `panel.setAddedRules` using `{"profileId":"1","revision":0,"rules":["DOMAIN,example.org,MATCH"]}`. Success returns true and increments the revision. Reload after a conflict. A list can contain up to 1024 single-line entries totaling 128 KiB. Added rules precede subscription rules and a MATCH target follows the last subscription MATCH rule. These edits stay on the device across refreshes and are excluded from WebDAV.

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

### Desktop subscription sync

An authenticated desktop panel uses the same four commands, URL checks and encrypted manifest. Desktop includes standard URL subscriptions that need no local decryption key. It excludes local files, scripts, custom profiles, credentials and node selections. Duplicate URLs are ignored. A label collision or a failed download aborts the batch. The first addition to an empty database becomes active in the same SQLite transaction. Automatic pulls require an enabled panel. Private panel settings are sealed in `settings.sqlite` with a separate local `settings.key`. Keep the application directory private. Local ZIP backups exclude both files.

## Standalone service and license

The API and its service package use the [MIT License](LICENSE). The service uses the FunRoute Rust library directly. It owns each active engine and listener and does not require Flutter, the native client bridge or a client checkout. The optional Web panel has its own license.

## Host integration

The CLI calls `serve` for an explicit listener or `managed` for a private ephemeral loopback listener. Both expose the same commands and state. Managed hosts receive a private connection link over a one-shot channel. The CLI owns optional LAN TLS and the desktop lifetime.

The `android` crate provides a JNI library. Android's foreground VPN service starts the API without Web assets. The API requests a tunnel only when a proxy starts. The service applies the engine's routes, MTU and addresses, excludes its own application to avoid routing loops, and transfers ownership of the descriptor to the engine. Managed Android tokens are ephemeral. The assembly repository supplies the Android permission adapter. Flutter source is maintained in [funclash-client](https://github.com/farfarfun/funclash-client).

## Dashboard data

Both hosts accept `getTraffic`, `getTotalTraffic` and `getTrafficSnapshot` with a boolean argument. Pass true for proxy traffic only. A snapshot contains `rate` and `total`, each with `up` and `down` in bytes per second and bytes respectively. For the last 24 hourly buckets use `getTotalTraffic` with `{"history":true}` for proxy traffic or `{"history":false}` for all traffic. Closing the panel stops push events and leaves sampling active while the engine runs.

An empty `proxy` in `panel.selectProxy` clears a manual override on a URL test or fallback group. Other groups reject that operation. Profile identifiers travel as strings. A failed selection leaves the saved choice unchanged.

Traffic samples include counts for live connections, recent requests and DNS queries. The authenticated `panel.activity` command accepts `live`, `requests` or `dns`. It returns at most 200 active connections or the latest 100 events in memory. The response omits process paths, credentials and DNS answer bodies. Hosts advertising `supportsActivityPages` also accept an object with `view`, zero-based `offset` and `limit` at the same caps. Live pages rank by sampled bytes per second and then cumulative bytes, with a 500 ms snapshot window. Recent DNS and request pages accept an optional `query` up to 512 bytes. All whitespace-separated terms must match the host, type or route before pagination. With `supportsLiveSearch`, send `{"view":"live","paged":true,"query":"example 443"}`. Terms match host, network, route and destination port before paging. Pass the same query, returned `snapshot` and `next` as `cursor` to continue until `next` is null. Discard all pending pages if the snapshot expires or the session changes. Activity resets with the engine. Only grant access to trusted controllers.

`panel.delays` accepts an active `profileId` and up to six `nodes`. Hosts with `supportsDelayDetails` accept `details: true` and an optional timeout (1–12000 ms), returning -1 for timeout and -2 for other failures. Without that opt-in, an explicit test probes https://www.gstatic.com/generate_204 through each named outbound and returns milliseconds or null for an unsuccessful probe. Profile summaries optionally expose numeric quota fields from the subscription provider.


### Native activity contract v1

The native `getConnections` response has `activityVersion: 1`, `memory`, `uploadTotal`, `downloadTotal` and `connections`. Each connection includes string `id`, RFC 3339 `start`, string array `chains`, `rule`, `rulePayload` and `metadata`. Byte counters are `upload` and `download`. Ranked snapshots add `uploadSpeed` and `downloadSpeed` in bytes per second. Metadata exposes host, network, source and destination IP, port, geo codes and ASN, process name, path and UID, DNS mode, remote destination, special proxy and rules. Unknown engine keys are discarded.

Native events keep their `message` envelope. Request data uses the connection fields and `activityVersion: 1`. DNS data has the same version plus `domain`, `type` and RFC 3339 `time`. Optional fields are `initiator`, `upstream`, `cached`, `answers`, `rcode`, `error` and millisecond `delay`. Clients can read legacy events without a version. Live snapshots are authoritative. When the request stream lags, the host resamples up to 512 live rows. DNS events may be dropped under load. These events are unsuitable for exact billing or audit.

The desktop host wraps `panel.activity` as `getConnections({activity: query})` and requires a versioned `page` result. Only that page may be forwarded. A legacy engine reply fails closed. Both panel hosts accept a v1 query or an unversioned v2 panel request. Invalid cursors and queries return `invalid_arguments`, unknown schemas return `unsupported_version` and expired snapshots return `stale_state` or `{"stale":true}` with `recover: true`. The panel bridge redacts host failures. Reconnect or switch hosts by discarding outstanding pages and starting at cursor zero. Each session retains the latest 100 requests and DNS records per stream. A previous live snapshot can be reused for up to five seconds.
