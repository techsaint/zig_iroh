# Upgrading from 0.5.0-alpha

Compared against the published 0.5.0-alpha tree and the next release tree. Only changes that break or alter existing code are listed. Each entry gives the old form and the new form.

## Zig API

### Connection close now takes a code and a reason

Old:

```zig
conn.close();
```

New:

```zig
conn.close(0, "");
// or, for the old behavior:
conn.closeDefault();
```

### Stream buffers are yours to own

Old:

```zig
const w = try stream.writer();
try w.writeAll(data);
try stream.flush();
try stream.finish();
const r = try stream.reader();
```

New:

```zig
var buffer: [4096]u8 = undefined;
var w = stream.writer(&buffer);
try w.interface.writeAll(data);
try w.flush();
try stream.finish(&w);

var rbuffer: [4096]u8 = undefined;
var r = stream.reader(&rbuffer);
```

### Waits have no limit unless you set one

A read, a write, `finish`, `acceptBi` and `acceptUni` now wait until they can go on or the stream or connection ends. On the `noq` products they used to give up after 60 seconds. If your program relied on that, set the limit yourself:

```zig
stream.send.setTimeout(60 * std.time.ns_per_s);
stream.recv.setTimeout(60 * std.time.ns_per_s);
conn.setAcceptTimeout(60 * std.time.ns_per_s);
```

When the limit runs out, the stream is still good and the call can be repeated. After a failed read or write, `pendingFailure()` gives the reason. Closing the connection or the endpoint ends every wait at once. The same limits exist in the C API as `iroh_send_stream_set_timeout_ms`, `iroh_recv_stream_set_timeout_ms` and `iroh_connection_set_accept_timeout_ms`.

### Discovery HTTP client type changed

Old: pass a `*std.http.Client` to `publishPkarrRelay`, `publishPkarrRelayWithOptions`, `resolveDohTxt`, `resolvePkarrRelay` and `DnsResolver.resolve`.

New: pass a `discovery.HttpClient`, built with a `trust` choice.

```zig
var client = discovery.HttpClient.init(.{
    .allocator = allocator,
    .io = io,
    .trust = .system_roots,
});
try discovery.publishPkarrRelay(&client, ...);
```

Behavior also changed. Production builds take HTTPS only, and a 3xx answer is returned as its status instead of followed.

### Relay TLS trust is a choice, not a boolean

Old: a `bool` named `insecure_skip_verify`.

New: a `CaTlsConfig` choice: system roots, a PEM file path, or DER certificates.

```zig
// old, in endpoint_relay and tls_wrapper connect calls:
.insecure_skip_verify = true

// new:
.ca_tls_config = .system_roots
// or:
.ca_tls_config = .{ .pem_path = "/path/to/ca.pem" }
```

In a production build the choice has no skip variant at all, so old code that sets skip verify does not compile. The skip choice exists only with `-Dtest_utils=true`. Affected call sites are the relay connect in `endpoint_relay.zig`, the connect in `relay/tls_wrapper.zig`, and `runEndpointReport` in `net_report.zig`.

### Documents query results own their entries

Old:

```zig
var out: std.ArrayList(SignedEntry) = .empty;
try doc.getMany(query, &out);
```

New:

```zig
var out: std.ArrayList(OwnedSignedEntry) = .empty;
try doc.getMany(query, &out);
defer out.deinit(allocator);
for (out.items) |*entry| entry.deinit(allocator);
```

### Document sync helpers take writer and reader arguments

`runAlice` and `runBob` in `docs/net.zig` now take extra writer and reader arguments. Code that calls them directly must pass its own buffers, like the stream change above.

### Discovery packet store methods renamed

Old: `PacketStore.putOwned`, `takeStored`, and `iterator` are gone.

New: `preparePut`, `commitPut`, and `discardPut`.

### Relay metrics helpers take one more count

`renderPrometheus` and `serveOne` in `relay/metrics.zig` take one more count argument, the number of inactive evictions. Code that calls them directly must pass it.

### `Router.loop_failed` is gone

The router's loop no longer ends when taking a connection fails. `loop_errors` counts such failures, and `loop_exited` says that the loop has ended, with the router or its endpoint.

### Endpoint accessor signatures changed

`Endpoint.alpns()` now writes into caller storage:

```zig
// old:
const list = ep.alpns();

// new:
var storage: [ep.max_alpns][ep.max_alpn_len]u8 = undefined;
var out: [ep.max_alpns][]const u8 = undefined;
const list = ep.alpns(&storage, &out);
```

`homeRelayUrl()` and `homeRelayStatus()` now return copies you must free:

```zig
// old:
const url = ep.homeRelayUrl();

// new:
const url = try ep.homeRelayUrl();
defer if (url) |u| allocator.free(u);
const status = try ep.homeRelayStatus();
defer ep.deinitStatus(status);
```

`Connection.endpointLive()` exists only in tests. `RelayUrl.deinit` and `CustomAddr.deinit` now take a pointer, and a second call does nothing.

### Endpoint options added since 0.5.0-alpha

These fields exist in `EndpointOptions` in both trees. They are not new, but three of them changed meaning in this release, so check any program that sets them:

- `ca_tls_config` now reaches the relay dial. Setting a PEM path or DER anchor makes the relay check use it. Leaving it null uses the system roots. This is the same field programs could already set, now with an effect.
- `proxy_url` now dials the relay through an HTTP CONNECT proxy when set. A dead proxy makes the relay connect fail. `proxy_from_env` reads `HTTP_PROXY`, `http_proxy`, `HTTPS_PROXY` and `https_proxy` in that order when `proxy_url` is null.
- `dns_resolver` with the custom choice is refused at the point a hostname lookup would happen, with `error.CustomDnsResolverUnwired` from the relay client. A literal-IP relay URL never looks up DNS and still works. Under a proxy only the proxy host is resolved locally.

### An endpoint accepts unknown peers by default now

Old behavior: `accept_unknown_peer = false` was the default in tests and examples that set it explicitly. The shipped default refused peers it did not know.

New behavior: `accept_unknown_peer` defaults to true. Any peer that proves its key is accepted. A pinned peer (`expected_peer` in Zig, a pinned key in C) still wins.

If your program relied on refusing unknown peers, set it explicitly:

```zig
// Zig
.{
    .accept_unknown_peer = false,
}

// C, with the v2 constructor:
iroh_endpoint_options_v2_t opts = {
    .struct_size = sizeof(iroh_endpoint_options_v2_t),
    .refuse_unknown_peers = 1,
};
```

### `online()` can return a new error

`Endpoint.online()` can now return `error.ConcurrencyUnavailable` on a machine with too few free workers. Code that uses `try` still compiles. Code that matches on the known error set needs the new case. Calling `online()` again finishes the missing work.

## C API

### Five old functions keep their signatures

The five functions in the 0.5.0 header keep their signatures. New functions were added. No old C function changed its parameters.

### Relay certificates are checked by default now

Before, the C API switched the relay check off for every relay. Now the default constructors check relay certificates against the system roots. A program that used the C API against a self-signed relay with the check off must now supply the certificate to the new call, or the relay dial fails.

```c
// old: iroh_endpoint_create(&ep); against a self-signed relay worked.

// new: supply the anchor, or use a relay whose certificate chains to the system roots.
iroh_endpoint_create_custom_relay_with_ca(relay_url, ca_pem_path, &ep);

// or, system roots (the default for the plain constructors):
iroh_endpoint_create_with_opts(&opts, &ep);
```

### Asking for refusal is explicit now

`iroh_endpoint_create` used to refuse unknown peers. It accepts any peer that proves its key now. To refuse, use the v2 constructor with `refuse_unknown_peers = 1` (see above).

### New: peer node ID of a connection

```c
char buf[64];
iroh_connection_remote_node_id(conn, buf, sizeof(buf));
```

## Build

### `picoquic-picotls` no longer builds for 32-bit targets

It stops at compile time with a named message. Use a 64-bit target, or another product.

## Not breaking

- The five C functions in the 0.5.0 header keep their signatures.
- `EndpointOptions` fields are unchanged between the two trees. Three fields changed effect, as listed above, but no field was added or removed.
- Docs exports (`DocsApi`, `Doc`, `DocTicket`) exist in both trees, so docs code written for 0.5.0 that used them still compiles, apart from the query result change above.
