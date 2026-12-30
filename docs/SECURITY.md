# Security note for 0.6.0-alpha

Update to 0.6.0-alpha if you run 0.5.0-alpha anywhere that peers you do not control can reach.

**On `noq-zigtls`, any peer could stop your program before it had proven who it is.** One malformed certificate message, sent in the handshake, made the TLS code read past the end of the message. A build with safety checks (Debug and ReleaseSafe) stops at that point. A build without them (ReleaseFast) reads on, and its behaviour is undefined. Servers and clients are both affected. Nothing you can configure in 0.5.0-alpha prevents it.

**A few UDP packets with source port 0 could stop a `noq` server.** Linux delivers such a packet but refuses every answer to it, and 0.5.0-alpha took that refusal for a failure of its own. We ran the published release against it on one machine. A Debug build ended after one packet, and so did the DNS server. A ReleaseSafe build of a server that uses `Router` kept running but took no new connections any more, without a message. We saw the first on `noq-zigtls`, the second on `noq-zigtls` and `noq-picotls`, and tested no other build. The sender does not need to log in. Many networks drop such packets on the way, but do not rely on that. 0.6.0-alpha drops them on arrival.

**On `picoquic-picotls`, a stranger could keep others from reaching you over your relay.** The endpoint guessed which connection a packet from the relay belonged to. In our test one node sent 150 first packets over the relay, and after that a new peer could not connect over the relay any more. A new peer with a direct path still could. The sender does not need to log in to you. A second connection from one node over the relay did not work either. We showed this on our source, not on the published release, whose code guesses in the same way. 0.6.0-alpha ties a relayed connection to the node that opened it, and then to the key that the peer has proven.

On 32-bit machines a single packet with a very large length field could also stop a `noq` endpoint in builds with safety checks, before any handshake.

**With port mapping switched on, a device in your local network could stop your program.** Port mapping is off by default. When it is on, the endpoint asks the router for its public address, and an answer with an address text of more than 255 bytes stopped a build with safety checks. Any device that answers in the router's place could send it. We found this by reading the code and showed it on our current source, not on the published release, which has the same code. 0.6.0-alpha refuses such an answer.

**The DNS server and the pkarr server can be stopped by one HTTP request.** Programs that run the DNS server or the pkarr server end on a request with an Expect header, or a chunked body with a very large chunk size. The same chunk size in an answer from a relay or a router ends a pkarr client and UPnP discovery. No login is needed on the servers.

This happens in builds with safety checks (Debug and ReleaseSafe), on `noq-zigtls` and `picoquic-picotls`, the products tested. In builds without safety checks (ReleaseFast) the process did not end in our tests, but the faulty code still runs there and its behaviour is undefined. Do not rely on ReleaseFast.

0.6.0-alpha fixes this fault. If you cannot update now, do not expose the DNS or pkarr HTTP ports to untrusted networks, and do not query relays or routers you do not trust. We know of no case of data loss or code execution from any of these faults.

**On `picoquic-picotls` there is one more fault,** for programs that run more than one endpoint. The endpoints share a random number generator of the C library, and 0.5.0-alpha uses it without a lock. Two threads at once can step past the end of its array. A build with safety checks stops; a build without them can write 8 bytes behind the array. It needs no action by a peer, and we know of no way for a peer to choose what is written. 0.6.0-alpha fixes it. Until you update, run one endpoint per process.

One weakness is still open in 0.6.0-alpha, also in `picoquic-picotls` only: data that a peer sends on a stream your program does not read stays in memory without a limit. If you accept peers you do not trust, use `noq-zigtls` or `noq-picotls`.

Not known: whether earlier versions carry the same faults. Their source is not in the published tree, so they were not checked. HTTPS variants and other chunk sizes were not tested.
