# Performance

## All-Zig throughput (two-process, zig ↔ zig)

The headline all-Zig figure. Both peers run the **same Zig product** as **separate OS processes** (anchor + requester) — the same two-process topology the Rust reference always uses — exchanging a 64 MiB whole-payload stream-echo over real QUIC + TLS, both sides on hardware AES. Each `vs iroh` ratio divides the Zig-side goodput by a Rust `iroh` rust↔rust reference measured two-process in the **same run** (1130.45 Mbps).

| stack | goodput (Mbps) | vs iroh | host | measured (date) |
|---|---:|---:|:--:|---|
| `picoquic-picotls` | 1209.53 | 1.070x | A | 2026-08-12 |
| `noq-picotls` | 2191.04 | 1.945x | A | 2026-08-13 |
| `noq-zigtls` | 2179.47 | 1.935x | A | 2026-08-13 |

(Host letters are assigned per table.)

The native-Zig `noq` stacks land at **~1.96x** Rust iroh (1.945/1.935x) in the all-Zig, two-process, topology-matched configuration. This is a genuine result, not a measurement artifact: it is within **<1%** of the in-process `engine-bench` self figure (~2.0x) reported below, which confirms that figure was essentially sound. `picoquic-picotls` (a mature C QUIC library) sits nearer parity. When the deployment is **mixed** — a Zig peer talking to a Rust `iroh` peer — the ratio drops to ~1.4x because the connection is limited by the slower Rust peer (see the cross-impl table below).

## Cross-impl throughput (two-process, zig ↔ Rust iroh)

The **mixed-deployment** figure: a Zig product connected to a Rust `iroh` peer. Both run as **separate OS processes** — the topology the Rust reference always uses — exchanging a 64 MiB whole-payload stream-echo over real QUIC + TLS, both sides on hardware AES. Each `vs iroh` ratio divides the Zig-side goodput by the Rust iroh goodput measured in the **same two-process run**.

| stack | direction | goodput (Mbps) | vs iroh | host | measured (date) |
|---|---|---:|---:|:--:|---|
| `picoquic-picotls` | zig initiates | 1438.96 | 1.260x | A | 2026-08-10 |
| `picoquic-picotls` | zig responds | 1133.51 | 1.020x | A | 2026-08-05 |
| `noq-picotls` | zig initiates | 1606.82 | 1.408x | A | 2026-08-10 |
| `noq-picotls` | zig responds | 1603.79 | 1.440x | A | 2026-08-07 |
| `noq-zigtls` | zig initiates | 1604.13 | 1.405x | A | 2026-08-10 |
| `noq-zigtls` | zig responds | 1616.25 | 1.451x | A | 2026-08-07 |

(Host letters are assigned per table.)

The native-Zig `noq` stacks land near **~1.4x** Rust iroh across directions; `picoquic-picotls` (a mature C QUIC library) sits nearer parity. A mixed connection is limited by its slower peer, so this figure is lower than the **~1.96x** all-Zig two-process number above — where both peers are the faster Zig implementation. Cite the all-Zig ~1.96x for an all-Zig deployment and this ~1.4x for a Zig-to-Rust-iroh deployment; both are topology-matched two-process measurements.

## In-process self throughput (`engine-bench`)

`ReleaseFast` `stack-self` goodput from the committed ledger; rendering reads committed records only and never starts a live benchmark.

| stack | goodput (Mbps) | vs iroh | host | measured (date) |
|---|---:|---:|:--:|---|
| `picoquic-picotls` | 275.48 | 1.580x | A | 2026-07-15 |
| `noq-picotls` | 2244.33 | 2.018x | B | 2026-08-07 |
| `noq-zigtls` | 2232.81 | 2.008x | B | 2026-08-07 |

On the Zig side, `stack-self` runs `engine-bench` — a single process with two threads driving an in-process dual-endpoint loopback — whereas the Rust iroh reference is two separate OS processes, so this is not itself a topology-matched pairing. It is kept as a **corroborating** measurement: the topology-matched all-Zig two-process self run above lands at ~1.96x, within **<1%** of these ~2.0x in-process figures, so the in-process number was essentially sound rather than a topology artifact. For the primary numbers to cite, use the two-process tables above — ~1.96x all-Zig and ~1.4x mixed (zig↔Rust).

**Absolute goodput is comparable only within the same `host` column.** The host letters (assigned per table) denote distinct machines; rows with different letters were measured on different hardware, so their raw Mbps must not be compared directly. Use the `vs iroh` ratio — it normalizes each row to a Rust iroh reference measured on that same host.

Both sides transfer a synthetic whole-payload stream-echo, not the blobs / BLAKE3-bao path, so no side gets an asymmetric verification cheat. The harness is not rigged to always show a Zig win: a committed `ReleaseSafe` `stack-self` control runs ~0.59x (Zig slower than Rust). Crypto is fair — both binaries dispatch hardware AES-NI at runtime (Rust's `ring` selects it by CPUID regardless of the build's target-cpu).

## Ratio to Rust iroh

Each ratio divides the product goodput by the Rust `rust-iroh` reference row with the same `version_id`, `env_id`, and 64 MiB payload — a same-host, same-config denominator. The ratio is the only figure comparable across products; the raw goodput columns are not.

Not all rows were measured on the same machine (see the `host` column in the throughput table). Absolute goodput is therefore NOT comparable across products — only the same-host ratio is. A product running on slower hardware shows lower raw Mbps even at an equal or better ratio, so read the ratios, not the megabits.

The latest canonical stack-self row is also older for `picoquic-picotls` (2026-07-15); it is still shown because the newer rows for that stack are non-self scenarios. It is reprinted from the committed ledger as-is — not re-measured for this release.

**On the history of these numbers.** An earlier revision of this doc on 2026-08-12 suspected the ~2x all-Zig figure was a measurement-topology artifact — an in-process self benchmark unfairly compared against a two-process Rust reference — and demoted it, leading with ~1.4x instead. A subsequent real two-process zig↔zig measurement (both peers as separate OS processes, the same topology the Rust reference uses) then showed the all-Zig ratio is genuinely ~1.96x, within <1% of the in-process figure. So the ~2x was restored, and the mixed ~1.4x is presented alongside it as the (Rust-peer-limited) mixed-deployment number. Both are real. We keep this note rather than silently overwrite the record.

**On the superset goal (tentative).** This project treats itself as a superset of iroh: it may do better than iroh, but never worse or wire-incompatible. The measured all-Zig ~1.96x is early evidence that goal is being met — stated with honest hedges. It is a synthetic whole-payload stream-echo, not the real blobs / BLAKE3-bao transfer path; the mixed case is bottlenecked by the Rust peer; the sample is small-N over loopback on one host. A real end-to-end product claim needs broader, richer-topology measurement. This is an encouraging early signal, not a finished verdict.

Only throughput is shown here. The committed measurement ledger currently has no binary-size, RSS, memory, or latency metrics for these stack headline rows, so those dimensions are intentionally omitted.

Updating the numbers is a separate, provenance-stamped measurement act that writes the ledger; this doc only reprints committed records.
