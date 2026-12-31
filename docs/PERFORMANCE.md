# Performance

These historical `ReleaseFast` runs measured application goodput over loopback on a single x86 host. They predate the release candidate and say nothing about its speed over the internet.

The `noq` rows used UDP packets of up to 8,192 bytes, which only the loopback device carries. Rust iroh stops at 1,452 bytes. With packets of the same size `noq` is slower than Rust iroh, not faster. The numbers are under [what is and is not measured](#what-is-and-is-not-measured).

Each ratio divides the goodput measured for that endpoint pair by the Rust iroh pair's goodput in the same run. Rust used separate processes even when the product ran both endpoints in one process. Read the mixed runs by direction. They don't tell you which peer set the pace.

The echo column gives the method recorded at the time. These runs predate the switch to concurrent streaming echo in the cross-host benchmark. The table reports throughput only, not memory use or wire speed.

| Product | Measured | Loopback topology | Echo method | Mbps | Rust Mbps | Ratio | Evidence |
|---|---|---|---|---:|---:|---:|---|
| `picoquic-picotls` | 2026-08-12 | same product, separate processes | `whole-payload-stream-echo` | 1209.53 | 1130.45 | 1.070x | historical, full evidence not committed at cited paths |
| `noq-picotls` | 2026-08-13 | same product, separate processes | `whole-payload-stream-echo` | 2191.04 | 1126.37 | 1.945x | historical, full evidence not committed at cited paths |
| `noq-zigtls` | 2026-08-13 | same product, separate processes | `whole-payload-stream-echo` | 2179.47 | 1126.37 | 1.935x | historical, full evidence not committed at cited paths |
| `picoquic-picotls` | 2026-08-10 | Zig initiates, Rust responds, separate processes | `whole-payload-stream-echo` | 1438.96 | 1141.60 | 1.260x | historical, full evidence not committed at cited paths |
| `noq-picotls` | 2026-08-10 | Zig initiates, Rust responds, separate processes | `cooperative-64KiB-single-owner-echo` | 1606.82 | 1141.60 | 1.408x | historical, full evidence not committed at cited paths |
| `noq-zigtls` | 2026-08-10 | Zig initiates, Rust responds, separate processes | `cooperative-64KiB-single-owner-echo` | 1604.13 | 1141.60 | 1.405x | historical, full evidence not committed at cited paths |
| `picoquic-picotls` | 2026-08-05 | Rust initiates, Zig responds, separate processes | `whole-payload-stream-echo` | 1133.51 | 1111.26 | 1.020x | historical, full evidence not committed at cited paths |
| `noq-picotls` | 2026-08-07 | Rust initiates, Zig responds, separate processes | `whole-payload-stream-echo` | 1603.79 | 1114.05 | 1.440x | historical, full evidence not committed at cited paths |
| `noq-zigtls` | 2026-08-30 | Rust initiates, Zig responds, separate processes | `whole-payload-stream-echo` | 966.53 | 1106.80 | 0.873x | historical, full evidence not committed at cited paths |
| `picoquic-picotls` | 2026-08-30 | same product, in process | `whole-payload-stream-echo` | 555.00 | 1106.80 | 0.501x | historical, full evidence not committed at cited paths |
| `noq-picotls` | 2026-08-07 | same product, in process | `whole-payload-stream-echo` | 2244.33 | 1112.13 | 2.018x | historical, full evidence not committed at cited paths |
| `noq-zigtls` | 2026-08-07 | same product, in process | `whole-payload-stream-echo` | 2232.81 | 1114.05 | 2.004x | historical, full evidence not committed at cited paths |

## What is and is not measured

The August results of `noq-picotls` and `noq-zigtls` used UDP packets of up to 8,192 bytes, and 0.6.0-alpha still sends them on loopback. Only the loopback device carries packets of that size. On a real network they hold about 1,450 bytes, and Rust iroh stops at 1,452 by default. Measured again on December 31, 2026, on the same machine with packets of the same size, a development build of `noq-zigtls` took 485 ms to send 64 MiB there and back, and Rust iroh took 345 ms. That is 0.71x.

`noq-zigtls` has no candidate performance measurement. In single-host x86 loopback tests in August 2026, two separate processes running the same product measured 1.935x the paired Rust iroh goodput on August 13 at `c77a1e1f5ae3`. The mixed pair measured 1.405x when Zig initiated on August 10 at `94e3e04de253` and 0.873x when Zig responded on August 30 at `d484e716f538`. On September 6, concurrent streaming echo on a real WAN path measured 2.076 Mbps for `noq-zigtls` against 9.394 Mbps for Rust iroh. That experiment used bench revision `7e1e79bc` on base `0b43f65c`. The run ticket and the September 6, 2026 changelog document the gap. It is not in the measurement ledger and has not been remeasured on the candidate.

`noq-picotls` measured 1.945x the paired Rust iroh goodput with separate processes running the same product on August 13, 2026, at `c77a1e1f5ae3`. The mixed pair measured 1.408x when Zig initiated on August 10 and 1.440x when Zig responded on August 7, both at `94e3e04de253`. These single-host x86 loopback results predate the candidate. There is no candidate measurement and no retained comparable WAN evidence.

`picoquic-picotls` measured 1.070x the paired Rust iroh goodput with separate processes running the same product on August 12, 2026, at `94e3e04de253`. The mixed pair measured 1.260x when Zig initiated on August 10 at `94e3e04de253` and 1.020x when Zig responded on August 5 at `a2066ca6ca60`. On August 30 at `d484e716f538`, the in-process pair measured 0.501x against a separate-process Rust pair. These single-host x86 loopback results predate the candidate. There is no candidate measurement and no retained comparable WAN evidence.

The August methods predate the concurrent cross-host echo change. The table marks incomplete evidence, including both August 30 results. These tests do not establish performance on other architectures.
