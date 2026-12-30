# Completion matrix

Per-subsystem status of the iroh feature surface that zig_iroh ports, from the committed feature ledgers. Counts are required rows; the QUIC/TLS transport engine is tracked separately.

| subsystem | rows | implemented | partial | absent | % |
|---|---:|---:|---:|---:|---:|
| iroh-base | 15 | 14 | 1 | 0 | 93% |
| iroh-core | 33 | 33 | 0 | 0 | 100% |
| iroh-relay | 15 | 15 | 0 | 0 | 100% |
| iroh-dns-server | 34 | 34 | 0 | 0 | 100% |
| iroh-dns-discovery | 40 | 40 | 0 | 0 | 100% |
| iroh-gossip | 52 | 52 | 0 | 0 | 100% |
| iroh-docs | 11 | 5 | 3 | 3 | 45% |
| iroh-blobs | 20 | 16 | 4 | 0 | 80% |
| iroh-ffi | 3 | 3 | 0 | 0 | 100% |
| release-surface | 7 | 5 | 2 | 0 | 71% |
| **total** | **230** | **217** | **10** | **3** | **94%** |
