//! Allocator-selection surface for the `iroh-dns-server` binary
//! (`dns_server/main.zig`) and its tests. See `src/shared/runtime_alloc.zig`
//! for the lifetime contract.

const runtime_alloc = @import("../runtime_alloc.zig");

pub const Split = runtime_alloc.Split;
pub const CountingAllocator = runtime_alloc.CountingAllocator;
pub const select = runtime_alloc.select;
