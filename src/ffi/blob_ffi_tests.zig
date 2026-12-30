//! Focused test root for the stable FFI blob-buffer regressions.
//! Importing c_api.zig collects its tests and analyzes every export fn on all
//! three products (round 3 removed the picoquic-only close-reason accessors
//! that previously blocked the noq products).
test {
    _ = @import("c_api.zig");
}
