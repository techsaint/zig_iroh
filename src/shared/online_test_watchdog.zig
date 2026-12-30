//! Test-only deadline independent of the Io worker budget under test.
const std = @import("std");

pub const Watchdog = struct {
    done: std.atomic.Value(bool) = .init(false),
    thread: std.Thread = undefined,

    pub fn start(self: *Watchdog, io: std.Io, label: []const u8) !void {
        self.thread = try std.Thread.spawn(.{}, run, .{ self, io, label });
    }

    pub fn stop(self: *Watchdog) void {
        self.done.store(true, .release);
        self.thread.join();
    }

    fn run(self: *Watchdog, io: std.Io, label: []const u8) void {
        const deadline = std.Io.Clock.Timestamp.now(io, .awake).addDuration(.{ .clock = .awake, .raw = .fromSeconds(30) });
        while (!self.done.load(.acquire)) {
            if (std.Io.Clock.Timestamp.now(io, .awake).raw.toNanoseconds() >= deadline.raw.toNanoseconds()) {
                std.debug.print("\nonline-hang gate RED: {s} did not finish within 30 s\n", .{label});
                std.process.exit(1);
            }
            io.sleep(.fromMilliseconds(10), .awake) catch {};
        }
    }
};
