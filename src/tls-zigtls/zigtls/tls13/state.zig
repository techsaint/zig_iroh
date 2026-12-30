const std = @import("std");

pub const Role = enum {
    client,
    server,
};

pub const HandshakeType = enum(u8) {
    client_hello = 1,
    server_hello = 2,
    new_session_ticket = 4,
    end_of_early_data = 5,
    encrypted_extensions = 8,
    certificate = 11,
    certificate_request = 13,
    certificate_verify = 15,
    finished = 20,
    key_update = 24,
    message_hash = 254,
};

pub const HandshakeEvent = enum {
    client_hello,
    server_hello,
    hello_retry_request,
    new_session_ticket,
    end_of_early_data,
    encrypted_extensions,
    certificate,
    certificate_request,
    certificate_verify,
    finished,
    key_update,
    message_hash,
};

pub const ConnectionState = enum {
    start,
    wait_server_hello,
    wait_encrypted_extensions,
    wait_server_certificate,
    wait_server_certificate_verify,
    wait_server_finished,
    wait_client_certificate_or_finished,
    wait_client_certificate_verify,
    wait_client_finished_after_cert,
    connected,
    closing,
    closed,
};

pub const TransitionError = error{
    IllegalTransition,
    /// A client that requires the server's certificate received Finished
    /// straight after EncryptedExtensions in a handshake that accepted no PSK.
    MissingPeerCertificate,
};

pub const Machine = struct {
    role: Role,
    state: ConnectionState,
    /// Client role: the server must authenticate. Its Finished is then legal
    /// only after Certificate + CertificateVerify, or straight after
    /// EncryptedExtensions when `psk_accepted` (a PSK handshake carries no
    /// certificate, RFC 8446 §2.2). The owner sets this from its peer-validation
    /// policy; false leaves the certless path open for a client that asked for
    /// no server authentication at all.
    server_certificate_required: bool = false,
    /// Client role: the ServerHello selected the PSK this client offered. The
    /// owner sets it once that ServerHello has been validated.
    psk_accepted: bool = false,
    /// Client role: a HelloRetryRequest was already received (RFC 8446 §4.1.4
    /// allows only one; a second is unexpected_message).
    received_hrr: bool = false,
    /// Client role: the server already sent a CertificateRequest
    /// (RFC 8446 §4.3.2 allows at most one).
    received_certificate_request: bool = false,

    pub fn init(role: Role) Machine {
        return .{
            .role = role,
            .state = switch (role) {
                .client => .wait_server_hello,
                .server => .start,
            },
        };
    }

    pub fn onHandshake(self: *Machine, handshake_type: HandshakeType) TransitionError!void {
        try self.onEvent(fromHandshakeType(handshake_type));
    }

    pub fn onEvent(self: *Machine, event: HandshakeEvent) TransitionError!void {
        switch (self.role) {
            .client => try onClientHandshake(self, event),
            .server => try onServerHandshake(self, event),
        }
    }

    pub fn markClosing(self: *Machine) void {
        self.state = .closing;
    }

    pub fn markClosed(self: *Machine) void {
        self.state = .closed;
    }
};

pub fn fromHandshakeType(handshake_type: HandshakeType) HandshakeEvent {
    return switch (handshake_type) {
        .client_hello => .client_hello,
        .server_hello => .server_hello,
        .new_session_ticket => .new_session_ticket,
        .end_of_early_data => .end_of_early_data,
        .encrypted_extensions => .encrypted_extensions,
        .certificate => .certificate,
        .certificate_request => .certificate_request,
        .certificate_verify => .certificate_verify,
        .finished => .finished,
        .key_update => .key_update,
        .message_hash => .message_hash,
    };
}

fn onClientHandshake(self: *Machine, event: HandshakeEvent) TransitionError!void {
    switch (self.state) {
        .wait_server_hello => switch (event) {
            .server_hello => self.state = .wait_encrypted_extensions,
            .hello_retry_request => {
                // RFC 8446 §4.1.4: a client that receives a second
                // HelloRetryRequest MUST abort with unexpected_message.
                if (self.received_hrr) return error.IllegalTransition;
                self.received_hrr = true;
            },
            else => return error.IllegalTransition,
        },
        .wait_encrypted_extensions => if (event == .encrypted_extensions) {
            self.state = .wait_server_certificate;
        } else {
            return error.IllegalTransition;
        },
        .wait_server_certificate => switch (event) {
            .certificate_request => {
                // RFC 8446 §2.2 / §4.3.2: a PSK handshake carries no
                // CertificateRequest, and at most one is allowed.
                if (self.psk_accepted) return error.IllegalTransition;
                if (self.received_certificate_request) return error.IllegalTransition;
                self.received_certificate_request = true;
            },
            .certificate => {
                // RFC 8446 §2.2: after an accepted PSK the server sends no
                // Certificate.
                if (self.psk_accepted) return error.IllegalTransition;
                self.state = .wait_server_certificate_verify;
            },
            .finished => {
                // No Certificate arrived. Only an accepted PSK may stand in for
                // it when the server has to authenticate; otherwise whoever
                // answered the ClientHello would be accepted on its own ECDHE
                // share alone.
                if (self.server_certificate_required and !self.psk_accepted) return error.MissingPeerCertificate;
                self.state = .connected;
            },
            else => return error.IllegalTransition,
        },
        .wait_server_certificate_verify => if (event == .certificate_verify) {
            self.state = .wait_server_finished;
        } else {
            return error.IllegalTransition;
        },
        .wait_server_finished => if (event == .finished) {
            self.state = .connected;
        } else {
            return error.IllegalTransition;
        },
        .connected => switch (event) {
            .new_session_ticket, .key_update => {},
            else => return error.IllegalTransition,
        },
        else => return error.IllegalTransition,
    }
}

fn onServerHandshake(self: *Machine, event: HandshakeEvent) TransitionError!void {
    switch (self.state) {
        .start => if (event == .client_hello) {
            self.state = .wait_client_certificate_or_finished;
        } else {
            return error.IllegalTransition;
        },
        .wait_client_certificate_or_finished => switch (event) {
            .certificate => {
                // RFC 8446 §2.2: never after an accepted PSK. Whether the
                // server asked for a CertificateRequest is enforced by the
                // Engine (session.zig), which knows what it sent.
                if (self.psk_accepted) return error.IllegalTransition;
                self.state = .wait_client_certificate_verify;
            },
            .finished => self.state = .connected,
            else => return error.IllegalTransition,
        },
        .wait_client_certificate_verify => if (event == .certificate_verify) {
            self.state = .wait_client_finished_after_cert;
        } else {
            return error.IllegalTransition;
        },
        .wait_client_finished_after_cert => if (event == .finished) {
            self.state = .connected;
        } else {
            return error.IllegalTransition;
        },
        .connected => switch (event) {
            .key_update => {},
            .new_session_ticket => return error.IllegalTransition,
            else => return error.IllegalTransition,
        },
        else => return error.IllegalTransition,
    }
}

test "client handshake transition happy path" {
    var machine = Machine.init(.client);
    try machine.onHandshake(.server_hello);
    try machine.onHandshake(.encrypted_extensions);
    try machine.onHandshake(.certificate);
    try machine.onHandshake(.certificate_verify);
    try machine.onHandshake(.finished);
    try std.testing.expectEqual(ConnectionState.connected, machine.state);
}

test "server handshake transition happy path" {
    var machine = Machine.init(.server);
    try machine.onHandshake(.client_hello);
    try machine.onHandshake(.certificate);
    try machine.onHandshake(.certificate_verify);
    try machine.onHandshake(.finished);
    try std.testing.expectEqual(ConnectionState.connected, machine.state);
}

test "unexpected handshake is rejected" {
    var machine = Machine.init(.client);
    try std.testing.expectError(error.IllegalTransition, machine.onHandshake(.finished));
}

test "client accepts hello retry request and stays waiting server hello" {
    var machine = Machine.init(.client);
    try machine.onEvent(.hello_retry_request);
    try std.testing.expectEqual(ConnectionState.wait_server_hello, machine.state);
}

test "client also accepts psk-like path without certificate" {
    var machine = Machine.init(.client);
    try machine.onHandshake(.server_hello);
    try machine.onHandshake(.encrypted_extensions);
    try machine.onHandshake(.finished);
    try std.testing.expectEqual(ConnectionState.connected, machine.state);
}

test "ZCERT: client requiring the server certificate rejects Finished straight after EncryptedExtensions" {
    var machine = Machine.init(.client);
    machine.server_certificate_required = true;
    try machine.onHandshake(.server_hello);
    try machine.onHandshake(.encrypted_extensions);
    try std.testing.expectError(error.MissingPeerCertificate, machine.onHandshake(.finished));
    try std.testing.expectEqual(ConnectionState.wait_server_certificate, machine.state);
}

test "ZCERT: client requiring the server certificate accepts a certless Finished only on an accepted PSK" {
    var machine = Machine.init(.client);
    machine.server_certificate_required = true;
    try machine.onHandshake(.server_hello);
    machine.psk_accepted = true;
    try machine.onHandshake(.encrypted_extensions);
    try machine.onHandshake(.finished);
    try std.testing.expectEqual(ConnectionState.connected, machine.state);
}

test "ZCERT: client requiring the server certificate connects on the full certificate flight" {
    var machine = Machine.init(.client);
    machine.server_certificate_required = true;
    try machine.onHandshake(.server_hello);
    try machine.onHandshake(.encrypted_extensions);
    try machine.onHandshake(.certificate);
    try machine.onHandshake(.certificate_verify);
    try machine.onHandshake(.finished);
    try std.testing.expectEqual(ConnectionState.connected, machine.state);
}

test "client connected state accepts server new_session_ticket" {
    var machine = Machine.init(.client);
    try machine.onHandshake(.server_hello);
    try machine.onHandshake(.encrypted_extensions);
    try machine.onHandshake(.finished);
    try machine.onHandshake(.new_session_ticket);
    try std.testing.expectEqual(ConnectionState.connected, machine.state);
}

test "server also accepts no-client-certificate path" {
    var machine = Machine.init(.server);
    try machine.onHandshake(.client_hello);
    try machine.onHandshake(.finished);
    try std.testing.expectEqual(ConnectionState.connected, machine.state);
}

test "server connected state rejects peer new_session_ticket" {
    var machine = Machine.init(.server);
    try machine.onHandshake(.client_hello);
    try machine.onHandshake(.finished);
    try std.testing.expectError(error.IllegalTransition, machine.onHandshake(.new_session_ticket));
    try std.testing.expectEqual(ConnectionState.connected, machine.state);
}

test "TLS-AUDIT: F-11 an accepted PSK refuses CertificateRequest and Certificate on the client" {
    var machine = Machine.init(.client);
    try machine.onHandshake(.server_hello);
    machine.psk_accepted = true;
    try machine.onHandshake(.encrypted_extensions);
    try std.testing.expectError(error.IllegalTransition, machine.onHandshake(.certificate_request));
    try std.testing.expectError(error.IllegalTransition, machine.onHandshake(.certificate));
    try machine.onHandshake(.finished);
    try std.testing.expectEqual(ConnectionState.connected, machine.state);
}

test "TLS-AUDIT: F-11 the client accepts at most one CertificateRequest" {
    var machine = Machine.init(.client);
    try machine.onHandshake(.server_hello);
    try machine.onHandshake(.encrypted_extensions);
    try machine.onHandshake(.certificate_request);
    try std.testing.expectError(error.IllegalTransition, machine.onHandshake(.certificate_request));
    try std.testing.expectEqual(ConnectionState.wait_server_certificate, machine.state);
    try machine.onHandshake(.certificate);
    try machine.onHandshake(.certificate_verify);
    try machine.onHandshake(.finished);
    try std.testing.expectEqual(ConnectionState.connected, machine.state);
}

test "TLS-AUDIT: F-11 the server refuses a client Certificate after an accepted PSK" {
    var machine = Machine.init(.server);
    try machine.onHandshake(.client_hello);
    machine.psk_accepted = true;
    try std.testing.expectError(error.IllegalTransition, machine.onHandshake(.certificate));
    try machine.onHandshake(.finished);
    try std.testing.expectEqual(ConnectionState.connected, machine.state);
}
