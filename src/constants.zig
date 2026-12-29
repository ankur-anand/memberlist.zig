// Copyright The memberlist.zig Authors
// Portions ported from hashicorp/memberlist: Copyright IBM Corp. 2013, 2026
// SPDX-License-Identifier: MPL-2.0

//! Protocol constants (fixed by HashiCorp memberlist's wire format) and compile-time limits
//! (fixed by this implementation so that all memory can be allocated at startup).
//!
//! Wire constants must never change: they are part of the protocol. Limits may be tuned, but
//! every relationship between them is asserted at the bottom of this file.

const std = @import("std");
const assert = std.debug.assert;

/// Message type tags. Values are part of the protocol: only append, never renumber.
pub const MessageType = enum(u8) {
    ping = 0,
    indirect_ping = 1,
    ack_resp = 2,
    suspect = 3,
    alive = 4,
    dead = 5,
    push_pull = 6,
    compound = 7,
    user = 8,
    compress = 9,
    encrypt = 10,
    nack_resp = 11,
    has_crc = 12,
    err = 13,
    /// Deliberately high so it cannot be confused with an encryption version byte (0 or 1)
    /// or with any other message type.
    has_label = 244,
    _,
};

/// Liveness state of a node, as encoded on the wire (Go `NodeStateType`).
pub const NodeState = enum(u8) {
    alive = 0,
    suspect = 1,
    dead = 2,
    left = 3,

    pub fn dead_or_left(state: NodeState) bool {
        return state == .dead or state == .left;
    }
};

/// The range of protocol versions we understand. Version 3 added TCP pings, version 4 added
/// nacks, version 5 added CRC checksums on packets.
pub const protocol_version_min: u8 = 1;
pub const protocol_version_max: u8 = 5;
/// Go's default (`ProtocolVersion2Compatible`).
pub const protocol_version_default: u8 = 2;

/// The only compression algorithm on the wire.
pub const compression_algo_lzw: u8 = 0;
pub const lzw_literal_width: u4 = 8;

/// Encryption: [version: 1][nonce: 12][ciphertext][tag: 16].
pub const encryption_version_padded: u8 = 0; // AES-GCM with PKCS7 padding (protocol 1).
pub const encryption_version_unpadded: u8 = 1; // AES-GCM without padding.
pub const encryption_nonce_size: u32 = 12;
pub const encryption_tag_size: u32 = 16;
pub const encryption_block_size: u32 = 16;
pub const encryption_overhead_unpadded: u32 = 1 + encryption_nonce_size + encryption_tag_size;
pub const encryption_overhead_padded: u32 = encryption_overhead_unpadded + encryption_block_size;

/// Go's per-message budgets for compound packing (`compoundHeaderOverhead`, `compoundOverhead`).
pub const compound_header_overhead: u32 = 2;
pub const compound_entry_overhead: u32 = 2;
pub const compound_messages_max: u32 = 255;
pub const user_message_overhead: u32 = 1;
/// [has_crc][crc32 big endian].
pub const crc_header_size: u32 = 5;

/// A label header is [has_label][size: u8][label]. Go's `LabelMaxSize`.
pub const label_size_max: u32 = 255;

/// Go's `MetaMaxSize`: the delegate's node metadata limit.
pub const meta_size_max: u32 = 512;

// Limits chosen by this implementation (Go has none). Peers exceeding them are refused.

/// Longest node name we accept. Go has no limit; DNS names are at most 253 bytes.
pub const name_size_max: u32 = 256;

/// Largest datagram we can receive. A UDP payload cannot exceed 65507 bytes.
pub const packet_size_max: u32 = 65536;

/// The default send budget for one gossip packet (Go's `UDPBufferSize`).
pub const packet_budget_default: u32 = 1400;

/// Vsn is [pmin, pmax, pcur, dmin, dmax, dcur].
pub const vsn_size: u32 = 6;

/// Upper bound on suspicion confirmations tracked per suspect, bounding `suspicion_mult`.
pub const suspicion_confirmations_max: u32 = 32;

/// Largest encoded alive message: the biggest gossip message the protocol produces.
/// Map header + 6 keys, uint32 incarnation, str16 name/meta, 16 byte address, port, vsn.
pub const alive_size_max: u32 = 1 + 1 + (1 + 4) * 6 + 5 + (3 + name_size_max) +
    (3 + meta_size_max) + (1 + 16) + 3 + (1 + vsn_size) + 64;

comptime {
    // Every protocol-generated message must fit in the default packet budget alongside a
    // label, encryption and the compound header, or a node with large metadata could never
    // announce itself.
    assert(alive_size_max + compound_header_overhead + compound_entry_overhead +
        (2 + label_size_max) + encryption_overhead_padded + crc_header_size <=
        packet_budget_default);
    assert(packet_budget_default <= packet_size_max);
    assert(name_size_max <= std.math.maxInt(u16));
    assert(meta_size_max <= std.math.maxInt(u16));
    assert(label_size_max <= std.math.maxInt(u8));
    assert(packet_size_max <= std.math.maxInt(u32));
    assert(compound_messages_max == std.math.maxInt(u8));
    // The label tag must not collide with an encryption version or a real message type.
    assert(@intFromEnum(MessageType.has_label) > encryption_version_unpadded);
    assert(@intFromEnum(MessageType.has_label) > @intFromEnum(MessageType.err));
    assert(protocol_version_min <= protocol_version_default);
    assert(protocol_version_default <= protocol_version_max);
}
