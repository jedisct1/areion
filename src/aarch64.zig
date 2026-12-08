//! AArch64 versions of the Areion permutations.
//!
//! ARM adds the AES round key first, so values are kept as pairs (m, k) meaning m ^ k, and the next AESE or AESD does the XOR for free.
//! Swapped AESE/AESD arguments are on purpose, they avoid extra copies.

const std = @import("std");

const AesBlock = std.crypto.core.aes.Block;
const V = @FieldType(AesBlock, "repr");

const zero: V = @splat(0);

inline fn aese(a: V, k: V) V {
    return asm ("aese %[out].16b, %[k].16b"
        : [out] "=w" (-> V),
        : [a] "0" (a),
          [k] "w" (k),
    );
}

inline fn aeseMc(a: V, k: V) V {
    return asm (
        \\ aese  %[out].16b, %[k].16b
        \\ aesmc %[out].16b, %[out].16b
        : [out] "=w" (-> V),
        : [a] "0" (a),
          [k] "w" (k),
    );
}

// Keep this order, it's faster.
inline fn aeseBoth(m: V, k: V) struct { V, V } {
    const t = aese(k, m);
    return .{ t, aeseMc(m, k) };
}

inline fn aesmc(a: V) V {
    return asm ("aesmc %[out].16b, %[a].16b"
        : [out] "=w" (-> V),
        : [a] "w" (a),
    );
}

inline fn aesd(a: V, k: V) V {
    return asm ("aesd %[out].16b, %[k].16b"
        : [out] "=w" (-> V),
        : [a] "0" (a),
          [k] "w" (k),
    );
}

inline fn aesdImc(a: V, k: V) V {
    return asm (
        \\ aesd   %[out].16b, %[k].16b
        \\ aesimc %[out].16b, %[out].16b
        : [out] "=w" (-> V),
        : [a] "0" (a),
          [k] "w" (k),
    );
}

fn constant(bytes: *const [16]u8) V {
    return AesBlock.fromBytes(bytes).repr;
}

pub fn permute512(state: [4]AesBlock, comptime rcs: []const [16]u8) [4]AesBlock {
    var m0 = state[0].repr;
    var k0 = zero;
    var x1 = state[1].repr;
    var m2 = state[2].repr;
    var k2 = zero;
    var x3 = state[3].repr;
    inline for (rcs) |rc| {
        const y3, const y0 = aeseBoth(m0, k0);
        const t2, const y2 = aeseBoth(m2, k2);
        const y1 = aeseMc(t2, constant(&rc));
        m0 = y0;
        k0 = x1;
        x1 = y1;
        m2 = y2;
        k2 = x3;
        x3 = y3;
    }
    return .{ .{ .repr = m0 ^ k0 }, .{ .repr = x1 }, .{ .repr = m2 ^ k2 }, .{ .repr = x3 } };
}

pub fn inversePermute512(state: [4]AesBlock, comptime rcs: []const [16]u8) [4]AesBlock {
    var x0: V = undefined;
    var imc_x0 = state[0].invMixColumns().repr;
    var x1: V = undefined;
    var zm = state[1].invMixColumns().repr;
    var zk = zero;
    var x2 = state[2].repr;
    var m3 = state[3].repr;
    var k3 = zero;
    inline for (0..rcs.len) |i| {
        const rc = constant(&rcs[rcs.len - 1 - i]);
        const w = aesd(zm, zk);
        const y2 = aesd(rc, w);
        const m3_next = aesmc(w);
        const k3_next = aesmc(rc) ^ x2;
        if (i < rcs.len - 1) {
            zm = imc_x0;
            zk = m3 ^ k3;
        } else {
            x1 = aesmc(m3 ^ k3) ^ x0;
        }
        if (i < rcs.len - 2) {
            imc_x0 = aesdImc(k3, m3);
        } else {
            x0 = aesd(k3, m3);
        }
        x2 = y2;
        m3 = m3_next;
        k3 = k3_next;
    }
    return .{ .{ .repr = x0 }, .{ .repr = x1 }, .{ .repr = x2 }, .{ .repr = m3 ^ k3 } };
}

pub fn permute256(state: [2]AesBlock, comptime rcs: []const [16]u8) [2]AesBlock {
    var m0 = state[0].repr;
    var k0 = zero;
    var x1 = state[1].repr;
    inline for (rcs) |rc| {
        const y1, const t = aeseBoth(m0, k0);
        const y0 = aeseMc(t, constant(&rc));
        m0 = y0;
        k0 = x1;
        x1 = y1;
    }
    return .{ .{ .repr = m0 ^ k0 }, .{ .repr = x1 } };
}

pub fn inversePermute256(state: [2]AesBlock, comptime rcs: []const [16]u8) [2]AesBlock {
    var x0 = state[0].repr;
    var m1 = state[1].repr;
    var k1 = zero;
    inline for (0..rcs.len) |i| {
        const rc = constant(&rcs[rcs.len - 1 - i]);
        const y0 = aesd(k1, m1);
        const y1 = aeseMc(aesmc(m1), aesmc(k1) ^ rc);
        m1 = y1;
        k1 = x0;
        x0 = y0;
    }
    return .{ .{ .repr = x0 }, .{ .repr = m1 ^ k1 } };
}
